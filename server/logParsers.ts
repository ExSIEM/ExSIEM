/**
 * ExSIEM Security Log Parser Library v0.2.3
 *
 * 25+ parsers covering every major security log format:
 *
 * STANDARDS:
 *   1.  CEF (Common Event Format) — ArcSight, McAfee, Symantec, many SIEMs
 *   2.  LEEF (Log Event Extended Format) — IBM QRadar
 *   3.  Syslog RFC 5424 (structured with PRI + SD)
 *   4.  Syslog RFC 3164 (BSD traditional)
 *
 * OPERATING SYSTEMS:
 *   5.  Linux auth.log / secure
 *   6.  Linux auditd
 *   7.  Windows Event Log (text/XML export, EventID mapping)
 *   8.  macOS Unified Log (log show output)
 *
 * WEB / PROXY:
 *   9.  Apache/Nginx access log (Combined Log Format)
 *  10.  HAProxy HTTP log
 *  11.  Squid proxy access log
 *
 * NETWORK / FIREWALL:
 *  12.  Palo Alto PAN-OS traffic/threat/system
 *  13.  Cisco IOS/ASA syslog
 *  14.  Fortinet (all products)
 *  15.  Checkpoint SmartConsole / LEA
 *  16.  iptables / nftables / UFW
 *
 * IDS / NDR:
 *  17.  Suricata EVE JSON
 *  18.  Zeek/Bro (conn.log, dns.log, http.log, files.log TSV)
 *  19.  Snort alert log
 *
 * CLOUD:
 *  20.  AWS CloudTrail
 *  21.  AWS VPC Flow Logs
 *  22.  Azure Activity / Diagnostic Logs
 *  23.  GCP Cloud Audit Logs
 *  24.  Cloudflare WAF / Firewall Events
 *
 * ENDPOINT / EDR:
 *  25.  CrowdStrike Falcon JSON
 *  26.  Microsoft Defender / 365
 *
 * INFRASTRUCTURE:
 *  27.  Docker / Kubernetes container logs
 *  28.  DNS server logs (BIND / Unbound)
 *  29.  DHCP server logs
 *  30.  PostgreSQL / MySQL audit logs
 *
 * All parsers return NormalizedLog or null (if the line doesn't match).
 * The master parseLogLine() function tries all parsers in priority order.
 */

// ── Shared Types ─────────────────────────────────────────────────────────────

export interface NormalizedLog {
  timestamp: Date;
  source: string;
  level: "error" | "warn" | "info" | "debug";
  category: string;
  message: string;
  sourceIp?: string;
  destinationIp?: string;
  port?: number;
  protocol?: string;
  action?: string;
  user?: string;
  hostname?: string;
  application?: string;
  rawLine: string;
  parserUsed?: string;
}

const IP_RE = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b/g;

function extractIPs(line: string): string[] {
  return line.match(IP_RE) || [];
}

function normalizeLevel(level: string): "error" | "warn" | "info" | "debug" {
  const l = (level || "").toLowerCase();
  if (/^(emerg|alert|crit|critical|error|err|fatal|10|9|8)$/.test(l)) return "error";
  if (/^(warn|warning|notice|high|7|6|5|4)$/.test(l)) return "warn";
  if (/^(debug|trace|verbose|0|1)$/.test(l)) return "debug";
  return "info";
}

function parseSeverityFromPRI(pri: number): { facility: number; severity: number; level: "error" | "warn" | "info" | "debug" } {
  const severity = pri & 7;
  const facility = pri >> 3;
  const level = severity <= 3 ? "error" : severity <= 5 ? "warn" : severity === 7 ? "debug" : "info";
  return { facility, severity, level };
}

// ══════════════════════════════════════════════════════════════════════════════
// 1. CEF (Common Event Format)
//    CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
// ══════════════════════════════════════════════════════════════════════════════

function parseCEF(line: string): NormalizedLog | null {
  const m = line.match(/CEF:(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)/);
  if (!m) return null;

  const extensions: Record<string, string> = {};
  const extStr = m[8];
  // Parse key=value pairs (CEF extension format)
  const kvRe = /(\w+)=((?:[^=](?!(?:\w+=)))*)/g;
  let kv;
  while ((kv = kvRe.exec(extStr)) !== null) {
    extensions[kv[1]] = kv[2].trim();
  }

  return {
    timestamp: extensions.rt ? new Date(parseInt(extensions.rt) || extensions.rt) :
               extensions.end ? new Date(extensions.end) : new Date(),
    source: `${m[2]}/${m[3]}`,
    level: normalizeLevel(m[7]),
    category: m[5] || "cef",
    message: m[6] || line,
    sourceIp: extensions.src || extensions.shost,
    destinationIp: extensions.dst || extensions.dhost,
    port: extensions.dpt ? parseInt(extensions.dpt) : undefined,
    protocol: extensions.proto,
    action: extensions.act,
    user: extensions.suser || extensions.duser,
    hostname: extensions.shost || extensions.dhost,
    rawLine: line,
    parserUsed: "cef",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 2. LEEF (Log Event Extended Format — IBM QRadar)
//    LEEF:Version|Vendor|Product|Version|EventID|Extension
// ══════════════════════════════════════════════════════════════════════════════

function parseLEEF(line: string): NormalizedLog | null {
  const m = line.match(/LEEF:(\d+(?:\.\d+)?)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)/);
  if (!m) return null;

  const sep = m[1] === "2.0" ? "\t" : "\t"; // LEEF 2.0 allows custom separator
  const extensions: Record<string, string> = {};
  for (const pair of m[6].split(sep)) {
    const eqIdx = pair.indexOf("=");
    if (eqIdx > 0) extensions[pair.substring(0, eqIdx)] = pair.substring(eqIdx + 1);
  }

  return {
    timestamp: extensions.devTime ? new Date(extensions.devTime) : new Date(),
    source: `${m[2]}/${m[3]}`,
    level: normalizeLevel(extensions.sev || "info"),
    category: m[5] || "leef",
    message: extensions.msg || `${m[2]} ${m[5]}`,
    sourceIp: extensions.src,
    destinationIp: extensions.dst,
    port: extensions.dstPort ? parseInt(extensions.dstPort) : undefined,
    protocol: extensions.proto,
    action: extensions.action,
    user: extensions.usrName || extensions.identSrc,
    rawLine: line,
    parserUsed: "leef",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 3. Syslog RFC 5424
//    <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
// ══════════════════════════════════════════════════════════════════════════════

function parseSyslog5424(line: string): NormalizedLog | null {
  const m = line.match(/^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(?:\[([^\]]*)\]\s*)?(.*)/);
  if (!m) return null;

  const { level } = parseSeverityFromPRI(parseInt(m[1]));

  return {
    timestamp: new Date(m[3]),
    source: m[5] || m[4],
    level,
    category: "syslog",
    message: m[9] || "",
    hostname: m[4] !== "-" ? m[4] : undefined,
    application: m[5] !== "-" ? m[5] : undefined,
    sourceIp: extractIPs(m[9] || "")[0],
    rawLine: line,
    parserUsed: "syslog5424",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 4. Syslog RFC 3164
//    <PRI>Mon DD HH:MM:SS HOSTNAME TAG: MSG
// ══════════════════════════════════════════════════════════════════════════════

function parseSyslog3164(line: string): NormalizedLog | null {
  const m = line.match(/^<(\d{1,3})>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s*(.*)/);
  if (!m) return null;

  const { level } = parseSeverityFromPRI(parseInt(m[1]));

  return {
    timestamp: new Date(`${m[2]} ${new Date().getFullYear()}`),
    source: m[4],
    level,
    category: "syslog",
    message: m[6] || "",
    hostname: m[3],
    application: m[4],
    sourceIp: extractIPs(m[6] || "")[0],
    rawLine: line,
    parserUsed: "syslog3164",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 5. Linux auth.log / secure
// ══════════════════════════════════════════════════════════════════════════════

function parseAuthLog(line: string): NormalizedLog | null {
  const m = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s+(.*)$/);
  if (!m) return null;

  const isFailed = /failed|invalid|error|denied/i.test(m[4]);
  const user = m[4].match(/(?:for|user)\s+(\S+)/i)?.[1];

  return {
    timestamp: new Date(`${m[1]} ${new Date().getFullYear()}`),
    source: m[2],
    level: isFailed ? "warn" : "info",
    category: "authentication",
    message: m[4],
    sourceIp: extractIPs(m[4])[0],
    user,
    hostname: m[2],
    application: m[3],
    rawLine: line,
    parserUsed: "authlog",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 6. Linux auditd
//    type=SYSCALL msg=audit(1679900000.123:456): arch=... syscall=... ...
// ══════════════════════════════════════════════════════════════════════════════

function parseAuditd(line: string): NormalizedLog | null {
  const typeMatch = line.match(/type=(\S+)/);
  const auditMatch = line.match(/msg=audit\((\d+\.\d+):\d+\)/);
  if (!typeMatch) return null;

  const fields: Record<string, string> = {};
  const kvRe = /(\w+)=(?:"([^"]*)"|(\S+))/g;
  let kv;
  while ((kv = kvRe.exec(line)) !== null) {
    fields[kv[1]] = kv[2] || kv[3];
  }

  const auditType = typeMatch[1];
  const isAuth = /USER_AUTH|USER_LOGIN|USER_ACCT|CRED_ACQ|USER_ERR/.test(auditType);
  const isExec = /EXECVE|SYSCALL|PROCTITLE/.test(auditType);

  return {
    timestamp: auditMatch ? new Date(parseFloat(auditMatch[1]) * 1000) : new Date(),
    source: "auditd",
    level: /USER_ERR|ANOM|AVC|SELINUX_ERR/.test(auditType) ? "warn" : "info",
    category: isAuth ? "authentication" : isExec ? "process" : "audit",
    message: line,
    user: fields.acct || fields.uid || fields.auid,
    sourceIp: fields.addr || fields.hostname,
    hostname: fields.hostname,
    rawLine: line,
    parserUsed: "auditd",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 7. Windows Event Log (text + XML export with EventID mapping)
// ══════════════════════════════════════════════════════════════════════════════

const WIN_EVENT_MAP: Record<string, { level: "error" | "warn" | "info"; category: string; desc: string }> = {
  // ── Non-Audit / Event Log ────────────────────────────────────────────────
  "1100": { level: "warn",  category: "system",            desc: "Event logging service shut down" },
  "1102": { level: "error", category: "defense_evasion",   desc: "Audit log was cleared" },
  // ── System / Security State ──────────────────────────────────────────────
  "4608": { level: "info",  category: "system",            desc: "Windows is starting up" },
  "4609": { level: "info",  category: "system",            desc: "Windows is shutting down" },
  "4610": { level: "info",  category: "system",            desc: "Authentication package loaded by LSA" },
  "4611": { level: "info",  category: "system",            desc: "Trusted logon process registered with LSA" },
  "4612": { level: "warn",  category: "system",            desc: "Audit message queue exhausted — audits lost" },
  "4614": { level: "info",  category: "system",            desc: "Notification package loaded by SAM" },
  "4615": { level: "warn",  category: "system",            desc: "Invalid use of LPC port" },
  "4616": { level: "warn",  category: "system",            desc: "System time was changed" },
  "4618": { level: "warn",  category: "system",            desc: "Monitored security event pattern occurred" },
  "4621": { level: "warn",  category: "system",            desc: "Admin recovered system from CrashOnAuditFail" },
  "4622": { level: "info",  category: "system",            desc: "Security package loaded by LSA" },
  // ── Logon / Logoff ───────────────────────────────────────────────────────
  "4624": { level: "info",  category: "authentication",    desc: "Account successfully logged on" },
  "4625": { level: "warn",  category: "authentication",    desc: "Account failed to log on" },
  "4626": { level: "info",  category: "authentication",    desc: "User/Device claims information" },
  "4627": { level: "info",  category: "authentication",    desc: "Group membership information" },
  "4634": { level: "info",  category: "authentication",    desc: "Account was logged off" },
  "4647": { level: "info",  category: "authentication",    desc: "User initiated logoff" },
  "4648": { level: "warn",  category: "credential_access", desc: "Logon attempted using explicit credentials" },
  "4649": { level: "error", category: "authentication",    desc: "Replay attack was detected" },
  "4675": { level: "info",  category: "authentication",    desc: "SIDs were filtered" },
  "4778": { level: "info",  category: "authentication",    desc: "Session reconnected to Window Station" },
  "4779": { level: "info",  category: "authentication",    desc: "Session disconnected from Window Station" },
  "4800": { level: "info",  category: "authentication",    desc: "Workstation was locked" },
  "4801": { level: "info",  category: "authentication",    desc: "Workstation was unlocked" },
  "4802": { level: "info",  category: "authentication",    desc: "Screen saver invoked" },
  "4803": { level: "info",  category: "authentication",    desc: "Screen saver dismissed" },
  "4964": { level: "warn",  category: "authentication",    desc: "Special groups assigned to new logon" },
  "5632": { level: "info",  category: "authentication",    desc: "Authentication to wireless network requested" },
  "5633": { level: "info",  category: "authentication",    desc: "Authentication to wired network requested" },
  "5378": { level: "warn",  category: "authentication",    desc: "Credentials delegation disallowed by policy" },
  // ── Object Access ────────────────────────────────────────────────────────
  "4656": { level: "info",  category: "object_access",     desc: "Handle to object requested" },
  "4657": { level: "warn",  category: "object_access",     desc: "Registry value modified" },
  "4658": { level: "info",  category: "object_access",     desc: "Handle to object closed" },
  "4659": { level: "warn",  category: "object_access",     desc: "Handle requested with intent to delete" },
  "4660": { level: "warn",  category: "object_access",     desc: "Object was deleted" },
  "4663": { level: "info",  category: "object_access",     desc: "Attempt to access an object" },
  "4671": { level: "warn",  category: "object_access",     desc: "Application accessed blocked ordinal via TBS" },
  "4691": { level: "info",  category: "object_access",     desc: "Indirect access to object requested" },
  "5140": { level: "info",  category: "file_access",       desc: "Network share object accessed" },
  "5142": { level: "warn",  category: "file_access",       desc: "Network share object added" },
  "5143": { level: "warn",  category: "file_access",       desc: "Network share object modified" },
  "5144": { level: "warn",  category: "file_access",       desc: "Network share object deleted" },
  "5145": { level: "info",  category: "file_access",       desc: "Network share access check" },
  "5146": { level: "warn",  category: "firewall",          desc: "WFP blocked a packet" },
  "5147": { level: "warn",  category: "firewall",          desc: "Restrictive WFP filter blocked a packet" },
  "5148": { level: "error", category: "firewall",          desc: "WFP detected DoS attack — defensive mode" },
  "5149": { level: "info",  category: "firewall",          desc: "DoS attack subsided — normal processing resumed" },
  "5168": { level: "warn",  category: "file_access",       desc: "SPN check for SMB/SMB2 failed" },
  "5888": { level: "info",  category: "system",            desc: "COM+ Catalog object modified" },
  "5889": { level: "warn",  category: "system",            desc: "COM+ Catalog object deleted" },
  "5890": { level: "info",  category: "system",            desc: "COM+ Catalog object added" },
  // ── Privilege Use ────────────────────────────────────────────────────────
  "4670": { level: "warn",  category: "policy_change",     desc: "Permissions on object changed" },
  "4672": { level: "warn",  category: "privilege",         desc: "Special privileges assigned to new logon" },
  "4673": { level: "warn",  category: "privilege",         desc: "Privileged service was called" },
  "4674": { level: "warn",  category: "privilege",         desc: "Operation on privileged object" },
  // ── Process Tracking ─────────────────────────────────────────────────────
  "4688": { level: "info",  category: "process",           desc: "New process created" },
  "4689": { level: "info",  category: "process",           desc: "Process exited" },
  "4696": { level: "info",  category: "process",           desc: "Primary token assigned to process" },
  // ── Policy Change ────────────────────────────────────────────────────────
  "4703": { level: "info",  category: "policy_change",     desc: "Token right adjusted" },
  "4704": { level: "warn",  category: "policy_change",     desc: "User right assigned" },
  "4705": { level: "warn",  category: "policy_change",     desc: "User right removed" },
  "4706": { level: "warn",  category: "policy_change",     desc: "New domain trust created" },
  "4707": { level: "warn",  category: "policy_change",     desc: "Domain trust removed" },
  "4713": { level: "warn",  category: "policy_change",     desc: "Kerberos policy changed" },
  "4714": { level: "warn",  category: "policy_change",     desc: "Encrypted data recovery policy changed" },
  "4715": { level: "info",  category: "policy_change",     desc: "Audit policy (SACL) on object changed" },
  "4716": { level: "warn",  category: "policy_change",     desc: "Trusted domain information modified" },
  "4717": { level: "warn",  category: "policy_change",     desc: "System security access granted" },
  "4718": { level: "warn",  category: "policy_change",     desc: "System security access removed" },
  "4719": { level: "warn",  category: "defense_evasion",   desc: "System audit policy changed" },
  "4817": { level: "info",  category: "policy_change",     desc: "Auditing settings on object changed" },
  "4819": { level: "warn",  category: "policy_change",     desc: "Central Access Policies changed" },
  "4826": { level: "info",  category: "system",            desc: "Boot Configuration Data loaded" },
  "4865": { level: "warn",  category: "policy_change",     desc: "Trusted forest information entry added" },
  "4866": { level: "warn",  category: "policy_change",     desc: "Trusted forest information entry removed" },
  "4867": { level: "warn",  category: "policy_change",     desc: "Trusted forest information entry modified" },
  "4902": { level: "info",  category: "policy_change",     desc: "Per-user audit policy table created" },
  "4904": { level: "info",  category: "policy_change",     desc: "Attempt to register security event source" },
  "4905": { level: "info",  category: "policy_change",     desc: "Attempt to unregister security event source" },
  "4906": { level: "warn",  category: "policy_change",     desc: "CrashOnAuditFail value changed" },
  "4907": { level: "info",  category: "policy_change",     desc: "Auditing settings on object changed" },
  "4908": { level: "warn",  category: "policy_change",     desc: "Special Groups Logon table modified" },
  "4911": { level: "info",  category: "policy_change",     desc: "Resource attributes of object changed" },
  "4912": { level: "warn",  category: "policy_change",     desc: "Per User Audit Policy changed" },
  "4913": { level: "warn",  category: "policy_change",     desc: "Central Access Policy on object changed" },
  "6144": { level: "info",  category: "policy_change",     desc: "Security policy in GPO applied successfully" },
  "6145": { level: "warn",  category: "policy_change",     desc: "Errors processing security policy in GPO" },
  // ── Windows Firewall ─────────────────────────────────────────────────────
  "4944": { level: "info",  category: "firewall",          desc: "Policy active when Windows Firewall started" },
  "4945": { level: "info",  category: "firewall",          desc: "Rule listed when Windows Firewall started" },
  "4946": { level: "warn",  category: "firewall",          desc: "Windows Firewall exception rule added" },
  "4947": { level: "warn",  category: "firewall",          desc: "Windows Firewall exception rule modified" },
  "4948": { level: "warn",  category: "firewall",          desc: "Windows Firewall exception rule deleted" },
  "4949": { level: "info",  category: "firewall",          desc: "Windows Firewall settings restored to default" },
  "4950": { level: "info",  category: "firewall",          desc: "Windows Firewall setting changed" },
  "4951": { level: "warn",  category: "firewall",          desc: "Windows Firewall rule ignored (major version)" },
  "4952": { level: "warn",  category: "firewall",          desc: "Windows Firewall rule partially ignored (minor version)" },
  "4954": { level: "warn",  category: "firewall",          desc: "Windows Firewall Group Policy settings changed" },
  "4956": { level: "info",  category: "firewall",          desc: "Windows Firewall active profile changed" },
  "4957": { level: "warn",  category: "firewall",          desc: "Windows Firewall rule not applied" },
  "4958": { level: "warn",  category: "firewall",          desc: "Windows Firewall rule not applied (missing config)" },
  "5024": { level: "info",  category: "firewall",          desc: "Windows Firewall Service started" },
  "5025": { level: "warn",  category: "firewall",          desc: "Windows Firewall Service stopped" },
  "5027": { level: "warn",  category: "firewall",          desc: "Windows Firewall Service cannot retrieve security policy" },
  "5028": { level: "warn",  category: "firewall",          desc: "Windows Firewall Service cannot parse security policy" },
  "5029": { level: "error", category: "firewall",          desc: "Windows Firewall Service failed to initialize driver" },
  "5030": { level: "error", category: "firewall",          desc: "Windows Firewall Service failed to start" },
  "5032": { level: "warn",  category: "firewall",          desc: "Windows Firewall unable to notify user" },
  "5033": { level: "info",  category: "firewall",          desc: "Windows Firewall Driver started" },
  "5034": { level: "warn",  category: "firewall",          desc: "Windows Firewall Driver stopped" },
  "5035": { level: "error", category: "firewall",          desc: "Windows Firewall Driver failed to start" },
  "5037": { level: "error", category: "firewall",          desc: "Windows Firewall Driver critical runtime error" },
  "5447": { level: "warn",  category: "firewall",          desc: "Windows Filtering Platform filter changed" },
  // ── Account Management ───────────────────────────────────────────────────
  "4697": { level: "warn",  category: "persistence",       desc: "Service installed in the system" },
  "4698": { level: "warn",  category: "persistence",       desc: "Scheduled task created" },
  "4699": { level: "warn",  category: "persistence",       desc: "Scheduled task deleted" },
  "4700": { level: "warn",  category: "persistence",       desc: "Scheduled task enabled" },
  "4701": { level: "warn",  category: "persistence",       desc: "Scheduled task disabled" },
  "4702": { level: "warn",  category: "persistence",       desc: "Scheduled task updated" },
  "4720": { level: "warn",  category: "account_management", desc: "User account created" },
  "4722": { level: "info",  category: "account_management", desc: "User account enabled" },
  "4723": { level: "warn",  category: "account_management", desc: "Attempt to change account password" },
  "4724": { level: "warn",  category: "account_management", desc: "Attempt to reset account password" },
  "4725": { level: "warn",  category: "account_management", desc: "User account disabled" },
  "4726": { level: "warn",  category: "account_management", desc: "User account deleted" },
  "4727": { level: "warn",  category: "account_management", desc: "Security-enabled global group created" },
  "4728": { level: "warn",  category: "account_management", desc: "Member added to security-enabled global group" },
  "4729": { level: "warn",  category: "account_management", desc: "Member removed from security-enabled global group" },
  "4730": { level: "warn",  category: "account_management", desc: "Security-enabled global group deleted" },
  "4731": { level: "warn",  category: "account_management", desc: "Security-enabled local group created" },
  "4732": { level: "warn",  category: "account_management", desc: "Member added to security-enabled local group" },
  "4733": { level: "warn",  category: "account_management", desc: "Member removed from security-enabled local group" },
  "4734": { level: "warn",  category: "account_management", desc: "Security-enabled local group deleted" },
  "4735": { level: "warn",  category: "account_management", desc: "Security-enabled local group changed" },
  "4737": { level: "warn",  category: "account_management", desc: "Security-enabled global group changed" },
  "4738": { level: "info",  category: "account_management", desc: "User account changed" },
  "4740": { level: "error", category: "account_management", desc: "User account locked out" },
  "4754": { level: "warn",  category: "account_management", desc: "Security-enabled universal group created" },
  "4755": { level: "warn",  category: "account_management", desc: "Security-enabled universal group changed" },
  "4756": { level: "warn",  category: "account_management", desc: "Member added to security-enabled universal group" },
  "4757": { level: "warn",  category: "account_management", desc: "Member removed from security-enabled universal group" },
  "4758": { level: "warn",  category: "account_management", desc: "Security-enabled universal group deleted" },
  "4764": { level: "warn",  category: "account_management", desc: "Group type changed" },
  "4765": { level: "warn",  category: "account_management", desc: "SID History added to account" },
  "4766": { level: "warn",  category: "account_management", desc: "Attempt to add SID History to account failed" },
  "4767": { level: "info",  category: "account_management", desc: "User account unlocked" },
  "4780": { level: "warn",  category: "account_management", desc: "ACL set on administrators group members" },
  "4781": { level: "warn",  category: "account_management", desc: "Account name changed" },
  "4783": { level: "info",  category: "account_management", desc: "Basic application group created" },
  "4784": { level: "info",  category: "account_management", desc: "Basic application group changed" },
  "4785": { level: "info",  category: "account_management", desc: "Member added to basic application group" },
  "4786": { level: "info",  category: "account_management", desc: "Member removed from basic application group" },
  "4787": { level: "info",  category: "account_management", desc: "Non-member added to basic application group" },
  "4788": { level: "info",  category: "account_management", desc: "Non-member removed from basic application group" },
  "4789": { level: "info",  category: "account_management", desc: "Basic application group deleted" },
  "4790": { level: "info",  category: "account_management", desc: "LDAP query group created" },
  "4791": { level: "info",  category: "account_management", desc: "Basic application group changed" },
  "4792": { level: "info",  category: "account_management", desc: "LDAP query group deleted" },
  "4794": { level: "error", category: "account_management", desc: "Attempt to set DSRM administrator password" },
  "4797": { level: "warn",  category: "account_management", desc: "Attempt to query blank password" },
  "4798": { level: "warn",  category: "account_management", desc: "User's local group membership enumerated" },
  "4799": { level: "warn",  category: "account_management", desc: "Security-enabled local group membership enumerated" },
  "4830": { level: "warn",  category: "account_management", desc: "SID History removed from account" },
  "5376": { level: "info",  category: "credential_access", desc: "Credential Manager credentials backed up" },
  "5377": { level: "warn",  category: "credential_access", desc: "Credential Manager credentials restored from backup" },
  "5379": { level: "warn",  category: "credential_access", desc: "Credential Manager credentials read" },
  "5380": { level: "info",  category: "credential_access", desc: "Vault Find Credential" },
  "5381": { level: "warn",  category: "credential_access", desc: "Vault credentials read" },
  "5382": { level: "warn",  category: "credential_access", desc: "Vault credentials read" },
  // ── Account Logon / Kerberos / NTLM ──────────────────────────────────────
  "4768": { level: "info",  category: "authentication",    desc: "Kerberos TGT was requested" },
  "4769": { level: "info",  category: "authentication",    desc: "Kerberos service ticket was requested" },
  "4770": { level: "info",  category: "authentication",    desc: "Kerberos service ticket was renewed" },
  "4771": { level: "error", category: "authentication",    desc: "Kerberos pre-authentication failed" },
  "4774": { level: "info",  category: "authentication",    desc: "Account mapped for logon" },
  "4775": { level: "warn",  category: "authentication",    desc: "Account could not be mapped for logon" },
  "4776": { level: "info",  category: "authentication",    desc: "DC validated credentials (NTLM)" },
  "4777": { level: "warn",  category: "authentication",    desc: "DC failed to validate credentials (NTLM)" },
  "4821": { level: "warn",  category: "authentication",    desc: "Kerberos service ticket denied (access control)" },
  "4822": { level: "warn",  category: "authentication",    desc: "NTLM authentication failed — Protected User group" },
  "4823": { level: "warn",  category: "authentication",    desc: "NTLM authentication failed — access control restrictions" },
  "4824": { level: "warn",  category: "authentication",    desc: "Kerberos pre-auth failed — DES/RC4 with Protected User" },
  "4825": { level: "warn",  category: "authentication",    desc: "User denied Remote Desktop access" },
  // ── System Integrity / Code Integrity ────────────────────────────────────
  "5038": { level: "error", category: "system",            desc: "Code integrity: file image hash not valid" },
  "5056": { level: "info",  category: "system",            desc: "Cryptographic self test performed" },
  "5058": { level: "info",  category: "system",            desc: "Key file operation" },
  "5059": { level: "info",  category: "system",            desc: "Key migration operation" },
  "5061": { level: "info",  category: "system",            desc: "Cryptographic operation" },
  "5063": { level: "warn",  category: "system",            desc: "Cryptographic provider operation attempted" },
  "5064": { level: "warn",  category: "system",            desc: "Cryptographic context operation attempted" },
  "5065": { level: "warn",  category: "system",            desc: "Cryptographic context modification attempted" },
  "5066": { level: "warn",  category: "system",            desc: "Cryptographic function operation attempted" },
  "5067": { level: "warn",  category: "system",            desc: "Cryptographic function modification attempted" },
  "5068": { level: "warn",  category: "system",            desc: "Cryptographic function provider operation attempted" },
  "5069": { level: "warn",  category: "system",            desc: "Cryptographic function property operation attempted" },
  "5070": { level: "warn",  category: "system",            desc: "Cryptographic function property operation attempted" },
  "5071": { level: "warn",  category: "system",            desc: "Key access denied by Microsoft key distribution service" },
  "5478": { level: "info",  category: "system",            desc: "IPsec Services started" },
  "5479": { level: "info",  category: "system",            desc: "IPsec Services shut down" },
  "5480": { level: "warn",  category: "system",            desc: "IPsec Services failed to get network interfaces" },
  "5483": { level: "error", category: "system",            desc: "IPsec Services failed to initialize RPC server" },
  "5484": { level: "error", category: "system",            desc: "IPsec Services critical failure" },
  "5485": { level: "warn",  category: "system",            desc: "IPsec Services failed to process IPsec filters" },
  "6281": { level: "error", category: "system",            desc: "Code integrity: page hashes of image file not valid" },
  "6410": { level: "error", category: "system",            desc: "Code integrity: file does not meet security requirements" },
  "6416": { level: "info",  category: "system",            desc: "New external device recognized by system" },
  "6418": { level: "error", category: "system",            desc: "FIPS mode crypto selftests failed" },
  "6419": { level: "info",  category: "system",            desc: "Request to disable device" },
  "6420": { level: "info",  category: "system",            desc: "Device disabled" },
  "6421": { level: "info",  category: "system",            desc: "Request to enable device" },
  "6422": { level: "info",  category: "system",            desc: "Device enabled" },
  "6423": { level: "warn",  category: "system",            desc: "Device installation forbidden by system policy" },
  "6424": { level: "info",  category: "system",            desc: "Device installation allowed after prior policy block" },
  // ── Service Control Manager (System log) ─────────────────────────────────
  "7045": { level: "warn",  category: "persistence",       desc: "New service installed" },
  "7040": { level: "warn",  category: "system",            desc: "Service start type changed" },
};

function parseWindowsEventLog(line: string): NormalizedLog | null {
  // KV format: EventID=4625 or EventID:4625 or EventID 4625
  const eventId = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  // XML format: <EventID>4625</EventID>
  const xmlEventId = line.match(/<EventID>(\d+)<\/EventID>/)?.[1];
  const eid = eventId || xmlEventId;
  if (!eid) return null;

  const time = line.match(/TimeCreated[=:\s]+(\S+)/i)?.[1]
    ?? line.match(/<TimeCreated SystemTime=['"]([^'"]+)['"]/)?.[1];
  const computer = line.match(/\bComputer[=:\s]+(\S+)/i)?.[1]
    ?? line.match(/<Computer>([^<]+)<\/Computer>/)?.[1];
  const user = line.match(/\b(?:TargetUserName|SubjectUserName|Account Name)[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:IpAddress|SourceAddress|ClientAddress)[=:\s]+([\d.a-fA-F:]+)/i)?.[1]
    ?? extractIPs(line)[0];
  const msgField = line.match(/\bMessage[=:\s]*(.*)/i)?.[1];

  const evt = WIN_EVENT_MAP[eid] ?? { level: "info" as const, category: "windows", desc: "" };
  const description = evt.desc || msgField || `Windows Event ${eid}`;
  const subject = user ? `${description} — user=${user}` : description;

  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer || "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${subject}`,
    sourceIp: srcIp,
    user,
    hostname: computer,
    rawLine: line,
    parserUsed: "windows",
  };
}

// ══════════════════════════════════════════════════════════════════════════════

// ══════════════════════════════════════════════════════════════════════════════
// 9. Apache/Nginx Combined Log Format
// ══════════════════════════════════════════════════════════════════════════════

function parseWebAccessLog(line: string): NormalizedLog | null {
  const m = line.match(/^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)/);
  if (!m) return null;

  const status = parseInt(m[6]);

  return {
    timestamp: new Date(m[3].replace(/\//g, " ").replace(":", " ")),
    source: "webserver",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: status === 401 || status === 403 ? "authentication" : "web",
    message: `${m[4]} ${m[5]} ${status} ${m[7]}`,
    sourceIp: m[1],
    user: m[2] !== "-" ? m[2] : undefined,
    port: 80,
    protocol: "http",
    action: m[4],
    rawLine: line,
    parserUsed: "webaccess",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 10. HAProxy HTTP log
// ══════════════════════════════════════════════════════════════════════════════

function parseHAProxyLog(line: string): NormalizedLog | null {
  const m = line.match(/(\S+):(\d+)\s+\[([^\]]+)\]\s+(\S+)\s+(\S+)\s+(\d+)\/(\d+)\/(\d+)\/(\d+)\/(\d+)\s+(\d+)\s+(\d+)/);
  if (!m) return null;

  return {
    timestamp: new Date(m[3]),
    source: "haproxy",
    level: parseInt(m[11]) >= 500 ? "error" : parseInt(m[11]) >= 400 ? "warn" : "info",
    category: "web",
    message: line,
    sourceIp: m[1],
    port: parseInt(m[2]),
    rawLine: line,
    parserUsed: "haproxy",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 12. Palo Alto PAN-OS (CSV syslog format)
// ══════════════════════════════════════════════════════════════════════════════

function parsePaloAlto(line: string): NormalizedLog | null {
  // PAN-OS CSV: FUTURE_USE,receive_time,serial,...type,subtype,...
  if (!line.includes(",TRAFFIC,") && !line.includes(",THREAT,") && !line.includes(",SYSTEM,")) return null;

  const fields = line.split(",");
  if (fields.length < 30) return null;

  const logType = fields[3]; // TRAFFIC, THREAT, SYSTEM
  const subType = fields[4];

  return {
    timestamp: fields[1] ? new Date(fields[1]) : new Date(),
    source: "paloalto",
    level: logType === "THREAT" ? "error" : logType === "SYSTEM" ? "warn" : "info",
    category: logType === "THREAT" ? "threat" : logType === "TRAFFIC" ? "firewall" : "system",
    message: `PAN-OS ${logType}/${subType}: ${fields[fields.length - 1] || ""}`,
    sourceIp: fields[7],
    destinationIp: fields[8],
    port: fields[25] ? parseInt(fields[25]) : undefined,
    protocol: fields[29],
    action: fields[30] || subType,
    user: fields[12],
    hostname: fields[2],
    rawLine: line,
    parserUsed: "paloalto",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 13. Cisco IOS/ASA/Firepower Syslog
// ══════════════════════════════════════════════════════════════════════════════

function parseCiscoSyslog(line: string): NormalizedLog | null {
  // %ASA-4-106023: Deny tcp src outside:10.0.0.1/1234 dst inside:192.168.1.1/80
  const m = line.match(/%(\w+)-(\d)-(\d+):\s*(.*)/);
  if (!m) return null;

  const severityNum = parseInt(m[2]);

  return {
    timestamp: new Date(),
    source: `cisco-${m[1].toLowerCase()}`,
    level: severityNum <= 3 ? "error" : severityNum <= 5 ? "warn" : "info",
    category: /deny|drop|teardown/i.test(m[4]) ? "firewall" : "network",
    message: m[4],
    sourceIp: extractIPs(m[4])[0],
    destinationIp: extractIPs(m[4])[1],
    action: /deny|drop/i.test(m[4]) ? "blocked" : /permit|build/i.test(m[4]) ? "allowed" : undefined,
    rawLine: line,
    parserUsed: "cisco",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 14. Fortinet (ALL PRODUCTS — unified KV format)
//     FortiGate, FortiWeb, FortiMail, FortiSandbox, FortiEDR/XDR, FortiClient,
//     FortiAnalyzer, FortiAuthenticator, FortiNAC, FortiProxy, FortiADC,
//     FortiDLP, FortiNDR, FortiDeceptor, FortiSwitch, FortiAP
//
//     All Fortinet products share the same key=value syslog format:
//       date=YYYY-MM-DD time=HH:MM:SS devname="..." devid="..." logid="..." type="..." subtype="..."
//     Product is identified by devid prefix, devname, or logid range.
// ══════════════════════════════════════════════════════════════════════════════

// Map Fortinet logid prefixes and type/subtype to security categories
const FORTINET_CATEGORIES: Record<string, string> = {
  "traffic": "firewall", "utm": "threat", "event": "system", "anomaly": "ids",
  "virus": "malware", "webfilter": "web_filtering", "ips": "ids", "appctrl": "application_control",
  "dlp": "data_loss_prevention", "emailfilter": "email_security", "waf": "waf",
  "dns": "dns_security", "ssh": "encrypted_traffic", "ssl": "encrypted_traffic",
  "voip": "voip", "gtp": "mobile_security", "icap": "content_inspection",
  "attack": "waf", "spam": "email_security",
  "history": "email_security", "encrypt": "email_security",
  "malware": "malware", "sandbox": "sandbox", "filefilter": "file_security",
  "authentication": "authentication", "endpoint": "edr",
};

function parseFortinet(line: string): NormalizedLog | null {
  if (!line.includes("logid=") && !line.includes("devname=") && !line.includes("devid=")) return null;

  const fields: Record<string, string> = {};
  const kvRe = /(\w+)=(?:"([^"]*)"|(\S+))/g;
  let kv;
  while ((kv = kvRe.exec(line)) !== null) {
    fields[kv[1]] = kv[2] || kv[3];
  }

  if (!fields.type && !fields.logid && !fields.devname) return null;

  // Identify which Fortinet product by devid prefix or devname pattern
  const devid = (fields.devid || "").toUpperCase();
  const devname = (fields.devname || "").toLowerCase();
  const type = (fields.type || "").toLowerCase();
  const subtype = (fields.subtype || "").toLowerCase();

  let product = "fortigate"; // default
  if (devid.startsWith("FW") || devname.includes("fortiweb") || type === "attack" || subtype === "waf") product = "fortiweb";
  else if (devid.startsWith("FE") || devname.includes("fortimail") || /spam|emailfilter|history|encrypt/.test(type)) product = "fortimail";
  else if (devid.startsWith("FSA") || devname.includes("fortisandbox") || type === "malware" || type === "sandbox") product = "fortisandbox";
  else if (devname.includes("fortiedr") || devname.includes("fortixdr") || type === "endpoint") product = "fortiedr";
  else if (devname.includes("forticlient") || devid.startsWith("FCT")) product = "forticlient";
  else if (devname.includes("fortianalyzer") || devid.startsWith("FL")) product = "fortianalyzer";
  else if (devname.includes("fortiauth") || devid.startsWith("FAC") || type === "authentication") product = "fortiauthenticator";
  else if (devname.includes("fortinac")) product = "fortinac";
  else if (devname.includes("fortiproxy") || devid.startsWith("FPX")) product = "fortiproxy";
  else if (devname.includes("fortiadc") || devid.startsWith("FAD")) product = "fortiadc";
  else if (devname.includes("fortindr") || devname.includes("fortideceptor")) product = "fortindr";
  else if (devname.includes("fortiswitch") || devid.startsWith("S")) product = "fortiswitch";
  else if (devname.includes("fortiap") || devid.startsWith("FAP")) product = "fortiap";
  else if (devname.includes("fortidlp") || type === "dlp") product = "fortidlp";

  const category = FORTINET_CATEGORIES[subtype] || FORTINET_CATEGORIES[type] || "firewall";

  // Severity: Fortinet uses level field or priority
  const level = normalizeLevel(fields.level || fields.severity || fields.pri || "notice");

  return {
    timestamp: fields.date && fields.time ? new Date(`${fields.date} ${fields.time}`) :
               fields.eventtime ? new Date(parseInt(fields.eventtime) / 1000000) : new Date(),
    source: product,
    level,
    category,
    message: fields.msg || fields.action || `${type}/${subtype}: ${fields.attack || fields.virus || fields.threatname || ""}` || line,
    sourceIp: fields.srcip || fields.src || fields.remip || fields.client_ip,
    destinationIp: fields.dstip || fields.dst,
    port: fields.dstport ? parseInt(fields.dstport) : undefined,
    protocol: fields.proto || fields.service,
    action: fields.action || fields.status,
    user: fields.user || fields.srcuser || fields.sender || fields.recipient || fields.authuser,
    hostname: fields.devname || fields.hostname,
    application: fields.app || fields.appcat,
    rawLine: line,
    parserUsed: `fortinet-${product}`,
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 14b. McAfee / Trellix (ePO, ENS, EDR, DLP, NSM, MVISION)
//      Formats: XML syslog, CEF, JSON (via ePO event forwarding)
//      All McAfee/Trellix products send events through ePO which forwards via syslog.
// ══════════════════════════════════════════════════════════════════════════════

function parseMcAfeeTrellix(line: string): NormalizedLog | null {
  // XML format from ePO syslog: <EPOEvent ...> or contains McAfee/Trellix identifiers
  const isMcAfee = /McAfee|Trellix|EPOEvent|ePO|ENS |Endpoint Security|VirusScan|MVISION|ThreatEvent|SoftwareMonitor/i.test(line);
  if (!isMcAfee) return null;

  // Extract fields from XML-style or KV-style McAfee logs
  const threatName = line.match(/(?:ThreatName|threat_name|VirusName|threat)[=:>\s]+["']?([^"'<\s;]+)/i)?.[1];
  const threatSeverity = line.match(/(?:ThreatSeverity|Severity|severity)[=:>\s]+["']?(\w+)/i)?.[1];
  const sourceIp = line.match(/(?:SourceIPV4|GMTTime|AnalyzerHostName|SourceHostName|Source IP)[=:>\s]+["']?([^"'<\s;]+)/i)?.[1];
  const targetHost = line.match(/(?:TargetHostName|TargetIPV4|target_host|ComputerName)[=:>\s]+["']?([^"'<\s;]+)/i)?.[1];
  const targetIp = line.match(/(?:TargetIPV4|TargetIP|dest_ip)[=:>\s]+["']?(\d+\.\d+\.\d+\.\d+)/i)?.[1];
  const user = line.match(/(?:TargetUserName|UserName|user_name|SourceUserName)[=:>\s]+["']?([^"'<\s;]+)/i)?.[1];
  const action = line.match(/(?:ThreatActionTaken|Action|action_taken)[=:>\s]+["']?([^"'<\s;]+)/i)?.[1];
  const eventId = line.match(/(?:EventID|event_id|AutoID)[=:>\s]+["']?(\d+)/i)?.[1];
  const product = line.match(/(?:ProductName|AnalyzerName|product_name)[=:>\s]+["']?([^"'<\s;]+)/i)?.[1];
  const timestamp = line.match(/(?:GMTTime|ReceivedUTC|timestamp|DetectedUTC)[=:>\s]+["']?(\d{4}[-/]\d{2}[-/]\d{2}[\sT]\d{2}:\d{2}:\d{2})/i)?.[1];

  // Determine product type
  let mcProduct = "mcafee-epo";
  const productLower = (product || line).toLowerCase();
  if (/endpoint security|ens\b|ens_/i.test(productLower)) mcProduct = "mcafee-ens";
  else if (/viruscan|vse\b/i.test(productLower)) mcProduct = "mcafee-vse";
  else if (/mvision|edr\b|trellix edr/i.test(productLower)) mcProduct = "trellix-edr";
  else if (/dlp\b|data loss/i.test(productLower)) mcProduct = "trellix-dlp";
  else if (/network security|nsm\b|ips\b/i.test(productLower)) mcProduct = "trellix-nsm";
  else if (/hips|host intrusion/i.test(productLower)) mcProduct = "mcafee-hips";
  else if (/web gateway|mwg\b/i.test(productLower)) mcProduct = "mcafee-mwg";
  else if (/application control|solidcore/i.test(productLower)) mcProduct = "mcafee-ac";

  // Determine category
  let category = "edr";
  if (/virus|malware|trojan|ransomware|worm|exploit/i.test(threatName || "")) category = "malware";
  else if (/dlp|data loss|data protect/i.test(productLower)) category = "data_loss_prevention";
  else if (/network security|nsm|ips/i.test(productLower)) category = "ids";
  else if (/web gateway|mwg|proxy/i.test(productLower)) category = "web_filtering";
  else if (/hips|host intrusion/i.test(productLower)) category = "ids";
  else if (/application control|solidcore/i.test(productLower)) category = "application_control";

  const hasThreat = !!threatName;
  const level: "error" | "warn" | "info" = hasThreat ? "warn" :
    /critical|emergency|error/i.test(threatSeverity || "") ? "error" :
    /warning|high/i.test(threatSeverity || "") ? "warn" : "info";

  return {
    timestamp: timestamp ? new Date(timestamp) : new Date(),
    source: mcProduct,
    level,
    category,
    message: threatName ? `${threatName}${action ? ` [${action}]` : ""} on ${targetHost || targetIp || "unknown"}` :
             `${product || "McAfee"} event ${eventId || ""}`,
    sourceIp: sourceIp || extractIPs(line)[0],
    destinationIp: targetIp,
    user,
    hostname: targetHost,
    action,
    rawLine: line,
    parserUsed: `mcafee-${mcProduct}`,
  };
}

// McAfee/Trellix JSON format (from ePO REST API or MVISION cloud)
function parseMcAfeeJSON(obj: any): NormalizedLog | null {
  // ePO JSON events
  if (obj.EPOEvents || obj.ThreatEventLog || obj.AutoID) {
    const evt = obj.EPOEvents?.[0] || obj.ThreatEventLog || obj;
    return {
      timestamp: evt.ReceivedUTC || evt.DetectedUTC ? new Date(evt.ReceivedUTC || evt.DetectedUTC) : new Date(),
      source: "mcafee-epo", level: evt.ThreatSeverity >= 4 ? "error" : evt.ThreatSeverity >= 2 ? "warn" : "info",
      category: "edr",
      message: `${evt.ThreatName || evt.EventMsg || ""} [${evt.ThreatActionTaken || ""}] on ${evt.TargetHostName || ""}`,
      sourceIp: evt.SourceIPV4, destinationIp: evt.TargetIPV4,
      user: evt.TargetUserName, hostname: evt.TargetHostName, action: evt.ThreatActionTaken,
      rawLine: JSON.stringify(obj), parserUsed: "mcafee-epo-json",
    };
  }

  // Trellix EDR / MVISION JSON
  if (obj.Threats || obj.MalwareDetected || obj.traceId || obj.sha256) {
    const threat = obj.Threats?.[0] || obj;
    return {
      timestamp: obj.firstDetected || obj.detectedDate ? new Date(obj.firstDetected || obj.detectedDate) : new Date(),
      source: "trellix-edr", level: "warn", category: "edr",
      message: `${threat.name || threat.type || ""} severity=${threat.severity || ""} on ${threat.hostname || obj.hostName || ""}`,
      sourceIp: threat.sourceIp || obj.sourceIpAddress,
      user: obj.userName || threat.userName, hostname: threat.hostname || obj.hostName,
      rawLine: JSON.stringify(obj), parserUsed: "trellix-edr-json",
    };
  }

  // Trellix DLP JSON
  if (obj.IncidentId && (obj.ViolatedRuleName || obj.PolicyName)) {
    return {
      timestamp: obj.DetectionDate ? new Date(obj.DetectionDate) : new Date(),
      source: "trellix-dlp", level: "warn", category: "data_loss_prevention",
      message: `DLP: ${obj.ViolatedRuleName || obj.PolicyName || ""} by ${obj.UserName || "unknown"}`,
      sourceIp: obj.SourceIP, user: obj.UserName, hostname: obj.MachineName,
      rawLine: JSON.stringify(obj), parserUsed: "trellix-dlp-json",
    };
  }

  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 16. iptables / nftables / UFW
// ══════════════════════════════════════════════════════════════════════════════

function parseIptables(line: string): NormalizedLog | null {
  if (!/(iptables|nftables|UFW|BLOCK|DROP|ACCEPT|REJECT|IN=|OUT=)/i.test(line)) return null;

  const isBlock = /DROP|BLOCK|REJECT|DENY/i.test(line);
  const src = line.match(/SRC=(\S+)/)?.[1];
  const dst = line.match(/DST=(\S+)/)?.[1];
  const dpt = line.match(/DPT=(\d+)/)?.[1];
  const proto = line.match(/PROTO=(\S+)/)?.[1];

  return {
    timestamp: new Date(),
    source: "firewall",
    level: isBlock ? "warn" : "info",
    category: "firewall",
    message: line,
    sourceIp: src,
    destinationIp: dst,
    port: dpt ? parseInt(dpt) : undefined,
    protocol: proto?.toLowerCase(),
    action: isBlock ? "blocked" : "allowed",
    rawLine: line,
    parserUsed: "iptables",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 17. Suricata EVE JSON
// ══════════════════════════════════════════════════════════════════════════════

function parseSuricataEVE(obj: any): NormalizedLog | null {
  // Require Suricata-specific fields: event_type AND (src_ip or dest_ip or alert)
  // event_type alone is insufficient since other vendors (OneLogin, etc.) use it too
  if (!obj.event_type) return null;
  if (!obj.src_ip && !obj.dest_ip && !obj.alert && !obj.proto && !obj.flow_id) return null;

  const isAlert = obj.event_type === "alert";
  const severity = obj.alert?.severity;

  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "suricata",
    level: isAlert ? (severity <= 1 ? "error" : severity <= 2 ? "warn" : "info") : "info",
    category: obj.event_type === "alert" ? "ids" : obj.event_type === "dns" ? "dns" : obj.event_type === "http" ? "web" : obj.event_type,
    message: obj.alert?.signature || `${obj.event_type}: ${obj.src_ip} → ${obj.dest_ip}`,
    sourceIp: obj.src_ip,
    destinationIp: obj.dest_ip,
    port: obj.dest_port,
    protocol: obj.proto,
    action: obj.alert?.action,
    rawLine: JSON.stringify(obj),
    parserUsed: "suricata",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 18. Zeek/Bro TSV logs (conn.log, dns.log, http.log)
// ══════════════════════════════════════════════════════════════════════════════

function parseZeek(line: string): NormalizedLog | null {
  if (line.startsWith("#")) return null; // Skip header lines
  const fields = line.split("\t");
  if (fields.length < 8) return null;

  // Zeek conn.log: ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto ...
  const ts = parseFloat(fields[0]);
  if (isNaN(ts)) return null;

  return {
    timestamp: new Date(ts * 1000),
    source: "zeek",
    level: "info",
    category: fields.length > 20 ? "connection" : "network",
    message: line,
    sourceIp: fields[2],
    destinationIp: fields[4],
    port: parseInt(fields[5]) || undefined,
    protocol: fields[6],
    rawLine: line,
    parserUsed: "zeek",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 20. AWS CloudTrail
// ══════════════════════════════════════════════════════════════════════════════

function parseCloudTrail(obj: any): NormalizedLog | null {
  if (!obj.eventSource && !obj.eventName) return null;

  const isError = !!obj.errorCode;
  const isSecurity = /IAM|STS|Auth|Login|Console|Access|Key|Policy|Security/i.test(
    `${obj.eventSource} ${obj.eventName} ${obj.errorCode || ""}`
  );

  return {
    timestamp: obj.eventTime ? new Date(obj.eventTime) : new Date(),
    source: obj.eventSource || "cloudtrail",
    level: isError ? "warn" : "info",
    category: isSecurity ? "authentication" : "cloud",
    message: `${obj.eventName} by ${obj.userIdentity?.arn || obj.userIdentity?.userName || "unknown"} ${isError ? `FAILED: ${obj.errorCode}` : ""}`,
    sourceIp: obj.sourceIPAddress,
    user: obj.userIdentity?.userName || obj.userIdentity?.arn,
    application: obj.eventSource,
    rawLine: JSON.stringify(obj),
    parserUsed: "cloudtrail",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 21. AWS VPC Flow Logs
//    version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status
// ══════════════════════════════════════════════════════════════════════════════

function parseVPCFlowLog(line: string): NormalizedLog | null {
  const fields = line.split(/\s+/);
  if (fields.length < 14 || fields[0] === "version") return null;

  const action = fields[12]; // ACCEPT or REJECT

  return {
    timestamp: fields[10] ? new Date(parseInt(fields[10]) * 1000) : new Date(),
    source: "vpc-flow",
    level: action === "REJECT" ? "warn" : "info",
    category: "firewall",
    message: `${action} ${fields[7]} ${fields[3]}:${fields[5]} → ${fields[4]}:${fields[6]} (${fields[8]} packets, ${fields[9]} bytes)`,
    sourceIp: fields[3],
    destinationIp: fields[4],
    port: parseInt(fields[6]) || undefined,
    protocol: fields[7] === "6" ? "tcp" : fields[7] === "17" ? "udp" : fields[7],
    action: action === "REJECT" ? "blocked" : "allowed",
    rawLine: line,
    parserUsed: "vpcflow",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 22. Azure Activity / Diagnostic Logs
// ══════════════════════════════════════════════════════════════════════════════

function parseAzureLog(obj: any): NormalizedLog | null {
  if (!obj.operationName && !obj.category) return null;

  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: obj.resourceId || "azure",
    level: normalizeLevel(obj.level || obj.resultType === "Failure" ? "warn" : "info"),
    category: obj.category || "cloud",
    message: `${obj.operationName || ""} ${obj.resultDescription || obj.resultType || ""}`,
    sourceIp: obj.callerIpAddress || obj.properties?.clientIpAddress,
    user: obj.caller || obj.identity?.claims?.name,
    rawLine: JSON.stringify(obj),
    parserUsed: "azure",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 23. GCP Cloud Audit Logs
// ══════════════════════════════════════════════════════════════════════════════

function parseGCPAuditLog(obj: any): NormalizedLog | null {
  if (!obj.protoPayload?.methodName && !obj.logName) return null;

  const payload = obj.protoPayload || {};
  const isError = payload.status?.code !== 0 && payload.status?.code !== undefined;

  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: payload.serviceName || "gcp",
    level: isError ? "warn" : "info",
    category: /iam|login|auth|policy/i.test(payload.methodName || "") ? "authentication" : "cloud",
    message: `${payload.methodName || ""} ${isError ? `FAILED: ${payload.status?.message || ""}` : ""}`,
    sourceIp: payload.requestMetadata?.callerIp,
    user: payload.authenticationInfo?.principalEmail,
    rawLine: JSON.stringify(obj),
    parserUsed: "gcp",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 24. Cloudflare WAF / Firewall Events
// ══════════════════════════════════════════════════════════════════════════════

function parseCloudflare(obj: any): NormalizedLog | null {
  // Require Cloudflare-specific fields: uppercase Action/ClientIP plus at least one
  // Cloudflare-exclusive field to avoid false-positive matches on Zscaler/O365 logs
  if (!obj.ClientIP && !obj.Action) return null;
  if (!obj.EdgeStartTimestamp && !obj.ClientRequestMethod && !obj.ClientRequestHost &&
      !obj.EdgeResponseStatus && !obj.RayID && !obj.CacheCacheStatus) return null;

  return {
    timestamp: obj.EdgeStartTimestamp ? new Date(obj.EdgeStartTimestamp / 1000000) :
               obj.Datetime ? new Date(obj.Datetime) : new Date(),
    source: "cloudflare",
    level: obj.Action === "block" || obj.Action === "challenge" ? "warn" : "info",
    category: obj.Source === "waf" ? "waf" : "cdn",
    message: `${obj.Action || ""} ${obj.ClientRequestMethod || ""} ${obj.ClientRequestHost || ""}${obj.ClientRequestPath || ""} from ${obj.ClientIP || ""}`,
    sourceIp: obj.ClientIP,
    action: obj.Action,
    protocol: "http",
    rawLine: JSON.stringify(obj),
    parserUsed: "cloudflare",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 25-26. CrowdStrike Falcon / Microsoft Defender JSON
// ══════════════════════════════════════════════════════════════════════════════

function parseEDRJson(obj: any): NormalizedLog | null {
  // CrowdStrike
  if (obj.metadata?.eventType || obj.event?.DetectName) {
    const evt = obj.event || obj;
    return {
      timestamp: evt.ProcessStartTime ? new Date(evt.ProcessStartTime * 1000) :
                 obj.metadata?.eventCreationTime ? new Date(obj.metadata.eventCreationTime * 1000) : new Date(),
      source: "crowdstrike",
      level: evt.Severity >= 4 ? "error" : evt.Severity >= 2 ? "warn" : "info",
      category: "edr",
      message: evt.DetectName || evt.DetectDescription || JSON.stringify(evt).substring(0, 300),
      sourceIp: evt.LocalIP || evt.ExternalIP,
      user: evt.UserName,
      hostname: evt.ComputerName || evt.MachineName,
      rawLine: JSON.stringify(obj),
      parserUsed: "crowdstrike",
    };
  }

  // Microsoft Defender / M365
  if (obj.AlertId || obj.Category === "Malware" || obj.Severity) {
    return {
      timestamp: obj.CreatedDateTime || obj.Timestamp ? new Date(obj.CreatedDateTime || obj.Timestamp) : new Date(),
      source: "defender",
      level: normalizeLevel(obj.Severity || "medium"),
      category: "edr",
      message: obj.Title || obj.Description || obj.AlertName || JSON.stringify(obj).substring(0, 300),
      sourceIp: obj.MachineIp || obj.DeviceIp,
      user: obj.UserName || obj.UserPrincipalName,
      hostname: obj.MachineName || obj.DeviceName,
      rawLine: JSON.stringify(obj),
      parserUsed: "defender",
    };
  }

  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 27. Docker / Kubernetes container logs
// ══════════════════════════════════════════════════════════════════════════════

function parseContainerLog(obj: any): NormalizedLog | null {
  // Docker JSON log driver: {"log":"message\n","stream":"stdout","time":"2026-..."}
  if (obj.log && obj.stream) {
    return {
      timestamp: obj.time ? new Date(obj.time) : new Date(),
      source: "docker",
      level: obj.stream === "stderr" ? "warn" : "info",
      category: "container",
      message: (obj.log || "").trim(),
      hostname: obj.attrs?.tag || obj.container_name,
      rawLine: JSON.stringify(obj),
      parserUsed: "docker",
    };
  }

  // Kubernetes structured: {"ts":"...","level":"info","msg":"...","pod":"..."}
  if (obj.pod || obj.namespace || obj.container) {
    return {
      timestamp: obj.ts || obj.timestamp ? new Date(obj.ts || obj.timestamp) : new Date(),
      source: `k8s/${obj.namespace || "default"}`,
      level: normalizeLevel(obj.level || "info"),
      category: "container",
      message: obj.msg || obj.message || JSON.stringify(obj).substring(0, 300),
      hostname: obj.pod || obj.node,
      application: obj.container,
      rawLine: JSON.stringify(obj),
      parserUsed: "kubernetes",
    };
  }

  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 28. DNS server logs (BIND / Unbound)
// ══════════════════════════════════════════════════════════════════════════════

function parseDNSLog(line: string): NormalizedLog | null {
  // BIND query log: client @0x... 10.0.0.1#12345 (evil.com): query: evil.com IN A
  const bind = line.match(/client.*?(\d+\.\d+\.\d+\.\d+)#(\d+)\s+\(([^)]+)\):\s+query:\s+(\S+)\s+IN\s+(\S+)/);
  if (bind) {
    return {
      timestamp: new Date(),
      source: "dns-bind",
      level: "info",
      category: "dns",
      message: `DNS query: ${bind[4]} ${bind[5]} from ${bind[1]}`,
      sourceIp: bind[1],
      port: parseInt(bind[2]),
      protocol: "dns",
      rawLine: line,
      parserUsed: "dns",
    };
  }

  // Unbound: [timestamp] unbound[pid]: info: 10.0.0.1 evil.com. A IN
  const unbound = line.match(/(\d+\.\d+\.\d+\.\d+)\s+(\S+\.)\s+(A|AAAA|MX|TXT|CNAME|NS|SOA|SRV|PTR)\s+IN/);
  if (unbound) {
    return {
      timestamp: new Date(),
      source: "dns-unbound",
      level: "info",
      category: "dns",
      message: `DNS query: ${unbound[2]} ${unbound[3]} from ${unbound[1]}`,
      sourceIp: unbound[1],
      protocol: "dns",
      rawLine: line,
      parserUsed: "dns",
    };
  }

  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 29. DHCP server logs
// ══════════════════════════════════════════════════════════════════════════════

function parseDHCPLog(line: string): NormalizedLog | null {
  // ISC DHCPD: DHCPACK on 10.0.0.1 to 00:11:22:33:44:55 (hostname) via eth0
  const m = line.match(/DHCP(ACK|OFFER|REQUEST|DISCOVER|RELEASE|NAK)\s+(?:on|for|from)?\s*(\S+)(?:\s+to\s+(\S+))?/i);
  if (!m) return null;

  return {
    timestamp: new Date(),
    source: "dhcp",
    level: m[1] === "NAK" ? "warn" : "info",
    category: "dhcp",
    message: line,
    sourceIp: m[2],
    rawLine: line,
    parserUsed: "dhcp",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 30. PostgreSQL / MySQL audit/slow query logs
// ══════════════════════════════════════════════════════════════════════════════

function parseDatabaseLog(line: string): NormalizedLog | null {
  // PostgreSQL: 2026-03-20 08:15:22.123 UTC [1234] user@db LOG: statement: SELECT ...
  const pg = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[\.\d]*\s+\S+)\s+\[(\d+)\]\s+(\S+)\s+(LOG|ERROR|WARNING|FATAL|PANIC):\s+(.*)/);
  if (pg) {
    return {
      timestamp: new Date(pg[1]),
      source: "postgresql",
      level: /ERROR|FATAL|PANIC/.test(pg[4]) ? "error" : /WARNING/.test(pg[4]) ? "warn" : "info",
      category: "database",
      message: pg[5],
      user: pg[3],
      rawLine: line,
      parserUsed: "postgresql",
    };
  }

  // MySQL slow query: # Time: 2026-03-20T08:15:22.123456Z  # User@Host: user[user] @ host []
  if (line.startsWith("# Time:") || line.startsWith("# User@Host:")) {
    return {
      timestamp: new Date(),
      source: "mysql",
      level: "warn",
      category: "database",
      message: line,
      rawLine: line,
      parserUsed: "mysql",
    };
  }

  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 31. Juniper SRX / Netscreen / JUNOS
// ══════════════════════════════════════════════════════════════════════════════

function parseJuniper(line: string): NormalizedLog | null {
  // RT_FLOW - RT_FLOW_SESSION_DENY 10.0.0.1/12345->192.168.1.1/80
  const rtFlow = line.match(/RT_FLOW[_-](\w+).*?(\d+\.\d+\.\d+\.\d+)\/(\d+)->(\d+\.\d+\.\d+\.\d+)\/(\d+)/);
  if (rtFlow) {
    return {
      timestamp: new Date(), source: "juniper", level: /DENY|CLOSE/.test(rtFlow[1]) ? "warn" : "info",
      category: "firewall", message: line, sourceIp: rtFlow[2], destinationIp: rtFlow[4],
      port: parseInt(rtFlow[5]), action: /DENY/.test(rtFlow[1]) ? "blocked" : "allowed",
      rawLine: line, parserUsed: "juniper",
    };
  }
  // JUNOS syslog: hostname RT_IDS: ...
  if (/\b(RT_FLOW|RT_IDS|RT_UTM|KERN|UI_|CHASSISD|SNMPD)\b/.test(line)) {
    return {
      timestamp: new Date(), source: "juniper", level: /RT_IDS|ATTACK|DENY/.test(line) ? "warn" : "info",
      category: /RT_IDS/.test(line) ? "ids" : "firewall", message: line,
      sourceIp: extractIPs(line)[0], destinationIp: extractIPs(line)[1],
      rawLine: line, parserUsed: "juniper",
    };
  }
  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 32. SonicWall
// ══════════════════════════════════════════════════════════════════════════════

function parseSonicWall(line: string): NormalizedLog | null {
  if (!line.includes("id=firewall") && !line.includes("id=sslvpn") && !/\bsn=\b/.test(line)) return null;
  const fields: Record<string, string> = {};
  const kvRe = /(\w+)=(?:"([^"]*)"|(\S+))/g;
  let kv;
  while ((kv = kvRe.exec(line)) !== null) fields[kv[1]] = kv[2] || kv[3];

  return {
    timestamp: fields.time ? new Date(fields.time) : new Date(),
    source: "sonicwall", level: normalizeLevel(fields.pri || "6"),
    category: fields.id === "sslvpn" ? "vpn" : "firewall",
    message: fields.msg || line, sourceIp: fields.src, destinationIp: fields.dst,
    port: fields.dstport ? parseInt(fields.dstport) : undefined, protocol: fields.proto,
    action: /drop|deny|block/i.test(fields.msg || "") ? "blocked" : "allowed",
    user: fields.usr, rawLine: line, parserUsed: "sonicwall",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 33. pfSense / OPNsense (filterlog CSV)
// ══════════════════════════════════════════════════════════════════════════════

function parsePfSense(line: string): NormalizedLog | null {
  // filterlog: 5,,,1000000103,em0,match,block,in,4,...srcIP,dstIP,...
  const m = line.match(/filterlog\[?\d*\]?:\s*(.*)/);
  if (!m) return null;
  const f = m[1].split(",");
  if (f.length < 18) return null;

  const action = f[6]; // block, pass
  return {
    timestamp: new Date(), source: "pfsense",
    level: action === "block" ? "warn" : "info", category: "firewall",
    message: line, sourceIp: f[18] || f[15], destinationIp: f[19] || f[16],
    port: parseInt(f[21] || f[17]) || undefined, protocol: f[16] || f[12],
    action: action === "block" ? "blocked" : "allowed",
    rawLine: line, parserUsed: "pfsense",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 34. Sophos UTM/XG/Firewall
// ══════════════════════════════════════════════════════════════════════════════

function parseSophos(line: string): NormalizedLog | null {
  if (!line.includes("device=") && !line.includes("log_type=") && !/srcip=|dstip=/.test(line)) return null;
  const fields: Record<string, string> = {};
  const kvRe = /(\w+)="?([^"\s]+)"?/g;
  let kv;
  while ((kv = kvRe.exec(line)) !== null) fields[kv[1]] = kv[2];
  if (!fields.device && !fields.srcip && !fields.log_type) return null;

  return {
    timestamp: fields.date && fields.time ? new Date(`${fields.date} ${fields.time}`) : new Date(),
    source: "sophos", level: normalizeLevel(fields.severity || fields.priority || "6"),
    category: fields.log_type || fields.log_subtype || "firewall",
    message: fields.message || fields.reason || line,
    sourceIp: fields.srcip || fields.src, destinationIp: fields.dstip || fields.dst,
    port: fields.dstport ? parseInt(fields.dstport) : undefined,
    action: fields.action || fields.fw_rule_action,
    user: fields.user || fields.username, rawLine: line, parserUsed: "sophos",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 35. WatchGuard Firebox
// ══════════════════════════════════════════════════════════════════════════════

function parseWatchGuard(line: string): NormalizedLog | null {
  if (!line.includes("msg_id=") && !line.includes("Firebox")) return null;
  const fields: Record<string, string> = {};
  const kvRe = /(\w+)="?([^"\s]+)"?/g;
  let kv;
  while ((kv = kvRe.exec(line)) !== null) fields[kv[1]] = kv[2];

  return {
    timestamp: new Date(), source: "watchguard",
    level: /Deny|Drop/.test(line) ? "warn" : "info", category: "firewall",
    message: fields.msg || line, sourceIp: fields.src_ip, destinationIp: fields.dst_ip,
    port: fields.dst_port ? parseInt(fields.dst_port) : undefined,
    action: /Deny|Drop/.test(line) ? "blocked" : "allowed",
    rawLine: line, parserUsed: "watchguard",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 36. F5 BIG-IP ASM/AFM/LTM
// ══════════════════════════════════════════════════════════════════════════════

function parseF5BigIP(line: string): NormalizedLog | null {
  // CEF format from F5 — handled by CEF parser, this catches non-CEF
  if (/\b(ASM|AFM|tmm|ltm|apmd|httpd)\b/.test(line) && !line.includes("CEF:")) {
    return {
      timestamp: new Date(), source: "f5-bigip",
      level: /attack|violation|reject|error/i.test(line) ? "warn" : "info",
      category: /ASM|violation|attack/i.test(line) ? "waf" : "loadbalancer",
      message: line, sourceIp: extractIPs(line)[0], destinationIp: extractIPs(line)[1],
      rawLine: line, parserUsed: "f5",
    };
  }
  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 37. Snort Alert Log
// ══════════════════════════════════════════════════════════════════════════════

function parseSnort(line: string): NormalizedLog | null {
  // [**] [1:1000001:1] ET MALWARE Trojan [**] [Priority: 1] {TCP} 10.0.0.1:12345 -> 192.168.1.1:80
  const m = line.match(/\[\*\*\]\s+\[(\d+:\d+:\d+)\]\s+(.*?)\s+\[\*\*\].*?\{(\w+)\}\s+(\S+)\s+->\s+(\S+)/);
  if (!m) return null;
  const [srcIp, srcPort] = m[4].split(":");
  const [dstIp, dstPort] = m[5].split(":");
  const priority = line.match(/Priority:\s*(\d)/)?.[1];

  return {
    timestamp: new Date(), source: "snort",
    level: priority === "1" ? "error" : priority === "2" ? "warn" : "info",
    category: "ids", message: m[2], sourceIp: srcIp, destinationIp: dstIp,
    port: parseInt(dstPort) || undefined, protocol: m[3].toLowerCase(),
    rawLine: line, parserUsed: "snort",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 38-39. SentinelOne / Carbon Black (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseSentinelOne(obj: any): NormalizedLog | null {
  if (!obj.agentDetectedAt && !obj.threatInfo && !obj.agentComputerName) return null;
  const threat = obj.threatInfo || obj;
  return {
    timestamp: obj.agentDetectedAt ? new Date(obj.agentDetectedAt) : new Date(),
    source: "sentinelone", level: normalizeLevel(threat.confidenceLevel || threat.threatInfo?.confidenceLevel || "medium"),
    category: "edr", message: threat.threatName || threat.classification || JSON.stringify(obj).substring(0, 300),
    sourceIp: obj.agentIpAddress || obj.networkInterfaces?.[0]?.inet?.[0],
    user: obj.agentLastLoggedInUserName, hostname: obj.agentComputerName,
    rawLine: JSON.stringify(obj), parserUsed: "sentinelone",
  };
}

function parseCarbonBlack(obj: any): NormalizedLog | null {
  if (!obj.watchlist_id && !obj.alert_type && !obj.device_name) return null;
  return {
    timestamp: obj.create_time ? new Date(obj.create_time) : new Date(),
    source: "carbonblack", level: normalizeLevel(obj.severity?.toString() || "medium"),
    category: "edr", message: obj.reason || obj.alert_type || JSON.stringify(obj).substring(0, 300),
    sourceIp: obj.device_internal_ip || obj.device_external_ip,
    user: obj.device_username, hostname: obj.device_name,
    rawLine: JSON.stringify(obj), parserUsed: "carbonblack",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 40-41. Okta / Cisco Duo (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseOkta(obj: any): NormalizedLog | null {
  if (!obj.eventType && !obj.actor?.alternateId) return null;
  const isFailure = obj.outcome?.result === "FAILURE" || obj.outcome?.result === "DENY";
  return {
    timestamp: obj.published ? new Date(obj.published) : new Date(),
    source: "okta", level: isFailure ? "warn" : "info",
    category: "authentication", message: `${obj.eventType || ""} ${obj.outcome?.reason || obj.displayMessage || ""}`,
    sourceIp: obj.client?.ipAddress, user: obj.actor?.alternateId || obj.actor?.displayName,
    rawLine: JSON.stringify(obj), parserUsed: "okta",
  };
}

function parseDuo(obj: any): NormalizedLog | null {
  if (!obj.result && !obj.factor && !obj.integration) return null;
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp * 1000) : new Date(),
    source: "duo", level: obj.result === "FAILURE" || obj.result === "FRAUD" ? "warn" : "info",
    category: "authentication", message: `Duo ${obj.result || ""}: ${obj.reason || ""} via ${obj.factor || ""}`,
    sourceIp: obj.access_device?.ip, user: obj.user?.name || obj.email,
    rawLine: JSON.stringify(obj), parserUsed: "duo",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 42. Zscaler (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseZscaler(obj: any): NormalizedLog | null {
  // Zscaler logs always have ClientIP (client public IP) — use that as the primary discriminator
  // Plus at least one Zscaler-exclusive field to avoid matching Elasticsearch/other logs
  if (!obj.ClientIP) return null;
  if (!obj.url && !obj.action && !obj.company && !obj.hostname && !obj.threatname &&
      !obj.cloudname && !obj.deviceowner && !obj.login) return null;
  return {
    timestamp: obj.datetime ? new Date(obj.datetime) : new Date(),
    source: "zscaler", level: obj.action === "Blocked" || obj.action === "blocked" ? "warn" : "info",
    category: /web|url|ssl/i.test(obj.event || "") ? "proxy" : "cloud",
    message: `${obj.action || ""} ${obj.url || obj.hostname || ""} ${obj.threatname || ""}`,
    sourceIp: obj.ClientIP || obj.clientpublicIP, user: obj.login || obj.user,
    action: obj.action, rawLine: JSON.stringify(obj), parserUsed: "zscaler",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 43. Squid Proxy
// ══════════════════════════════════════════════════════════════════════════════

function parseSquidLog(line: string): NormalizedLog | null {
  // 1679900000.123 12345 10.0.0.1 TCP_MISS/200 54321 GET http://example.com - DIRECT/93.184.216.34
  const m = line.match(/^(\d+\.\d+)\s+\d+\s+(\S+)\s+(\w+)\/(\d+)\s+(\d+)\s+(\w+)\s+(\S+)/);
  if (!m) return null;
  return {
    timestamp: new Date(parseFloat(m[1]) * 1000), source: "squid",
    level: parseInt(m[4]) >= 400 ? "warn" : "info", category: "proxy",
    message: `${m[6]} ${m[7]} ${m[3]}/${m[4]}`, sourceIp: m[2],
    protocol: "http", action: m[6], rawLine: line, parserUsed: "squid",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 44-45. Office 365 / Proofpoint (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseOffice365(obj: any): NormalizedLog | null {
  if (!obj.Workload && !obj.Operation && !obj.UserId) return null;
  return {
    timestamp: obj.CreationTime ? new Date(obj.CreationTime) : new Date(),
    source: `o365-${(obj.Workload || "").toLowerCase()}`, level: obj.ResultStatus === "Failed" ? "warn" : "info",
    category: /Exchange|SecurityCompliance/.test(obj.Workload || "") ? "email" :
              /AzureActiveDirectory|SharePoint/.test(obj.Workload || "") ? "authentication" : "cloud",
    message: `${obj.Operation || ""} by ${obj.UserId || "unknown"}`,
    sourceIp: obj.ClientIP || obj.ActorIpAddress, user: obj.UserId,
    rawLine: JSON.stringify(obj), parserUsed: "office365",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft 365 Message Trace (Exchange Online)
//   - REST API JSON: SenderAddress, RecipientAddress, Subject, Status, FromIP, Received
//   - Graph API JSON: senderAddress, recipientAddress, subject, status, senderIP, receivedDateTime
//   - Enhanced CSV export: client_ip, client_hostname, server_ip, source_context, connector_id
//   - PowerShell Get-MessageTraceV2 export (CSV/JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseMessageTrace(obj: any): NormalizedLog | null {
  // Detect MessageTrace JSON (REST API or Graph API format)
  const sender = obj.SenderAddress || obj.senderAddress || obj.sender_address;
  const recipient = obj.RecipientAddress || obj.recipientAddress || obj.recipient_address;
  const subject = obj.Subject || obj.subject;
  const status = obj.Status || obj.status || obj.DeliveryStatus || obj.delivery_status;
  const fromIp = obj.FromIP || obj.fromIP || obj.SenderIP || obj.senderIP || obj.client_ip || obj.ClientIP;
  const received = obj.Received || obj.receivedDateTime || obj.received || obj.EndDate || obj.end_date;
  const messageTraceId = obj.MessageTraceId || obj.messageTraceId || obj.message_trace_id;
  const messageId = obj.MessageId || obj.messageId || obj.message_id || obj.InternetMessageId;
  const size = obj.Size || obj.size || obj.TotalBytes;
  const organization = obj.Organization || obj.organization || obj.TenantId || obj.tenant_id;
  const toIp = obj.ToIP || obj.toIP || obj.server_ip;

  // Must have at least sender+recipient or messageTraceId to be a message trace
  if (!sender && !recipient && !messageTraceId) return null;
  // Distinguish from generic O365 audit logs
  if (obj.Workload || obj.Operation) return null;
  // Mimecast logs use lowercase camelCase fields and have a 'route' field — defer to Mimecast parser
  if (obj.route !== undefined && !messageTraceId && !obj.Status && !obj.MessageTraceId) return null;

  // Determine severity from delivery status
  const statusLower = (status || "").toLowerCase();
  const isFailed = /fail|quarantine|filter|spam|malware|phish|reject|expire|drop/i.test(statusLower);
  const isDeferred = /defer|pending|expand/i.test(statusLower);
  const isDelivered = /deliver|resolve|none/i.test(statusLower) || statusLower === "delivered";
  const level: "error" | "warn" | "info" = isFailed ? "error" : isDeferred ? "warn" : "info";

  // Build descriptive message
  const parts: string[] = [];
  if (status) parts.push(`[${status}]`);
  if (sender) parts.push(`from: ${sender}`);
  if (recipient) parts.push(`to: ${recipient}`);
  if (subject) parts.push(`subj: "${subject}"`);
  if (size) parts.push(`size: ${size}`);
  if (fromIp) parts.push(`ip: ${fromIp}`);

  return {
    timestamp: received ? new Date(received) : new Date(),
    source: "o365-messagetrace",
    level,
    category: isFailed ? "email_threat" : "email",
    message: parts.join(" ") || `MessageTrace ${messageTraceId || ""}`,
    sourceIp: fromIp,
    destinationIp: toIp,
    user: sender,
    hostname: organization,
    application: "Exchange Online",
    rawLine: JSON.stringify(obj),
    parserUsed: "messagetrace",
  };
}

// MessageTrace CSV export line parser (Enhanced summary / Extended report)
// Fields: Organization,MessageId,Received,SenderAddress,RecipientAddress,Subject,Status,ToIP,FromIP,Size,...
function parseMessageTraceCSV(line: string): NormalizedLog | null {
  // Must have email-like fields and comma separation
  if (!line.includes("@") || line.split(",").length < 6) return null;
  // Skip header row
  if (/^Organization,MessageId|^"Organization","MessageId"|^SenderAddress,RecipientAddress/i.test(line)) return null;

  const fields = line.split(",").map(f => f.replace(/^"|"$/g, ""));
  // Try to detect column layout
  // Standard: Organization,MessageId,Received,SenderAddress,RecipientAddress,Subject,Status,ToIP,FromIP,Size
  // Alt: SenderAddress,RecipientAddress,Received,Status,Subject,MessageId,FromIP

  let sender: string | undefined, recipient: string | undefined, received: string | undefined;
  let status: string | undefined, subject: string | undefined, fromIp: string | undefined;

  // Find email fields by pattern
  for (let i = 0; i < Math.min(fields.length, 15); i++) {
    const f = fields[i];
    if (f.includes("@") && !sender) { sender = f; continue; }
    if (f.includes("@") && sender && !recipient) { recipient = f; continue; }
    if (/^\d{4}[-/]\d{2}[-/]\d{2}|^\w{3},\s+\d{1,2}\s+\w{3}/.test(f) && !received) { received = f; continue; }
    if (/^Deliver|^Fail|^Quarantin|^Filter|^Spam|^Pending|^Expand|^Resolve|^None/i.test(f) && !status) { status = f; continue; }
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(f) && !fromIp) { fromIp = f; continue; }
  }

  if (!sender && !recipient) return null;

  const isFailed = /fail|quarantine|filter|spam|malware|phish/i.test(status || "");

  return {
    timestamp: received ? new Date(received) : new Date(),
    source: "o365-messagetrace",
    level: isFailed ? "error" : "info",
    category: isFailed ? "email_threat" : "email",
    message: `[${status || "unknown"}] from: ${sender || "?"} to: ${recipient || "?"}${subject ? ` subj: "${subject}"` : ""}`,
    sourceIp: fromIp,
    user: sender,
    application: "Exchange Online",
    rawLine: line,
    parserUsed: "messagetrace-csv",
  };
}

function parseProofpoint(obj: any): NormalizedLog | null {
  if (!obj.spamScore && !obj.phishScore && !obj.threatsInfoMap) return null;
  const isThret = (obj.spamScore || 0) > 50 || (obj.phishScore || 0) > 50;
  return {
    timestamp: obj.messageTime ? new Date(obj.messageTime) : new Date(),
    source: "proofpoint", level: isThret ? "warn" : "info",
    category: "email", message: `${obj.subject || ""} from ${obj.sender || ""} spam=${obj.spamScore} phish=${obj.phishScore}`,
    sourceIp: obj.senderIP, user: obj.recipient?.[0],
    rawLine: JSON.stringify(obj), parserUsed: "proofpoint",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 46. Oracle Database Audit
// ══════════════════════════════════════════════════════════════════════════════

function parseOracleAudit(line: string): NormalizedLog | null {
  if (!/ACTION\s*:\s*\[|SESSIONID/.test(line)) return null;
  const action = line.match(/ACTION\s*:\s*\[\d+\]\s*'([^']+)'/)?.[1];
  const user = line.match(/DATABASE USER\s*:\s*\[\d+\]\s*'([^']+)'/)?.[1] ||
               line.match(/CLIENT USER\s*:\s*\[\d+\]\s*'([^']+)'/)?.[1];
  return {
    timestamp: new Date(), source: "oracle",
    level: /DROP|ALTER|GRANT|REVOKE|DELETE/.test(action || "") ? "warn" : "info",
    category: "database", message: action || line, user,
    sourceIp: extractIPs(line)[0], rawLine: line, parserUsed: "oracle",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 47. Microsoft SQL Server Audit
// ══════════════════════════════════════════════════════════════════════════════

function parseMSSQLAudit(line: string): NormalizedLog | null {
  if (!line.includes("Login failed") && !line.includes("AUDIT_") && !/\baction_id\b/.test(line)) return null;
  return {
    timestamp: new Date(), source: "mssql",
    level: /Login failed|error|denied/i.test(line) ? "warn" : "info",
    category: "database", message: line, sourceIp: extractIPs(line)[0],
    user: line.match(/user\s+'([^']+)'/i)?.[1] || line.match(/login\s+name\s*=\s*'?(\S+)/i)?.[1],
    rawLine: line, parserUsed: "mssql",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 48. MongoDB Audit (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseMongoDB(obj: any): NormalizedLog | null {
  if (!obj.atype && !obj.param && !obj.result) return null;
  return {
    timestamp: obj.ts?.$date ? new Date(obj.ts.$date) : new Date(),
    source: "mongodb", level: obj.result !== 0 ? "warn" : "info",
    category: "database", message: `${obj.atype || ""} on ${obj.param?.ns || ""}`,
    sourceIp: obj.remote?.ip || obj.local?.ip, user: obj.users?.[0]?.user,
    rawLine: JSON.stringify(obj), parserUsed: "mongodb",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 49. NetFlow v5/v9 / IPFIX (text export format)
// ══════════════════════════════════════════════════════════════════════════════

function parseNetFlow(line: string): NormalizedLog | null {
  // nfdump format: Date flow start Duration Proto Src IP Addr:Port Dst IP Addr:Port Packets Bytes Flows
  const m = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[\.\d]*)\s+(\S+)\s+(TCP|UDP|ICMP|GRE|ESP)\s+(\S+)\s+->\s+(\S+)\s+(\d+)\s+(\d+)/i);
  if (!m) return null;
  const [srcIp] = m[4].split(":");
  const [dstIp, dstPort] = m[5].split(":");

  return {
    timestamp: new Date(m[1]), source: "netflow",
    level: "info", category: "flow",
    message: `${m[3]} ${m[4]} → ${m[5]} ${m[6]} pkts ${m[7]} bytes`,
    sourceIp: srcIp, destinationIp: dstIp,
    port: parseInt(dstPort) || undefined, protocol: m[3].toLowerCase(),
    rawLine: line, parserUsed: "netflow",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51. Windows Sysmon (System Monitor — critical for threat detection)
//     XML events via WinCollect/NXLog/syslog, or text EventID format
// ══════════════════════════════════════════════════════════════════════════════

const SYSMON_EVENTS: Record<string, { category: string; level: "error" | "warn" | "info" }> = {
  "1": { category: "process", level: "info" },         // Process creation
  "2": { category: "process", level: "info" },         // File creation time changed
  "3": { category: "network", level: "info" },         // Network connection
  "4": { category: "process", level: "info" },         // Sysmon service state changed
  "5": { category: "process", level: "info" },         // Process terminated
  "6": { category: "persistence", level: "warn" },     // Driver loaded
  "7": { category: "execution", level: "info" },       // Image loaded (DLL)
  "8": { category: "process", level: "warn" },         // CreateRemoteThread
  "9": { category: "process", level: "info" },         // RawAccessRead
  "10": { category: "credential_access", level: "warn" }, // ProcessAccess (LSASS)
  "11": { category: "persistence", level: "info" },    // FileCreate
  "12": { category: "persistence", level: "info" },    // RegistryEvent (create/delete)
  "13": { category: "persistence", level: "info" },    // RegistryEvent (value set)
  "14": { category: "persistence", level: "info" },    // RegistryEvent (rename)
  "15": { category: "defense_evasion", level: "info" },// FileCreateStreamHash (ADS)
  "17": { category: "execution", level: "info" },      // PipeEvent (create)
  "18": { category: "execution", level: "info" },      // PipeEvent (connect)
  "19": { category: "persistence", level: "warn" },    // WmiEvent (filter)
  "20": { category: "persistence", level: "warn" },    // WmiEvent (consumer)
  "21": { category: "persistence", level: "warn" },    // WmiEvent (binding)
  "22": { category: "network", level: "info" },        // DNSEvent (query)
  "23": { category: "defense_evasion", level: "info" },// FileDelete (archived)
  "24": { category: "defense_evasion", level: "info" },// ClipboardChange
  "25": { category: "defense_evasion", level: "warn" },// ProcessTampering
  "26": { category: "defense_evasion", level: "info" },// FileDeleteDetected
  "255": { category: "error", level: "error" },        // Sysmon error
};

function parseSysmon(line: string): NormalizedLog | null {
  // XML: <EventID>1</EventID> with Microsoft-Windows-Sysmon
  const isSysmon = /Sysmon|Microsoft-Windows-Sysmon/i.test(line);
  if (!isSysmon) return null;

  const eventId = line.match(/<EventID>(\d+)<\/EventID>/)?.[1] || line.match(/EventID[:\s]*(\d+)/)?.[1];
  const image = line.match(/Image[:\s]*(?:<[^>]*>)?([^<\r\n]+)/)?.[1];
  const cmdLine = line.match(/CommandLine[:\s]*(?:<[^>]*>)?([^<\r\n]+)/)?.[1];
  const srcIp = line.match(/SourceIp[:\s]*(?:<[^>]*>)?([^<\r\n]+)/)?.[1];
  const dstIp = line.match(/DestinationIp[:\s]*(?:<[^>]*>)?([^<\r\n]+)/)?.[1];
  const dstPort = line.match(/DestinationPort[:\s]*(?:<[^>]*>)?(\d+)/)?.[1];
  const user = line.match(/User[:\s]*(?:<[^>]*>)?([^<\r\n]+)/)?.[1];
  const hash = line.match(/(?:SHA256|MD5|SHA1|IMPHASH)[=:]\s*([A-Fa-f0-9]+)/)?.[1];
  const computer = line.match(/Computer[:\s]*(?:<[^>]*>)?([^<\r\n]+)/)?.[1];
  const time = line.match(/SystemTime[='"]*([^'"<]+)/)?.[1];

  const evt = SYSMON_EVENTS[eventId || ""] || { category: "sysmon", level: "info" as const };

  return {
    timestamp: time ? new Date(time) : new Date(),
    source: "sysmon", level: evt.level, category: evt.category,
    message: cmdLine || image || `Sysmon EventID ${eventId}`,
    sourceIp: srcIp || extractIPs(line)[0], destinationIp: dstIp,
    port: dstPort ? parseInt(dstPort) : undefined, user, hostname: computer,
    rawLine: line, parserUsed: "sysmon",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 52. Azure AD / Entra ID Sign-In Logs (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseAzureADSignIn(obj: any): NormalizedLog | null {
  if (!obj.userPrincipalName && !obj.appDisplayName && !obj.conditionalAccessStatus) return null;
  // Must have sign-in specific fields
  if (!obj.status && !obj.conditionalAccessStatus && !obj.ipAddress) return null;

  const failed = obj.status?.errorCode !== 0 && obj.status?.errorCode !== undefined;
  return {
    timestamp: obj.createdDateTime ? new Date(obj.createdDateTime) : new Date(),
    source: "azure-ad", level: failed ? "warn" : "info", category: "authentication",
    message: `${failed ? "FAILED" : "OK"} sign-in: ${obj.userPrincipalName || "unknown"} via ${obj.appDisplayName || "unknown"} ${failed ? `(${obj.status?.failureReason || ""})` : ""}`,
    sourceIp: obj.ipAddress, user: obj.userPrincipalName, hostname: obj.deviceDetail?.displayName,
    rawLine: JSON.stringify(obj), parserUsed: "azure-ad",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 53. AWS GuardDuty (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseGuardDuty(obj: any): NormalizedLog | null {
  if (!obj.type && !obj.severity && !obj.service?.serviceName) return null;
  if (!obj.accountId && !obj.resource) return null;

  const sev = obj.severity || 0;
  return {
    timestamp: obj.updatedAt || obj.createdAt ? new Date(obj.updatedAt || obj.createdAt) : new Date(),
    source: "guardduty", level: sev >= 7 ? "error" : sev >= 4 ? "warn" : "info", category: "cloud_threat",
    message: `${obj.title || obj.type || ""} — ${obj.description || ""}`.substring(0, 500),
    sourceIp: obj.service?.action?.networkConnectionAction?.remoteIpDetails?.ipAddressV4 ||
              obj.service?.action?.awsApiCallAction?.remoteIpDetails?.ipAddressV4,
    user: obj.resource?.accessKeyDetails?.userName,
    rawLine: JSON.stringify(obj), parserUsed: "guardduty",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 54. AWS WAF Logs (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseAWSWAF(obj: any): NormalizedLog | null {
  if (!obj.httpRequest && !obj.webaclId && !obj.action) return null;

  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "aws-waf", level: obj.action === "BLOCK" ? "warn" : "info", category: "waf",
    message: `${obj.action || ""} ${obj.httpRequest?.httpMethod || ""} ${obj.httpRequest?.uri || ""} from ${obj.httpRequest?.clientIp || ""}`,
    sourceIp: obj.httpRequest?.clientIp, action: obj.action,
    rawLine: JSON.stringify(obj), parserUsed: "aws-waf",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 55. AWS S3 Access Logs
// ══════════════════════════════════════════════════════════════════════════════

function parseS3AccessLog(line: string): NormalizedLog | null {
  // bucket_owner bucket [date] remote_ip requester request_id operation key ...
  const m = line.match(/^(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+("[^"]*")\s+(\d+)/);
  if (!m) return null;

  return {
    timestamp: new Date(m[3]), source: "s3-access",
    level: parseInt(m[10]) >= 400 ? "warn" : "info", category: "cloud",
    message: `${m[7]} ${m[8]} on s3://${m[2]} by ${m[5]} → ${m[10]}`,
    sourceIp: m[4], user: m[5] !== "-" ? m[5] : undefined,
    rawLine: line, parserUsed: "s3-access",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 56. Google Workspace Audit (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseGoogleWorkspace(obj: any): NormalizedLog | null {
  if (!obj.actor?.email && !obj.events && !obj.id?.applicationName) return null;
  const event = obj.events?.[0];
  return {
    timestamp: obj.id?.time ? new Date(obj.id.time) : new Date(),
    source: `gworkspace-${obj.id?.applicationName || "admin"}`,
    level: /login_failure|suspicious|account_disabled|2sv/i.test(event?.name || "") ? "warn" : "info",
    category: /login|sign_in|2sv/i.test(event?.name || "") ? "authentication" : "cloud",
    message: `${event?.name || ""} by ${obj.actor?.email || "unknown"}`,
    sourceIp: obj.ipAddress, user: obj.actor?.email,
    rawLine: JSON.stringify(obj), parserUsed: "google-workspace",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 57. Cisco Meraki (syslog)
// ══════════════════════════════════════════════════════════════════════════════

function parseMeraki(line: string): NormalizedLog | null {
  if (!/\bflows\b|\burls\b|\bevents\b|\bids-alerts\b|\bsecurity_event\b|\bair_marshal\b/i.test(line) &&
      !/\bMeraki\b|type=\w+/.test(line)) return null;

  const srcMatch = line.match(/src=(\S+)/);
  const dstMatch = line.match(/dst=(\S+)/);
  const isIDS = /ids-alerts|security_event|air_marshal/i.test(line);

  return {
    timestamp: new Date(), source: "meraki",
    level: isIDS ? "warn" : "info", category: isIDS ? "ids" : "firewall",
    message: line, sourceIp: srcMatch?.[1]?.split(":")[0], destinationIp: dstMatch?.[1]?.split(":")[0],
    action: /Allow|allow/i.test(line) ? "allowed" : /Deny|deny|block/i.test(line) ? "blocked" : undefined,
    rawLine: line, parserUsed: "meraki",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 58. Ubiquiti UniFi (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseUniFi(obj: any): NormalizedLog | null {
  if (!obj.subsystem && !obj.key && !obj.sw && !obj.ap) return null;
  return {
    timestamp: obj.datetime || obj.time ? new Date(obj.datetime || obj.time) : new Date(),
    source: "unifi", level: /alert|threat|block|error/i.test(obj.msg || obj.key || "") ? "warn" : "info",
    category: /IPS|IDS|threat/i.test(obj.subsystem || obj.key || "") ? "ids" : "network",
    message: obj.msg || `${obj.key || ""} ${obj.subsystem || ""}`,
    sourceIp: obj.src_ip || obj.client_ip, hostname: obj.sw || obj.ap,
    rawLine: JSON.stringify(obj), parserUsed: "unifi",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 59. Citrix NetScaler / ADC (syslog)
// ══════════════════════════════════════════════════════════════════════════════

function parseCitrixADC(line: string): NormalizedLog | null {
  if (!/APPFW|SSLVPN|AAATM|TCP|HTTP|ROUTING|EVENT|UI|API|SNMP/.test(line) || !/NetScaler|Citrix|ns\d/i.test(line)) return null;
  const module = line.match(/\b(APPFW|SSLVPN|AAATM|TCP|HTTP|ROUTING|EVENT|UI|API)\b/)?.[1];
  return {
    timestamp: new Date(), source: "citrix-adc",
    level: /APPFW.*violation|error|fail|deny|block/i.test(line) ? "warn" : "info",
    category: module === "APPFW" ? "waf" : module === "SSLVPN" || module === "AAATM" ? "vpn" : "loadbalancer",
    message: line, sourceIp: extractIPs(line)[0],
    user: line.match(/User\s+(\S+)/i)?.[1],
    rawLine: line, parserUsed: "citrix-adc",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 60. FreeRADIUS / NPS (syslog / detail file)
// ══════════════════════════════════════════════════════════════════════════════

function parseRADIUS(line: string): NormalizedLog | null {
  if (!/radius|RADIUS|Auth-Type|Acct-Status|Access-Accept|Access-Reject|NAS-IP|Calling-Station/i.test(line)) return null;
  const isReject = /Access-Reject|Login incorrect|Auth-Type.*Reject|failed/i.test(line);
  return {
    timestamp: new Date(), source: "radius",
    level: isReject ? "warn" : "info", category: "authentication",
    message: line,
    sourceIp: line.match(/NAS-IP-Address\s*=?\s*(\S+)/)?.[1] || line.match(/Calling-Station-Id\s*=?\s*(\S+)/)?.[1] || extractIPs(line)[0],
    user: line.match(/User-Name\s*=?\s*"?([^"\s]+)/)?.[1],
    rawLine: line, parserUsed: "radius",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 61-62. OpenVPN / WireGuard (syslog)
// ══════════════════════════════════════════════════════════════════════════════

function parseOpenVPN(line: string): NormalizedLog | null {
  if (!/openvpn|ovpn-/i.test(line)) return null;
  const isFailed = /AUTH_FAILED|TLS Error|Connection reset|VERIFY ERROR/i.test(line);
  return {
    timestamp: new Date(), source: "openvpn",
    level: isFailed ? "warn" : "info", category: "vpn",
    message: line, sourceIp: extractIPs(line)[0],
    user: line.match(/(?:VERIFY OK|AUTH_FAILED|client-instance).*?CN=([^,\s]+)/)?.[1],
    rawLine: line, parserUsed: "openvpn",
  };
}

function parseWireGuard(line: string): NormalizedLog | null {
  if (!/wireguard|wg\d/i.test(line)) return null;
  return {
    timestamp: new Date(), source: "wireguard",
    level: /error|handshake.*fail/i.test(line) ? "warn" : "info", category: "vpn",
    message: line, sourceIp: extractIPs(line)[0],
    rawLine: line, parserUsed: "wireguard",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 63. ModSecurity WAF
// ══════════════════════════════════════════════════════════════════════════════

function parseModSecurity(line: string): NormalizedLog | null {
  if (!/ModSecurity|modsec|SecRule/i.test(line) && !/\[id "?\d+"\]/.test(line)) return null;
  const ruleId = line.match(/\[id\s+"?(\d+)"?\]/)?.[1];
  const severity = line.match(/\[severity\s+"?(\w+)"?\]/)?.[1];
  const msg = line.match(/\[msg\s+"([^"]+)"\]/)?.[1];
  const clientIp = line.match(/\[client\s+(\S+)\]/)?.[1];

  return {
    timestamp: new Date(), source: "modsecurity",
    level: /CRITICAL|EMERGENCY/i.test(severity || "") ? "error" : "warn", category: "waf",
    message: msg || `ModSecurity rule ${ruleId || ""}`, sourceIp: clientIp || extractIPs(line)[0],
    rawLine: line, parserUsed: "modsecurity",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 64. Imperva WAF (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseImperva(obj: any): NormalizedLog | null {
  if (!obj.src && !obj.alert && !obj.act) return null;
  if (!obj.sip && !obj.dip) return null;
  return {
    timestamp: obj.start ? new Date(parseInt(obj.start)) : new Date(),
    source: "imperva", level: obj.act === "blocked" || obj.cat === "alert" ? "warn" : "info", category: "waf",
    message: `${obj.act || ""} ${obj.cs9 || obj.fileType || ""} ${obj.alert || ""}`,
    sourceIp: obj.sip || obj.src, destinationIp: obj.dip, action: obj.act,
    rawLine: JSON.stringify(obj), parserUsed: "imperva",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 65. Akamai WAF (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseAkamai(obj: any): NormalizedLog | null {
  if (!obj.attackData && !obj.httpMessage && !obj.geo) return null;
  return {
    timestamp: obj.httpMessage?.start ? new Date(obj.httpMessage.start) : new Date(),
    source: "akamai", level: obj.attackData ? "warn" : "info", category: "waf",
    message: `${obj.attackData?.rules?.[0]?.ruleMessage || ""} ${obj.httpMessage?.method || ""} ${obj.httpMessage?.path || ""}`,
    sourceIp: obj.httpMessage?.clientIp || obj.geo?.ip, action: obj.attackData ? "blocked" : "allowed",
    rawLine: JSON.stringify(obj), parserUsed: "akamai",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 66. VMware vSphere / ESXi (syslog)
// ══════════════════════════════════════════════════════════════════════════════

function parseVMware(line: string): NormalizedLog | null {
  if (!/vmware|vpxd|hostd|vmkernel|vobd|fdm|esxi|vcenter/i.test(line)) return null;
  return {
    timestamp: new Date(), source: "vmware",
    level: /error|fail|critical|alert/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info",
    category: /vpxd|vcenter/i.test(line) ? "virtualization" : "hypervisor",
    message: line, hostname: line.match(/\b(esxi\S+|vcenter\S+)/i)?.[0],
    rawLine: line, parserUsed: "vmware",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 67. Nginx Error Log
// ══════════════════════════════════════════════════════════════════════════════

function parseNginxError(line: string): NormalizedLog | null {
  // 2026/03/20 08:15:22 [error] 1234#0: *5678 message, client: 10.0.0.1, server: ..., request: "..."
  const m = line.match(/^(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+\d+#\d+:\s+\*?\d*\s*(.*)/);
  if (!m) return null;
  const clientIp = m[3].match(/client:\s+(\S+)/)?.[1]?.replace(/,$/, "");
  return {
    timestamp: new Date(m[1].replace(/\//g, "-")), source: "nginx",
    level: normalizeLevel(m[2]), category: "web",
    message: m[3], sourceIp: clientIp,
    rawLine: line, parserUsed: "nginx-error",
  };
}





// ══════════════════════════════════════════════════════════════════════════════
// 70. Elasticsearch Audit Log (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseElasticsearchAudit(obj: any): NormalizedLog | null {
  if (!obj.event?.type && !obj.audit && !obj.elasticsearch) return null;
  const evtType = obj.event?.type || obj.event?.action || "";
  return {
    timestamp: obj["@timestamp"] ? new Date(obj["@timestamp"]) : new Date(),
    source: "elasticsearch", level: /authentication_failed|access_denied|tampered/i.test(evtType) ? "warn" : "info",
    category: /authentication/i.test(evtType) ? "authentication" : "database",
    message: `${evtType} ${obj.user?.name || ""} ${obj.url?.path || ""}`,
    sourceIp: obj.source?.ip || obj.origin?.address, user: obj.user?.name,
    rawLine: JSON.stringify(obj), parserUsed: "elasticsearch",
  };
}



// ══════════════════════════════════════════════════════════════════════════════
// 73. Trend Micro Deep Security / Vision One (JSON/CEF)
// ══════════════════════════════════════════════════════════════════════════════

function parseTrendMicro(obj: any): NormalizedLog | null {
  if (!obj.TenantID && !obj.HostAgentVersion && !obj.EventType && !obj.ManagerHostName) return null;
  return {
    timestamp: obj.LogDate || obj.EventTime ? new Date(obj.LogDate || obj.EventTime) : new Date(),
    source: "trendmicro", level: normalizeLevel(obj.Severity || obj.RiskLevel || "medium"), category: "edr",
    message: obj.EventName || obj.Description || obj.EventType || JSON.stringify(obj).substring(0, 300),
    sourceIp: obj.SourceIP || obj.HostIP, destinationIp: obj.DestinationIP,
    user: obj.UserName, hostname: obj.HostName,
    rawLine: JSON.stringify(obj), parserUsed: "trendmicro",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 74. ESET Protect (JSON / LEEF)
// ══════════════════════════════════════════════════════════════════════════════

function parseESET(obj: any): NormalizedLog | null {
  // Require ESET-specific fields — 'event_type' alone is too generic (Suricata, OneLogin also use it)
  if (!obj.scanner_id && !obj.threat_name && !obj.eset_version) return null;
  return {
    timestamp: obj.occured || obj.firstseen ? new Date(obj.occured || obj.firstseen) : new Date(),
    source: "eset", level: obj.threat_name ? "warn" : "info", category: "edr",
    message: `${obj.event_type || ""} ${obj.threat_name || ""} on ${obj.hostname || ""}`,
    sourceIp: obj.ipv4 || obj.source_address, user: obj.username || obj.account,
    hostname: obj.hostname,
    rawLine: JSON.stringify(obj), parserUsed: "eset",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 75. Symantec / Broadcom Endpoint Protection (syslog / JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseSymantecEP(line: string): NormalizedLog | null {
  if (!/Symantec|sep\b|SEPM|SymantecServer/i.test(line) && !/Risk\s+name|Security Risk Found|Virus Found/i.test(line)) return null;
  return {
    timestamp: new Date(), source: "symantec-ep",
    level: /virus|risk|threat|intrusion|tamper/i.test(line) ? "warn" : "info", category: "edr",
    message: line, sourceIp: extractIPs(line)[0],
    user: line.match(/User:\s*(\S+)/i)?.[1] || line.match(/User\s+Name:\s*(\S+)/i)?.[1],
    rawLine: line, parserUsed: "symantec-ep",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 76. Sophos Central / Intercept X (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseSophosCentral(obj: any): NormalizedLog | null {
  if (!obj.endpoint_type && !obj.threat && !obj.name) return null;
  if (!obj.severity && !obj.endpoint_id) return null;
  return {
    timestamp: obj.when || obj.created_at ? new Date(obj.when || obj.created_at) : new Date(),
    source: "sophos-central", level: normalizeLevel(obj.severity || "medium"), category: "edr",
    message: `${obj.type || ""}: ${obj.name || obj.threat || ""} on ${obj.location || ""}`,
    sourceIp: obj.source_info?.ip, user: obj.customer_id,
    hostname: obj.location || obj.endpoint_id,
    rawLine: JSON.stringify(obj), parserUsed: "sophos-central",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 77. CyberArk PAM (syslog)
// ══════════════════════════════════════════════════════════════════════════════

function parseCyberArk(line: string): NormalizedLog | null {
  if (!/CyberArk|Vault|PrivateArk|PVWA|PSM|CPM/i.test(line)) return null;
  return {
    timestamp: new Date(), source: "cyberark",
    level: /fail|error|denied|suspicious|violation/i.test(line) ? "warn" : "info",
    category: "privileged_access",
    message: line, sourceIp: extractIPs(line)[0],
    user: line.match(/(?:Issuer|User|Requester)[=:\s]+(\S+)/i)?.[1],
    rawLine: line, parserUsed: "cyberark",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 78. OneLogin (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseOneLogin(obj: any): NormalizedLog | null {
  if (!obj.event_type_id && !obj.actor_user_name) return null;
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "onelogin", level: /fail|denied|locked|mfa_denied/i.test(obj.event_type || "") ? "warn" : "info",
    category: "authentication",
    message: `${obj.event_type || ""} by ${obj.actor_user_name || "unknown"}`,
    sourceIp: obj.ipaddr, user: obj.actor_user_name || obj.user_name,
    rawLine: JSON.stringify(obj), parserUsed: "onelogin",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 79. Mimecast (JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseMimecast(obj: any): NormalizedLog | null {
  if (!obj.senderAddress && !obj.recipientAddress && !obj.route) return null;
  return {
    timestamp: obj.datetime || obj.received ? new Date(obj.datetime || obj.received) : new Date(),
    source: "mimecast", level: /reject|held|bounce|block/i.test(obj.route || obj.status || "") ? "warn" : "info",
    category: "email",
    message: `${obj.route || obj.status || ""} ${obj.senderAddress || ""} → ${obj.recipientAddress || ""} subj: "${obj.subject || ""}"`,
    sourceIp: obj.senderIP || obj.sourceIP, user: obj.senderAddress,
    rawLine: JSON.stringify(obj), parserUsed: "mimecast",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 80. Barracuda Email Security (syslog / JSON)
// ══════════════════════════════════════════════════════════════════════════════

function parseBarracuda(line: string): NormalizedLog | null {
  if (!/barracuda|bsf|RECV|SCAN|SEND|QUEUE/i.test(line) || !line.includes("@")) return null;
  return {
    timestamp: new Date(), source: "barracuda",
    level: /block|quarantine|virus|spam|reject/i.test(line) ? "warn" : "info", category: "email",
    message: line, sourceIp: extractIPs(line)[0],
    rawLine: line, parserUsed: "barracuda",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Check Point SmartLog / OPSEC LEA
//    Key-value syslog: product= action= src= dst= orig=
// ══════════════════════════════════════════════════════════════════════════════
function parseCheckPoint(line: string): NormalizedLog | null {
  if (!/product=|cp_mgmt|FW-\d+/i.test(line) || !/src=|dst=|orig=/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)="([^"]*?)"|(\w+)=(\S+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1] || m[3]] = m[2] !== undefined ? m[2] : m[4];
  const action = kv.action || kv.alert || "";
  return {
    timestamp: kv.time ? new Date(parseInt(kv.time) * 1000) : new Date(),
    source: kv.product || kv.orig || "checkpoint",
    level: /drop|reject|block|deny|malicious/i.test(action) ? "warn" : "info",
    category: /vpn/i.test(kv.product || "") ? "vpn" : "firewall",
    message: kv.message || kv.rule_name || kv.reason || line.substring(0, 300),
    sourceIp: kv.src,
    destinationIp: kv.dst,
    port: kv.dport ? parseInt(kv.dport) : kv.service ? parseInt(kv.service) : undefined,
    protocol: kv.proto,
    action,
    user: kv.user || kv.src_user_name,
    hostname: kv.orig,
    rawLine: line,
    parserUsed: "checkpoint",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Fail2ban intrusion prevention
//    <ts> <host> fail2ban.actions[pid]: NOTICE  [jail] Ban/Unban <ip>
// ══════════════════════════════════════════════════════════════════════════════
function parseFail2ban(line: string): NormalizedLog | null {
  const m = line.match(/fail2ban\.\w+\[?\d*\]?:\s+\w+\s+\[(\S+)\]\s+(Ban|Unban|Found|Restore\s+Ban)\s+(\S+)/i);
  if (!m) return null;
  return {
    timestamp: new Date(),
    source: `fail2ban/${m[1]}`,
    level: /^ban/i.test(m[2]) ? "warn" : "info",
    category: "intrusion_prevention",
    message: `${m[2]} ${m[3]} in jail ${m[1]}`,
    sourceIp: m[3],
    action: m[2].toLowerCase(),
    rawLine: line,
    parserUsed: "fail2ban",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Postfix Mail Server
//    <ts> <host> postfix/<daemon>[pid]: <queueid>: message
// ══════════════════════════════════════════════════════════════════════════════
function parsePostfix(line: string): NormalizedLog | null {
  const m = line.match(/postfix\/(smtpd|smtp|cleanup|qmgr|bounce|local|pipe|virtual|lmtp)\[\d+\]:\s+(.+)/i);
  if (!m) return null;
  const daemon = m[1], msg = m[2];
  const isReject = /reject:|NOQUEUE:\s+reject|status=bounced/i.test(msg);
  const ips = extractIPs(msg);
  const emailM = msg.match(/[\w.+%-]+@[\w.-]+/);
  return {
    timestamp: new Date(),
    source: `postfix/${daemon}`,
    level: isReject ? "warn" : "info",
    category: "email",
    message: msg.substring(0, 400),
    sourceIp: ips[0],
    action: isReject ? "reject" : /status=sent/i.test(msg) ? "deliver" : "process",
    user: emailM ? emailM[0] : undefined,
    rawLine: line,
    parserUsed: "postfix",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Pulse Secure / Ivanti Connect Secure VPN
//    Syslog: primaryUsername= realm= roles= remoteAddr=
// ══════════════════════════════════════════════════════════════════════════════
function parsePulseSecure(line: string): NormalizedLog | null {
  if (!/PulseSecure|ivanti|pulse_secure|Pulse\s+Secure|primaryUsername=|AUT\d{8}/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)="([^"]*)"|(\w+)=(\S+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1] || m[3]] = m[2] !== undefined ? m[2] : m[4];
  const msg = kv.msg || kv.message || line;
  return {
    timestamp: new Date(),
    source: "pulse-secure-vpn",
    level: /fail|denied|invalid|reject/i.test(msg) ? "warn" : "info",
    category: "vpn",
    message: msg.substring(0, 400),
    sourceIp: kv.remoteAddr || extractIPs(line)[0],
    action: /fail|denied/i.test(msg) ? "deny" : "allow",
    user: kv.primaryUsername || kv.user,
    rawLine: line,
    parserUsed: "pulse-secure",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Firepower Threat Defense (FTD) — extends ASA syslog with intrusion/malware events
//    %FTD-2-430001: Intrusion Event: SourceIP=... DestinationIP=... Message=...
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoFTD(line: string): NormalizedLog | null {
  const m = line.match(/%FTD-(\d)-(\d+):\s*(.*)/i);
  if (!m) return null;
  const msg = m[3];
  const kv: Record<string, string> = {};
  const re = /(\w+)=([^,\s]+)/g;
  let kvm;
  while ((kvm = re.exec(msg)) !== null) kv[kvm[1]] = kvm[2];
  const msgId = parseInt(m[2]);
  const isIntrusion = msgId >= 430001 && msgId <= 430006;
  const isMalware  = msgId >= 430004 && msgId <= 430006;
  return {
    timestamp: new Date(),
    source: "cisco-ftd",
    level: parseInt(m[1]) <= 3 ? "error" : parseInt(m[1]) <= 5 ? "warn" : "info",
    category: isIntrusion ? "ids" : isMalware ? "malware" : /deny|drop/i.test(msg) ? "firewall" : "network",
    message: msg,
    sourceIp: kv.SourceIP || kv.src || extractIPs(msg)[0],
    destinationIp: kv.DestinationIP || kv.dst || extractIPs(msg)[1],
    port: kv.DestinationPort ? parseInt(kv.DestinationPort) : undefined,
    protocol: kv.Protocol,
    action: /deny|drop|block/i.test(msg) ? "blocked" : /allow|permit/i.test(msg) ? "allowed" : undefined,
    user: kv.User,
    rawLine: line,
    parserUsed: "cisco-ftd",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco ISE (Identity Services Engine) — RADIUS/802.1x/EAP auth events
//    <ts> hostname CISE_Passed_Authentications  SEVERITY MSGID Message=... User=... Protocol=...
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoISE(line: string): NormalizedLog | null {
  if (!/CISE_|Cisco ISE|cise-/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)=([^,;\s]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2];
  const isFailure = /fail|reject|deny|error/i.test(line);
  const user = kv.User || kv.UserName || kv.username;
  return {
    timestamp: new Date(),
    source: "cisco-ise",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: line.replace(/^.*CISE_\w+\s+/i, "").substring(0, 400),
    sourceIp: kv.NAS_IP || kv.NASIPAddress || kv.Remote_Address || extractIPs(line)[0],
    protocol: kv.Protocol || kv.NetworkDeviceGroups,
    action: isFailure ? "deny" : "allow",
    user,
    rawLine: line,
    parserUsed: "cisco-ise",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Barracuda NG Firewall (NOT email — separate product)
//    Type=TRAFFIC Src-IP= Src-Port= Dst-IP= Dst-Port= Action= Service= Application=
// ══════════════════════════════════════════════════════════════════════════════
function parseBarracudaNGFW(line: string): NormalizedLog | null {
  if (!/Type=(TRAFFIC|ALERT|AUDIT|VPN|IPS|URL)/i.test(line) || !/Src-IP=|SrcIP=/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /([A-Za-z_-]+)=([^,\s]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1].replace(/-/g, "")] = m[2];
  const action = kv.Action || kv.action || "";
  return {
    timestamp: kv.Date || kv.Time ? new Date(`${kv.Date} ${kv.Time}`) : new Date(),
    source: "barracuda-ngfw",
    level: /block|deny|drop|alert/i.test(action) ? "warn" : "info",
    category: /IPS|intrusion/i.test(kv.Type || "") ? "ids" : "firewall",
    message: `${kv.Type || "TRAFFIC"} ${action} ${kv.Application || kv.Service || ""} src=${kv.SrcIP || kv.SrcIP} dst=${kv.DstIP}`,
    sourceIp: kv.SrcIP,
    destinationIp: kv.DstIP,
    port: kv.DstPort ? parseInt(kv.DstPort) : undefined,
    protocol: kv.Protocol || kv.Service,
    action: action.toLowerCase(),
    user: kv.User,
    rawLine: line,
    parserUsed: "barracuda-ngfw",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Huawei USG Firewall
//    %%01VSYS/SEVERITY/MSG_ID(tag): Src:IP/Port -> Dst:IP/Port Protocol=TCP action=deny
// ══════════════════════════════════════════════════════════════════════════════
function parseHuaweiUSG(line: string): NormalizedLog | null {
  if (!/%%\d+\w+\/\d+\/|Huawei|HUSRG|USG\d/i.test(line)) return null;
  const ips = extractIPs(line);
  const action = /deny|block|drop/i.test(line) ? "blocked" : /permit|allow|pass/i.test(line) ? "allowed" : undefined;
  const portM = line.match(/(?:->|Dst:)\S+?:(\d+)/i);
  return {
    timestamp: new Date(),
    source: "huawei-usg",
    level: /deny|block|attack|intrusion|threat/i.test(line) ? "warn" : "info",
    category: "firewall",
    message: line.replace(/^.*%%\d+\w+\/\d+\/\w+[():\s]+/i, "").substring(0, 300),
    sourceIp: ips[0],
    destinationIp: ips[1],
    port: portM ? parseInt(portM[1]) : undefined,
    action,
    rawLine: line,
    parserUsed: "huawei-usg",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Forcepoint NGFW (Stonesoft)
//    action=DROP protocol=TCP src_ip= src_port= dst_ip= dst_port= policy=
// ══════════════════════════════════════════════════════════════════════════════
function parseForcepoint(line: string): NormalizedLog | null {
  if (!/forcepoint|stonesoft|SMC|ngfw/i.test(line) && !/action=(DROP|ALLOW|DISCARD|REFUSE)/i.test(line)) return null;
  if (!/src_ip=|dst_ip=/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)=([^\s]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2];
  return {
    timestamp: kv.date || kv.time ? new Date(`${kv.date} ${kv.time}`) : new Date(),
    source: "forcepoint-ngfw",
    level: /DROP|DISCARD|REFUSE/i.test(kv.action || "") ? "warn" : "info",
    category: /ips|intrusion/i.test(kv.type || "") ? "ids" : "firewall",
    message: `${kv.action} ${kv.protocol} ${kv.src_ip}:${kv.src_port} -> ${kv.dst_ip}:${kv.dst_port} rule=${kv.policy || kv.rule_name || ""}`,
    sourceIp: kv.src_ip,
    destinationIp: kv.dst_ip,
    port: kv.dst_port ? parseInt(kv.dst_port) : undefined,
    protocol: kv.protocol,
    action: (kv.action || "").toLowerCase(),
    user: kv.user,
    rawLine: line,
    parserUsed: "forcepoint",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Hillstone Networks NGFW
//    devid=iSG type=traffic src= srcport= dst= dstport= proto= action=
// ══════════════════════════════════════════════════════════════════════════════
function parseHillstone(line: string): NormalizedLog | null {
  if (!/hillstone|iSG\d|StoneOS/i.test(line) || !/src=\S+.*dst=/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)=([^\s]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2];
  const action = kv.action || kv.act || "";
  return {
    timestamp: new Date(),
    source: "hillstone-ngfw",
    level: /deny|block|drop|attack/i.test(action) ? "warn" : "info",
    category: "firewall",
    message: `${kv.type || "traffic"} ${action} ${kv.src}->${kv.dst}`,
    sourceIp: kv.src,
    destinationIp: kv.dst,
    port: kv.dstport ? parseInt(kv.dstport) : undefined,
    protocol: kv.proto,
    action,
    user: kv.user,
    rawLine: line,
    parserUsed: "hillstone",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Aruba ClearPass / HPE Aruba Network Access Control
//    date= time= action=Auth.Success username= src_ip= nas_ip= request_policy=
// ══════════════════════════════════════════════════════════════════════════════
function parseArubaClearPass(line: string): NormalizedLog | null {
  if (!/aruba|clearpass|ArubaOS|HPE.*NAC|HPE.*ClearPass/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)=([^\s,;]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2];
  const isFailure = /fail|reject|deny|error/i.test(kv.action || line);
  return {
    timestamp: kv.date && kv.time ? new Date(`${kv.date} ${kv.time}`) : new Date(),
    source: "aruba-clearpass",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: kv.action ? `${kv.action} user=${kv.username || kv.user} src=${kv.src_ip || ""}` : line.substring(0, 300),
    sourceIp: kv.src_ip || kv.nas_ip || extractIPs(line)[0],
    protocol: kv.request_protocol || "RADIUS",
    action: isFailure ? "deny" : "allow",
    user: kv.username || kv.user,
    rawLine: line,
    parserUsed: "aruba-clearpass",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft IIS — W3C Extended Log Format
//    date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip ... sc-status
// ══════════════════════════════════════════════════════════════════════════════
function parseIIS(line: string): NormalizedLog | null {
  if (line.startsWith("#")) return null; // IIS comment/header lines
  // W3C fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken
  const parts = line.split(" ");
  if (parts.length < 12) return null;
  // Detect by date+time pattern at start then ip-like field
  if (!/^\d{4}-\d{2}-\d{2}/.test(parts[0]) || !/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)$/i.test(parts[3])) return null;
  const status = parseInt(parts[11]) || 0;
  const method = parts[3], uri = parts[4], query = parts[5] !== "-" ? `?${parts[5]}` : "";
  const clientIp = parts[8], serverIp = parts[2], port = parseInt(parts[6]);
  const user = parts[7] !== "-" ? parts[7] : undefined;
  return {
    timestamp: new Date(`${parts[0]}T${parts[1]}Z`),
    source: "iis",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "webserver",
    message: `${method} ${uri}${query} ${status}`,
    sourceIp: clientIp !== "-" ? clientIp : undefined,
    destinationIp: serverIp,
    port,
    protocol: "HTTP",
    action: status >= 400 ? "deny" : "allow",
    user,
    rawLine: line,
    parserUsed: "iis",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache Tomcat
//    <date> <level> [<thread>] <logger>: <message>
// ══════════════════════════════════════════════════════════════════════════════
function parseTomcat(line: string): NormalizedLog | null {
  const m = line.match(/^(\d{2}-\w+-\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+(SEVERE|WARNING|INFO|FINE|CONFIG)\s+\[([^\]]+)\]\s+(\S+):\s+(.*)/);
  if (!m) return null;
  return {
    timestamp: new Date(m[1]),
    source: "tomcat",
    level: m[2] === "SEVERE" ? "error" : m[2] === "WARNING" ? "warn" : "info",
    category: "webserver",
    message: m[5].substring(0, 400),
    sourceIp: extractIPs(m[5])[0],
    application: m[4].split(".").pop(),
    rawLine: line,
    parserUsed: "tomcat",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// RSA SecurID / RSA Authentication Manager
//    RSA_ACE_SERVER SYSTEM_AUTH_ATTEMPT user= node= status= server-node=
// ══════════════════════════════════════════════════════════════════════════════
function parseRSASecurID(line: string): NormalizedLog | null {
  if (!/RSA.{0,20}(SecurID|ACE|Authentication Manager|AM)|SECURID/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\S+)=([^\s,;]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2];
  const status = kv.status || kv.Status || "";
  const isFailure = /FAIL|REJECT|DENY|ERROR|BLOCK/i.test(status);
  return {
    timestamp: new Date(),
    source: "rsa-securid",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: line.replace(/^.*?(RSA|SECURID)\w*\s+/i, "").substring(0, 300),
    sourceIp: kv.node || kv["client-ip"] || extractIPs(line)[0],
    action: isFailure ? "deny" : "allow",
    user: kv.user || kv.User || kv.username,
    rawLine: line,
    parserUsed: "rsa-securid",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// BeyondTrust Privileged Access Management
//    action=SESSION_START user= target= protocol= client_ip= duration=
// ══════════════════════════════════════════════════════════════════════════════
function parseBeyondTrust(line: string): NormalizedLog | null {
  if (!/BeyondTrust|beyondtrust|BT-PAM|PasswordSafe|Privilege\s+Management/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)=([^\s,;"]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2];
  const action = kv.action || kv.Action || "";
  return {
    timestamp: new Date(),
    source: "beyondtrust",
    level: /fail|error|deny|unauthorized/i.test(action + line) ? "warn" : "info",
    category: "iam",
    message: action ? `${action} user=${kv.user || kv.username || ""} target=${kv.target || kv.asset || ""}` : line.substring(0, 300),
    sourceIp: kv.client_ip || kv.ClientIP || extractIPs(line)[0],
    protocol: kv.protocol,
    action: action.toLowerCase(),
    user: kv.user || kv.username,
    rawLine: line,
    parserUsed: "beyondtrust",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Delinea / Thycotic Secret Server
//    Action="SECRET - VIEW" ItemId= ItemName= UserId= UserName= IPAddress=
// ══════════════════════════════════════════════════════════════════════════════
function parseDelinea(line: string): NormalizedLog | null {
  if (!/SecretServer|Delinea|Thycotic|Secret\s+Server/i.test(line) && !/Action="SECRET/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)="([^"]*)"|(\w+)=(\S+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1] || m[3]] = m[2] !== undefined ? m[2] : m[4];
  const action = kv.Action || kv.EventType || "";
  return {
    timestamp: new Date(),
    source: "delinea-secretserver",
    level: /fail|error|deny|invalid/i.test(line) ? "warn" : "info",
    category: "iam",
    message: action ? `${action} secret="${kv.ItemName || kv.SecretName || ""}" user=${kv.UserName || kv.UserDisplayName || ""}` : line.substring(0, 300),
    sourceIp: kv.IPAddress || kv.UserIPAddress || extractIPs(line)[0],
    action: /VIEW|ACCESS/i.test(action) ? "read" : /EDIT|UPDATE/i.test(action) ? "write" : action.toLowerCase(),
    user: kv.UserName,
    rawLine: line,
    parserUsed: "delinea",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Jenkins CI/CD
//    <ts> [LEVEL] <logger>: message
// ══════════════════════════════════════════════════════════════════════════════
function parseJenkins(line: string): NormalizedLog | null {
  if (!/hudson\.|jenkins\.|Jenkins/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[.,]\d+[+\-\d:Z]*)\s+\[(\w+)\]\s+([\w.$]+):\s+(.*)/);
  const msg = m ? m[4] : line;
  const level = m ? m[2] : "INFO";
  const isAuth = /auth|password|login|securityRealm|credential/i.test(msg);
  return {
    timestamp: m ? new Date(m[1].replace(",", ".")) : new Date(),
    source: "jenkins",
    level: level === "SEVERE" || level === "ERROR" ? "error" : level === "WARNING" ? "warn" : "info",
    category: isAuth ? "authentication" : "devops",
    message: msg.substring(0, 400),
    sourceIp: extractIPs(msg)[0],
    user: (msg.match(/user\s+(\S+)/i) || [])[1],
    rawLine: line,
    parserUsed: "jenkins",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco IronPort / Email Security Appliance (ESA)
//    Mon Mar 15 12:00:00 2023 Info: MID 123 ICID 456 From: <sender@example.com>
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoESA(line: string): NormalizedLog | null {
  if (!/\bMID\s+\d+\b|\bICID\s+\d+\b|ironport|esa/i.test(line)) return null;
  const isThreat = /threat|virus|spam|graymail|outbreak|block|quarantine|reject/i.test(line);
  const emailM = line.match(/(?:From|To):\s*<?([^\s>]+@[^\s>]+)>?/i);
  return {
    timestamp: new Date(),
    source: "cisco-esa",
    level: isThreat ? "warn" : "info",
    category: "email",
    message: line.replace(/^\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+/, "").substring(0, 400),
    sourceIp: extractIPs(line)[0],
    action: /block|reject|quarantine/i.test(line) ? "reject" : "accept",
    user: emailM ? emailM[1] : undefined,
    rawLine: line,
    parserUsed: "cisco-esa",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft Exchange Server (SMTP transport log)
//    date,time,session,seq-number,local-endpoint,remote-endpoint,event,data,context
// ══════════════════════════════════════════════════════════════════════════════
function parseExchange(line: string): NormalizedLog | null {
  if (line.startsWith("#")) return null;
  // CSV: date,time,session-id,seq,local,remote,event,data,context
  const parts = line.split(",");
  if (parts.length < 7) return null;
  if (!/^\d{4}-\d{2}-\d{2}/.test(parts[0]) || !/^\d{2}:\d{2}:\d{2}/.test(parts[1])) return null;
  if (!/^[0-9A-F]{16}/i.test(parts[2] || "")) return null; // session ID is hex
  const event = parts[6] || "", data = parts[7] || "";
  const isFailure = /fail|error|reject|550|530|503/i.test(event + data);
  return {
    timestamp: new Date(`${parts[0]}T${parts[1]}Z`),
    source: "exchange",
    level: isFailure ? "warn" : "info",
    category: "email",
    message: `${event} ${data}`.substring(0, 400),
    sourceIp: (parts[5] || "").split(":")[0] || undefined,
    action: isFailure ? "reject" : "accept",
    rawLine: line,
    parserUsed: "exchange",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Exim MTA
//    2023-03-15 12:00:00 <msgid> <= sender@example.com H=host [ip] ...
//    2023-03-15 12:00:00 <msgid> => recipient@example.com ...
// ══════════════════════════════════════════════════════════════════════════════
function parseExim(line: string): NormalizedLog | null {
  const m = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(<=|=>|==|[*]{2}|@@)\s+(.*)/);
  if (!m) return null;
  const dir = m[3], rest = m[4];
  const emailM = rest.match(/[\w.+%-]+@[\w.-]+/);
  const isError = dir === "**";
  return {
    timestamp: new Date(m[1]),
    source: "exim",
    level: isError ? "warn" : "info",
    category: "email",
    message: `${dir} ${rest}`.substring(0, 400),
    sourceIp: extractIPs(rest)[0],
    action: dir === "<=" ? "receive" : dir === "=>" ? "deliver" : isError ? "reject" : "info",
    user: emailM ? emailM[0] : undefined,
    rawLine: line,
    parserUsed: "exim",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Dovecot IMAP/POP3 Server
//    <ts> dovecot: imap-login: Login: user=<u>, method=PLAIN, rip=x, lip=y
// ══════════════════════════════════════════════════════════════════════════════
function parseDovecot(line: string): NormalizedLog | null {
  if (!/dovecot:/i.test(line)) return null;
  const isFailure = /Aborted login|auth failed|no auth|disconnected/i.test(line);
  const userM = line.match(/user=<?([^\s,>]+)/i);
  const ripM  = line.match(/rip=([\d.]+)/i);
  const method = (line.match(/method=(\w+)/i) || [])[1];
  return {
    timestamp: new Date(),
    source: "dovecot",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: line.replace(/^.*dovecot:\s+/i, "").substring(0, 400),
    sourceIp: ripM ? ripM[1] : extractIPs(line)[0],
    action: isFailure ? "deny" : "allow",
    user: userM ? userM[1] : undefined,
    protocol: method || "IMAP",
    rawLine: line,
    parserUsed: "dovecot",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft ADFS (Active Directory Federation Services)
//    Syslog/Event: requestMethod, upn, clientIP, authType, result
// ══════════════════════════════════════════════════════════════════════════════
function parseADFS(line: string): NormalizedLog | null {
  if (!/ADFS|AD\s*FS|federation|adfs/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)=([^\s,;]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2];
  const isFailure = /fail|error|deny|reject|invalid|block/i.test(line);
  return {
    timestamp: new Date(),
    source: "adfs",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: line.replace(/^.*(ADFS|AD\s*FS)\s*/i, "").substring(0, 300),
    sourceIp: kv.clientIP || kv.ipAddress || extractIPs(line)[0],
    action: isFailure ? "deny" : "allow",
    user: kv.upn || kv.user || kv.username,
    protocol: kv.authType || kv.authMethod || "SAML",
    rawLine: line,
    parserUsed: "adfs",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Nexus / NX-OS Data Center Switching
//    %FEATURE-SEVERITY-MSGTYPE: message (same syntax as IOS, different products)
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoNXOS(line: string): NormalizedLog | null {
  const m = line.match(/%(\w+)-(\d)-([\w_]+):\s*(.*)/);
  if (!m) return null;
  // Distinguish NX-OS by common module names
  if (!/NXOS|VSHD|VDC|FEX|ETHPORT|STP|BGP|OSPF|ISIS|VRRP|HSRP|LACP|VPC|PLATFORM|PLATFORM_FX|AUTHPRIV/i.test(m[1])) return null;
  const sev = parseInt(m[2]);
  return {
    timestamp: new Date(),
    source: `cisco-nxos-${m[1].toLowerCase()}`,
    level: sev <= 3 ? "error" : sev <= 5 ? "warn" : "info",
    category: /auth|sec|login|password/i.test(m[3]) ? "authentication" : "network",
    message: m[4],
    sourceIp: extractIPs(m[4])[0],
    action: /deny|block|drop/i.test(m[4]) ? "blocked" : undefined,
    rawLine: line,
    parserUsed: "cisco-nxos",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Arista EOS
//    Mar 15 12:00:00 switch <module>: %CATEGORY-LEVEL-MSGTYPE: message
// ══════════════════════════════════════════════════════════════════════════════
function parseAristaEOS(line: string): NormalizedLog | null {
  if (!/\bArista\b|EOS|%SEC-|%BGP-|%OSPF-|%MLAG-|%VXLAN-|%ZTP-/i.test(line)) return null;
  const m = line.match(/%(\w+)-(\d+)-(\w+):\s*(.*)/);
  const msg = m ? m[4] : line;
  const lvlNum = m ? parseInt(m[2]) : 6;
  return {
    timestamp: new Date(),
    source: "arista-eos",
    level: lvlNum <= 3 ? "error" : lvlNum <= 5 ? "warn" : "info",
    category: /sec|acl|access|deny|auth/i.test(m ? m[1] : "") ? "firewall" : "network",
    message: msg.substring(0, 400),
    sourceIp: extractIPs(msg)[0],
    destinationIp: extractIPs(msg)[1],
    action: /denied|blocked|dropped/i.test(msg) ? "blocked" : undefined,
    rawLine: line,
    parserUsed: "arista-eos",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// A10 Networks Thunder ADC / TPS (DDoS Protection)
//    Key-value: msg= src= dst= attack_type= action=
// ══════════════════════════════════════════════════════════════════════════════
function parseA10Networks(line: string): NormalizedLog | null {
  if (!/A10|aXAPI|Thunder|TPS/i.test(line) || !/attack_type=|vip=|virtual_server=/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)="([^"]*)"|(\w+)=([^\s]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1] || m[3]] = m[2] !== undefined ? m[2] : m[4];
  return {
    timestamp: new Date(),
    source: "a10-networks",
    level: /attack|ddos|flood|anomaly/i.test(line) ? "warn" : "info",
    category: /ddos|flood|amplif/i.test(kv.attack_type || "") ? "ddos" : "firewall",
    message: kv.msg || `${kv.attack_type || "event"} src=${kv.src || kv.src_ip} dst=${kv.dst || kv.vip}`,
    sourceIp: kv.src || kv.src_ip,
    destinationIp: kv.dst || kv.vip,
    port: kv.dst_port ? parseInt(kv.dst_port) : undefined,
    protocol: kv.protocol,
    action: (kv.action || "").toLowerCase(),
    rawLine: line,
    parserUsed: "a10-networks",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Nagios / Icinga monitoring alerts
//    [timestamp] SERVICE ALERT: host;service;state;statetype;attempt;output
//    [timestamp] HOST ALERT: host;state;statetype;attempt;output
// ══════════════════════════════════════════════════════════════════════════════
function parseNagios(line: string): NormalizedLog | null {
  const m = line.match(/\[(\d+)\]\s+(SERVICE|HOST)\s+ALERT:\s+(.*)/i);
  if (!m) return null;
  const parts = m[3].split(";");
  const host = parts[0], state = parts[1] === "HOST ALERT" ? parts[1] : parts[2];
  const output = parts[parts.length - 1] || "";
  return {
    timestamp: new Date(parseInt(m[1]) * 1000),
    source: "nagios",
    level: /CRITICAL|DOWN|UNKNOWN/i.test(state || "") ? "error" : /WARNING/i.test(state || "") ? "warn" : "info",
    category: "monitoring",
    message: `[${m[2]} ALERT] ${m[3]}`,
    hostname: host,
    rawLine: line,
    parserUsed: "nagios",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Zabbix monitoring
//    Problem: <host> <trigger_name> <description>
// ══════════════════════════════════════════════════════════════════════════════
function parseZabbix(line: string): NormalizedLog | null {
  if (!/zabbix|Zabbix/i.test(line) && !/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(Problem|Recovery|Resolved|Trigger)/i.test(line)) return null;
  const isProblem = /problem|trigger|alert/i.test(line);
  const hostM = line.match(/host[:\s]+(\S+)/i) || line.match(/\[(\S+)\]/);
  return {
    timestamp: new Date(),
    source: "zabbix",
    level: /disaster|high|critical/i.test(line) ? "error" : /warning|average/i.test(line) ? "warn" : "info",
    category: "monitoring",
    message: line.replace(/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+/, "").substring(0, 400),
    hostname: hostM ? hostM[1] : undefined,
    action: isProblem ? "alert" : "resolved",
    rawLine: line,
    parserUsed: "zabbix",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Redis
//    pid:role DD Mon YYYY HH:MM:SS.ms level message
//    levels: . (debug), - (verbose), * (notice), # (warning)
// ══════════════════════════════════════════════════════════════════════════════
function parseRedis(line: string): NormalizedLog | null {
  const m = line.match(/^(\d+):([MCSX])\s+(\d{2}\s+\w+\s+\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+([.*#\-])\s+(.*)/);
  if (!m) return null;
  const lvlChar = m[4];
  return {
    timestamp: new Date(m[3]),
    source: "redis",
    level: lvlChar === "#" ? "warn" : lvlChar === "*" ? "info" : "debug",
    category: "database",
    message: m[5].substring(0, 400),
    sourceIp: extractIPs(m[5])[0],
    rawLine: line,
    parserUsed: "redis",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache Cassandra
//    LEVEL  [thread] YYYY-MM-DD HH:MM:SS,ms  logger.java:line - message
// ══════════════════════════════════════════════════════════════════════════════
function parseCassandra(line: string): NormalizedLog | null {
  const m = line.match(/^(ERROR|WARN|INFO|DEBUG)\s+\[([^\]]+)\]\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+\S+\.java:\d+\s+-\s+(.*)/);
  if (!m) return null;
  return {
    timestamp: new Date(m[3].replace(",", ".")),
    source: "cassandra",
    level: m[1] === "ERROR" ? "error" : m[1] === "WARN" ? "warn" : "info",
    category: "database",
    message: m[4].substring(0, 400),
    sourceIp: extractIPs(m[4])[0],
    rawLine: line,
    parserUsed: "cassandra",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// IBM Db2 (diagnostic log — db2diag.log)
//    YYYY-MM-DD-HH.MM.SS.UUUUUU+TZ  instance/pid  LEVEL: category ... MSG=...
// ══════════════════════════════════════════════════════════════════════════════
function parseDB2(line: string): NormalizedLog | null {
  if (!/^\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}/.test(line) && !/DB2|db2diag|SQLCODE/i.test(line)) return null;
  const m = line.match(/^(\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}\.\d+[+\-\d]*)\s+(.+)/);
  const isError = /Error|SEVERE|CRITICAL|SQLCODE\s+-/i.test(line);
  return {
    timestamp: m ? new Date(m[1].replace(/-(\d{2})\.(\d{2})\.(\d{2})\./, " $1:$2:$3.")) : new Date(),
    source: "db2",
    level: isError ? "error" : /Warning/i.test(line) ? "warn" : "info",
    category: "database",
    message: (m ? m[2] : line).substring(0, 400),
    rawLine: line,
    parserUsed: "db2",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// JFrog Artifactory access log
//    date time [LEVEL] request_thread ip user action /repo:artifact status bytes
// ══════════════════════════════════════════════════════════════════════════════
function parseArtifactory(line: string): NormalizedLog | null {
  if (!/ACCEPTED\s+(DOWNLOAD|UPLOAD|DEPLOY)|REQUEST\s+DENIED|artifactory/i.test(line)) return null;
  const m = line.match(/(ACCEPTED\s+\w+|REQUEST\s+DENIED|DEPLOY|DOWNLOAD|UPLOAD)\]\s+(.+?)\s+for\s+(\S+)\s*\/\s*(\S+)/i);
  const action = m ? m[1].toLowerCase().trim() : "access";
  const artifact = m ? m[2] : "";
  const user = m ? m[3] : "";
  return {
    timestamp: new Date(),
    source: "artifactory",
    level: /denied|error|fail/i.test(action) ? "warn" : "info",
    category: "devops",
    message: `${action} ${artifact} by ${user}`.substring(0, 300),
    sourceIp: extractIPs(line)[0],
    action,
    user,
    rawLine: line,
    parserUsed: "artifactory",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache Kafka broker log
//    [YYYY-MM-DD HH:MM:SS,ms] LEVEL logger (component): message
// ══════════════════════════════════════════════════════════════════════════════
function parseKafka(line: string): NormalizedLog | null {
  const m = line.match(/^\[(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\]\s+(ERROR|WARN|INFO|DEBUG|TRACE)\s+([\w.$]+)\s+\(([^)]*)\):\s+(.*)/);
  if (!m) return null;
  return {
    timestamp: new Date(m[1].replace(",", ".")),
    source: "kafka",
    level: m[2] === "ERROR" ? "error" : m[2] === "WARN" ? "warn" : "info",
    category: "messaging",
    message: m[5].substring(0, 400),
    sourceIp: extractIPs(m[5])[0],
    rawLine: line,
    parserUsed: "kafka",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// RabbitMQ
//    YYYY-MM-DD HH:MM:SS.ms+TZ [level] <pid.nnn.nnn> message
// ══════════════════════════════════════════════════════════════════════════════
function parseRabbitMQ(line: string): NormalizedLog | null {
  const m = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+[+\-\d:Z]*)\s+\[(warn|info|error|debug|crit)\]\s+<[^>]+>\s+(.*)/i);
  if (!m) return null;
  return {
    timestamp: new Date(m[1]),
    source: "rabbitmq",
    level: m[2].toLowerCase() === "warn" ? "warn" : m[2].toLowerCase() === "error" || m[2].toLowerCase() === "crit" ? "error" : "info",
    category: "messaging",
    message: m[3].substring(0, 400),
    sourceIp: extractIPs(m[3])[0],
    action: /refused|fail|unauthori/i.test(m[3]) ? "deny" : undefined,
    rawLine: line,
    parserUsed: "rabbitmq",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Envoy Proxy / Istio Service Mesh access log
//    [date] "METHOD URI PROTO" STATUS - RBYTES SBYTES DURATION FLAGS "REFERER" "UA" "REQ-ID" "UPSTREAM" "UPSTREAM-HOST"
// ══════════════════════════════════════════════════════════════════════════════
function parseEnvoy(line: string): NormalizedLog | null {
  const m = line.match(/^\[(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\]\s+"(\w+)\s+(\S+)\s+HTTP\/[\d.]+"?\s+(\d+)\s+\S+\s+\d+\s+\d+\s+\d+\s+/);
  if (!m) return null;
  const status = parseInt(m[4]);
  return {
    timestamp: new Date(m[1]),
    source: "envoy",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "webserver",
    message: `${m[2]} ${m[3]} ${status}`,
    protocol: "HTTP",
    action: status >= 400 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "envoy",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Keycloak (Red Hat SSO / RHSSO)
//   YYYY-MM-DD HH:MM:SS,ms INFO  [org.keycloak.events] ... type=LOGIN realm=... user=... ipAddress=...
// ══════════════════════════════════════════════════════════════════════════════
function parseKeycloak(line: string): NormalizedLog | null {
  if (!/keycloak|rhsso|org\.keycloak/i.test(line)) return null;
  const ts = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})/);
  const type = line.match(/type=(\S+)/)?.[1];
  const realm = line.match(/realmId=(\S+)/)?.[1] || line.match(/realm=(\S+)/)?.[1];
  const user = line.match(/userId=(\S+)/)?.[1] || line.match(/username=(\S+)/)?.[1];
  const ip = line.match(/ipAddress=([0-9a-fA-F.:]+)/)?.[1];
  const isFailure = /LOGIN_ERROR|REFRESH_TOKEN_ERROR|LOGOUT_ERROR|CODE_TO_TOKEN_ERROR/i.test(type || line);
  return {
    timestamp: ts ? new Date(ts[1]) : new Date(),
    source: "keycloak",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${type || "event"} realm=${realm || ""} user=${user || ""} ip=${ip || ""}`,
    sourceIp: ip,
    user: user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "keycloak",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// JBoss / WildFly Application Server
//   HH:MM:SS,ms LEVEL  [logger.class] (thread) message
// ══════════════════════════════════════════════════════════════════════════════
function parseJBoss(line: string): NormalizedLog | null {
  if (!/jboss|wildfly|undertow|JBoss|WildFly|EAP/i.test(line)) return null;
  const m = line.match(/(\d{2}:\d{2}:\d{2},\d+)\s+(ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\s+\[([^\]]+)\]\s+\(([^)]*)\)\s+(.*)/);
  if (!m) return null;
  return {
    timestamp: new Date(`1970-01-01T${m[1].replace(",", ".")}Z`),
    source: "jboss",
    level: normalizeLevel(m[2]),
    category: "application",
    message: `[${m[3]}] ${m[5]}`,
    rawLine: line,
    parserUsed: "jboss",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Oracle WebLogic Server
//   ####<date> <level> <subsystem> <machine> <server> <thread> ... <msg>
// ══════════════════════════════════════════════════════════════════════════════
function parseWebLogic(line: string): NormalizedLog | null {
  if (!line.startsWith("####")) return null;
  if (!/weblogic|WebLogic|WL-/i.test(line)) return null;
  const parts = line.split("><").map(p => p.replace(/[<>]/g, "").trim());
  if (parts.length < 5) return null;
  const level = parts[1] || "info";
  const subsystem = parts[2] || "";
  const machine = parts[3] || "";
  const message = parts[parts.length - 1] || line;
  return {
    timestamp: parts[0] ? new Date(parts[0]) : new Date(),
    source: "weblogic",
    level: normalizeLevel(level),
    category: "application",
    message: `[${subsystem}] ${machine} ${message.substring(0, 300)}`,
    hostname: machine,
    rawLine: line,
    parserUsed: "weblogic",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// IBM WebSphere Application Server
//   [DD/Mon/YYYY HH:MM:SS:ms ZZZ] pid tid level class msg
// ══════════════════════════════════════════════════════════════════════════════
function parseWebSphere(line: string): NormalizedLog | null {
  if (!/websphere|WebSphere|IBM WAS|com\.ibm\.ws/i.test(line)) return null;
  const m = line.match(/\[(\d{2}\/\w+\/\d{4}\s+\d{2}:\d{2}:\d{2}:\d+\s+\S+)\]\s+\S+\s+\S+\s+(A|E|W|I|F)\s+\S+\s+(.*)/);
  if (!m) return null;
  const levelMap: Record<string, string> = { E: "error", W: "warn", A: "warn", I: "info", F: "error" };
  return {
    timestamp: new Date(m[1]),
    source: "websphere",
    level: levelMap[m[2]] || "info",
    category: "application",
    message: m[3].substring(0, 300),
    rawLine: line,
    parserUsed: "websphere",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Tripwire / AIDE File Integrity Monitoring
//   Syslog: hostname tripwire[pid]: Integrity Check: file=/path policy=... status=modified|added|removed
// ══════════════════════════════════════════════════════════════════════════════
function parseTripwire(line: string): NormalizedLog | null {
  if (!/tripwire|aide|AIDE/i.test(line)) return null;
  if (!/integrity|modified|added|removed|violation/i.test(line)) return null;
  const file = line.match(/file[=:\s]+([/\\]\S+)/i)?.[1];
  const status = line.match(/status[=:\s]+(\S+)/i)?.[1] || (line.match(/modified|added|removed/i)?.[0]);
  const isHigh = /modified|removed/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "tripwire",
    level: isHigh ? "warn" : "info",
    category: "fim",
    message: `FIM: ${status || "change"} detected on ${file || "file"}`,
    rawLine: line,
    parserUsed: "tripwire",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// OpenVAS / Greenbone Vulnerability Scanner
//   openvas: host=x.x.x.x  port=NN  severity=N  name=...  category=...
// ══════════════════════════════════════════════════════════════════════════════
function parseOpenVAS(line: string): NormalizedLog | null {
  if (!/openvas|greenbone|gvmd|gvm-/i.test(line)) return null;
  const host = line.match(/host[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const severity = parseFloat(line.match(/severity[=:\s]+([\d.]+)/i)?.[1] || "0");
  const name = line.match(/name[=:\s]+"?([^"]+)"?/i)?.[1] || line.match(/vuln(?:erability)?[=:\s]+"?([^"]+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "openvas",
    level: severity >= 7 ? "error" : severity >= 4 ? "warn" : "info",
    category: "vulnerability",
    message: `[CVSS:${severity}] ${name || "Finding"} on ${host || "target"}`,
    sourceIp: host,
    rawLine: line,
    parserUsed: "openvas",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Extreme Networks ExtremeXOS / EXOS
//   <PRI>date time: <process>: <level>: <message>
// ══════════════════════════════════════════════════════════════════════════════
function parseExtremeXOS(line: string): NormalizedLog | null {
  if (!/extreme|ExtremeXOS|EXOS|Summit|BlackDiamond/i.test(line)) return null;
  if (!/\b(CRIT|ERROR|WARN|INFO|DEBUG)\b/i.test(line) && !/\b(Slot|Port|Link|AAA|Security)\b/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/);
  const level = line.match(/\b(CRIT(?:ICAL)?|ERROR|WARN(?:ING)?|INFO|DEBUG)\b/i)?.[1] || "info";
  const src = line.match(/src\s*=\s*([0-9a-fA-F.:]+)/)?.[1];
  return {
    timestamp: m ? new Date(m[1]) : new Date(),
    source: "extreme-networks",
    level: normalizeLevel(level),
    category: "network",
    message: line.replace(/^[<\d>]+/, "").trim().substring(0, 300),
    sourceIp: src,
    rawLine: line,
    parserUsed: "extreme-networks",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Ruckus / Brocade / CommScope ICX Switches
//   <PRI>hostname Brocade: syslog message
// ══════════════════════════════════════════════════════════════════════════════
function parseRuckusBrocade(line: string): NormalizedLog | null {
  if (!/ruckus|brocade|Brocade|Ruckus|ICX\s*\d|FastIron|TurboIron/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/);
  const src = line.match(/src[=\s]+([0-9.]+)/i)?.[1];
  return {
    timestamp: m ? new Date(m[1]) : new Date(),
    source: "ruckus-brocade",
    level: /error|fail|denied|critical/i.test(line) ? "error" : /warn|reject/i.test(line) ? "warn" : "info",
    category: "network",
    message: line.replace(/^[<\d>]+/, "").trim().substring(0, 300),
    sourceIp: src,
    rawLine: line,
    parserUsed: "ruckus-brocade",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// PRTG Network Monitor
//   [PRTG] date Sensor "name" on device "host" status: Down/Up/Warning
// ══════════════════════════════════════════════════════════════════════════════
function parsePRTG(line: string): NormalizedLog | null {
  if (!/\bPRTG\b/i.test(line)) return null;
  const sensor = line.match(/[Ss]ensor\s+"([^"]+)"/)?.[1];
  const device = line.match(/(?:device|host)\s+"([^"]+)"/i)?.[1];
  const status = line.match(/status[:\s]+"?(\w+)"?/i)?.[1] || line.match(/\b(Down|Up|Warning|Error|Unusual|Paused)\b/)?.[1];
  return {
    timestamp: new Date(),
    source: "prtg",
    level: /down|error|critical/i.test(status || "") ? "error" : /warn|unusual/i.test(status || "") ? "warn" : "info",
    category: "monitoring",
    message: `${status || "alert"}: sensor=${sensor || "?"} device=${device || "?"}`,
    hostname: device,
    rawLine: line,
    parserUsed: "prtg",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ManageEngine (ADAudit Plus, PAM360, EventLog Analyzer, etc.)
//   Syslog: ManageEngine|ADAudit|PAM360 with user= action= event_type=
// ══════════════════════════════════════════════════════════════════════════════
function parseManageEngine(line: string): NormalizedLog | null {
  if (!/manageengine|ManageEngine|ADAudit|PAM360|EventLog\s*Analyzer|OpManager|ServiceDesk/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"\s,]+)"?/i)?.[1];
  const action = line.match(/action[=:\s]+"?([^"\s,]+)"?/i)?.[1];
  const src = line.match(/(?:src|source)[_\s]?[Ii][Pp][=:\s]+"?([0-9.]+)"?/)?.[1];
  const host = line.match(/(?:computer|machine|hostname|host)[=:\s]+"?([^"\s,]+)"?/i)?.[1];
  const isFailure = /fail|denied|error|invalid/i.test(action || line);
  return {
    timestamp: new Date(),
    source: "manageengine",
    level: isFailure ? "warn" : "info",
    category: "iam",
    message: `${action || "event"} user=${user || ""} host=${host || ""}`,
    sourceIp: src,
    user: user,
    hostname: host,
    action: action,
    rawLine: line,
    parserUsed: "manageengine",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ForgeRock Access Management / Identity Management
//   Java log: HH:MM:SS.ms thread amInfo  ... "ipAddress":"..." "userId":"..."
// ══════════════════════════════════════════════════════════════════════════════
function parseForgeRock(line: string): NormalizedLog | null {
  if (!/forgerock|ForgeRock|openam|openidm|opendj|am\.audit|idm\.audit/i.test(line)) return null;
  const ts = line.match(/(\d{2}:\d{2}:\d{2}\.\d+)/)?.[1];
  const level = line.match(/\b(ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\b/i)?.[1] || "info";
  const userId = line.match(/"userId"\s*:\s*"([^"]+)"/)?.[1] || line.match(/userId=(\S+)/)?.[1];
  const ip = line.match(/"ipAddress"\s*:\s*"([^"]+)"/)?.[1] || line.match(/ipAddress=([0-9a-fA-F.:]+)/)?.[1];
  const result = line.match(/"result"\s*:\s*"([^"]+)"/)?.[1] || line.match(/result=(\S+)/)?.[1];
  const isFailure = /fail|FAIL|denied|DENIED|reject/i.test(result || line);
  return {
    timestamp: ts ? new Date(`1970-01-01T${ts}Z`) : new Date(),
    source: "forgerock",
    level: isFailure ? "warn" : normalizeLevel(level),
    category: "authentication",
    message: `${result || "event"} user=${userId || ""} ip=${ip || ""}`,
    sourceIp: ip,
    user: userId,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "forgerock",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Shibboleth Identity Provider (university/enterprise SAML IdP)
//   Java log: HH:MM:SS,ms - edu.internet2.middleware.shibboleth.idp... message
// ══════════════════════════════════════════════════════════════════════════════
function parseShibboleth(line: string): NormalizedLog | null {
  if (!/shibboleth|edu\.internet2\.middleware|Shibboleth/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+-\s+(ERROR|WARN(?:ING)?|INFO|DEBUG)\s+/i);
  const principal = line.match(/principal[=:\s]+'?([^',\s]+)/i)?.[1];
  const relyingParty = line.match(/relyingParty[=:\s]+'?([^',\s]+)/i)?.[1];
  const ip = line.match(/remoteAddress[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const isFailure = /Authentication failure|error|failed|denied/i.test(line);
  return {
    timestamp: m ? new Date(m[1].replace(",", ".")) : new Date(),
    source: "shibboleth",
    level: isFailure ? "warn" : normalizeLevel(m?.[2] || "info"),
    category: "authentication",
    message: `${isFailure ? "auth_failure" : "auth_success"} principal=${principal || ""} rp=${relyingParty || ""}`,
    sourceIp: ip,
    user: principal,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "shibboleth",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// MikroTik RouterOS (CHR / hAP / CCR)
//   RouterOS log: date time interface,info/error message
//   Syslog from RouterOS: <PRI>hostname firewall,info forward: in:eth0 out:eth1 src-mac=...
// ══════════════════════════════════════════════════════════════════════════════
function parseMikrotik(line: string): NormalizedLog | null {
  if (!/mikrotik|RouterOS|/i.test(line) && !/\b(forward|input|output):.*in:\S+.*out:\S+/i.test(line)) return null;
  if (!/\b(firewall|ipsec|l2tp|pppoe|dhcp|radius|hotspot|vpn|bridge|interface)\b/i.test(line)) return null;
  const srcIp = line.match(/src-address=([0-9a-fA-F.:]+)/)?.[1] || line.match(/src=([0-9a-fA-F.:]+)/)?.[1];
  const dstIp = line.match(/dst-address=([0-9a-fA-F.:]+)/)?.[1] || line.match(/dst=([0-9a-fA-F.:]+)/)?.[1];
  const proto = line.match(/protocol=(\S+)/)?.[1];
  const action = /dropped|blocked|reject/i.test(line) ? "deny" : "allow";
  return {
    timestamp: new Date(),
    source: "mikrotik",
    level: /dropped|blocked|denied|error/i.test(line) ? "warn" : "info",
    category: "firewall",
    message: line.replace(/^[<\d>]*/, "").trim().substring(0, 300),
    sourceIp: srcIp,
    destinationIp: dstIp,
    protocol: proto,
    action,
    rawLine: line,
    parserUsed: "mikrotik",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HPE Aruba OS / ProCurve switches and wireless controllers
//   Syslog: hostname Aruba-WC: [module] severity message
//   Or ProCurve: "W <date> <time> chassis: port x changed state to..."
// ══════════════════════════════════════════════════════════════════════════════
function parseArubaOS(line: string): NormalizedLog | null {
  if (!/aruba|ArubaOS|ProCurve|HP\s*ProCurve|Aruba-WC|AOS-CX/i.test(line)) return null;
  if (/clearpass/i.test(line)) return null; // handled by parseArubaClearPass
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/);
  const src = line.match(/(?:src[_\s]?ip|SRC)[=:\s]+([0-9.]+)/i)?.[1];
  const mac = line.match(/([0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2})/i)?.[1];
  const isError = /error|fail|deauth|disassoc|blocked|denied/i.test(line);
  return {
    timestamp: m ? new Date(m[1]) : new Date(),
    source: "aruba-os",
    level: isError ? "warn" : "info",
    category: "network",
    message: line.replace(/^[<\d>]+/, "").trim().substring(0, 300),
    sourceIp: src,
    rawLine: line,
    parserUsed: "aruba-os",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Falco (runtime security for containers/Linux)
//   Text: HH:MM:SS.xxxxxxxxx: Priority EVT_TYPE ... (proc.name=... k8s.pod.name=...)
// ══════════════════════════════════════════════════════════════════════════════
function parseFalcoText(line: string): NormalizedLog | null {
  if (!/\b(Emergency|Alert|Critical|Error|Warning|Notice|Informational|Debug)\b/.test(line)) return null;
  if (!/proc\.name=|container\.name=|k8s\.pod\.name=|falco/i.test(line)) return null;
  const m = line.match(/(\d{2}:\d{2}:\d{2}\.\d+):\s+(Emergency|Alert|Critical|Error|Warning|Notice|Informational|Debug)\s+(.*)/);
  if (!m) return null;
  const proc = line.match(/proc\.name=(\S+)/)?.[1];
  const container = line.match(/container\.name=(\S+)/)?.[1] || line.match(/k8s\.pod\.name=(\S+)/)?.[1];
  const ip = line.match(/fd\.cip=([0-9.]+)/)?.[1] || line.match(/fd\.rip=([0-9.]+)/)?.[1];
  return {
    timestamp: new Date(),
    source: "falco",
    level: normalizeLevel(m[2]),
    category: "container_security",
    message: `${m[3].substring(0, 250)} proc=${proc || ""} container=${container || ""}`,
    sourceIp: ip,
    rawLine: line,
    parserUsed: "falco",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// LibreNMS / Observium (open-source network monitoring)
//   Syslog: date time host librenms: alert triggered/recovered for device ...
// ══════════════════════════════════════════════════════════════════════════════
function parseLibreNMS(line: string): NormalizedLog | null {
  if (!/librenms|observium|LibreNMS|Observium/i.test(line)) return null;
  const device = line.match(/device[=:\s]+"?([^"',\s]+)"?/i)?.[1];
  const rule = line.match(/rule[=:\s]+"?([^"]+)"?/i)?.[1];
  const state = line.match(/\b(triggered|recovered|alert|cleared|ok)\b/i)?.[1];
  return {
    timestamp: new Date(),
    source: "librenms",
    level: /triggered|alert/i.test(state || "") ? "warn" : "info",
    category: "monitoring",
    message: `${state || "event"}: ${rule || "alert"} device=${device || ""}`,
    hostname: device,
    rawLine: line,
    parserUsed: "librenms",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// SAP Security Audit Log
//   Syslog/text: SAP/R3 with AUW|AUF prefix, user=, tcode=, client=
// ══════════════════════════════════════════════════════════════════════════════
function parseSAP(line: string): NormalizedLog | null {
  if (!/\bSAP\b|R\/3|ABAP|BASIS|SapIDS/i.test(line)) return null;
  if (!/\b(AU[A-Z]|Logon|Logoff|Failed|RFC|transaction|tcode|SU01)\b/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"',\s]+)"?/i)?.[1];
  const tcode = line.match(/tcode[=:\s]+"?([^"',\s]+)"?/i)?.[1];
  const client = line.match(/client[=:\s]+"?([^"',\s]+)"?/i)?.[1];
  const ip = line.match(/(?:terminal|workstation|ip)[=:\s]+"?([0-9.]+)"?/i)?.[1];
  const isFailure = /fail|denied|locked|invalid|unauthorized/i.test(line);
  return {
    timestamp: new Date(),
    source: "sap",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `SAP event user=${user || ""} tcode=${tcode || ""} client=${client || ""}`,
    sourceIp: ip,
    user: user,
    rawLine: line,
    parserUsed: "sap",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Zyxel USG / ATP / VPN Firewall
//   Syslog: hostname zyxel_fw: srcIp=x.x.x.x dstIp=y.y.y.y action=accept|block ...
// ══════════════════════════════════════════════════════════════════════════════
function parseZyxel(line: string): NormalizedLog | null {
  if (!/zyxel|ZyWALL|USG|ATP\d+|zyxel_fw/i.test(line)) return null;
  const srcIp = line.match(/srcIp[=:\s]+([0-9a-fA-F.:]+)/i)?.[1] || line.match(/src[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const dstIp = line.match(/dstIp[=:\s]+([0-9a-fA-F.:]+)/i)?.[1] || line.match(/dst[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const action = line.match(/action[=:\s]+(\S+)/i)?.[1];
  const proto = line.match(/proto(?:col)?[=:\s]+(\S+)/i)?.[1];
  const dport = line.match(/dstPort[=:\s]+(\d+)/i)?.[1] || line.match(/dport[=:\s]+(\d+)/i)?.[1];
  const isBlocked = /block|deny|drop|reject/i.test(action || line);
  return {
    timestamp: new Date(),
    source: "zyxel",
    level: isBlocked ? "warn" : "info",
    category: "firewall",
    message: `${action || "access"} ${srcIp || ""} -> ${dstIp || ""}:${dport || ""} proto=${proto || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    port: dport ? parseInt(dport) : undefined,
    protocol: proto,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "zyxel",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Teleport (privileged access management / zero-trust infra)
//   Audit JSON exported as syslog text: hostname teleport[pid]: {"event":"session.start",...}
//   Or pure text: teleport: user=alice login=root addr=1.2.3.4 event=...
// ══════════════════════════════════════════════════════════════════════════════
function parseTeleport(line: string): NormalizedLog | null {
  if (!/teleport|gravitational/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const event = line.match(/event[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/addr[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1] || line.match(/(?:src_?ip|remote_addr)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const login = line.match(/login[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /error|fail|denied|disconnect/i.test(event || line);
  return {
    timestamp: new Date(),
    source: "teleport",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${event || "session"} user=${user || ""} login=${login || ""} addr=${ip || ""}`,
    sourceIp: ip,
    user: user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "teleport",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Osquery (endpoint telemetry query framework)
//   Text log: {"name":"...", "action":"added|removed", "columns":{...}, "hostIdentifier":"..."}
//   or: [I YYYYMMDD time pid osquery.scheduler] Executing scheduled query ...
// ══════════════════════════════════════════════════════════════════════════════
function parseOsqueryText(line: string): NormalizedLog | null {
  if (!/osquery|osqueryd|osqueryi/i.test(line)) return null;
  const query = line.match(/(?:query|Executing scheduled query)[=:\s]+"?([^"',\n]+)/i)?.[1];
  const pid = line.match(/pid[=:\s]+(\d+)/i)?.[1];
  const isError = /error|fail|exception/i.test(line);
  return {
    timestamp: new Date(),
    source: "osquery",
    level: isError ? "error" : "info",
    category: "endpoint",
    message: query ? `osquery: ${query.substring(0, 200)}` : line.substring(0, 200),
    rawLine: line,
    parserUsed: "osquery",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// AlienVault OSSIM / AT&T USM Anywhere
//   Syslog text: usm|alienvault: event_type=... source=... risk=N message=...
// ══════════════════════════════════════════════════════════════════════════════
function parseAlienVault(line: string): NormalizedLog | null {
  if (!/alienvault|AlienVault|OSSIM|USM\s*Anywhere|at&t\s*usm/i.test(line)) return null;
  const risk = parseInt(line.match(/risk[=:\s]+(\d+)/i)?.[1] || "0");
  const evType = line.match(/event_type[=:\s]+"?([^"',\s]+)/i)?.[1];
  const src = line.match(/(?:src|source)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const dst = line.match(/(?:dst|dest)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "alienvault",
    level: risk >= 7 ? "error" : risk >= 4 ? "warn" : "info",
    category: "threat_detection",
    message: `[risk:${risk}] ${evType || "event"} src=${src || ""} dst=${dst || ""}`,
    sourceIp: src,
    destinationIp: dst,
    rawLine: line,
    parserUsed: "alienvault",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache ActiveMQ broker logs
//   Java log: YYYY-MM-DD HH:MM:SS,ms | INFO | ... | org.apache.activemq...
// ══════════════════════════════════════════════════════════════════════════════
function parseActiveMQ(line: string): NormalizedLog | null {
  if (!/activemq|ActiveMQ|org\.apache\.activemq/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s*\|\s*(ERROR|WARN(?:ING)?|INFO|DEBUG)\s*\|\s*(.+)/i);
  if (!m) return null;
  return {
    timestamp: new Date(m[1].replace(",", ".")),
    source: "activemq",
    level: normalizeLevel(m[2]),
    category: "application",
    message: m[3].substring(0, 300),
    rawLine: line,
    parserUsed: "activemq",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Ansible Tower / AWX (automation platform)
//   Log: date level[component] Job NNN|workflow|user: message
// ══════════════════════════════════════════════════════════════════════════════
function parseAnsibleTower(line: string): NormalizedLog | null {
  if (!/ansible.?tower|awx|AnsibleTower|AWX/i.test(line)) return null;
  const job = line.match(/\bJob[_\s]+(\d+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /FAILED|ERROR|failed|error/i.test(line);
  return {
    timestamp: new Date(),
    source: "ansible-tower",
    level: isFailure ? "error" : "info",
    category: "devops",
    message: `${isFailure ? "failure" : "success"} job=${job || ""} user=${user || ""}: ${line.substring(0, 200)}`,
    user: user,
    rawLine: line,
    parserUsed: "ansible-tower",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Nginx Ingress Controller (Kubernetes)
//   JSON access log from nginx-ingress with "ingress" or "namespace" fields
// ══════════════════════════════════════════════════════════════════════════════
function parseNginxIngress(line: string): NormalizedLog | null {
  if (!/nginx.ingress|ingress.nginx|kubernetes.io\/ingress/i.test(line)) return null;
  if (!/\[nginx\]|nginx_ingress|ingress_nginx/i.test(line)) return null;
  const m = line.match(/^(\S+)\s+-\s+(\S+)\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)/);
  if (!m) return null;
  const status = parseInt(m[6]);
  return {
    timestamp: new Date(m[3]),
    source: "nginx-ingress",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "webserver",
    message: `${m[4]} ${m[5]} ${status}`,
    sourceIp: m[1],
    protocol: "HTTP",
    action: status >= 400 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "nginx-ingress",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Panorama (centralized management/logging server)
//   CSV syslog same as PAN-OS but with serial number and vsys in different positions
// ══════════════════════════════════════════════════════════════════════════════
function parsePanorama(line: string): NormalizedLog | null {
  if (!/PANORAMA|Panorama/i.test(line)) return null;
  if (!line.includes(",TRAFFIC,") && !line.includes(",THREAT,") && !line.includes(",SYSTEM,") && !line.includes(",CONFIG,")) return null;
  const fields = parseCsvLine(line);
  if (fields.length < 10) return null;
  const type = fields[3] || "";
  const action = fields[fields.length - 1] || "";
  const src = fields[7] || "";
  const dst = fields[8] || "";
  return {
    timestamp: fields[1] ? new Date(fields[1]) : new Date(),
    source: "panorama",
    level: /THREAT/i.test(type) ? "warn" : "info",
    category: /THREAT/i.test(type) ? "threat" : "firewall",
    message: `[${type}] ${src} -> ${dst} action=${action}`,
    sourceIp: src || undefined,
    destinationIp: dst || undefined,
    action: action.toLowerCase(),
    rawLine: line,
    parserUsed: "panorama",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// VMware NSX-T (network virtualization / micro-segmentation)
//   Syslog: hostname nsxmgr/nsx-manager: [module] LEVEL message
// ══════════════════════════════════════════════════════════════════════════════
function parseNSXT(line: string): NormalizedLog | null {
  if (!/nsx|NSX-T|NSX\s*Manager|nsxmgr|nsx-manager|nsx-edge/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/);
  const srcIp = line.match(/src[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const dstIp = line.match(/dst[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const action = line.match(/action[=:\s]+(\S+)/i)?.[1] || (line.match(/ALLOW|DENY|REJECT|DROP/i)?.[0]);
  const isBlocked = /deny|drop|reject|DENY|DROP/i.test(action || "");
  return {
    timestamp: m ? new Date(m[1]) : new Date(),
    source: "nsx-t",
    level: isBlocked ? "warn" : "info",
    category: "microsegmentation",
    message: line.replace(/^[<\d>]*/, "").trim().substring(0, 300),
    sourceIp: srcIp,
    destinationIp: dstIp,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "nsx-t",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco SD-WAN (vManage) audit log
//   Syslog: vManage audit: user=... activity=... status=success|failure ip=...
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoSDWAN(line: string): NormalizedLog | null {
  if (!/vManage|vmanage|SD.WAN|SDWAN|vedge|vbond|vsmart/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const activity = line.match(/activity[=:\s]+"?([^"',]+)"?/i)?.[1];
  const status = line.match(/status[=:\s]+"?(\S+)"?/i)?.[1];
  const ip = line.match(/ip[=:\s]+"?([0-9a-fA-F.:]+)"?/i)?.[1];
  const isFailure = /fail|error|denied|reject/i.test(status || line);
  return {
    timestamp: new Date(),
    source: "cisco-sdwan",
    level: isFailure ? "warn" : "info",
    category: "network",
    message: `${activity || "event"} user=${user || ""} status=${status || ""} ip=${ip || ""}`,
    sourceIp: ip,
    user: user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cisco-sdwan",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HashiCorp Consul (service mesh / service discovery)
//   Text log: YYYY/MM/DD HH:MM:SS [LEVEL] agent: message
// ══════════════════════════════════════════════════════════════════════════════
function parseConsul(line: string): NormalizedLog | null {
  if (!/consul|Consul/i.test(line)) return null;
  const m = line.match(/(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\]\s+(.*)/i);
  if (!m) return null;
  return {
    timestamp: new Date(m[1].replace(/\//g, "-")),
    source: "consul",
    level: normalizeLevel(m[2]),
    category: "network",
    message: m[3].substring(0, 300),
    rawLine: line,
    parserUsed: "consul",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Veeam Backup & Replication
//   Text/Syslog: Veeam/VeeamAgent with Job|Task|Session + success/warning/failed
// ══════════════════════════════════════════════════════════════════════════════
function parseVeeam(line: string): NormalizedLog | null {
  if (!/veeam|Veeam|VeeamAgent/i.test(line)) return null;
  if (!/job|backup|restore|task|session|replication/i.test(line)) return null;
  const job = line.match(/[Jj]ob[=:\s]+"?([^"',\n]+)"?/)?.[1]?.trim();
  const status = line.match(/\b(Success|Warning|Failed|Error|Running)\b/i)?.[1];
  return {
    timestamp: new Date(),
    source: "veeam",
    level: /failed|error/i.test(status || "") ? "error" : /warning/i.test(status || "") ? "warn" : "info",
    category: "backup",
    message: `${status || "event"}: ${job || line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "veeam",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// OpenLDAP / 389-DS (LDAP directory access)
//   Syslog: hostname slapd[pid]: ACCEPT fd=N IP=x.x.x.x:NN
//   Or: hostname slapd[pid]: conn=N op=N BIND dn="..." method=128
// ══════════════════════════════════════════════════════════════════════════════
function parseOpenLDAP(line: string): NormalizedLog | null {
  if (!/slapd|openldap|389-ds|dirsrv|LDAP/i.test(line)) return null;
  const ip = line.match(/IP=([0-9a-fA-F.:]+)/)?.[1] || line.match(/(?:from|ACCEPT\s+fd=\d+\s+IP=)([0-9a-fA-F.:]+)/)?.[1];
  const dn = line.match(/dn="([^"]+)"/)?.[1];
  const method = line.match(/method=(\d+)/)?.[1];
  const result = line.match(/err=(\d+)/)?.[1];
  const isFailure = result && result !== "0";
  return {
    timestamp: new Date(),
    source: "openldap",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `LDAP ${isFailure ? "bind_failure" : "bind"} dn=${dn || ""} ip=${ip || ""} err=${result || "0"}`,
    sourceIp: ip,
    user: dn,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "openldap",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// vsftpd / ProFTPD (FTP server audit)
//   Syslog: vsftpd[pid]: [pid/hostname] FAIL LOGIN: Client "x.x.x.x"
//   Or: proftpd[pid]: hostname - hostname[ip] - USER user (Login failed):
// ══════════════════════════════════════════════════════════════════════════════
function parseFTP(line: string): NormalizedLog | null {
  if (!/vsftpd|proftpd|pure-ftpd|ftpd/i.test(line)) return null;
  const ip = line.match(/\b([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\b/)?.[1];
  const user = line.match(/(?:USER|user)\s+"?([^"'\s,]+)/)?.[1];
  const isFailure = /FAIL|failed|Failed|invalid/i.test(line);
  return {
    timestamp: new Date(),
    source: "ftp",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `FTP ${isFailure ? "login_failure" : "login"} user=${user || ""} ip=${ip || ""}`,
    sourceIp: ip,
    user: user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "ftp",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Samba / CIFS (Windows file sharing on Linux)
//   Syslog: smbd[pid]: ... smb_buf_len=N AUTHENTICATE_USER: user=... workstation=...
// ══════════════════════════════════════════════════════════════════════════════
function parseSamba(line: string): NormalizedLog | null {
  if (!/\bsmbd\b|\bsamba\b|\bnmbd\b|SAMBA|winbindd/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ws = line.match(/workstation[=:\s]+"?([^"',\s]+)/i)?.[1] || line.match(/machine[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/\b([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\b/)?.[1];
  const isFailure = /failed|FAILED|denied|invalid|rejected/i.test(line);
  return {
    timestamp: new Date(),
    source: "samba",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `SMB ${isFailure ? "auth_failure" : "access"} user=${user || ""} workstation=${ws || ""} ip=${ip || ""}`,
    sourceIp: ip,
    user: user,
    hostname: ws,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "samba",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Cortex XSOAR (Security Orchestration / SOAR)
//   Text syslog: XSOAR: incident/playbook/task events
// ══════════════════════════════════════════════════════════════════════════════
function parseXSOAR(line: string): NormalizedLog | null {
  if (!/xsoar|XSOAR|demisto|Demisto|cortex.soar/i.test(line)) return null;
  const incident = line.match(/incident[=:\s]+"?([^"',\s]+)/i)?.[1];
  const playbook = line.match(/playbook[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const status = line.match(/status[=:\s]+"?(\S+)"?/i)?.[1];
  const isError = /error|failed|FAILED|exception/i.test(line);
  return {
    timestamp: new Date(),
    source: "xsoar",
    level: isError ? "error" : "info",
    category: "soar",
    message: `${status || "event"} incident=${incident || ""} playbook=${playbook || ""}: ${line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "xsoar",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// LogRhythm SIEM (syslog from LogRhythm Data Processors)
//   Syslog: <PRI>date time hostname LR-Process: message_class|priority|... msg
// ══════════════════════════════════════════════════════════════════════════════
function parseLogRhythm(line: string): NormalizedLog | null {
  if (!/logrhythm|LogRhythm|LR-|LRPM|LrAIE/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/);
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const src = line.match(/(?:src|saddr)[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const isAlert = /alarm|alert|ALARM|ALERT|threat/i.test(line);
  return {
    timestamp: m ? new Date(m[1]) : new Date(),
    source: "logrhythm",
    level: isAlert ? "warn" : "info",
    category: "threat_detection",
    message: line.replace(/^[<\d>]*/, "").trim().substring(0, 300),
    sourceIp: src,
    user: user,
    rawLine: line,
    parserUsed: "logrhythm",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco FireSIGHT / Firepower Management Center (FMC)
//   Syslog: FMC exports eStreamer events with AC_BLOCKED_BY|AC_ALLOW etc.
// ══════════════════════════════════════════════════════════════════════════════
function parseFMC(line: string): NormalizedLog | null {
  if (!/FireSIGHT|FMC|NGFW|AC_BLOCKED\b|AC_ALLOW\b|firepower\s*management/i.test(line)) return null;
  const src = line.match(/SRC[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const dst = line.match(/DST[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const policy = line.match(/(?:policy|rule)[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const action = line.match(/\b(AC_BLOCKED_BY|AC_ALLOW|BLOCKED|ALLOW|DENY)\b/i)?.[1];
  const isBlocked = /block|BLOCK|deny|DENY/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "fmc",
    level: isBlocked ? "warn" : "info",
    category: "firewall",
    message: `${action || "event"} ${src || ""} -> ${dst || ""} policy=${policy || ""}`,
    sourceIp: src,
    destinationIp: dst,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "fmc",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Ivanti Neurons EPM / Ivanti Endpoint Manager (formerly LANDesk)
//   Syslog: Ivanti/LANDesk/HEAT with device= user= patch= action= events
// ══════════════════════════════════════════════════════════════════════════════
function parseIvanti(line: string): NormalizedLog | null {
  if (!/ivanti|Ivanti|landesk|LANDesk|heat\s*itsm/i.test(line)) return null;
  if (/pulse|connect\s*secure/i.test(line)) return null; // handled by parsePulseSecure
  const device = line.match(/device[=:\s]+"?([^"',\s]+)/i)?.[1];
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const patch = line.match(/patch[=:\s]+"?([^"',\s]+)/i)?.[1];
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const isFailure = /fail|failed|error/i.test(action || line);
  return {
    timestamp: new Date(),
    source: "ivanti-epm",
    level: isFailure ? "warn" : "info",
    category: "endpoint",
    message: `${action || "event"} device=${device || ""} user=${user || ""} ${patch ? `patch=${patch}` : ""}`,
    user: user,
    hostname: device,
    rawLine: line,
    parserUsed: "ivanti-epm",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Ping One / Ping Identity Cloud
//   Text: pingone/PingOne with eventType= actor.userId= client.userAgent=
// ══════════════════════════════════════════════════════════════════════════════
function parsePingOne(line: string): NormalizedLog | null {
  if (!/pingone|PingOne|ping.identity|ping\s*one/i.test(line)) return null;
  const evType = line.match(/eventType[=:\s]+"?([^"',\s]+)/i)?.[1];
  const user = line.match(/(?:actor\.)?userId[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:ipAddress|ip)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const isFailure = /fail|error|denied|rejected/i.test(evType || line);
  return {
    timestamp: new Date(),
    source: "pingone",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${evType || "event"} user=${user || ""} ip=${ip || ""}`,
    sourceIp: ip,
    user: user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "pingone",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Barracuda WAF (Web Application Firewall — not NG Firewall, not email)
//   Syslog KV: log_type=WF|AT|SG|AC srcIP=... dstPort=... action=LOG|DENY|ALLOW...
// ══════════════════════════════════════════════════════════════════════════════
function parseBarracudaWAF(line: string): NormalizedLog | null {
  if (!/barracuda|Barracuda/i.test(line)) return null;
  if (!/log_type=(?:WF|AT|SG|AC)\b/i.test(line)) return null;
  const srcIp = line.match(/srcIP[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const dstPort = line.match(/dstPort[=:\s]+(\d+)/i)?.[1];
  const action = line.match(/action[=:\s]+(\S+)/i)?.[1];
  const url = line.match(/url[=:\s]+"?([^"',\s]+)/i)?.[1];
  const logType = line.match(/log_type[=:\s]+(\S+)/i)?.[1];
  const isBlocked = /DENY|BLOCK/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "barracuda-waf",
    level: isBlocked ? "warn" : "info",
    category: "waf",
    message: `[${logType || "WAF"}] ${action || "access"} ${srcIp || ""} -> ${url || ""} port=${dstPort || ""}`,
    sourceIp: srcIp,
    port: dstPort ? parseInt(dstPort) : undefined,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "barracuda-waf",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Catalyst (IOS-based switches) — separate detection from generic Cisco IOS
//   Syslog: %SW_MATM|%SPANNING_TREE|%PORT_SECURITY|%MAC_MOVE prefix
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoCatalyst(line: string): NormalizedLog | null {
  if (!/%(SW_MATM|SPANNING_TREE|PORT_SECURITY|LINEPROTO|STORM_CONTROL|AUTHMGR|DOT1X|MAB|VLAN)/i.test(line)) return null;
  if (!/%(CISCO|catalyst|SW_MATM)/i.test(line) && !/%(SW_MATM|PORT_SECURITY)/i.test(line)) {
    if (!/\b(Gi|Fa|Te|Hu|Et)\d+\/\d+/i.test(line)) return null;
  }
  const m = line.match(/%([A-Z0-9_]+)-([A-Z0-9_]+)-([A-Z0-9_]+):/);
  const mod = m?.[1];
  const severity = m?.[2];
  const msgId = m?.[3];
  const ip = line.match(/([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})/)?.[1];
  const mac = line.match(/([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})/)?.[1];
  const sevNum = parseInt(severity || "6");
  return {
    timestamp: new Date(),
    source: "cisco-catalyst",
    level: sevNum <= 2 ? "error" : sevNum <= 4 ? "warn" : "info",
    category: "network",
    message: `${mod || "CISCO"}-${severity}-${msgId}: ${line.substring(line.indexOf(": ") + 2, 300)}`,
    sourceIp: ip,
    rawLine: line,
    parserUsed: "cisco-catalyst",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Splunk Universal Forwarder / indexer logs (internal Splunk events)
//   Syslog/text: SplunkD[pid]: category=metrics|TcpOutputProc|... message
// ══════════════════════════════════════════════════════════════════════════════
function parseSplunk(line: string): NormalizedLog | null {
  if (!/splunk|splunkd|SplunkD|SplunkForwarder/i.test(line)) return null;
  const m = line.match(/(\d{2}-\d{2}-\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})/);
  const level = line.match(/\b(ERROR|WARN(?:ING)?|INFO|DEBUG)\b/i)?.[1] || "info";
  const category = line.match(/category[=:\s]+(\S+)/i)?.[1];
  const isError = /error|fail|Exception|EXCEPTION/i.test(line);
  return {
    timestamp: m ? new Date(m[1]) : new Date(),
    source: "splunk",
    level: isError ? "error" : normalizeLevel(level),
    category: "siem",
    message: (category ? `[${category}] ` : "") + line.replace(/^[<\d>]*/, "").trim().substring(0, 300),
    rawLine: line,
    parserUsed: "splunk",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Grafana Alerting / Grafana On-call
//   Syslog/text: grafana[pid]: lvl=warn msg=... alertname=... state=alerting|ok
// ══════════════════════════════════════════════════════════════════════════════
function parseGrafana(line: string): NormalizedLog | null {
  if (!/\bgrafana\b|grafana-server|GF_/i.test(line)) return null;
  const level = line.match(/\blvl[=:\s]+(\S+)/i)?.[1] || line.match(/\b(error|warn|info|debug)\b/i)?.[1] || "info";
  const msg = line.match(/\bmsg[=:\s]+"?([^"'\n]+)"?/i)?.[1];
  const alertname = line.match(/(?:alertname|rule)[=:\s]+"?([^"',\s]+)/i)?.[1];
  const state = line.match(/state[=:\s]+(\S+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "grafana",
    level: normalizeLevel(level),
    category: "monitoring",
    message: `${msg || ""} ${alertname ? `alert=${alertname}` : ""} ${state ? `state=${state}` : ""}`.trim() || line.substring(0, 200),
    rawLine: line,
    parserUsed: "grafana",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Prometheus Alertmanager
//   Text: alertmanager[pid]: ts=... caller=... msg=... alertname=... labels=...
// ══════════════════════════════════════════════════════════════════════════════
function parseAlertmanager(line: string): NormalizedLog | null {
  if (!/alertmanager|AlertManager|prometheus.alertmanager/i.test(line)) return null;
  const level = line.match(/level[=:\s]+"?(\S+)"?/i)?.[1] || "info";
  const msg = line.match(/\bmsg[=:\s]+"?([^"'\n]+)"?/i)?.[1];
  const alert = line.match(/alertname[=:"]+([^",\s}]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "alertmanager",
    level: normalizeLevel(level),
    category: "monitoring",
    message: `${msg || ""} ${alert ? `alert=${alert}` : ""}`.trim() || line.substring(0, 200),
    rawLine: line,
    parserUsed: "alertmanager",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// GitLab CI/CD pipeline runner (distinct from GitLab audit above)
//   Text: gitlab-runner[pid]: level=warning msg="Job failed" job=N project=...
// ══════════════════════════════════════════════════════════════════════════════
function parseGitlabRunner(line: string): NormalizedLog | null {
  if (!/gitlab.?runner|gitlab-runner/i.test(line)) return null;
  const level = line.match(/level[=:\s]+"?(\w+)"?/i)?.[1] || "info";
  const msg = line.match(/msg[=:\s]+"?([^"'\n]+)"?/i)?.[1];
  const job = line.match(/job[=:\s]+(\d+)/i)?.[1];
  const project = line.match(/project[=:\s]+"?([^"',\s]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "gitlab-runner",
    level: normalizeLevel(level),
    category: "devops",
    message: `${msg || "ci_event"} job=${job || ""} project=${project || ""}`,
    rawLine: line,
    parserUsed: "gitlab-runner",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// SolarWinds SIEM / LEM / Threat Monitor
//   Syslog: SolarWinds|SWSIEM with EventSeverity= EventCategory= EventText=
// ══════════════════════════════════════════════════════════════════════════════
function parseSolarWinds(line: string): NormalizedLog | null {
  if (!/solarwinds|SolarWinds|SWSIEM|LEM\b|ORION|SWEvent/i.test(line)) return null;
  const evText = line.match(/EventText[=:\s]+"?([^"',\n]+)"?/i)?.[1];
  const severity = line.match(/(?:EventSeverity|Severity)[=:\s]+"?(\S+)"?/i)?.[1];
  const category = line.match(/EventCategory[=:\s]+"?([^"',\s]+)"?/i)?.[1];
  const src = line.match(/SourceIPAddress[=:\s]+"?([0-9a-fA-F.:]+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "solarwinds",
    level: /critical|error|high/i.test(severity || "") ? "error" : /warn|medium/i.test(severity || "") ? "warn" : "info",
    category: category?.toLowerCase() || "monitoring",
    message: evText || line.substring(0, 300),
    sourceIp: src,
    rawLine: line,
    parserUsed: "solarwinds",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto WildFire (sandbox / threat intelligence)
//   Syslog CSV: same format as PAN-OS but type=WILDFIRE
// ══════════════════════════════════════════════════════════════════════════════
function parseWildFire(line: string): NormalizedLog | null {
  if (!line.includes(",WILDFIRE,") && !line.includes(",WILDFIRE-VIRUS,")) return null;
  const fields = parseCsvLine(line);
  if (fields.length < 30) return null;
  const verdict = fields[8] || "";
  const sha = fields[9] || fields[10] || "";
  const srcIp = fields[3] || "";
  const dstIp = fields[4] || "";
  return {
    timestamp: fields[1] ? new Date(fields[1]) : new Date(),
    source: "wildfire",
    level: /malicious/i.test(verdict) ? "error" : /grayware|phishing/i.test(verdict) ? "warn" : "info",
    category: "malware",
    message: `WildFire verdict=${verdict} sha=${sha.substring(0, 20)} src=${srcIp} dst=${dstIp}`,
    sourceIp: srcIp || undefined,
    destinationIp: dstIp || undefined,
    rawLine: line,
    parserUsed: "wildfire",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cato Networks SASE
//   Syslog KV: vendor=Cato event_type=... src_ip=... dst_ip=... action=Allow|Block
// ══════════════════════════════════════════════════════════════════════════════
function parseCatoNetworks(line: string): NormalizedLog | null {
  if (!/\bcato\b|CatoNetworks|vendor=Cato\b/i.test(line)) return null;
  const evType = line.match(/event_type[=:\s]+"?([^"',\s]+)/i)?.[1];
  const srcIp = line.match(/src_ip[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const dstIp = line.match(/dst_ip[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const user = line.match(/user_name[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isBlocked = /block|deny/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "cato-networks",
    level: isBlocked ? "warn" : "info",
    category: "sase",
    message: `${evType || "event"} ${srcIp || ""} -> ${dstIp || ""} action=${action || ""} user=${user || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    user: user,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "cato-networks",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Versa Networks SD-WAN / SASE
//   Syslog KV: versa/VOS with src-ip=/dst-ip= and action=permit|deny
// ══════════════════════════════════════════════════════════════════════════════
function parseVersa(line: string): NormalizedLog | null {
  if (!/versa|VOS\b|Versa\s*Networks/i.test(line)) return null;
  const srcIp = line.match(/src.ip[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const dstIp = line.match(/dst.ip[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const action = line.match(/action[=:\s]+(permit|deny|allow|block|drop)/i)?.[1];
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isBlocked = /deny|drop|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "versa",
    level: isBlocked ? "warn" : "info",
    category: "sase",
    message: `${action || "access"} ${srcIp || ""} -> ${dstIp || ""} user=${user || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    user: user,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "versa",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Dell EMC / PowerEdge iDRAC (server management BMC)
//   Syslog: idrac|IDRAC|iDRAC with EventCode= Message= Severity=
// ══════════════════════════════════════════════════════════════════════════════
function parseiDRAC(line: string): NormalizedLog | null {
  if (!/idrac|IDRAC|iDRAC|dell\s*emc|poweredge/i.test(line)) return null;
  const evCode = line.match(/EventCode[=:\s]+"?([^"',\s]+)/i)?.[1];
  const severity = line.match(/Severity[=:\s]+"?(\S+)"?/i)?.[1];
  const message = line.match(/Message[=:\s]+"?([^"'\n]{1,200})/i)?.[1];
  return {
    timestamp: new Date(),
    source: "idrac",
    level: /critical|error|warning/i.test(severity || "") ? (/critical|error/i.test(severity || "") ? "error" : "warn") : "info",
    category: "infrastructure",
    message: `${evCode || "event"}: ${message || line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "idrac",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HPE iLO (Integrated Lights-Out) server management
//   Syslog: ilo|ILO|iLO with event_class= event_id= description=
// ══════════════════════════════════════════════════════════════════════════════
function parseHPEiLO(line: string): NormalizedLog | null {
  if (!/\bilo\b|iLO|HP\s*iLO|hpe.ilo/i.test(line)) return null;
  const evClass = line.match(/event_class[=:\s]+"?([^"',\s]+)/i)?.[1];
  const desc = line.match(/description[=:\s]+"?([^"'\n]{1,200})/i)?.[1];
  const severity = line.match(/severity[=:\s]+"?(\S+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "hpe-ilo",
    level: /critical|error/i.test(severity || "") ? "error" : /caution|warning/i.test(severity || "") ? "warn" : "info",
    category: "infrastructure",
    message: `${evClass || "ilo_event"}: ${desc || line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "hpe-ilo",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Nutanix HCI (hyperconverged infrastructure)
//   Syslog: nutanix|Nutanix with cluster_name= vm_name= operation= severity=
// ══════════════════════════════════════════════════════════════════════════════
function parseNutanix(line: string): NormalizedLog | null {
  if (!/nutanix|Nutanix|NTNX|AOS\b/i.test(line)) return null;
  const op = line.match(/operation[=:\s]+"?([^"',\s]+)/i)?.[1];
  const vm = line.match(/vm_name[=:\s]+"?([^"',\s]+)/i)?.[1];
  const cluster = line.match(/cluster_name[=:\s]+"?([^"',\s]+)/i)?.[1];
  const severity = line.match(/severity[=:\s]+"?(\S+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "nutanix",
    level: /critical|error/i.test(severity || "") ? "error" : /warning|warn/i.test(severity || "") ? "warn" : "info",
    category: "infrastructure",
    message: `${op || "event"} vm=${vm || ""} cluster=${cluster || ""}`,
    rawLine: line,
    parserUsed: "nutanix",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Cortex Analytics (XSIAM behavioural analytics)
//   Syslog KV: x-forwarded-for= threat_name= category= confidence= action=
// ══════════════════════════════════════════════════════════════════════════════
function parseCortexAnalytics(line: string): NormalizedLog | null {
  if (!/cortex.?analytics|XSIAM|XDR.?analytics|cortex_analytics/i.test(line)) return null;
  const threat = line.match(/threat_name[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const confidence = parseFloat(line.match(/confidence[=:\s]+([\d.]+)/i)?.[1] || "0");
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const srcIp = line.match(/src_ip[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const isBlocked = /block|deny/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "cortex-analytics",
    level: isBlocked ? "warn" : confidence >= 0.8 ? "error" : "info",
    category: "threat_detection",
    message: `${threat || "threat"} confidence=${confidence} action=${action || ""} src=${srcIp || ""}`,
    sourceIp: srcIp,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "cortex-analytics",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco DNA Center (network automation / assurance)
//   Syslog: dnac|DNAC|DNA\s*Center with severity= description= type=
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoDNAC(line: string): NormalizedLog | null {
  if (!/dnac|DNAC|DNA\s*Center|Cisco.*DNA/i.test(line)) return null;
  const desc = line.match(/description[=:\s]+"?([^"'\n]{1,200})/i)?.[1];
  const severity = line.match(/severity[=:\s]+"?(\S+)"?/i)?.[1];
  const type = line.match(/type[=:\s]+"?([^"',\s]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cisco-dnac",
    level: /critical|p1/i.test(severity || "") ? "error" : /warn|high|p2/i.test(severity || "") ? "warn" : "info",
    category: "network",
    message: `${type || "event"}: ${desc || line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "cisco-dnac",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Azure Application Gateway / WAF (distinct from Azure Firewall)
//   Syslog: ApplicationGateway with category=ApplicationGatewayFirewallLog
// ══════════════════════════════════════════════════════════════════════════════
function parseAzureAppGW(line: string): NormalizedLog | null {
  if (!/ApplicationGateway|appGW|app-gateway/i.test(line)) return null;
  if (!/Firewall|WAF|Access|Performance/i.test(line)) return null;
  const ruleId = line.match(/ruleId[=:\s]+"?([^"',\s]+)/i)?.[1];
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const clientIp = line.match(/clientIP[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const requestUri = line.match(/requestUri[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isBlocked = /block|deny/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "azure-appgw",
    level: isBlocked ? "warn" : "info",
    category: "waf",
    message: `${action || "access"} ruleId=${ruleId || ""} uri=${requestUri || ""} ip=${clientIp || ""}`,
    sourceIp: clientIp,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "azure-appgw",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco ACI (Application Centric Infrastructure — SDN)
//   Syslog: ACI|apic|APIC with fault code fltCode= severity= dn=
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoACI(line: string): NormalizedLog | null {
  if (!/\bACI\b|\bAPIC\b|cisco.aci|applicationPolicy|fltCode/i.test(line)) return null;
  const flt = line.match(/fltCode[=:\s]+"?([^"',\s]+)/i)?.[1];
  const severity = line.match(/severity[=:\s]+"?(\S+)"?/i)?.[1];
  const dn = line.match(/\bdn[=:\s]+"?([^"',\s]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cisco-aci",
    level: /major|critical/i.test(severity || "") ? "error" : /minor|warning/i.test(severity || "") ? "warn" : "info",
    category: "network",
    message: `${flt || "aci_event"} severity=${severity || ""} dn=${dn || ""}`,
    rawLine: line,
    parserUsed: "cisco-aci",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Commvault (enterprise backup)
//   Syslog/text: commvault|CommServe with jobId= status= operation= client=
// ══════════════════════════════════════════════════════════════════════════════
function parseCommvault(line: string): NormalizedLog | null {
  if (!/commvault|CommServe|Commvault|CommCell/i.test(line)) return null;
  const jobId = line.match(/jobId[=:\s]+"?(\d+)/i)?.[1];
  const status = line.match(/status[=:\s]+"?(\S+)"?/i)?.[1];
  const client = line.match(/client[=:\s]+"?([^"',\s]+)/i)?.[1];
  const op = line.match(/operation[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /fail|error|killed|failed/i.test(status || line);
  return {
    timestamp: new Date(),
    source: "commvault",
    level: isFailure ? "error" : "info",
    category: "backup",
    message: `${op || "backup"} job=${jobId || ""} client=${client || ""} status=${status || ""}`,
    hostname: client,
    rawLine: line,
    parserUsed: "commvault",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Veritas NetBackup
//   Syslog/text: netbackup|NetBackup|nbpemreq with status=N client= policy=
// ══════════════════════════════════════════════════════════════════════════════
function parseNetBackup(line: string): NormalizedLog | null {
  if (!/netbackup|NetBackup|nbpem|nbu\b/i.test(line)) return null;
  const status = line.match(/status[=:\s]+(\d+)/i)?.[1];
  const client = line.match(/client[=:\s]+"?([^"',\s]+)/i)?.[1];
  const policy = line.match(/policy[=:\s]+"?([^"',\s]+)/i)?.[1];
  const statusNum = parseInt(status || "0");
  return {
    timestamp: new Date(),
    source: "netbackup",
    level: statusNum > 0 ? (statusNum >= 20 ? "error" : "warn") : "info",
    category: "backup",
    message: `backup status=${statusNum} client=${client || ""} policy=${policy || ""}`,
    hostname: client,
    rawLine: line,
    parserUsed: "netbackup",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Webex / Teams meeting / collaboration audit
//   Syslog: webex|Webex with event_type= actor= target= action=
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoWebex(line: string): NormalizedLog | null {
  if (!/\bwebex\b|Webex|WEBEX|cisco.webex/i.test(line)) return null;
  const actor = line.match(/actor[=:\s]+"?([^"',\s]+)/i)?.[1];
  const evType = line.match(/event_type[=:\s]+"?([^"',\s]+)/i)?.[1];
  const target = line.match(/target[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:ip|ipAddress)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cisco-webex",
    level: /delete|remove|violation|blocked/i.test(evType || "") ? "warn" : "info",
    category: "application",
    message: `${evType || "event"} actor=${actor || ""} target=${target || ""}`,
    sourceIp: ip,
    user: actor,
    rawLine: line,
    parserUsed: "cisco-webex",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Zoom (video conferencing security events)
//   Text: zoom|Zoom with operation= user_id= account_id= action=
// ══════════════════════════════════════════════════════════════════════════════
function parseZoom(line: string): NormalizedLog | null {
  if (!/\bzoom\b|Zoom|ZOOM/i.test(line)) return null;
  if (!/account_id=|user_id=|meeting_id=|operation=/i.test(line)) return null;
  const user = line.match(/user_?id[=:\s]+"?([^"',\s]+)/i)?.[1];
  const op = line.match(/operation[=:\s]+"?([^"',\s]+)/i)?.[1];
  const meeting = line.match(/meeting_id[=:\s]+"?([^"',\s]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "zoom",
    level: /delete|remove|terminated|violation/i.test(op || "") ? "warn" : "info",
    category: "application",
    message: `${op || "event"} user=${user || ""} meeting=${meeting || ""}`,
    user: user,
    rawLine: line,
    parserUsed: "zoom",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HashiCorp Nomad (workload orchestrator) audit log
//   Text: nomad|Nomad with EventType= Namespace= Job= Node= Stage=
// ══════════════════════════════════════════════════════════════════════════════
function parseNomad(line: string): NormalizedLog | null {
  if (!/\bnomad\b|Nomad|NOMAD|hashicorp.nomad/i.test(line)) return null;
  if (!/EventType=|Namespace=|JobID=|Job\s*=/i.test(line)) return null;
  const evType = line.match(/EventType[=:\s]+"?([^"',\s]+)/i)?.[1];
  const job = line.match(/(?:JobID|Job)[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ns = line.match(/Namespace[=:\s]+"?([^"',\s]+)/i)?.[1];
  const stage = line.match(/Stage[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /error|fail|denied/i.test(evType || line);
  return {
    timestamp: new Date(),
    source: "nomad",
    level: isFailure ? "error" : "info",
    category: "devops",
    message: `${evType || "event"} job=${job || ""} ns=${ns || ""} stage=${stage || ""}`,
    rawLine: line,
    parserUsed: "nomad",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Stealthwatch / Secure Network Analytics
//   Text: stealthwatch|Stealthwatch|Cisco SNA with AlarmId= AlarmName= Subject=
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoSNA(line: string): NormalizedLog | null {
  if (!/stealthwatch|Stealthwatch|Cisco\s*SNA|SecureNetworkAnalytics/i.test(line)) return null;
  const alarm = line.match(/AlarmName[=:\s]+"?([^"'\n]+)"?/i)?.[1]?.trim();
  const subject = line.match(/Subject\s+IP\s+Address[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const severity = line.match(/Alarm\s*Severity[=:\s]+"?(\S+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cisco-sna",
    level: /High|Critical/i.test(severity || "") ? "error" : /Medium/i.test(severity || "") ? "warn" : "info",
    category: "network_detection",
    message: `${alarm || "alarm"} subject=${subject || ""} severity=${severity || ""}`,
    sourceIp: subject,
    rawLine: line,
    parserUsed: "cisco-sna",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// BeyondTrust Remote Support (remote access audit — distinct from PAM)
//   Text: bomgar|BeyondTrust.*Remote with session_type= customer= username=
// ══════════════════════════════════════════════════════════════════════════════
function parseBomgar(line: string): NormalizedLog | null {
  if (!/bomgar|Bomgar|BeyondTrust.*Remote\s*Support/i.test(line)) return null;
  const user = line.match(/(?:username|rep_username)[=:\s]+"?([^"',\s]+)/i)?.[1];
  const customer = line.match(/customer[=:\s]+"?([^"',\s]+)/i)?.[1];
  const evType = line.match(/event_type[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:ip_address|remote_ip)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "bomgar",
    level: /terminated|closed|denied/i.test(evType || "") ? "info" : "info",
    category: "privileged_access",
    message: `${evType || "session"} user=${user || ""} customer=${customer || ""}`,
    sourceIp: ip,
    user: user,
    rawLine: line,
    parserUsed: "bomgar",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Trellix (McAfee) Network Security Platform (NSP / IPS)
//   Text: trellix.nsp|McAfee IPS|NSP with AlertName= AttackId= SrcIP= DstIP=
// ══════════════════════════════════════════════════════════════════════════════
function parseTrellixNSP(line: string): NormalizedLog | null {
  if (!/trellix.nsp|McAfee\s*IPS|McAfee\s*NSP|NetworkSecurityPlatform/i.test(line)) return null;
  const alertName = line.match(/AlertName[=:\s]+"?([^"'\n]+)"?/i)?.[1]?.trim();
  const srcIp = line.match(/SrcIP[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const dstIp = line.match(/DstIP[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const severity = line.match(/Severity[=:\s]+"?(\S+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "trellix-nsp",
    level: /High|Critical/i.test(severity || "") ? "error" : /Medium/i.test(severity || "") ? "warn" : "info",
    category: "ids",
    message: `${alertName || "alert"} src=${srcIp || ""} dst=${dstIp || ""} severity=${severity || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    rawLine: line,
    parserUsed: "trellix-nsp",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Zimperium zIPS / MTDS (mobile threat defense)
//   Text: zimperium|zIPS|MTDS with threat_name= device_id= severity=
// ══════════════════════════════════════════════════════════════════════════════
function parseZimperium(line: string): NormalizedLog | null {
  if (!/zimperium|zIPS|MTDS|mobile\s*threat/i.test(line)) return null;
  const threat = line.match(/threat_name[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const device = line.match(/device_id[=:\s]+"?([^"',\s]+)/i)?.[1];
  const severity = line.match(/severity[=:\s]+"?(\S+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "zimperium",
    level: /high|critical/i.test(severity || "") ? "error" : /medium/i.test(severity || "") ? "warn" : "info",
    category: "mobile_security",
    message: `${threat || "threat"} device=${device || ""} severity=${severity || ""}`,
    rawLine: line,
    parserUsed: "zimperium",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Duo Mobile Push audit (text syslog from Duo)
//   Text: duo with eventType=auth result=ALLOW|DENY factor= username= ip=
// ══════════════════════════════════════════════════════════════════════════════
function parseDuoText(line: string): NormalizedLog | null {
  if (!/\bduo\b|\bDuo\b/i.test(line)) return null;
  if (!/result=(?:ALLOW|DENY|FRAUD)|factor=|username=/i.test(line)) return null;
  const result = line.match(/result[=:\s]+"?(\S+)"?/i)?.[1];
  const factor = line.match(/factor[=:\s]+"?([^"',\s]+)/i)?.[1];
  const user = line.match(/username[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:ip|access_device_ip)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const isFailure = /DENY|FRAUD/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "duo",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${result || "auth"} user=${user || ""} factor=${factor || ""} ip=${ip || ""}`,
    sourceIp: ip,
    user: user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "duo",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto NGFW Auth (RADIUS/LDAP auth events — separate from traffic/threat)
//   Syslog CSV: type=AUTH fields with authnam= user= authprof= srcIP=
// ══════════════════════════════════════════════════════════════════════════════
function parsePaloAltoAuth(line: string): NormalizedLog | null {
  if (!line.includes(",AUTH,") && !line.includes(",USERID,")) return null;
  if (!/PANOS|PAN-OS/i.test(line) && !/\d+,\d+,\w+,(?:AUTH|USERID),/i.test(line)) return null;
  const fields = parseCsvLine(line);
  if (fields.length < 10) return null;
  const user = fields[5] || fields[6] || "";
  const srcIp = fields[3] || "";
  const result = fields[8] || fields[9] || "";
  const isFailure = /fail|denied/i.test(result);
  return {
    timestamp: fields[1] ? new Date(fields[1]) : new Date(),
    source: "paloalto",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${isFailure ? "auth_failure" : "auth_success"} user=${user} src=${srcIp}`,
    sourceIp: srcIp || undefined,
    user: user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "paloalto-auth",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Juniper Mist (cloud-managed WiFi / SD-WAN)
//   Syslog: mist|MistSystems with site_name= ap_mac= event_type= client_mac=
// ══════════════════════════════════════════════════════════════════════════════
function parseJuniperMist(line: string): NormalizedLog | null {
  if (!/\bmist\b|MistSystems|juniper.mist/i.test(line)) return null;
  if (!/site_name=|ap_mac=|event_type=/i.test(line)) return null;
  const evType = line.match(/event_type[=:\s]+"?([^"',\s]+)/i)?.[1];
  const client = line.match(/client_mac[=:\s]+"?([^"',\s]+)/i)?.[1];
  const site = line.match(/site_name[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ap = line.match(/ap_mac[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /fail|denied|disconnect|deauth/i.test(evType || line);
  return {
    timestamp: new Date(),
    source: "juniper-mist",
    level: isFailure ? "warn" : "info",
    category: "network",
    message: `${evType || "event"} site=${site || ""} ap=${ap || ""} client=${client || ""}`,
    rawLine: line,
    parserUsed: "juniper-mist",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Rapid7 InsightConnect (SOAR — separate from InsightIDR SIEM)
//   Text: insightconnect|InsightConnect with workflow= step= status= error=
// ══════════════════════════════════════════════════════════════════════════════
function parseInsightConnect(line: string): NormalizedLog | null {
  if (!/insightconnect|InsightConnect|rapid7.*soar/i.test(line)) return null;
  const workflow = line.match(/workflow[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const status = line.match(/status[=:\s]+"?(\S+)"?/i)?.[1];
  const step = line.match(/step[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /fail|error|exception/i.test(status || line);
  return {
    timestamp: new Date(),
    source: "insightconnect",
    level: isFailure ? "error" : "info",
    category: "soar",
    message: `${status || "event"} workflow=${workflow || ""} step=${step || ""}`,
    rawLine: line,
    parserUsed: "insightconnect",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Forescout (NAC / device visibility platform)
//   Syslog: forescout|CounterACT|CounterAct with action= policy= host= ip=
// ══════════════════════════════════════════════════════════════════════════════
function parseForescout(line: string): NormalizedLog | null {
  if (!/forescout|Forescout|CounterACT|counteract/i.test(line)) return null;
  const ip = line.match(/ip[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const host = line.match(/host[=:\s]+"?([^"',\s]+)/i)?.[1];
  const action = line.match(/action[=:\s]+"?([^"',\s]+)/i)?.[1];
  const policy = line.match(/policy[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const isBlocked = /block|isolate|quarantine|deny/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "forescout",
    level: isBlocked ? "warn" : "info",
    category: "nac",
    message: `${action || "event"} host=${host || ""} ip=${ip || ""} policy=${policy || ""}`,
    sourceIp: ip,
    hostname: host,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "forescout",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Global Protect VPN
//   Syslog: GlobalProtect/globalprotect with user= ip= action= reason=
// ══════════════════════════════════════════════════════════════════════════════
function parseGlobalProtect(line: string): NormalizedLog | null {
  if (!/GlobalProtect|global.protect|GLOBALPROTECT/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:src|client)[_\s]?ip[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const reason = line.match(/reason[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const isFailure = /fail|error|denied|disconnect/i.test(action || reason || "");
  return {
    timestamp: new Date(),
    source: "globalprotect",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `${action || "vpn"} user=${user || ""} ip=${ip || ""} reason=${reason || ""}`,
    sourceIp: ip,
    user: user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "globalprotect",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Ivanti Pulse Connect Secure extra events (supplemental to parsePulseSecure)
//   Distinct syslog that includes policy compliance events
// ══════════════════════════════════════════════════════════════════════════════
function parseIvantiVPN(line: string): NormalizedLog | null {
  if (!/ivanti.*(?:vpn|connect|pulse)|Ivanti\s*Connect/i.test(line)) return null;
  if (/pulse\s*secure|PulseSecure/i.test(line)) return null; // handled by parsePulseSecure
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:client|src)[_\s]?ip[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const event = line.match(/event[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const isFailure = /fail|denied|error/i.test(event || line);
  return {
    timestamp: new Date(),
    source: "ivanti-vpn",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `${event || "vpn_event"} user=${user || ""} ip=${ip || ""}`,
    sourceIp: ip,
    user: user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "ivanti-vpn",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Broadcom / CA PAM (Privileged Access Manager)
//   Text: broadcom.pam|CA PAM|CyberArk.CA with user= session= target= action=
// ══════════════════════════════════════════════════════════════════════════════
function parseBroadcomPAM(line: string): NormalizedLog | null {
  if (!/broadcom.*pam|CA\s*PAM|CA\s*Privileged\s*Access|CAPAM/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const target = line.match(/target[=:\s]+"?([^"',\s]+)/i)?.[1];
  const session = line.match(/session[=:\s]+"?([^"',\s]+)/i)?.[1];
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const isFailure = /fail|denied|error/i.test(action || line);
  return {
    timestamp: new Date(),
    source: "broadcom-pam",
    level: isFailure ? "warn" : "info",
    category: "privileged_access",
    message: `${action || "pam_event"} user=${user || ""} target=${target || ""} session=${session || ""}`,
    user: user,
    hostname: target,
    rawLine: line,
    parserUsed: "broadcom-pam",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Centrify / Delinea Server Suite (privilege elevation on Linux/Unix)
//   Syslog: centrify|dzdo|dzsh with user= command= host= role=
// ══════════════════════════════════════════════════════════════════════════════
function parseCentrify(line: string): NormalizedLog | null {
  if (!/centrify|Centrify|dzdo|dzsh|delinea.*server/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const cmd = line.match(/command[=:\s]+"?([^"'\n]{1,200})/i)?.[1];
  const host = line.match(/host[=:\s]+"?([^"',\s]+)/i)?.[1];
  const role = line.match(/role[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /fail|denied|error/i.test(line);
  return {
    timestamp: new Date(),
    source: "centrify",
    level: isFailure ? "warn" : "info",
    category: "privileged_access",
    message: `${isFailure ? "privilege_deny" : "privilege_use"} user=${user || ""} cmd=${cmd || ""} host=${host || ""} role=${role || ""}`,
    user: user,
    hostname: host,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "centrify",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco CSR 1000V / ISR (enterprise router IOS-XE)
//   Syslog: %IPSEC-|%CRYPTO-|%OSPF-|%BGP- with IOS-XE router-specific codes
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoIosXE(line: string): NormalizedLog | null {
  if (!/%(?:IPSEC|CRYPTO|BGP|OSPF|EIGRP|MPLS|QOS|PLATFORM|CPPOSLIB|RP_SPA)-/i.test(line)) return null;
  if (/%CISCO|%ASA|%FTD|%NXOS/i.test(line)) return null; // handled by other parsers
  const m = line.match(/%([A-Z0-9_]+)-([A-Z0-9_]+)-([A-Z0-9_]+):\s*(.*)/);
  if (!m) return null;
  const facility = m[1];
  const sevNum = parseInt(m[2]) || 6;
  const msgId = m[3];
  const msg = m[4] || "";
  return {
    timestamp: new Date(),
    source: "cisco-ios-xe",
    level: sevNum <= 2 ? "error" : sevNum <= 4 ? "warn" : "info",
    category: "network",
    message: `${facility}-${m[2]}-${msgId}: ${msg.substring(0, 250)}`,
    rawLine: line,
    parserUsed: "cisco-ios-xe",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Juniper SRX (additional patterns — complements existing parseJuniper)
//   Syslog: SRX-specific flows with RT_FLOW_SESSION_CREATE/CLOSE and policy names
// ══════════════════════════════════════════════════════════════════════════════
function parseJuniperSRX(line: string): NormalizedLog | null {
  if (!/RT_FLOW_SESSION|SRX\d+|JUNOS_RT/i.test(line)) return null;
  const m = line.match(/session\s+created.*src=([0-9.]+)\/(\d+)->dst=([0-9.]+)\/(\d+).*service=(\S+)/i)
    || line.match(/session\s+closed.*src=([0-9.]+)\/(\d+)->dst=([0-9.]+)\/(\d+)/i);
  const action = /closed|denied|DENY/i.test(line) ? "deny" : "allow";
  const srcIp = m?.[1] || line.match(/(?:src-ip|src)=([0-9.]+)/)?.[1];
  const dstIp = m?.[3] || line.match(/(?:dst-ip|dst)=([0-9.]+)/)?.[1];
  const srcPort = m?.[2];
  const dstPort = m?.[4];
  const proto = line.match(/proto=(\S+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "juniper-srx",
    level: action === "deny" ? "warn" : "info",
    category: "firewall",
    message: `${/CREATE/i.test(line) ? "flow_create" : "flow_close"} ${srcIp}:${srcPort || ""}->${dstIp}:${dstPort || ""} proto=${proto || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    port: dstPort ? parseInt(dstPort) : undefined,
    protocol: proto,
    action: action,
    rawLine: line,
    parserUsed: "juniper-srx",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// AWS ELB / ALB Access Logs (text format)
//   Space-separated: type timestamp elb client:port target:port request
// ══════════════════════════════════════════════════════════════════════════════
function parseAWSELB(line: string): NormalizedLog | null {
  // ALB format starts with type (http, https, h2, ws, wss, grpcs)
  if (!/^(?:http|https|h2|ws|wss|grpcs)\s+\d{4}-\d{2}-\d{2}T/i.test(line)) return null;
  const fields = line.split(" ");
  if (fields.length < 12) return null;
  const ts = fields[1];
  const clientPort = fields[3] || "";
  const clientIp = clientPort.split(":")[0];
  const status = parseInt(fields[7]) || 200;
  const request = fields[11] || "";
  const method = request.split(" ")[0] || "GET";
  const url = request.split(" ")[1] || "";
  return {
    timestamp: new Date(ts),
    source: "aws-elb",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "webserver",
    message: `${method} ${url} ${status}`,
    sourceIp: clientIp,
    protocol: "HTTP",
    action: status >= 400 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "aws-elb",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// CloudWatch Logs (AWS Lambda / ECS / EC2 structured logs)
//   Text: JSON-like structured CloudWatch events with logGroup logStream
// ══════════════════════════════════════════════════════════════════════════════
function parseCloudWatchText(line: string): NormalizedLog | null {
  if (!/CloudWatch|cloudwatch|logGroup|LogGroup/i.test(line)) return null;
  if (!/logStream|LogStream|RequestId/i.test(line)) return null;
  const level = line.match(/\b(ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE|FATAL|CRITICAL)\b/i)?.[1] || "info";
  const requestId = line.match(/RequestId[=:\s]+([a-f0-9-]{36})/i)?.[1];
  const logGroup = line.match(/logGroup[=:\s]+"?([^"',\s]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cloudwatch",
    level: normalizeLevel(level),
    category: "cloud",
    message: `${logGroup ? `[${logGroup}] ` : ""}${line.substring(0, 250)}`,
    rawLine: line,
    parserUsed: "cloudwatch",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HashiCorp Packer (image build audit)
//   Text: packer|Packer with --| arrow prefix, Build 'builder' finished|failed
// ══════════════════════════════════════════════════════════════════════════════
function parsePacker(line: string): NormalizedLog | null {
  if (!/\bpacker\b|Packer|hashicorp.packer/i.test(line)) return null;
  if (!/Build|build|artifact|image/i.test(line)) return null;
  const build = line.match(/Build '([^']+)'/)?.[1] || line.match(/Build[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /failed|error|FAILED/i.test(line);
  return {
    timestamp: new Date(),
    source: "packer",
    level: isFailure ? "error" : "info",
    category: "devops",
    message: `${isFailure ? "build_failure" : "build_event"} build=${build || ""}: ${line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "packer",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Datadog Agent (internal agent logs — separate from Datadog security signals)
//   Text: datadog.agent with level= msg= component= source=
// ══════════════════════════════════════════════════════════════════════════════
function parseDatadogAgent(line: string): NormalizedLog | null {
  if (!/datadog.agent|datadog-agent|ddagent|dd.agent/i.test(line)) return null;
  const level = line.match(/level[=:\s]+"?(\S+)"?/i)?.[1] || line.match(/\b(ERROR|WARN|INFO|DEBUG)\b/i)?.[1] || "info";
  const msg = line.match(/msg[=:\s]+"?([^"'\n]+)"?/i)?.[1];
  const component = line.match(/component[=:\s]+"?([^"',\s]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "datadog-agent",
    level: normalizeLevel(level),
    category: "monitoring",
    message: (component ? `[${component}] ` : "") + (msg || line.substring(0, 200)),
    rawLine: line,
    parserUsed: "datadog-agent",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache Hadoop HDFS / YARN security events
//   Text: HDFS/NameNode/DataNode/ResourceManager Java logs with security events
// ══════════════════════════════════════════════════════════════════════════════
function parseHadoop(line: string): NormalizedLog | null {
  if (!/hadoop|HDFS|NameNode|DataNode|ResourceManager|YARN|MapReduce/i.test(line)) return null;
  if (!/org\.apache\.hadoop/i.test(line) && !/\b(HDFS|YARN|MR)\b/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+(ERROR|WARN(?:ING)?|INFO|DEBUG)\s+(\S+)\s+(.*)/i);
  if (!m) return null;
  return {
    timestamp: new Date(m[1].replace(",", ".")),
    source: "hadoop",
    level: normalizeLevel(m[2]),
    category: "application",
    message: `[${m[3]}] ${m[4].substring(0, 250)}`,
    rawLine: line,
    parserUsed: "hadoop",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache Spark security / audit
//   Text: SparkContext|SparkSession with WARN/ERROR + org.apache.spark
// ══════════════════════════════════════════════════════════════════════════════
function parseSpark(line: string): NormalizedLog | null {
  if (!/\bspark\b|SparkContext|SparkSession|org\.apache\.spark/i.test(line)) return null;
  const m = line.match(/(\d{2}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(ERROR|WARN(?:ING)?|INFO|DEBUG)\s+(.*)/i);
  if (!m) return null;
  return {
    timestamp: new Date(m[1]),
    source: "spark",
    level: normalizeLevel(m[2]),
    category: "application",
    message: m[3].substring(0, 300),
    rawLine: line,
    parserUsed: "spark",
  };
}

// ── JSON-only new parsers (called from parseJSON) ─────────────────────────────

// ══════════════════════════════════════════════════════════════════════════════
// Wazuh / OSSEC Agent JSON
//    { "rule": { "id": "...", "level": N, "description": "..." }, "agent": {}, "data": {} }
// ══════════════════════════════════════════════════════════════════════════════
function parseWazuh(obj: any): NormalizedLog | null {
  if (!obj?.rule?.id || typeof obj.rule.description !== "string") return null;
  const lvl = typeof obj.rule.level === "number" ? obj.rule.level : 0;
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: obj.manager?.name || obj.agent?.name || "wazuh",
    level: lvl >= 12 ? "error" : lvl >= 7 ? "warn" : "info",
    category: "edr",
    message: `[${obj.rule.id}] ${obj.rule.description}`,
    sourceIp: obj.data?.srcip || obj.data?.src_ip,
    user: obj.data?.dstuser || obj.data?.user,
    hostname: obj.agent?.name,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "wazuh",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HashiCorp Vault Audit Log
//    { "time": "...", "type": "request|response", "auth": {}, "request": { "operation": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
function parseVaultAudit(obj: any): NormalizedLog | null {
  if (!obj?.request?.operation || !["request", "response"].includes(obj.type)) return null;
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "vault",
    level: obj.error ? "warn" : "info",
    category: "iam",
    message: `Vault ${obj.type}: ${obj.request.operation} ${obj.request?.path || ""}`,
    sourceIp: obj.request?.remote_address,
    action: obj.request?.operation,
    user: obj.auth?.display_name || obj.auth?.entity_id,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "vault",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Traefik Access Log (JSON mode)
//    { "RouterName": "...", "RequestAddr": "...", "DownstreamStatus": 200 }
// ══════════════════════════════════════════════════════════════════════════════
function parseTraefik(obj: any): NormalizedLog | null {
  if ((!obj?.RouterName && !obj?.entryPointName) || (!obj?.RequestAddr && !obj?.RequestPath)) return null;
  const status = obj.DownstreamStatus || obj.downstream_status_code || 0;
  return {
    timestamp: obj.time || obj.StartUTC ? new Date(obj.time || obj.StartUTC) : new Date(),
    source: "traefik",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "webserver",
    message: `${obj.RequestMethod || "GET"} ${obj.RequestAddr || obj.RequestPath} → ${status}`,
    sourceIp: obj.ClientHost,
    protocol: "HTTP",
    action: status >= 400 ? "deny" : "allow",
    user: obj.ClientUsername,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "traefik",
  };
}

// ── Batch 20 text parsers ─────────────────────────────────────────────────────

// Infoblox NIOS DNS/DHCP/IPAM syslog
//   named[pid]: client <ip>#<port> (<query>): query: <name> IN A NOERROR
//   dhcpd[pid]: DHCPACK on <ip> to <mac> via <iface>
function parseInfobloxNIOS(line: string): NormalizedLog | null {
  if (!/infoblox|NIOS|named|dhcpd/i.test(line)) return null;
  if (!/client\s+\S+#\d+|DHCPACK|DHCPREQUEST|DHCPOFFER|DHCPNAK|query:|RPZ|SERVFAIL|NXDOMAIN/i.test(line)) return null;
  const clientIp = line.match(/client\s+([\d.]+)#\d+/)?.[1] || line.match(/\bto\s+([\d.]+)\b/)?.[1];
  const mac = line.match(/\b([0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2})\b/i)?.[1];
  const query = line.match(/query:\s+(\S+)\s+IN/)?.[1] || line.match(/\(([^)]+)\):\s+query:/)?.[1];
  const isError = /SERVFAIL|NXDOMAIN|REFUSED|FORMERR|RPZ QNAME/i.test(line);
  return {
    timestamp: new Date(),
    source: "infoblox",
    level: isError ? "warn" : "info",
    category: /named|query|DNS/i.test(line) ? "dns" : "network",
    message: `[Infoblox NIOS] ${line.substring(0, 300)}`,
    sourceIp: clientIp,
    hostname: mac,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "infoblox-nios",
  };
}

// PowerDNS Authoritative / Recursor syslog
//   pdns_server[pid]: Remote X.X.X.X wants 'name'/A: allowed|denied
//   pdns_recursor: question for 'name' from X.X.X.X
function parsePowerDNS(line: string): NormalizedLog | null {
  if (!/pdns_server|pdns_recursor|PowerDNS/i.test(line)) return null;
  const remoteIp = line.match(/Remote\s+([\d.a-f:]+)/i)?.[1] || line.match(/from\s+([\d.a-f:]+)/i)?.[1];
  const name = line.match(/wants\s+'([^']+)'/)?.[1] || line.match(/question for\s+'([^']+)'/)?.[1];
  const isDenied = /denied|blocked|refused/i.test(line);
  return {
    timestamp: new Date(),
    source: "powerdns",
    level: isDenied ? "warn" : "info",
    category: "dns",
    message: `[PowerDNS] ${line.substring(0, 300)}`,
    sourceIp: remoteIp,
    hostname: name,
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "powerdns",
  };
}

// ISC BIND named syslog
//   named[pid]: client @0x... 1.2.3.4#53 (example.com): query (cache) 'example.com/A/IN' denied
//   named[pid]: zone example.com/IN: loaded serial 2024010101
function parseBINDNamed(line: string): NormalizedLog | null {
  if (!/\bnamed\[/i.test(line)) return null;
  if (!/query|zone|transfer|AXFR|IXFR|SERVFAIL|NXDOMAIN|denied|loading|loaded/i.test(line)) return null;
  const clientIp = line.match(/\b([\d.]+)#\d+\s+\(/)?.[1] || line.match(/from\s+([\d.]+)/)?.[1];
  const zone = line.match(/zone\s+([^\s/]+)/)?.[1];
  const isDenied = /denied|refused|SERVFAIL/i.test(line);
  return {
    timestamp: new Date(),
    source: "bind-named",
    level: isDenied ? "warn" : "info",
    category: "dns",
    message: `[BIND named] ${line.substring(0, 300)}`,
    sourceIp: clientIp,
    hostname: zone,
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "bind-named",
  };
}

// Symantec / Blue Coat ProxySG access log (ELFF/W3C format)
//   date time ip-address cs-username cs-auth-group cs-method cs-uri-stem sc-status cs-bytes sc-bytes s-action
function parseBlueCoatProxySG(line: string): NormalizedLog | null {
  if (!/bluecoat|ProxySG|proxy_log|PROXIED|TCP_MISS|TCP_HIT|DENIED|OBSERVED|TUNNELED/i.test(line)) return null;
  const parts = line.split(/\s+/);
  const action = line.match(/\b(PROXIED|TCP_MISS|TCP_HIT|TCP_TUNNEL|DENIED|OBSERVED|TUNNELED)\b/i)?.[1];
  const clientIp = parts.find(p => /^\d+\.\d+\.\d+\.\d+$/.test(p));
  const url = line.match(/\s(https?:\/\/\S+)/)?.[1] || line.match(/\s(\S+\.\S+\/\S*)\s/)?.[1];
  const isDenied = /denied|blocked/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "bluecoat-proxysg",
    level: isDenied ? "warn" : "info",
    category: "proxy",
    message: `[ProxySG] action=${action || ""} url=${url || ""} client=${clientIp || ""}`,
    sourceIp: clientIp,
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "bluecoat-proxysg",
  };
}

// Acunetix Web Vulnerability Scanner syslog/export
//   Acunetix WVS: [host] vulnerability=... severity=... uri=... param=...
function parseAcunetix(line: string): NormalizedLog | null {
  if (!/acunetix|Acunetix|WVS/i.test(line)) return null;
  if (!/vulnerabilit|severity|scan|alert|finding/i.test(line)) return null;
  const host = line.match(/\bhost[=:\s]+([^\s,;]+)/i)?.[1];
  const sev = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const uri = line.match(/\buri[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\burl[=:\s]+([^\s,;]+)/i)?.[1];
  const vuln = line.match(/\bvulnerabilit[^\s=]*[=:\s]+([^,;]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "acunetix",
    level: /critical|high/i.test(sev || "") ? "error" : /medium/i.test(sev || "") ? "warn" : "info",
    category: "vulnerability",
    message: `[Acunetix] severity=${sev || ""} vuln="${vuln || ""}" host=${host || ""} uri=${uri || ""}`,
    hostname: host,
    action: "deny",
    rawLine: line,
    parserUsed: "acunetix",
  };
}

// Nikto web server scanner output
//   + OSVDB-...: ...  or  + Server: Apache/... or  + /path: ...
function parseNikto(line: string): NormalizedLog | null {
  if (!/nikto|OSVDB-\d+|Target IP:|Target Port:|Nikto/i.test(line)) return null;
  const osvdb = line.match(/OSVDB-(\d+)/i)?.[1];
  const targetIp = line.match(/Target IP:\s*([\d.]+)/i)?.[1];
  const path = line.match(/\+\s+(\/[^\s:]+)/)?.[1];
  const isVuln = /OSVDB|vulnerability|injection|xss|directory|auth bypass/i.test(line);
  return {
    timestamp: new Date(),
    source: "nikto",
    level: isVuln ? "warn" : "info",
    category: "vulnerability",
    message: `[Nikto] ${line.replace(/^\+\s+/, "").substring(0, 300)}`,
    destinationIp: targetIp,
    action: isVuln ? "deny" : "allow",
    rawLine: line,
    parserUsed: "nikto",
  };
}

// JetBrains TeamCity CI/CD build server log
//   [date time] buildId=... agentName=... status=SUCCESS|FAILURE|ERROR
//   TeamCity log4j: [... INFO  buildServer] ...
function parseTeamCity(line: string): NormalizedLog | null {
  if (!/teamcity|TeamCity/i.test(line)) return null;
  if (!/buildId=|build status|agentName=|BUILD|ARTIFACT|DEPLOY|artifact/i.test(line)) return null;
  const buildId = line.match(/\bbuildId[=:\s]+(\d+)/i)?.[1];
  const agent = line.match(/\bagentName[=:\s]+([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(SUCCESS|FAILURE|ERROR|RUNNING)/i)?.[1];
  const project = line.match(/\bproject[=:\s]+([^\s,]+)/i)?.[1];
  const isFailure = /failure|error|failed/i.test(status || line);
  return {
    timestamp: new Date(),
    source: "teamcity",
    level: isFailure ? "error" : "info",
    category: "application",
    message: `[TeamCity] buildId=${buildId || ""} agent=${agent || ""} status=${status || ""} project=${project || ""}`,
    hostname: agent,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "teamcity",
  };
}

// CircleCI pipeline log
//   circle-ci: workflow_id=... job=... status=success|failed|canceled pipeline=...
function parseCircleCI(line: string): NormalizedLog | null {
  if (!/circleci|circle-ci|CircleCI/i.test(line)) return null;
  if (!/workflow|job|pipeline|status/i.test(line)) return null;
  const workflow = line.match(/\bworkflow_?id[=:\s]+([^\s,]+)/i)?.[1];
  const job = line.match(/\bjob[=:\s]+([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(\w+)/i)?.[1];
  const isFailure = /fail|error|cancel/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "circleci",
    level: isFailure ? "error" : "info",
    category: "application",
    message: `[CircleCI] workflow=${workflow || ""} job=${job || ""} status=${status || ""}`,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "circleci",
  };
}

// Sonatype Nexus IQ / Nexus Repository Manager audit log
//   nexus: user=... action=... type=... repository=... result=...
//   IQ Server: applicationId=... policyName=... threatLevel=...
function parseSonatypeNexus(line: string): NormalizedLog | null {
  if (!/nexus|Nexus|sonatype|Sonatype/i.test(line)) return null;
  if (!/applicationId=|policyName=|threatLevel=|repository=|action=|componentId=/i.test(line)) return null;
  const user = line.match(/\buser[=:\s]+([^\s,]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,]+)/i)?.[1];
  const policy = line.match(/\bpolicyName[=:\s]+([^\s,]+)/i)?.[1];
  const threat = line.match(/\bthreatLevel[=:\s]+(\d+)/i)?.[1];
  const result = line.match(/\bresult[=:\s]+(\w+)/i)?.[1];
  const isHigh = threat ? parseInt(threat) >= 7 : /fail|block|violat/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "sonatype-nexus",
    level: isHigh ? "error" : "info",
    category: "application",
    message: `[Sonatype Nexus] user=${user || ""} action=${action || ""} policy="${policy || ""}" threat=${threat || ""}`,
    user,
    action: /fail|block|deny/i.test(result || action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "sonatype-nexus",
  };
}

// JFrog Xray security scanning / Artifactory audit
//   xray: component=... cve=... severity=... impacted_artifact=...
//   artifactory audit: user=... action=... repo=... artifact=...
function parseJFrogXray(line: string): NormalizedLog | null {
  if (!/jfrog|JFrog|xray|Xray|artifactory/i.test(line)) return null;
  if (!/cve=|severity=|impacted_artifact=|component=|violation|vulnerabilit/i.test(line)) return null;
  const cve = line.match(/\bcve[=:\s]+(CVE-[\d-]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const component = line.match(/\bcomponent[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bartifact[=:\s]+([^\s,;]+)/i)?.[1];
  const isHigh = /critical|high/i.test(severity || "");
  return {
    timestamp: new Date(),
    source: "jfrog-xray",
    level: isHigh ? "error" : /medium/i.test(severity || "") ? "warn" : "info",
    category: "vulnerability",
    message: `[JFrog Xray] ${cve ? cve + " " : ""}severity=${severity || ""} component=${component || ""}`,
    action: "deny",
    rawLine: line,
    parserUsed: "jfrog-xray",
  };
}

// Venafi Trust Protection Platform certificate management
//   venafi: CertDN=... Action=... Result=... CertExpiry=...
function parseVenafi(line: string): NormalizedLog | null {
  if (!/venafi|Venafi|TrustAuthority|TrustProtect/i.test(line)) return null;
  if (!/CertDN=|CertExpiry=|PolicyDN=|Revoke|Renew|Provision|Action=/i.test(line)) return null;
  const certDN = line.match(/\bCertDN[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\bAction[=:\s]+([^\s,;]+)/i)?.[1];
  const result = line.match(/\bResult[=:\s]+([^\s,;]+)/i)?.[1];
  const expiry = line.match(/\bCertExpiry[=:\s]+([^\s,;]+)/i)?.[1];
  const isFailure = /fail|error|revoke|expire/i.test(result || action || "");
  return {
    timestamp: new Date(),
    source: "venafi",
    level: isFailure ? "error" : "info",
    category: "application",
    message: `[Venafi] CertDN=${certDN || ""} action=${action || ""} result=${result || ""} expiry=${expiry || ""}`,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "venafi",
  };
}

// Trustwave Managed Security / SpiderLabs WAF syslog
//   trustwave: src=<ip> dst=<ip> rule=... action=block|allow category=... reason=...
function parseTrustwave(line: string): NormalizedLog | null {
  if (!/trustwave|Trustwave|SpiderLabs|TWIMS/i.test(line)) return null;
  const srcIp = line.match(/\bsrc[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdst[=:\s]+([\d.]+)/i)?.[1];
  const rule = line.match(/\brule[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const isDeny = /block|deny|drop/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "trustwave",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[Trustwave] src=${srcIp || ""} dst=${dstIp || ""} rule=${rule || ""} action=${action || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "trustwave",
  };
}

// WALLIX Bastion PAM session audit
//   wallix: session_id=... user=... target=... protocol=SSH|RDP action=open|close|kill reason=...
function parseWALLIX(line: string): NormalizedLog | null {
  if (!/wallix|WALLIX|Bastion/i.test(line)) return null;
  if (!/session_id=|target=|protocol=(SSH|RDP|TELNET|FTP)|action=(open|close|kill)/i.test(line)) return null;
  const sessionId = line.match(/\bsession_id[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const target = line.match(/\btarget[=:\s]+([^\s,;]+)/i)?.[1];
  const protocol = line.match(/\bprotocol[=:\s]+(\w+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const isSuspicious = /kill|block|terminate|unauthor/i.test(action || line);
  return {
    timestamp: new Date(),
    source: "wallix-bastion",
    level: isSuspicious ? "warn" : "info",
    category: "authentication",
    message: `[WALLIX Bastion] user=${user || ""} target=${target || ""} proto=${protocol || ""} action=${action || ""}`,
    user,
    hostname: target,
    protocol,
    action: isSuspicious ? "deny" : "allow",
    rawLine: line,
    parserUsed: "wallix-bastion",
  };
}

// Sangfor Next-Gen Firewall / SSL VPN syslog
//   SangforNGFW: src_ip=... dst_ip=... policy_id=... action=permit|deny service=... threat=...
function parseSangfor(line: string): NormalizedLog | null {
  if (!/sangfor|SangFor|SANGFOR/i.test(line)) return null;
  const srcIp = line.match(/\bsrc_?ip[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdst_?ip[=:\s]+([\d.]+)/i)?.[1];
  const dstPort = line.match(/\bdst_?port[=:\s]+(\d+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const threat = line.match(/\bthreat[=:\s]+([^\s,;]+)/i)?.[1];
  const policy = line.match(/\bpolicy_?id[=:\s]+([^\s,;]+)/i)?.[1];
  const isDeny = /deny|drop|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "sangfor",
    level: isDeny ? "warn" : "info",
    category: threat ? "threat" : "firewall",
    message: `[Sangfor] src=${srcIp || ""} dst=${dstIp || ""}:${dstPort || ""} action=${action || ""} threat=${threat || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    port: dstPort ? parseInt(dstPort) : undefined,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "sangfor",
  };
}

// Hillstone Networks NIPS/NGFW syslog (text parsers already exist; this covers audit events)
// Alibaba Cloud ActionTrail / SLS audit event (text format)
//   aliyun|ActionTrail: eventName=... eventTime=... userAgent=... sourceIpAddress=... userIdentity.accountId=...
function parseAlibabaCloud(line: string): NormalizedLog | null {
  if (!/aliyun|alibaba|ActionTrail|AliyunLog|SLS/i.test(line)) return null;
  if (!/eventName=|eventTime=|sourceIpAddress=|userIdentity/i.test(line)) return null;
  const event = line.match(/\beventName[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsourceIpAddress[=:\s]+([\d.]+)/i)?.[1];
  const user = line.match(/\buserIdentity\.userName[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bprincipalId[=:\s]+([^\s,;]+)/i)?.[1];
  const region = line.match(/\bregion[=:\s]+([^\s,;]+)/i)?.[1];
  const isError = /error|fail|denied|unauthorized/i.test(line);
  return {
    timestamp: new Date(),
    source: "alibaba-cloud",
    level: isError ? "warn" : "info",
    category: "cloud",
    message: `[Alibaba Cloud] event=${event || ""} user=${user || ""} src=${srcIp || ""} region=${region || ""}`,
    sourceIp: srcIp,
    user,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "alibaba-cloud",
  };
}

// ── Batch 34 — Application Security, DevSecOps, SAST/DAST, Observability ──────

// Checkmarx SAST syslog
//   checkmarx: project=... query=... severity=... language=... status=...
function parseCheckmarxSyslog(line: string): NormalizedLog | null {
  if (!/\bcheckmarx\b/i.test(line)) return null;
  const project = line.match(/\bproject=([^\s,;]+)/i)?.[1];
  const query = line.match(/\bquery=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const language = line.match(/\blanguage=([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", info: "info",
  };
  const level = sevMap[(severity ?? "").toLowerCase()] ?? "info";
  return {
    timestamp: new Date(),
    source: "checkmarx",
    level,
    category: "application_security",
    message: `Checkmarx SAST: ${severity ?? "?"} ${query ?? "vulnerability"} in ${project ?? "project"}${language ? ` (${language})` : ""}${status ? ` — ${status}` : ""}`,
    rawLine: line,
    parserUsed: "checkmarx-syslog",
  };
}

// Gitleaks secrets detection syslog
//   gitleaks: rule=... file=... commit=... secret=... author=...
function parseGitLeaks(line: string): NormalizedLog | null {
  if (!/\bgitleaks\b/i.test(line)) return null;
  const rule = line.match(/\brule=([^\s,;]+)/i)?.[1];
  const file = line.match(/\bfile=([^\s,;]+)/i)?.[1];
  const commit = line.match(/\bcommit=([^\s,;]+)/i)?.[1];
  const author = line.match(/\bauthor=([^\s,;]+)/i)?.[1];
  const repo = line.match(/\brepo=([^\s,;]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "gitleaks",
    level: "warn",
    category: "secrets_detection",
    message: `Gitleaks: secret detected — rule "${rule ?? "unknown"}"${file ? ` in ${file}` : ""}${commit ? ` @ ${commit}` : ""}${author ? ` by ${author}` : ""}`,
    user: author,
    rawLine: line,
    parserUsed: "gitleaks",
  };
}

// Fortify SSC syslog
//   fortify: kingdom=... issue_type=... confidence=... severity=... analyzer=...
function parseFortifySyslog(line: string): NormalizedLog | null {
  if (!/\b(?:fortify|ssc\.microfocus|microfocus.*ssc)\b/i.test(line)) return null;
  const kingdom = line.match(/\bkingdom=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const issueType = line.match(/\bissue_type=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const analyzer = line.match(/\banalyzer=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info",
  };
  const level = sevMap[(severity ?? "").toLowerCase()] ?? "info";
  return {
    timestamp: new Date(),
    source: "fortify-ssc",
    level,
    category: "application_security",
    message: `Fortify: ${severity ?? "?"} ${issueType ?? "issue"} [${kingdom ?? "unknown"}]${analyzer ? ` (${analyzer})` : ""}`,
    rawLine: line,
    parserUsed: "fortify-syslog",
  };
}

// Dynatrace syslog problem event
//   dynatrace: problem_id=... severity=... title=... status=... entity=...
function parseDynatraceSyslog(line: string): NormalizedLog | null {
  if (!/\bdynatrace\b/i.test(line)) return null;
  const problemId = line.match(/\bproblem_id=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const title = line.match(/\btitle=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const entity = line.match(/\bentity(?:_name)?=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    availability: "error", error: "error", performance: "warn", resource_contention: "warn",
    custom_alert: "info", info: "info",
  };
  const level = sevMap[(severity ?? "").toLowerCase()] ?? "warn";
  return {
    timestamp: new Date(),
    source: "dynatrace",
    level,
    category: "observability",
    message: `Dynatrace: ${severity ?? "problem"} — ${title ?? problemId ?? "alert"}${status ? ` [${status}]` : ""}${entity ? ` on ${entity}` : ""}`,
    rawLine: line,
    parserUsed: "dynatrace-syslog",
  };
}

// ── Batch 33 — Email Security, PAM, Identity Providers, Cloud Security ────────

// Proofpoint TAP syslog/KV (distinct from existing JSON parseProofpointTAP)
//   proofpoint_tap: msg_id=... threat_type=... disposition=... sender=... recipient=...
function parseProofpointTAPSyslog(line: string): NormalizedLog | null {
  if (!/proofpoint.tap|proofpointTAP/i.test(line)) return null;
  if (line.trimStart().startsWith("{")) return null;
  const threatType = line.match(/\bthreat_type=([^\s,;]+)/i)?.[1];
  const disposition = line.match(/\bdisposition=([^\s,;]+)/i)?.[1];
  const sender = line.match(/\b(?:sender|from)=([^\s,;]+)/i)?.[1];
  const recipient = line.match(/\b(?:recipient|to)=([^\s,;]+)/i)?.[1];
  const subject = line.match(/\bsubject=([^;]+?)(?:;|$)/i)?.[1]?.trim();
  const srcIp = extractIPs(line)[0];
  return {
    timestamp: new Date(),
    source: "proofpoint-tap",
    level: threatType ? "warn" : "info",
    category: "email_security",
    message: `Proofpoint TAP: ${disposition ?? "detected"} ${threatType ?? "email"} from ${sender ?? "unknown"}${subject ? ` — ${subject}` : ""}`,
    sourceIp: srcIp,
    user: recipient,
    rawLine: line,
    parserUsed: "proofpoint-tap-syslog",
  };
}


// CyberArk PAS / EPV syslog
//   CyberArk: Safe=... Activity=... Requester=... Target Account=... Address=...
function parseCyberArkPAS(line: string): NormalizedLog | null {
  if (!/\bcyberark\b/i.test(line)) return null;
  const safe = line.match(/\bSafe=([^\s,;]+)/i)?.[1];
  const activity = line.match(/\bActivity=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const requester = line.match(/\b(?:Requester|User)=([^\s,;]+)/i)?.[1];
  const targetAcct = line.match(/\bTarget\s+Account=([^\s,;]+)/i)?.[1];
  const address = line.match(/\bAddress=([^\s,;]+)/i)?.[1];
  const srcIp = address ?? extractIPs(line)[0];
  const isPrivileged = /retrieve|check.?out|connect|access|used/i.test(activity ?? "");
  return {
    timestamp: new Date(),
    source: "cyberark-pas",
    level: isPrivileged ? "warn" : "info",
    category: "privileged_access",
    message: `CyberArk: ${activity ?? "activity"} by ${requester ?? "unknown"}${safe ? ` in Safe ${safe}` : ""}${targetAcct ? ` → ${targetAcct}` : ""}`,
    sourceIp: srcIp,
    user: requester,
    rawLine: line,
    parserUsed: "cyberark-pas",
  };
}

// BeyondTrust Privilege Management syslog
//   BeyondTrust: program=... authority=... status=... user=...
function parseBeyondTrustPM(line: string): NormalizedLog | null {
  if (!/\bbeyondtrust\b/i.test(line)) return null;
  const program = line.match(/\bprogram=([^\s,;]+)/i)?.[1];
  const authority = line.match(/\bauthority=([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,;]+)/i)?.[1];
  const policy = line.match(/\bpolicy=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const srcIp = extractIPs(line)[0];
  const isDenied = /deny|block|rejected/i.test(status ?? "");
  return {
    timestamp: new Date(),
    source: "beyondtrust-pm",
    level: isDenied ? "warn" : "info",
    category: "privileged_access",
    message: `BeyondTrust: ${status ?? "event"} for ${program ?? "program"} by ${user ?? "unknown"}${authority ? ` (authority: ${authority})` : ""}`,
    sourceIp: srcIp,
    user,
    rawLine: line,
    parserUsed: "beyondtrust-pm",
  };
}

// Thycotic / Delinea Secret Server syslog
//   thycotic: secretname=... action=... user=... result=...
function parseThycotic(line: string): NormalizedLog | null {
  if (!/\b(?:thycotic|delinea|secret.server)\b/i.test(line)) return null;
  const secretName = line.match(/\bsecretname=([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser(?:name)?=([^\s,;]+)/i)?.[1];
  const result = line.match(/\bresult=([^\s,;]+)/i)?.[1];
  const srcIp = extractIPs(line)[0];
  const isSensitive = /view|check.?out|retrieve|download/i.test(action ?? "");
  return {
    timestamp: new Date(),
    source: "thycotic",
    level: isSensitive ? "warn" : "info",
    category: "privileged_access",
    message: `Thycotic Secret Server: ${action ?? "action"} on ${secretName ?? "secret"} by ${user ?? "unknown"}${result ? ` — ${result}` : ""}`,
    sourceIp: srcIp,
    user,
    rawLine: line,
    parserUsed: "thycotic",
  };
}

// Ping Identity / PingFederate syslog
//   PingFederate: trackingId=... event=... status=... subject=... clientId=...
function parsePingIdentity(line: string): NormalizedLog | null {
  if (!/\b(?:pingfederate|pingidentity|ping.identity)\b/i.test(line)) return null;
  const trackingId = line.match(/\btrackingId=([^\s,;]+)/i)?.[1];
  const event = line.match(/\bevent=([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const subject = line.match(/\bsubject=([^\s,;]+)/i)?.[1];
  const clientId = line.match(/\bclient(?:Id|_id)=([^\s,;]+)/i)?.[1];
  const srcIp = extractIPs(line)[0];
  const isFail = /fail|error|denied/i.test(status ?? "");
  return {
    timestamp: new Date(),
    source: "ping-identity",
    level: isFail ? "warn" : "info",
    category: "authentication",
    message: `PingFederate: ${event ?? "auth event"} — ${status ?? "unknown"} for ${subject ?? clientId ?? "unknown"}`,
    sourceIp: srcIp,
    user: subject,
    rawLine: line,
    parserUsed: "ping-identity",
  };
}

// OneLogin syslog/KV (distinct from existing JSON parseOneLogin)
//   onelogin: event_type=... user_name=... ipaddr=... app_name=...
function parseOneLoginSyslog(line: string): NormalizedLog | null {
  if (!/\bonelogin\b/i.test(line)) return null;
  if (line.trimStart().startsWith("{")) return null;
  const eventType = line.match(/\bevent_type=([^\s,;]+)/i)?.[1];
  const userName = line.match(/\buser_name=([^\s,;]+)/i)?.[1];
  const ipAddr = line.match(/\bipaddr=([^\s,;]+)/i)?.[1] ?? extractIPs(line)[0];
  const appName = line.match(/\bapp_name=([^\s,;]+)/i)?.[1];
  const result = line.match(/\bresult=([^\s,;]+)/i)?.[1];
  const isFail = /fail|error|mfa.denied|throttled/i.test(eventType ?? "");
  return {
    timestamp: new Date(),
    source: "onelogin",
    level: isFail ? "warn" : "info",
    category: "authentication",
    message: `OneLogin: ${eventType ?? "event"} for ${userName ?? "unknown"}${appName ? ` on ${appName}` : ""}${result ? ` — ${result}` : ""}`,
    sourceIp: ipAddr,
    user: userName,
    rawLine: line,
    parserUsed: "onelogin-syslog",
  };
}

// ── Batch 32 — SOAR Platforms, Threat Intelligence, Dark Web Monitoring ──────

// Siemplify / Chronicle SOAR case creation syslog
//   siemplify: case_id=... severity=... rule_name=... environment=... analyst=...
function parseSiemplifySyslog(line: string): NormalizedLog | null {
  if (!/siemplify|Siemplify|chronicle.*soar|Chronicle.*SOAR/i.test(line)) return null;
  if (!/case_id=|rule_name=|siemplify_id=|alert_identifier=/i.test(line)) return null;
  const caseId = line.match(/\b(?:case_id|siemplify_id)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ruleName = line.match(/\brule_name[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const analyst = line.match(/\b(?:analyst|assigned_user)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const environment = line.match(/\benvironment[=:\s]+([^\s,;<>]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "siemplify",
    level,
    category: "security",
    message: `Siemplify SOAR: case=${caseId ?? "?"} rule=${ruleName ?? "?"} [${severity ?? "?"}] status=${status ?? "?"}${analyst ? ` analyst=${analyst}` : ""}`,
    user: analyst,
    action: status,
    rawLine: line,
    parserUsed: "siemplify",
  };
}

// Torq security automation workflow syslog
//   torq: workflow=... trigger=... status=... action_taken=... entity=...
function parseTorqSyslog(line: string): NormalizedLog | null {
  if (!/torq|Torq/i.test(line)) return null;
  if (!/workflow=|trigger=|torq_id=|workflow_name=/i.test(line)) return null;
  const workflow = line.match(/\b(?:workflow|workflow_name)[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const trigger = line.match(/\btrigger[=:\s]+([^\s,;<>]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;<>]+)/i)?.[1];
  const actionTaken = line.match(/\baction_taken[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const entity = line.match(/\bentity[=:\s]+([^\s,;<>]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "torq",
    level: /failed|error/i.test(status ?? "") ? "warn" : "info",
    category: "security",
    message: `Torq: ${workflow ?? "workflow"} trigger=${trigger ?? "?"} status=${status ?? "?"}${actionTaken ? ` action=${actionTaken}` : ""}${entity ? ` entity=${entity}` : ""}`,
    action: status,
    rawLine: line,
    parserUsed: "torq",
  };
}

// IBM Resilient (IBM Security QRadar SOAR) incident syslog
//   resilient: incident_id=... severity=... type=... status=... owner=... summary=...
function parseIBMResilientSyslog(line: string): NormalizedLog | null {
  if (!/resilient|Resilient|ibm.*soar|IBM.*SOAR|qradar.*soar/i.test(line)) return null;
  if (!/incident_id=|resilient_id=|incident.*type=|incident.*status=/i.test(line)) return null;
  const incidentId = line.match(/\b(?:incident_id|resilient_id)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const incidentType = line.match(/\b(?:incident_type|type)[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;<>]+)/i)?.[1];
  const owner = line.match(/\bowner[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "ibm-resilient",
    level,
    category: "security",
    message: `IBM Resilient SOAR: incident=${incidentId ?? "?"} type=${incidentType ?? "?"} [${severity ?? "?"}] status=${status ?? "?"}${owner ? ` owner=${owner}` : ""}`,
    user: owner,
    action: status,
    rawLine: line,
    parserUsed: "ibm-resilient",
  };
}

// RSA Archer GRC platform syslog
//   archer: record_id=... application=... field_name=... value=... modified_by=...
function parseArcherRSA(line: string): NormalizedLog | null {
  if (!/archer|Archer|RSA.*Archer/i.test(line)) return null;
  if (!/record_id=|application=|archer_id=|tracking_id=/i.test(line)) return null;
  const recordId = line.match(/\b(?:record_id|archer_id|tracking_id)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const application = line.match(/\b(?:application|app)[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const fieldName = line.match(/\bfield_name[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const modifiedBy = line.match(/\b(?:modified_by|owner|user)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "rsa-archer",
    level: "info",
    category: "audit",
    message: `RSA Archer GRC: ${application ?? "?"} record=${recordId ?? "?"}${fieldName ? ` field=${fieldName}` : ""}${modifiedBy ? ` by=${modifiedBy}` : ""}`,
    user: modifiedBy,
    rawLine: line,
    parserUsed: "rsa-archer",
  };
}

// Flashpoint threat intelligence syslog alert
//   flashpoint: alert_type=... community=... keyword=... source=... severity=...
function parseFlashpoint(line: string): NormalizedLog | null {
  if (!/flashpoint|Flashpoint/i.test(line)) return null;
  if (!/alert_type=|community=|flashpoint_id=|source_site=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const community = line.match(/\bcommunity[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const keyword = line.match(/\bkeyword[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const sourceSite = line.match(/\bsource_site[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "flashpoint",
    level,
    category: "threat_intel",
    message: `Flashpoint: ${alertType ?? "alert"} [${severity ?? "?"}] community=${community ?? "?"} keyword=${keyword ?? "?"} source=${sourceSite ?? "?"}`,
    action: alertType,
    rawLine: line,
    parserUsed: "flashpoint",
  };
}

// Cybersixgill dark web intelligence syslog alert
//   cybersixgill: alert_name=... actor=... site=... keyword=... severity=... type=...
function parseCybersixgill(line: string): NormalizedLog | null {
  if (!/cybersixgill|Cybersixgill|sixgill/i.test(line)) return null;
  if (!/alert_name=|actor=|sixgill_id=|site_type=/i.test(line)) return null;
  const alertName = line.match(/\balert_name[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const actor = line.match(/\bactor[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const site = line.match(/\b(?:site|site_type)[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const keyword = line.match(/\bkeyword[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "cybersixgill",
    level,
    category: "threat_intel",
    message: `Cybersixgill: ${alertName ?? "alert"} [${severity ?? "?"}] actor=${actor ?? "?"} site=${site ?? "?"} keyword=${keyword ?? "?"}`,
    rawLine: line,
    parserUsed: "cybersixgill",
  };
}

// Anomali ThreatStream intelligence platform syslog
//   anomali: intelligence_type=... indicator=... confidence=... severity=... tags=...
function parseAnomaili(line: string): NormalizedLog | null {
  if (!/anomali|Anomali|threatstream|ThreatStream/i.test(line)) return null;
  if (!/intelligence_type=|indicator=|anomali_id=|tlp=|confidence=/i.test(line)) return null;
  const intelType = line.match(/\bintelligence_type[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const indicator = line.match(/\bindicator[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const confidence = line.match(/\bconfidence[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const tlp = line.match(/\btlp[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "anomali",
    level,
    category: "threat_intel",
    message: `Anomali ThreatStream: ${intelType ?? "intel"} indicator=${indicator ?? "?"} confidence=${confidence ?? "?"} [${severity ?? "?"}]${tlp ? ` TLP=${tlp}` : ""}`,
    rawLine: line,
    parserUsed: "anomali",
  };
}

// ThreatQ threat intelligence platform syslog
//   threatq: event_type=... indicator=... score=... status=... source=...
function parseThreatQ(line: string): NormalizedLog | null {
  if (!/threatq|ThreatQ|threat.*quotient/i.test(line)) return null;
  if (!/event_type=|indicator=|threatq_id=|indicator_type=/i.test(line)) return null;
  const eventType = line.match(/\bevent_type[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const indicator = line.match(/\bindicator[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const score = line.match(/\bscore[=:\s]+([\d.]+)/i)?.[1];
  const indicatorType = line.match(/\bindicator_type[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const scoreNum = score ? Number(score) : 0;
  const level: "error" | "warn" | "info" = scoreNum >= 8 ? "error" : scoreNum >= 5 ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "threatq",
    level,
    category: "threat_intel",
    message: `ThreatQ: ${eventType ?? "event"} indicator=${indicator ?? "?"} type=${indicatorType ?? "?"} score=${score ?? "?"} status=${status ?? "?"}`,
    rawLine: line,
    parserUsed: "threatq",
  };
}

// ── Batch 31 — IoT/OT Security, NAC, Trellix NX/ETP, Breach Simulation, Mandiant ──

// Armis Asset Intelligence & Security Platform syslog
//   armis: alert_title=... severity=... device_name=... ip=... category=...
function parseArmisSyslog(line: string): NormalizedLog | null {
  if (!/\barmis\b|Armis/i.test(line)) return null;
  if (!/alert_title=|device_name=|armis_id=|device_type=/i.test(line)) return null;
  const title = line.match(/\balert_title[=:\s]+([^\s,;<>"]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const deviceName = line.match(/\bdevice_name[=:\s]+([^\s,;<>]+)/i)?.[1];
  const deviceType = line.match(/\bdevice_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ipAddr = line.match(/\b(?:ip|device_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const category = line.match(/\bcategory[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "armis",
    level,
    category: "asset_management",
    message: `Armis: ${title ?? "alert"} [${severity ?? "?"}] device=${deviceName ?? "?"} type=${deviceType ?? "?"}${category ? ` category=${category}` : ""}`,
    sourceIp: ipAddr,
    hostname: deviceName,
    rawLine: line,
    parserUsed: "armis",
  };
}

// Asimily Medical IoT Security syslog alert
//   asimily: alert_type=... device=... department=... ip=... cve=... severity=...
function parseAsimilySyslog(line: string): NormalizedLog | null {
  if (!/asimily|Asimily/i.test(line)) return null;
  if (!/alert_type=|device_category=|asimily_id=|device_class=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const device = line.match(/\bdevice(?:_name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const department = line.match(/\b(?:department|location)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ipAddr = line.match(/\b(?:ip|device_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const cve = line.match(/\bCVE-[\d-]+/i)?.[0];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "asimily",
    level,
    category: "asset_management",
    message: `Asimily Medical IoT: ${alertType ?? "alert"} device=${device ?? "?"} [${severity ?? "?"}]${department ? ` dept=${department}` : ""}${cve ? ` ${cve}` : ""}`,
    sourceIp: ipAddr,
    hostname: device,
    rawLine: line,
    parserUsed: "asimily",
  };
}

// FortiNAC Network Access Control syslog event
//   fortinac: event_type=... host=... mac=... ip=... user=... action=...
function parseFortinac(line: string): NormalizedLog | null {
  if (!/fortinac|FortiNAC/i.test(line)) return null;
  if (!/event_type=|mac=|host_name=|fortinac.*id=|nac.*event/i.test(line)) return null;
  const eventType = line.match(/\bevent_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const host = line.match(/\bhost(?:_name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const mac = line.match(/\bmac[=:\s]+([0-9a-fA-F:.-]+)/i)?.[1];
  const ipAddr = line.match(/\b(?:ip|src_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+([^\s,;<>]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const policy = line.match(/\bpolicy[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /quarantine|block|deny|isolate/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "fortinac",
    level,
    category: "authentication",
    message: `FortiNAC: ${eventType ?? "event"} host=${host ?? mac ?? "?"} user=${user ?? "?"} action=${action ?? "?"}${policy ? ` policy=${policy}` : ""}`,
    sourceIp: ipAddr,
    user,
    hostname: host,
    action,
    rawLine: line,
    parserUsed: "fortinac",
  };
}

// Trellix Network Security (formerly FireEye NX) IPS/malware syslog
//   trellix-nx: alert_type=... severity=... src_ip=... dst_ip=... malware=... action=...
function parseTrellixNX(line: string): NormalizedLog | null {
  if (!/trellix.*nx|trellix.*network|FireEye.*NX|fireeye.*network/i.test(line)) return null;
  if (!/alert_type=|malware=|cnc_host=|protocol=|signature=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const malware = line.match(/\bmalware[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const srcIp = line.match(/\bsrc(?:_ip)?[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const dstIp = line.match(/\bdst(?:_ip)?[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const protocol = line.match(/\bprotocol[=:\s]+([^\s,;<>]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "trellix-nx",
    level,
    category: "network",
    message: `Trellix NX: ${alertType ?? "alert"} [${severity ?? "?"}] malware=${malware ?? "?"} src=${srcIp ?? "?"} dst=${dstIp ?? "?"} action=${action ?? "?"}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    protocol,
    action,
    rawLine: line,
    parserUsed: "trellix-nx",
  };
}

// Trellix Email Threat Prevention (formerly FireEye ETP) syslog
//   trellix-etp: from=... to=... subject=... url=... threat=... action=... sender_ip=...
function parseTrellixETP(line: string): NormalizedLog | null {
  if (!/trellix.*etp|trellix.*email|FireEye.*ETP|fireeye.*email/i.test(line)) return null;
  if (!/from=|to=|threat=|smtp.*threat|mail.*threat|etp.*alert/i.test(line)) return null;
  const from = line.match(/\bfrom[=:\s]+([^\s,;<>]+)/i)?.[1];
  const to = line.match(/\bto[=:\s]+([^\s,;<>]+)/i)?.[1];
  const threat = line.match(/\bthreat[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const senderIp = line.match(/\b(?:sender_ip|src_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const url = line.match(/\burl[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /malware|phish/i.test(threat ?? "") ? "error" : "warn";
  return {
    timestamp: new Date(),
    source: "trellix-etp",
    level,
    category: "email",
    message: `Trellix ETP: ${threat ?? "threat"} from=${from ?? "?"} to=${to ?? "?"} action=${action ?? "?"}${url ? ` url=${url}` : ""}`,
    sourceIp: senderIp,
    user: to,
    action,
    rawLine: line,
    parserUsed: "trellix-etp",
  };
}

// AttackIQ Breach & Attack Simulation syslog result
//   attackiq: scenario=... technique=... result=pass|fail test_id=... severity=...
function parseAttackIQ(line: string): NormalizedLog | null {
  if (!/attackiq|AttackIQ|attack.*simulation|breach.*attack/i.test(line)) return null;
  if (!/scenario=|technique=|test_id=|attackiq_id=|result=/i.test(line)) return null;
  const scenario = line.match(/\bscenario[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const technique = line.match(/\btechnique[=:\s]+([^\s,;<>]+)/i)?.[1];
  const result = line.match(/\bresult[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const testId = line.match(/\b(?:test_id|attackiq_id)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const isFail = /fail|blocked|detected/i.test(result ?? "");
  return {
    timestamp: new Date(),
    source: "attackiq",
    level: isFail ? "warn" : "info",
    category: "security",
    message: `AttackIQ BAS: ${scenario ?? "test"} technique=${technique ?? "?"} result=${result ?? "?"} [${severity ?? "?"}]${testId ? ` id=${testId}` : ""}`,
    action: result,
    rawLine: line,
    parserUsed: "attackiq",
  };
}

// SafeBreach Security Control Validation syslog result
//   safebreach: test_name=... tactic=... attack_vector=... result=blocked|passed|not_blocked
function parseSafeBreach(line: string): NormalizedLog | null {
  if (!/safebreach|SafeBreach/i.test(line)) return null;
  if (!/test_name=|attack_vector=|safebreach_id=|result=/i.test(line)) return null;
  const testName = line.match(/\btest_name[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const tactic = line.match(/\btactic[=:\s]+([^\s,;<>]+)/i)?.[1];
  const attackVector = line.match(/\battack_vector[=:\s]+([^\s,;<>]+)/i)?.[1];
  const result = line.match(/\bresult[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const isNotBlocked = /not_blocked|passed.*through|undetected/i.test(result ?? "");
  return {
    timestamp: new Date(),
    source: "safebreach",
    level: isNotBlocked ? "error" : "info",
    category: "security",
    message: `SafeBreach: ${testName ?? "test"} tactic=${tactic ?? "?"} vector=${attackVector ?? "?"} result=${result ?? "?"}${isNotBlocked ? " [CONTROL GAP]" : ""}`,
    action: result,
    rawLine: line,
    parserUsed: "safebreach",
  };
}

// Mandiant Advantage / Google Threat Intelligence syslog alert
//   mandiant: alert_type=... indicator=... confidence=... severity=... threat_actor=...
function parseMandiantSyslog(line: string): NormalizedLog | null {
  if (!/mandiant|Mandiant|google.*threat.*intel/i.test(line)) return null;
  if (!/alert_type=|indicator=|threat_actor=|mandiant_id=|confidence=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const indicator = line.match(/\bindicator[=:\s]+([^\s,;<>]+)/i)?.[1];
  const confidence = line.match(/\bconfidence[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const threatActor = line.match(/\bthreat_actor[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "mandiant",
    level,
    category: "threat_intel",
    message: `Mandiant: ${alertType ?? "alert"} indicator=${indicator ?? "?"} actor=${threatActor ?? "?"} confidence=${confidence ?? "?"} [${severity ?? "?"}]`,
    action: alertType,
    rawLine: line,
    parserUsed: "mandiant",
  };
}

// ── Batch 30 — Data Governance, IGA, SIEM Platforms, Asset Management ────────

// Varonis DatAdvantage / DatAlert syslog alert
//   varonis: alert_name=... severity=... user=... path=... action=... ip=...
function parseVaronisSyslog(line: string): NormalizedLog | null {
  if (!/varonis|Varonis|DatAlert|DatAdvantage/i.test(line)) return null;
  if (!/alert_name=|alert_id=|varonis.*alert|DatAlert:/i.test(line)) return null;
  const alertName = line.match(/\balert_name[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const user = line.match(/\b(?:by_user|user|username)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const path = line.match(/\b(?:path|file_path|resource)[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src_ip|ip|source_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "varonis",
    level,
    category: "data_access",
    message: `Varonis DatAlert: ${alertName ?? "alert"} [${severity ?? "?"}] user=${user ?? "?"} action=${action ?? "?"}${path ? ` path=${path}` : ""}`,
    sourceIp: srcIp,
    user,
    action,
    rawLine: line,
    parserUsed: "varonis",
  };
}

// Netwrix Auditor syslog event
//   netwrix: object_type=... action=... where=... who=... object_name=... what=...
function parseNetwrixSyslog(line: string): NormalizedLog | null {
  if (!/netwrix|Netwrix/i.test(line)) return null;
  if (!/object_type=|action=|who=|object_name=|where=/i.test(line)) return null;
  const objectType = line.match(/\bobject_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const who = line.match(/\bwho[=:\s]+([^\s,;<>]+)/i)?.[1];
  const where = line.match(/\bwhere[=:\s]+([^\s,;<>]+)/i)?.[1];
  const objectName = line.match(/\bobject_name[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const what = line.match(/\bwhat[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /remove|delete|failed|modified/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "netwrix",
    level,
    category: "audit",
    message: `Netwrix Auditor: ${action ?? "event"} [${objectType ?? "?"}] who=${who ?? "?"} where=${where ?? "?"} object=${objectName ?? "?"}${what ? ` what=${what}` : ""}`,
    user: who,
    hostname: where,
    action,
    rawLine: line,
    parserUsed: "netwrix",
  };
}

// IBM z/OS RACF mainframe security audit syslog
//   RACF: IRR... USER=JDOE RACF 0A4 JOB(JDOE123) APPL=CICS ACCESS=READ RESOURCE=FILE.PROD
function parseIBMRACF(line: string): NormalizedLog | null {
  if (!/\bRACF\b|ICH70001I|ICH408I|IRR010I|RACF.*VIOLATION|RACF.*ATTEMPT/i.test(line)) return null;
  if (!/\bUSER=|\bRESSOURCE=|\bRESOURCE=|\bACCESS=|RACF/i.test(line)) return null;
  const user = line.match(/\bUSER=([^\s,;<>]+)/i)?.[1];
  const resource = line.match(/\b(?:RESOURCE|RESSOURCE)=([^\s,;<>]+)/i)?.[1];
  const access = line.match(/\bACCESS=([^\s,;<>]+)/i)?.[1];
  const job = line.match(/\bJOB\(([^)]+)\)/)?.[1];
  const appl = line.match(/\bAPPL=([^\s,;<>]+)/i)?.[1];
  const msgId = line.match(/\b(ICH\w+|IRR\w+)\b/)?.[1];
  const isViolation = /VIOLATION|ATTEMPT|DENIED|FAILED/i.test(line);
  return {
    timestamp: new Date(),
    source: "ibm-racf",
    level: isViolation ? "error" : "info",
    category: "authentication",
    message: `IBM RACF${msgId ? ` [${msgId}]` : ""}: user=${user ?? "?"} resource=${resource ?? "?"} access=${access ?? "?"}${job ? ` job=${job}` : ""}${appl ? ` appl=${appl}` : ""}${isViolation ? " [VIOLATION]" : ""}`,
    user,
    action: access,
    rawLine: line,
    parserUsed: "ibm-racf",
  };
}

// IBM Guardium Database Activity Monitoring syslog policy violation
//   guardium: PolicyViolation: policy=... category=... user=... db=... server=... query_hash=...
function parseIBMGuardiumSyslog(line: string): NormalizedLog | null {
  if (!/guardium|Guardium|IBM.*Guardium/i.test(line)) return null;
  if (!/PolicyViolation|policy_name=|category_name=|server_hostname=|db_user=/i.test(line)) return null;
  const policy = line.match(/\b(?:policy_name|PolicyViolation)[=:\s]+([^\s,;<>"]+)/i)?.[1];
  const category = line.match(/\bcategory_name[=:\s]+([^\s,;<>"]+)/i)?.[1];
  const dbUser = line.match(/\bdb_user[=:\s]+([^\s,;<>"]+)/i)?.[1];
  const serverHost = line.match(/\bserver_hostname[=:\s]+([^\s,;<>"]+)/i)?.[1];
  const clientIp = line.match(/\bclient_ip[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>"]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "ibm-guardium",
    level,
    category: "database",
    message: `IBM Guardium: ${policy ?? "policy violation"} [${category ?? "?"}] user=${dbUser ?? "?"} server=${serverHost ?? "?"}`,
    sourceIp: clientIp,
    user: dbUser,
    hostname: serverHost,
    rawLine: line,
    parserUsed: "ibm-guardium",
  };
}

// ArcSight CEF (Common Event Format) syslog — generic CEF parser
//   CEF:0|Vendor|Product|Version|SignatureId|Name|Severity| key=value key2=value2 ...
function parseArcSightCEF(line: string): NormalizedLog | null {
  if (!/^(?:\w+\s+\d+\s+[\d:]+\s+\S+\s+)?CEF:\d+\|/i.test(line)) return null;
  const cefMatch = line.match(/CEF:\d+\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(\d+)\|(.*)/);
  if (!cefMatch) return null;
  const [, vendor, product, , sigId, eventName, severity, extensions] = cefMatch;
  const ext: Record<string, string> = {};
  extensions.replace(/(\w+)=([^\s]+(?:\s+(?!\w+=)[^\s]+)*)/g, (_, k, v) => { ext[k] = v; return ""; });
  const srcIp = ext.src ?? ext.sourceAddress ?? ext.saddr;
  const dstIp = ext.dst ?? ext.destinationAddress ?? ext.daddr;
  const dstPort = ext.dpt ?? ext.destinationPort;
  const user = ext.suser ?? ext.duser ?? ext.sourceUserName ?? ext.destinationUserName;
  const action = ext.act ?? ext.deviceAction;
  const outcome = ext.outcome ?? ext.Outcome;
  const sev = Number(severity);
  const level: "error" | "warn" | "info" = sev >= 7 ? "error" : sev >= 4 ? "warn" : "info";
  return {
    timestamp: ext.rt ? new Date(Number(ext.rt)) : new Date(),
    source: `${vendor}/${product}`.toLowerCase().replace(/\s+/g, "-"),
    level,
    category: "security",
    message: `CEF [${vendor}/${product}] ${eventName}${action ? ` action=${action}` : ""}${outcome ? ` outcome=${outcome}` : ""} sig=${sigId}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    port: dstPort ? Number(dstPort) : undefined,
    user,
    action: action ?? outcome,
    rawLine: line,
    parserUsed: "arcsight-cef",
  };
}

// Silverfort zero trust MFA / risk-based auth syslog
//   silverfort: user=... resource=... protocol=... risk=... action=... reason=...
function parseSilverfortSyslog(line: string): NormalizedLog | null {
  if (!/silverfort|Silverfort/i.test(line)) return null;
  if (!/resource=|risk=|mfa_required=|silverfort_policy=/i.test(line)) return null;
  const user = line.match(/\buser[=:\s]+([^\s,;<>]+)/i)?.[1];
  const resource = line.match(/\bresource[=:\s]+([^\s,;<>]+)/i)?.[1];
  const risk = line.match(/\brisk[=:\s]+([^\s,;<>]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const protocol = line.match(/\bprotocol[=:\s]+([^\s,;<>]+)/i)?.[1];
  const reason = line.match(/\breason[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src_ip|source_ip|ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /high|critical/i.test(risk ?? "") ? "error" : /medium/i.test(risk ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "silverfort",
    level,
    category: "authentication",
    message: `Silverfort: ${action ?? "event"} user=${user ?? "?"} resource=${resource ?? "?"} risk=${risk ?? "?"} protocol=${protocol ?? "?"}${reason ? ` reason=${reason}` : ""}`,
    sourceIp: srcIp,
    user,
    action,
    rawLine: line,
    parserUsed: "silverfort",
  };
}

// Saviynt Identity Governance & Administration syslog
//   saviynt: task_type=... endpoint=... status=... username=... access_name=... risk_score=...
function parseSaviyntSyslog(line: string): NormalizedLog | null {
  if (!/saviynt|Saviynt/i.test(line)) return null;
  if (!/task_type=|endpoint=|access_name=|saviynt_id=|certificationid=/i.test(line)) return null;
  const taskType = line.match(/\btask_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const endpoint = line.match(/\bendpoint[=:\s]+([^\s,;<>]+)/i)?.[1];
  const username = line.match(/\b(?:username|user)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const accessName = line.match(/\baccess_name[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const riskScore = line.match(/\brisk_score[=:\s]+([\d.]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = riskScore && Number(riskScore) >= 75 ? "error" : riskScore && Number(riskScore) >= 50 ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "saviynt",
    level,
    category: "identity",
    message: `Saviynt IGA: ${taskType ?? "event"} user=${username ?? "?"} access=${accessName ?? "?"} endpoint=${endpoint ?? "?"} status=${status ?? "?"}${riskScore ? ` risk=${riskScore}` : ""}`,
    user: username,
    action: status,
    rawLine: line,
    parserUsed: "saviynt",
  };
}

// Oracle Database Unified Audit syslog (SQL*Plus / Audit Trail)
//   oracle: AUDIT_TYPE=STANDARD DB_USER=SCOTT OS_USER=oracle ACTION=SELECT OBJECT_NAME=EMPLOYEES
function parseOracleDBAudit(line: string): NormalizedLog | null {
  if (!/\bORACLE\b|ORA-\d{5}|AUDIT.*ORACLE|db_type=oracle|oracle.*audit/i.test(line)) return null;
  if (!/AUDIT_TYPE=|DB_USER=|OBJECT_NAME=|ACTION_NAME=|ACTION=/i.test(line)) return null;
  const auditType = line.match(/\bAUDIT_TYPE[=:\s]+([^\s,;<>]+)/i)?.[1];
  const dbUser = line.match(/\bDB_USER[=:\s]+([^\s,;<>]+)/i)?.[1];
  const osUser = line.match(/\bOS_USER[=:\s]+([^\s,;<>]+)/i)?.[1];
  const action = line.match(/\b(?:ACTION_NAME|ACTION)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const objectName = line.match(/\bOBJECT_NAME[=:\s]+([^\s,;<>]+)/i)?.[1];
  const returnCode = line.match(/\bRETURN_CODE[=:\s]+(\d+)/i)?.[1];
  const hostName = line.match(/\b(?:DB_HOST|HOSTNAME)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const isFailed = returnCode && returnCode !== "0";
  return {
    timestamp: new Date(),
    source: hostName ?? "oracle-db",
    level: isFailed ? "warn" : "info",
    category: "database",
    message: `Oracle Audit [${auditType ?? "?"}]: ${action ?? "?"} on ${objectName ?? "?"} by ${dbUser ?? "?"}${osUser ? ` (os=${osUser})` : ""}${returnCode ? ` rc=${returnCode}` : ""}`,
    user: dbUser,
    hostname: hostName,
    rawLine: line,
    parserUsed: "oracle-db-audit",
  };
}

// ── Batch 29 — Microsoft Products: PowerShell, AMSI, AppLocker, BitLocker, WMI, SCCM, WSUS, RDS ──

// Windows PowerShell Script Block Logging (EventID 4103/4104/4105/4106) syslog text
//   EventID=4104 Computer=HOST01 ScriptBlockText=<base64 or powershell code>
function parseWindowsPowerShell(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  if (![4103, 4104, 4105, 4106].includes(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const scriptBlock = line.match(/\bScriptBlockText[=:\s]+(.+?)(?:\s+ScriptBlockId=|$)/i)?.[1]?.trim();
  const scriptId = line.match(/\bScriptBlockId[=:\s]+([^\s,;<>]+)/i)?.[1];
  const user = line.match(/\b(?:SubjectUserName|UserId)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const path = line.match(/\bPath[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const isSuspicious = scriptBlock && /invoke-expression|iex\s|download|net\.webclient|start-process.*bypass|encodedcommand|-enc\s|mimikatz|sekurlsa|invoke-mimikatz|get-credential|add-type.*dll|reflection\.assembly|bypass.*executionpolicy/i.test(scriptBlock);
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: isSuspicious ? "error" : "warn",
    category: "process",
    message: `[EventID ${eid}] PowerShell script block${path ? ` path=${path}` : ""}${scriptBlock ? ` script=${scriptBlock.substring(0, 100)}` : ""}${isSuspicious ? " [SUSPICIOUS]" : ""}`,
    user,
    hostname: computer,
    rawLine: line,
    parserUsed: "win-powershell",
  };
}

// Windows AMSI (Antimalware Scan Interface) detection syslog (EventID 1116 in AMSI provider)
//   EventID=1116 ContentName=Trojan:Script/... Content=<script> ScanResult=1 Computer=HOST01
function parseWindowsAMSI(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  if (![1116, 1117, 1118, 1119, 1120].includes(eid)) return null;
  if (!/amsi|ContentName=|ScanResult=|antimalware.*scan/i.test(line)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const contentName = line.match(/\bContentName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const scanResult = line.match(/\bScanResult[=:\s]+(\d+)/i)?.[1];
  const provider = line.match(/\bProviderName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const isBlocked = scanResult === "1";
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: isBlocked ? "error" : "warn",
    category: "endpoint",
    message: `[EventID ${eid}] AMSI detection: ${contentName ?? "unknown"} result=${scanResult ?? "?"} provider=${provider ?? "?"}`,
    hostname: computer,
    action: isBlocked ? "block" : "detect",
    rawLine: line,
    parserUsed: "win-amsi",
  };
}

// Windows AppLocker application control syslog (EventID 8003/8004/8006/8007)
//   EventID=8004 PolicyName=EXE Computer=HOST01 TargetUser=DOMAIN\user FilePath=C:\...
function parseWindowsAppLocker(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  if (![8003, 8004, 8006, 8007, 8022, 8025].includes(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const filePath = line.match(/\b(?:FilePath|PackageName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const policyName = line.match(/\b(?:PolicyName|RuleCollection)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const user = line.match(/\b(?:TargetUser|SubjectUserName|UserName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const fqbn = line.match(/\bFqbn[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const isBlocked = [8004, 8007, 8025].includes(eid);
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: isBlocked ? "warn" : "info",
    category: "process",
    message: `[EventID ${eid}] AppLocker ${isBlocked ? "BLOCKED" : "audited"}: ${filePath ?? fqbn ?? "?"} policy=${policyName ?? "?"} user=${user ?? "?"}`,
    user,
    hostname: computer,
    action: isBlocked ? "block" : "allow",
    rawLine: line,
    parserUsed: "win-applocker",
  };
}

// Windows BitLocker Drive Encryption event syslog (EventID 768/769/770/784/785)
//   EventID=784 VolumeMountPoint=C: KeyProtectorType=RecoveryPassword Computer=HOST01
function parseWindowsBitLocker(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const BL_EIDS = new Set([768,769,770,771,772,773,774,775,776,780,781,782,783,784,785,786,787,788,789,790,791,792,793]);
  if (!BL_EIDS.has(eid)) return null;
  if (!/bitlocker|BitLocker|VolumeMountPoint=|KeyProtector|FveVolume/i.test(line)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const volume = line.match(/\b(?:VolumeMountPoint|Volume)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const keyProtector = line.match(/\bKeyProtectorType[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const isAlert = [768, 769, 779, 780].includes(eid);
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: isAlert ? "warn" : "info",
    category: "system",
    message: `[EventID ${eid}] BitLocker event${volume ? ` volume=${volume}` : ""}${keyProtector ? ` protector=${keyProtector}` : ""}`,
    hostname: computer,
    rawLine: line,
    parserUsed: "win-bitlocker",
  };
}

// Windows WMI activity / subscription events (EventID 19/20/21 - persistence indicator)
//   EventID=19 Namespace=root\subscription Operation=WMI ActivityId=... Consumer=CommandLineEvent
function parseWindowsWMI(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const WMI_EIDS = new Set([19, 20, 21, 5857, 5858, 5859, 5860, 5861]);
  if (!WMI_EIDS.has(eid)) return null;
  if (!/wmi|WMI|root.subscription|ConsumerName=|Consumer=/i.test(line)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const consumer = line.match(/\b(?:ConsumerName|Consumer)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const namespace = line.match(/\bNamespace[=:\s]+([^\s,;<>]+)/i)?.[1];
  const query = line.match(/\bQuery[=:\s]+(.+?)(?:\s+\w+=|$)/i)?.[1]?.trim();
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const isPersist = [19, 20, 21, 5861].includes(eid);
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: isPersist ? "error" : "warn",
    category: isPersist ? "persistence" : "system",
    message: `[EventID ${eid}] WMI ${isPersist ? "subscription (PERSISTENCE)" : "activity"}${namespace ? ` ns=${namespace}` : ""}${consumer ? ` consumer=${consumer}` : ""}${query ? ` query=${query.substring(0, 80)}` : ""}`,
    hostname: computer,
    rawLine: line,
    parserUsed: "win-wmi",
  };
}

// Microsoft SCCM / Configuration Manager client log (syslog text)
//   SCCM: CcmMessaging: Outgoing message ... PackageID=ABC00001 ProgramID=...
function parseSCCM(line: string): NormalizedLog | null {
  if (!/sccm|SCCM|configmgr|ConfigMgr|CcmExec|CcmMessaging|SMS_EXECUTIVE|SMSCM/i.test(line)) return null;
  if (!/PackageID=|DeploymentID=|ContentID=|PolicyAgentID=|CcmMessaging|SMSCM/i.test(line)) return null;
  const packageId = line.match(/\bPackageID[=:\s]+([^\s,;<>]+)/i)?.[1];
  const deploymentId = line.match(/\bDeploymentID[=:\s]+([^\s,;<>]+)/i)?.[1];
  const contentId = line.match(/\bContentID[=:\s]+([^\s,;<>]+)/i)?.[1];
  const computer = line.match(/\b(?:Computer|ClientName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bSeverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /error|critical/i.test(severity ?? "") ? "error" : /warn/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: computer ?? "sccm",
    level,
    category: "system",
    message: `SCCM: ${deploymentId ?? packageId ?? contentId ?? "event"} ${line.substring(0, 100)}`,
    hostname: computer,
    rawLine: line,
    parserUsed: "sccm",
  };
}

// Windows Server Update Services (WSUS) event syslog text
//   WSUS: approved ApprovedUpdates=12 DeclinedUpdates=3 NotApprovedUpdates=5
function parseWSUS(line: string): NormalizedLog | null {
  if (!/wsus|WSUS|SoftwareDistribution|wuauserv|Windows Update|WindowsUpdate/i.test(line)) return null;
  if (!/ApprovedUpdates=|UpdateID=|ClientId=|TargetGroupId=|superseded/i.test(line)) return null;
  const updateId = line.match(/\bUpdateID[=:\s]+([^\s,;<>]+)/i)?.[1];
  const clientId = line.match(/\bClientId[=:\s]+([^\s,;<>]+)/i)?.[1];
  const approved = line.match(/\bApprovedUpdates[=:\s]+(\d+)/i)?.[1];
  const severity = line.match(/\bSeverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const computer = line.match(/\b(?:Computer|ClientName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /error|fail/i.test(severity ?? "") ? "error" : "info";
  return {
    timestamp: new Date(),
    source: computer ?? "wsus",
    level,
    category: "system",
    message: `WSUS: ${updateId ? `update=${updateId}` : approved ? `approved=${approved}` : "event"} ${clientId ? `client=${clientId}` : ""}`,
    hostname: computer,
    rawLine: line,
    parserUsed: "wsus",
  };
}

// Windows Remote Desktop Services (RDS/Terminal Services) event log (syslog text)
//   RDS: EventID=4778 Computer=RDSH01 SessionName=RDP-Tcp AccountName=user IpAddress=1.2.3.4
function parseWindowsRDS(line: string): NormalizedLog | null {
  if (!/\bRDS|TerminalServices|Remote Desktop Services|TSClient|TermServDevices/i.test(line)) return null;
  if (!/SessionName=|ClientName=|RDP-Tcp|Remote Desktop|EventID=/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  const sessionName = line.match(/\bSessionName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const clientName = line.match(/\b(?:ClientName|ClientAddress)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const account = line.match(/\b(?:AccountName|TargetUserName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ipAddr = line.match(/\b(?:IpAddress|ClientIP)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = eidStr ? WIN_EVENT_MAP[eidStr] : undefined;
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows-rds",
    level: evt?.level ?? "info",
    category: "authentication",
    message: `RDS session${eidStr ? ` [EventID ${eidStr}]` : ""}${account ? ` user=${account}` : ""}${sessionName ? ` session=${sessionName}` : ""}${ipAddr ? ` src=${ipAddr}` : ""}`,
    sourceIp: ipAddr ?? clientName,
    user: account,
    hostname: computer,
    rawLine: line,
    parserUsed: "win-rds",
  };
}

// ── Batch 28 — Windows Security Event Log specialized parsers ────────────────

// Windows Logon / Logoff security event (4624/4625/4648/4740 etc.) KV / XML text
//   Format: EventID=4625 TargetUserName=john TargetDomainName=CORP IpAddress=1.2.3.4 LogonType=3
function parseWinSecurityLogon(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const LOGON_EIDS = new Set([4624, 4625, 4626, 4627, 4634, 4647, 4648, 4649, 4675,
    4778, 4779, 4800, 4801, 4802, 4803, 4964, 5378, 5632, 5633]);
  if (!LOGON_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const targetUser = line.match(/\bTargetUserName[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bAccount Name[:\s]+([^\s,;<>]+)/i)?.[1];
  const subjectUser = line.match(/\bSubjectUserName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const domain = line.match(/\bTargetDomainName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const logonType = line.match(/\bLogonType[=:\s]+(\d+)/i)?.[1];
  const srcIp = line.match(/\b(?:IpAddress|SourceAddress|WorkstationName)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const status = line.match(/\bStatus[=:\s]+(0x[0-9a-fA-F]+|\w+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "authentication", desc: "" };
  const userStr = targetUser ?? subjectUser;
  const fullUser = domain && userStr ? `${domain}\\${userStr}` : userStr;
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${userStr ? ` — user=${fullUser}` : ""}${logonType ? ` logonType=${logonType}` : ""}${status ? ` status=${status}` : ""}`,
    sourceIp: srcIp,
    user: fullUser,
    hostname: computer,
    action: eid === 4625 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "win-security-logon",
  };
}

// Windows Account Management security events (4720-4799 range) KV / XML text
function parseWinAccountManagement(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const ACCT_EIDS = new Set([4720,4722,4723,4724,4725,4726,4727,4728,4729,4730,4731,4732,4733,4734,
    4735,4737,4738,4740,4754,4755,4756,4757,4758,4764,4765,4766,4767,4780,4781,4783,4784,4785,4786,
    4787,4788,4789,4790,4791,4792,4794,4797,4798,4799,4830]);
  if (!ACCT_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const targetUser = line.match(/\bTargetUserName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const subjectUser = line.match(/\bSubjectUserName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const targetDomain = line.match(/\bTargetDomainName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const groupName = line.match(/\b(?:TargetUserName|GroupName|MemberName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "warn" as const, category: "account_management", desc: "" };
  const actorUser = subjectUser ?? "unknown";
  const targetDisplay = targetDomain ? `${targetDomain}\\${targetUser ?? "?"}` : (targetUser ?? groupName ?? "?");
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc} — target=${targetDisplay} by=${actorUser}`,
    user: targetUser ?? subjectUser,
    hostname: computer,
    action: "allow",
    rawLine: line,
    parserUsed: "win-account-mgmt",
  };
}

// Windows Kerberos / NTLM authentication events (4768-4777, 4821-4825) KV / XML text
function parseWinKerberosNTLM(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const KERB_EIDS = new Set([4768,4769,4770,4771,4774,4775,4776,4777,4821,4822,4823,4824,4825]);
  if (!KERB_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const clientName = line.match(/\b(?:TargetUserName|ClientName|AccountName|Account Name)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const clientAddr = line.match(/\b(?:IpAddress|ClientAddress|SourceAddress)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const serviceName = line.match(/\b(?:ServiceName|TargetServerName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const failureCode = line.match(/\b(?:Status|FailureCode|TicketEncryptionType)[=:\s]+(0x[0-9a-fA-F]+|\w+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "authentication", desc: "" };
  const isFail = [4771,4775,4777,4821,4822,4823,4824,4825].includes(eid);
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${clientName ? ` — account=${clientName}` : ""}${serviceName ? ` service=${serviceName}` : ""}${failureCode ? ` code=${failureCode}` : ""}`,
    sourceIp: clientAddr,
    user: clientName,
    hostname: computer,
    action: isFail ? "deny" : "allow",
    rawLine: line,
    parserUsed: "win-kerberos-ntlm",
  };
}

// Windows Object Access events (4656-4663, 5140-5145, 5146-5149) KV / XML text
function parseWinObjectAccess(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const OBJ_EIDS = new Set([4656,4657,4658,4659,4660,4663,4671,4691,
    5140,5142,5143,5144,5145,5146,5147,5148,5149,5168]);
  if (!OBJ_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const objectName = line.match(/\b(?:ObjectName|ShareName|ObjectPath)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const objectType = line.match(/\bObjectType[=:\s]+([^\s,;<>]+)/i)?.[1];
  const subjectUser = line.match(/\b(?:SubjectUserName|AccountName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ipAddr = line.match(/\b(?:IpAddress|SourceAddress)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const accesses = line.match(/\bAccessMask[=:\s]+(0x[0-9a-fA-F]+|\w+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "object_access", desc: "" };
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${objectName ? ` — object=${objectName}` : ""}${objectType ? ` type=${objectType}` : ""}${subjectUser ? ` user=${subjectUser}` : ""}${accesses ? ` access=${accesses}` : ""}`,
    sourceIp: ipAddr,
    user: subjectUser,
    hostname: computer,
    rawLine: line,
    parserUsed: "win-object-access",
  };
}

// Windows Policy Change events (4700-4719, 4865-4912, 4944-4958, 6144-6145) KV / XML text
function parseWinPolicyChange(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const POL_EIDS = new Set([4670,4703,4704,4705,4706,4707,4713,4714,4715,4716,4717,4718,4719,
    4817,4819,4826,4865,4866,4867,4902,4904,4905,4906,4907,4908,4911,4912,4913,
    4944,4945,4946,4947,4948,4949,4950,4951,4952,4954,4956,4957,4958,
    5447,6144,6145]);
  if (!POL_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const subjectUser = line.match(/\b(?:SubjectUserName|AccountName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ruleName = line.match(/\b(?:RuleName|TaskName|PolicyName|ObjectName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "warn" as const, category: "policy_change", desc: "" };
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${ruleName ? ` — item=${ruleName}` : ""}${subjectUser ? ` by=${subjectUser}` : ""}`,
    user: subjectUser,
    hostname: computer,
    rawLine: line,
    parserUsed: "win-policy-change",
  };
}

// Windows Privilege Use events (4672-4674) KV / XML text
function parseWinPrivilegeUse(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  if (![4672, 4673, 4674].includes(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const subjectUser = line.match(/\b(?:SubjectUserName|AccountName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const privileges = line.match(/\bPrivilegeList[=:\s]+([^\r\n;]+)/i)?.[1]?.trim();
  const serviceName = line.match(/\bObjectName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "warn" as const, category: "privilege", desc: "" };
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${subjectUser ? ` — user=${subjectUser}` : ""}${privileges ? ` privileges=${privileges}` : ""}${serviceName ? ` service=${serviceName}` : ""}`,
    user: subjectUser,
    hostname: computer,
    rawLine: line,
    parserUsed: "win-privilege-use",
  };
}

// Windows Firewall audit events (4944-4958, 5024-5037, 5146-5149, 5447) KV / XML text
function parseWinFirewallAudit(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const FW_EIDS = new Set([4944,4945,4946,4947,4948,4949,4950,4951,4952,4954,4956,4957,4958,
    5024,5025,5027,5028,5029,5030,5032,5033,5034,5035,5037,5146,5147,5148,5149,5447]);
  if (!FW_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ruleName = line.match(/\b(?:RuleName|RuleId|FilterName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const profile = line.match(/\b(?:ProfileChanged|ActiveProfile|Profile)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const srcIp = line.match(/\b(?:SourceAddress|SrcAddress|IpAddress)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "firewall", desc: "" };
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${ruleName ? ` — rule=${ruleName}` : ""}${profile ? ` profile=${profile}` : ""}`,
    sourceIp: srcIp,
    hostname: computer,
    rawLine: line,
    parserUsed: "win-firewall-audit",
  };
}

// Windows Process Tracking events (4688, 4689, 4696) — rich command-line extraction
function parseWinProcessEvent(line: string): NormalizedLog | null {
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  if (![4688, 4689, 4696].includes(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const newProcess = line.match(/\b(?:NewProcessName|ProcessName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const cmdLine = line.match(/\bCommandLine[=:\s]+(.+?)(?:\s+SubjectUserName=|$)/i)?.[1]?.trim();
  const subjectUser = line.match(/\b(?:SubjectUserName|CreatorUserName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const parentProcess = line.match(/\b(?:ParentProcessName|ParentProcessId)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const pid = line.match(/\bNewProcessId[=:\s]+(0x[0-9a-fA-F]+|\d+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "process", desc: "" };
  const isSuspicious = cmdLine && /powershell.*-enc|-encodedcommand|cmd.*\/c.*\/c|wscript|cscript|mshta|regsvr32|rundll32|certutil.*-decode|bitsadmin/i.test(cmdLine);
  return {
    timestamp: time ? new Date(time) : new Date(),
    source: computer ?? "windows",
    level: isSuspicious ? "warn" : evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${newProcess ? ` — process=${newProcess}` : ""}${subjectUser ? ` user=${subjectUser}` : ""}${cmdLine ? ` cmd=${cmdLine.substring(0, 120)}` : ""}`,
    user: subjectUser,
    hostname: computer,
    rawLine: line,
    parserUsed: "win-process-event",
  };
}

// ── Batch 26 — Endpoint Security (CrowdStrike, Palo Cortex XDR, McAfee/Trellix, etc.) ──

// CrowdStrike Falcon Streaming API / Falcon Data Replicator syslog event
//   crowdstrike: aid=... event_simpleName=ProcessRollup2|DnsRequest|NetworkConnect...
//   ComputerName=... UserName=... FileName=... CommandLine=...
function parseCrowdStrikeFalcon(line: string): NormalizedLog | null {
  if (!/crowdstrike|CrowdStrike|falcon.*sensor|event_simpleName=|CustomerIdHash=/i.test(line)) return null;
  if (!/event_simpleName=|ComputerName=|aid=|cid=/i.test(line)) return null;
  const eventName = line.match(/\bevent_simpleName[=:\s]+([^\s,;]+)/i)?.[1];
  const computer = line.match(/\bComputerName[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\bUserName[=:\s]+([^\s,;]+)/i)?.[1];
  const fileName = line.match(/\bFileName[=:\s]+([^\s,;]+)/i)?.[1];
  const cmdLine = line.match(/\bCommandLine[=:\s]+"?([^",;]{0,200})"?/i)?.[1];
  const srcIp = line.match(/\bLocalAddressIP4[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bRemoteAddressIP4[=:\s]+([\d.]+)/i)?.[1];
  const isThreat = /Detect|Prevent|Kill|Malware|Ransomware|LateralMovement|PrivilegeEscalation|DefenseEvasion|Credential/i.test(eventName || "");
  return {
    timestamp: new Date(),
    source: "crowdstrike-falcon",
    level: isThreat ? "error" : /SuspiciousActivity|UnknownApp/i.test(eventName || "") ? "warn" : "info",
    category: isThreat ? "threat" : "endpoint",
    message: `[CrowdStrike Falcon] event=${eventName || ""} host=${computer || ""} user=${user || ""} file="${fileName || ""}" cmd="${(cmdLine || "").substring(0, 100)}"`,
    sourceIp: srcIp,
    hostname: computer,
    user,
    action: isThreat ? "deny" : "allow",
    rawLine: line,
    parserUsed: "crowdstrike-falcon",
  };
}

// CrowdStrike Spotlight vulnerability syslog
//   spotlight: aid=... CVE=CVE-... severity=CRITICAL|HIGH product=... version=... status=open|closed
function parseCrowdStrikeSpotlight(line: string): NormalizedLog | null {
  if (!/crowdstrike.*spotlight|spotlight.*crowdstrike|CrowdStrike.*CVE/i.test(line)) return null;
  if (!/CVE=|severity=|product=|remediationStatus=|hostInfo=/i.test(line)) return null;
  const cve = line.match(/\bCVE[=:\s]+(CVE-[\d-]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const product = line.match(/\bproduct[=:\s]+([^\s,;]+)/i)?.[1];
  const hostname = line.match(/\bhostname[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bremediationStatus[=:\s]+([^\s,;]+)/i)?.[1];
  const isHigh = /CRITICAL|HIGH/i.test(severity || "");
  return {
    timestamp: new Date(),
    source: "crowdstrike-spotlight",
    level: isHigh ? "error" : /MEDIUM/i.test(severity || "") ? "warn" : "info",
    category: "vulnerability",
    message: `[CrowdStrike Spotlight] ${cve || "vuln"} severity=${severity || ""} product=${product || ""} host=${hostname || ""} status=${status || ""}`,
    hostname,
    action: "deny",
    rawLine: line,
    parserUsed: "crowdstrike-spotlight",
  };
}

// CrowdStrike Identity Protection (Falcon Identity) syslog
//   falcon_identity: user=... riskScore=... alertType=BruteForce|PasswordSpray|GoldenTicket... host=...
function parseCrowdStrikeIdentity(line: string): NormalizedLog | null {
  if (!/falcon.*identity|identity.*falcon|CrowdStrike.*identity|identity.*protection.*crowdstrike/i.test(line)) return null;
  if (!/riskScore=|alertType=|identity.*attack|identity.*threat/i.test(line)) return null;
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const alertType = line.match(/\balertType[=:\s]+([^\s,;]+)/i)?.[1];
  const riskScore = line.match(/\briskScore[=:\s]+([\d.]+)/i)?.[1];
  const host = line.match(/\bhost[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsrcIp[=:\s]+([\d.]+)/i)?.[1];
  const riskNum = parseFloat(riskScore || "0");
  return {
    timestamp: new Date(),
    source: "crowdstrike-identity",
    level: riskNum >= 70 ? "error" : riskNum >= 40 ? "warn" : "info",
    category: "authentication",
    message: `[CrowdStrike Identity] alertType=${alertType || ""} user=${user || ""} host=${host || ""} riskScore=${riskScore || ""}`,
    sourceIp: srcIp,
    hostname: host,
    user,
    action: "deny",
    rawLine: line,
    parserUsed: "crowdstrike-identity",
  };
}

// Palo Alto Cortex XDR syslog alert (expanded from existing JSON parser)
//   cortex_xdr: alert_id=... name=... severity=high|medium|low host_ip=... endpoint_name=...
//   description=... action_country=... actor_process_image_name=...
function parseCortexXDRSyslog(line: string): NormalizedLog | null {
  if (!/cortex.*xdr|CortexXDR|xdr.*palo.*alto|Cortex XDR/i.test(line)) return null;
  if (!/alert_id=|severity=|endpoint_name=|host_ip=|actor_process/i.test(line)) return null;
  const alertId = line.match(/\balert_id[=:\s]+([^\s,;]+)/i)?.[1];
  const name = line.match(/\bname[=:\s]+"?([^",;]+)"?/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const hostname = line.match(/\bendpoint_name[=:\s]+([^\s,;]+)/i)?.[1];
  const hostIp = line.match(/\bhost_ip[=:\s]+([\d.]+)/i)?.[1];
  const process = line.match(/\bactor_process_image_name[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction_[a-z_]*[=:\s]+([^\s,;]+)/i)?.[1];
  const isHigh = /high|critical/i.test(severity || "");
  return {
    timestamp: new Date(),
    source: "cortex-xdr",
    level: isHigh ? "error" : /medium/i.test(severity || "") ? "warn" : "info",
    category: "threat",
    message: `[Cortex XDR] alert=${alertId || ""} "${name || ""}" severity=${severity || ""} host=${hostname || ""} process=${process || ""}`,
    sourceIp: hostIp,
    hostname,
    action: /blocked|prevented|killed/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cortex-xdr-syslog",
  };
}

// Trellix/McAfee ePolicy Orchestrator (ePO) threat event syslog (expanded)
//   trellix_epo: ThreatName=... ThreatSeverity=... SystemName=... TaskName=... ThreatAction=...
//   ProductName=... DetectedDate=...
function parseTrellixePOEvent(line: string): NormalizedLog | null {
  if (!/trellix|Trellix|McAfee/i.test(line)) return null;
  if (!/ThreatName=|ThreatSeverity=|ThreatAction=|ThreatCategory=|AnalyzerName=/i.test(line)) return null;
  const threat = line.match(/\bThreatName[=:\s]+"?([^",;]+)"?/i)?.[1];
  const severity = line.match(/\bThreatSeverity[=:\s]+(\d+)/i)?.[1];
  const system = line.match(/\bSystemName[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\bThreatAction[=:\s]+"?([^",;]+)"?/i)?.[1];
  const product = line.match(/\bAnalyzerName[=:\s]+"?([^",;]+)"?/i)?.[1];
  const category = line.match(/\bThreatCategory[=:\s]+"?([^",;]+)"?/i)?.[1];
  const sevNum = parseInt(severity || "0");
  const isBlocked = /blocked|cleaned|quarantine|deleted/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "trellix-epo",
    level: sevNum >= 4 ? "error" : sevNum >= 2 ? "warn" : "info",
    category: "threat",
    message: `[Trellix ePO] threat="${threat || ""}" severity=${severity || ""} category=${category || ""} host=${system || ""} action="${action || ""}" product=${product || ""}`,
    hostname: system,
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "trellix-epo-event",
  };
}

// Trellix Helix / Trellix XDR alert syslog
//   trellix_helix: rule_name=... severity=... src_ip=... dst_ip=... event_type=... action=block|allow
function parseTrellixHelix(line: string): NormalizedLog | null {
  if (!/trellix.*helix|helix.*trellix|Trellix.*XDR|helix.*xdr/i.test(line)) return null;
  if (!/rule_name=|event_type=|src_ip=|dst_ip=|severity=/i.test(line)) return null;
  const ruleName = line.match(/\brule_name[=:\s]+"?([^",;]+)"?/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdst_ip[=:\s]+([\d.]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const eventType = line.match(/\bevent_type[=:\s]+([^\s,;]+)/i)?.[1];
  const isDeny = /block|deny|drop/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "trellix-helix",
    level: /critical|high/i.test(severity || "") ? "error" : /medium/i.test(severity || "") ? "warn" : "info",
    category: "threat",
    message: `[Trellix Helix] rule="${ruleName || ""}" type=${eventType || ""} severity=${severity || ""} src=${srcIp || ""} dst=${dstIp || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "trellix-helix",
  };
}

// Morphisec Moving Target Defense (MTD) endpoint alert syslog
//   morphisec: alert_type=... process=... technique=... host=... severity=... status=blocked|detected
function parseMorphisec(line: string): NormalizedLog | null {
  if (!/morphisec|Morphisec|MTD.*alert|moving.*target/i.test(line)) return null;
  if (!/alert_type=|technique=|process=|host=|severity=|status=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;]+)/i)?.[1];
  const technique = line.match(/\btechnique[=:\s]+([^\s,;]+)/i)?.[1];
  const process = line.match(/\bprocess[=:\s]+([^\s,;]+)/i)?.[1];
  const host = line.match(/\bhost[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(\w+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const isBlocked = /blocked/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "morphisec",
    level: /critical|high/i.test(severity || "") ? "error" : "warn",
    category: "threat",
    message: `[Morphisec MTD] type=${alertType || ""} technique=${technique || ""} process=${process || ""} host=${host || ""} status=${status || ""}`,
    hostname: host,
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "morphisec",
  };
}

// Velociraptor DFIR / Hunt endpoint syslog
//   velociraptor: client_id=... hunt_id=... flow_id=... artifact=... timestamp=...
function parseVelociraptor(line: string): NormalizedLog | null {
  if (!/velociraptor|Velociraptor/i.test(line)) return null;
  if (!/client_id=|hunt_id=|flow_id=|artifact=|ClientId=/i.test(line)) return null;
  const clientId = line.match(/\bclient_id[=:\s]+([^\s,;]+)/i)?.[1];
  const artifact = line.match(/\bartifact[=:\s]+([^\s,;]+)/i)?.[1];
  const huntId = line.match(/\bhunt_id[=:\s]+([^\s,;]+)/i)?.[1];
  const hostname = line.match(/\bhostname[=:\s]+([^\s,;]+)/i)?.[1];
  const isAlert = /windows\.detection|threat|suspicious|malware|persistence|privilege/i.test(artifact || "");
  return {
    timestamp: new Date(),
    source: "velociraptor",
    level: isAlert ? "warn" : "info",
    category: isAlert ? "threat" : "endpoint",
    message: `[Velociraptor] artifact=${artifact || ""} client=${clientId || ""} host=${hostname || ""} hunt=${huntId || ""}`,
    hostname,
    action: isAlert ? "deny" : "allow",
    rawLine: line,
    parserUsed: "velociraptor",
  };
}

// ── Batch 27 — More Endpoint & Email Security (Harfanglab, Cynet, Blackpoint, CP Harmony, Sublime, Cofense, Ironscales, Sekoia) ──

// Harfanglab EDR agent syslog event
//   harfanglab: agent_id=... hostname=... rule_name=... process_name=... threat_score=...
function parseHarfanglab(line: string): NormalizedLog | null {
  if (!/harfanglab|HarfangLab|harfang/i.test(line)) return null;
  if (!/agent_id=|rule_name=|threat_score=|process_name=/i.test(line)) return null;
  const ruleName = line.match(/\brule_name[=:\s]+([^\s,;]+)/i)?.[1];
  const hostname = line.match(/\bhostname[=:\s]+([^\s,;]+)/i)?.[1];
  const processName = line.match(/\bprocess_name[=:\s]+([^\s,;]+)/i)?.[1];
  const score = line.match(/\bthreat_score[=:\s]+([\d.]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;]+)/i)?.[1] ?? "detected";
  const user = line.match(/\b(?:username|user_name|user)[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src_ip|source_ip|local_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const level = /blocked|killed/i.test(status) ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "harfanglab",
    level,
    category: "endpoint",
    message: `HarfangLab EDR: ${ruleName ?? "unknown rule"} on ${hostname ?? "unknown host"} [${processName ?? ""}] score=${score ?? "?"}`,
    sourceIp: srcIp,
    user,
    hostname,
    action: status,
    rawLine: line,
    parserUsed: "harfanglab",
  };
}

// Cynet 360 autonomous breach protection syslog alert
//   cynet: alert_type=... host=... threat_name=... status=... severity=...
function parseCynet360(line: string): NormalizedLog | null {
  if (!/cynet|Cynet/i.test(line)) return null;
  if (!/alert_type=|threat_name=|cynet_id=|endpoint_name=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;]+)/i)?.[1];
  const threatName = line.match(/\bthreat_name[=:\s]+([^\s,;]+)/i)?.[1];
  const endpoint = line.match(/\b(?:endpoint_name|host|hostname)[=:\s]+([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src_ip|source_ip|ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const user = line.match(/\b(?:username|user)[=:\s]+([^\s,;]+)/i)?.[1];
  const level = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "cynet-360",
    level,
    category: "endpoint",
    message: `Cynet 360: ${alertType ?? "alert"} — ${threatName ?? "unknown threat"} on ${endpoint ?? "unknown"}`,
    sourceIp: srcIp,
    user,
    hostname: endpoint,
    action: status,
    rawLine: line,
    parserUsed: "cynet-360",
  };
}

// Blackpoint Cyber MDR syslog alert
//   blackpoint: incident_id=... threat_type=... endpoint=... status=... severity=...
function parseBlackpointCyber(line: string): NormalizedLog | null {
  if (!/blackpoint|Blackpoint/i.test(line)) return null;
  if (!/incident_id=|threat_type=|endpoint=|blackpoint_id=/i.test(line)) return null;
  const incidentId = line.match(/\b(?:incident_id|blackpoint_id)[=:\s]+([^\s,;]+)/i)?.[1];
  const threatType = line.match(/\bthreat_type[=:\s]+([^\s,;]+)/i)?.[1];
  const endpoint = line.match(/\bendpoint[=:\s]+([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src_ip|ip_address|host_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const level = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "blackpoint-cyber",
    level,
    category: "endpoint",
    message: `Blackpoint Cyber MDR: ${threatType ?? "incident"} [${incidentId ?? "?"}] on ${endpoint ?? "unknown"}`,
    sourceIp: srcIp,
    hostname: endpoint,
    action: status,
    rawLine: line,
    parserUsed: "blackpoint-cyber",
  };
}

// Check Point Harmony Endpoint (SandBlast Agent) syslog alert
//   cp_harmony: blade=ThreatEmulation|AntiBot|AntiVirus severity=... protection_name=... host=...
function parseCheckPointHarmony(line: string): NormalizedLog | null {
  if (!/harmony.*endpoint|Harmony.*Endpoint|SandBlast.*Agent|check.*point.*harmony|checkpoint.*harmony/i.test(line)) return null;
  if (!/blade=|protection_name=|confidence_level=|malware_action=/i.test(line)) return null;
  const blade = line.match(/\bblade[=:\s]+([^\s,;]+)/i)?.[1];
  const protection = line.match(/\bprotection_name[=:\s]+([^\s,;"]+)/i)?.[1];
  const host = line.match(/\b(?:host|hostname|endpoint)[=:\s]+([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\b(?:action|malware_action)[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src|src_ip|source_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const user = line.match(/\b(?:user|username|src_user)[=:\s]+([^\s,;]+)/i)?.[1];
  const level = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "checkpoint-harmony-endpoint",
    level,
    category: "endpoint",
    message: `CP Harmony Endpoint [${blade ?? "unknown blade"}]: ${protection ?? "unknown"} on ${host ?? "unknown"}`,
    sourceIp: srcIp,
    user,
    hostname: host,
    action,
    rawLine: line,
    parserUsed: "checkpoint-harmony-endpoint",
  };
}

// Sublime Security email platform syslog alert
//   sublime: message_id=... rule=... action=... from=... to=...
function parseSublimeSecurity(line: string): NormalizedLog | null {
  if (!/sublime.*security|Sublime.*Security|sublimesecurity/i.test(line)) return null;
  if (!/message_id=|rule=|from_address=|sublime_score=/i.test(line)) return null;
  const rule = line.match(/\brule[=:\s]+([^\s,;"]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const from = line.match(/\b(?:from_address|from|sender)[=:\s]+([^\s,;]+)/i)?.[1];
  const to = line.match(/\b(?:to_address|to|recipient)[=:\s]+([^\s,;]+)/i)?.[1];
  const score = line.match(/\bsublime_score[=:\s]+([\d.]+)/i)?.[1];
  const msgId = line.match(/\bmessage_id[=:\s]+([^\s,;]+)/i)?.[1];
  const level = /block|quarantine/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "sublime-security",
    level,
    category: "email",
    message: `Sublime Security: rule=${rule ?? "?"} action=${action ?? "?"} from=${from ?? "?"} to=${to ?? "?"} score=${score ?? "?"}`,
    user: from,
    action,
    rawLine: line,
    parserUsed: "sublime-security",
  };
}

// Cofense Phishing Intelligence / Triage syslog report
//   cofense: report_id=... category=... reporter=... subject=... threat_type=...
function parseCofense(line: string): NormalizedLog | null {
  if (!/cofense|Cofense|PhishMe/i.test(line)) return null;
  if (!/report_id=|threat_type=|reporter=|phish_score=/i.test(line)) return null;
  const reportId = line.match(/\breport_id[=:\s]+([^\s,;]+)/i)?.[1];
  const threatType = line.match(/\bthreat_type[=:\s]+([^\s,;]+)/i)?.[1];
  const category = line.match(/\bcategory[=:\s]+([^\s,;]+)/i)?.[1];
  const reporter = line.match(/\breporter[=:\s]+([^\s,;]+)/i)?.[1];
  const subject = line.match(/\bsubject[=:\s]+"?([^";,]+)"?/i)?.[1];
  const score = line.match(/\bphish_score[=:\s]+([\d.]+)/i)?.[1];
  const level = /malicious|phishing/i.test(category ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "cofense",
    level,
    category: "email",
    message: `Cofense: ${threatType ?? "report"} [${reportId ?? "?"}] reporter=${reporter ?? "?"} subject="${subject ?? "?"}" score=${score ?? "?"}`,
    user: reporter,
    action: category,
    rawLine: line,
    parserUsed: "cofense",
  };
}

// Ironscales anti-phishing platform syslog incident
//   ironscales: incident_id=... threat_type=... mailbox=... status=... severity=...
function parseIronscales(line: string): NormalizedLog | null {
  if (!/ironscales|IRONSCALES/i.test(line)) return null;
  if (!/incident_id=|threat_type=|mailbox=|ironscales_id=/i.test(line)) return null;
  const incidentId = line.match(/\b(?:incident_id|ironscales_id)[=:\s]+([^\s,;]+)/i)?.[1];
  const threatType = line.match(/\bthreat_type[=:\s]+([^\s,;]+)/i)?.[1];
  const mailbox = line.match(/\b(?:mailbox|recipient)[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;]+)/i)?.[1];
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "ironscales",
    level,
    category: "email",
    message: `Ironscales: ${threatType ?? "incident"} [${incidentId ?? "?"}] mailbox=${mailbox ?? "?"}`,
    user: mailbox,
    action: status,
    rawLine: line,
    parserUsed: "ironscales",
  };
}

// Sekoia.io XDR/SIEM intelligence center syslog alert
//   sekoia: rule_uuid=... severity=... name=... source_ip=... intake_key=...
function parseSekoiaIO(line: string): NormalizedLog | null {
  if (!/sekoia|Sekoia/i.test(line)) return null;
  if (!/rule_uuid=|intake_key=|sekoiaio|sekoia\.io/i.test(line)) return null;
  const ruleName = line.match(/\b(?:rule_name|name)[=:\s]+([^\s,;"]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:source_ip|src_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const dstIp = line.match(/\b(?:destination_ip|dst_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const user = line.match(/\b(?:user|username)[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const level = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "sekoia-io",
    level,
    category: "siem",
    message: `Sekoia.io XDR: ${ruleName ?? "alert"} severity=${severity ?? "?"}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    user,
    action,
    rawLine: line,
    parserUsed: "sekoia-io",
  };
}

// ── Batch 25 text parsers ─────────────────────────────────────────────────────

// GCP Cloud Armor WAF syslog (httpRequest + securityPolicy in Cloud Logging text export)
//   GCP Cloud Armor: securityPolicy=... outcomeReason=DENY|ALLOW adaptiveProtection=...
function parseGCPCloudArmor(line: string): NormalizedLog | null {
  if (!/cloud.*armor|CloudArmor|securityPolicy.*DENY|securityPolicy.*ALLOW/i.test(line)) return null;
  if (!/securityPolicy=|outcomeReason=|previewAction=|enforcedEdgeSecurityPolicy/i.test(line)) return null;
  const policy = line.match(/\bsecurityPolicy[=:\s]+([^\s,;]+)/i)?.[1];
  const reason = line.match(/\boutcomeReason[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bcallerIp[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bsrcIp[=:\s]+([\d.]+)/i)?.[1];
  const isDeny = /DENY|block/i.test(reason || line);
  return {
    timestamp: new Date(),
    source: "gcp-cloud-armor",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[GCP Cloud Armor] policy=${policy || ""} reason=${reason || ""} src=${srcIp || ""}`,
    sourceIp: srcIp,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "gcp-cloud-armor",
  };
}

// GCP Cloud Load Balancer access log (text export)
//   GCP LB: statusCode=200 method=GET url=... latency=... remoteIp=... userAgent=...
function parseGCPLoadBalancer(line: string): NormalizedLog | null {
  if (!/gcp.*loadbalanc|gcp.*lb|cloud.*load.*balanc|httpRequest.*statusCode|forwarding.*rule/i.test(line)) return null;
  if (!/statusCode=|remoteIp=|method=|urlPath=|latency=/i.test(line)) return null;
  const status = line.match(/\bstatusCode[=:\s]+(\d+)/i)?.[1];
  const method = line.match(/\bmethod[=:\s]+([A-Z]+)/i)?.[1];
  const srcIp = line.match(/\bremoteIp[=:\s]+([\d.]+)/i)?.[1];
  const url = line.match(/\burlPath[=:\s]+([^\s,;]+)/i)?.[1];
  const statusNum = parseInt(status || "0");
  const isError = statusNum >= 400;
  return {
    timestamp: new Date(),
    source: "gcp-load-balancer",
    level: statusNum >= 500 ? "error" : isError ? "warn" : "info",
    category: "network",
    message: `[GCP LB] ${method || ""} ${url || ""} status=${status || ""} src=${srcIp || ""}`,
    sourceIp: srcIp,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "gcp-load-balancer",
  };
}

// MongoDB audit log syslog (mongod audit log text format)
//   mongod: atype=authenticate result=0 param={"user":"...","db":"admin","mechanism":"SCRAM-SHA-256"}
function parseMongoDBSyslog(line: string): NormalizedLog | null {
  if (!/mongod|MongoDB|mongos/i.test(line)) return null;
  if (!/atype=|"atype":|authenticate|createCollection|dropDatabase|find|update|delete.*"db":/i.test(line)) return null;
  const atype = line.match(/\batype[=:\s]+"?([^"\s,;]+)"?/i)?.[1];
  const user = line.match(/"user"[:\s]+"([^"]+)"/i)?.[1];
  const db = line.match(/"db"[:\s]+"([^"]+)"/i)?.[1];
  const result = line.match(/\bresult[=:\s]+(\d+)/i)?.[1];
  const isFailure = result !== "0" && result !== undefined;
  return {
    timestamp: new Date(),
    source: "mongodb",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: `[MongoDB] atype=${atype || ""} user=${user || ""} db=${db || ""} result=${result || "0"}`,
    user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "mongodb-syslog",
  };
}

// MySQL Enterprise Audit syslog (mysql-audit.log text format)
//   mysql: [Audit] user@host querytext="..." status=0|1 timestamp=...
//   mysqld: 2024-01-01T12:00:00Z ... [Note] [MY-011292] [Server] ... Execution of event ...
function parseMySQLAudit(line: string): NormalizedLog | null {
  if (!/mysql|MySQL/i.test(line)) return null;
  if (!/\[Audit\]|\[Note\]|\[Warning\]|\[Error\]|audit_log|querytext=|CONNECT|QUERY|TABLE|FAILED CONNECTION/i.test(line)) return null;
  const user = line.match(/user[=@:\s]+([^\s@\[\],;]+)/i)?.[1];
  const host = line.match(/@([^\s\[\],;]+)/)?.[1];
  const query = line.match(/querytext="([^"]{0,200})"/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(\d+)/i)?.[1];
  const isFailure = /\[Error\]|\[Warning\]|FAILED|status=1/i.test(line) || (status && status !== "0");
  return {
    timestamp: new Date(),
    source: "mysql",
    level: /\[Error\]|FAILED/i.test(line) ? "error" : isFailure ? "warn" : "info",
    category: "database",
    message: `[MySQL Audit] user=${user || ""}@${host || ""} ${query ? 'query="' + query + '"' : line.substring(0, 200)}`,
    user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "mysql-audit",
  };
}

// PostgreSQL audit log syslog (pgAudit extension / postgresql.log)
//   2024-01-01 12:00:00 UTC [1234] user@db LOG: AUDIT: SESSION,1,1,DDL,CREATE TABLE,...
//   postgres: user db host statement: SELECT ...
function parsePostgreSQLAudit(line: string): NormalizedLog | null {
  if (!/postgres|PostgreSQL|psql/i.test(line) && !/AUDIT:\s+(SESSION|OBJECT|STATEMENT|RELATION)/i.test(line)) return null;
  if (!/AUDIT:|LOG:|STATEMENT:|FATAL:|ERROR:/i.test(line)) return null;
  const auditM = line.match(/AUDIT:\s+(\w+),\d+,\d+,(\w+),([^,]+)/i);
  const user = line.match(/\buser[=:\s]+([^\s@,;]+)/i)?.[1] || line.match(/session_user\s*=\s*([^\s,;]+)/i)?.[1];
  const db = line.match(/\bdatabase[=:\s]+([^\s,;]+)/i)?.[1];
  const stmt = line.match(/STATEMENT:\s+(.{0,200})/i)?.[1];
  const isError = /FATAL|ERROR|FAILED|authentication failed/i.test(line);
  return {
    timestamp: new Date(),
    source: "postgresql",
    level: isError ? "error" : /WARNING/i.test(line) ? "warn" : "info",
    category: "database",
    message: `[PostgreSQL] ${auditM ? `audit=${auditM[1]} type=${auditM[2]} object=${auditM[3]}` : stmt || line.substring(0, 200)} user=${user || ""}`,
    user,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "postgresql-audit",
  };
}

// MSSQL Server Extended Events / Audit syslog (from Windows Event Log or XEL text export)
//   sqlserver: event_name=sql_statement_completed|login|logout statement=... username=... result=...
function parseMSSQLExtEvents(line: string): NormalizedLog | null {
  if (!/sqlserver|mssql|SQLServer|SQL Server/i.test(line)) return null;
  if (!/event_name=|sql_statement_|audit_login|audit_logout|login_failed|object_permission/i.test(line)) return null;
  const eventName = line.match(/\bevent_name[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\busername[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bserver_principal_name[=:\s]+([^\s,;]+)/i)?.[1];
  const stmt = line.match(/\bstatement[=:\s]+"?([^",;]{0,200})"?/i)?.[1];
  const result = line.match(/\bresult[=:\s]+(\w+)/i)?.[1];
  const srcIp = line.match(/\bclient_app_name[=:\s]+([^\s,;]+)/i)?.[1];
  const isFailure = /fail|denied|error/i.test(result || line);
  return {
    timestamp: new Date(),
    source: "mssql",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: `[MSSQL] event=${eventName || ""} user=${user || ""} ${stmt ? 'stmt="' + stmt + '"' : ""} result=${result || ""}`,
    user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "mssql-extended-events",
  };
}

// Grafana Loki structured log (LogQL push / query result text line)
//   {job="nginx", instance="server1"} 2024-01-01T12:00:00Z level=error msg="..."
function parseGrafanaLoki(line: string): NormalizedLog | null {
  if (!/\{[^}]*job="[^"]*"[^}]*\}|\{[^}]*service_name="[^"]*"[^}]*\}/i.test(line)) return null;
  const labelsM = line.match(/^\{([^}]+)\}/);
  if (!labelsM) return null;
  const labels: Record<string, string> = {};
  labelsM[1].replace(/(\w+)="([^"]*)"/g, (_, k, v) => { labels[k] = v; return ""; });
  const message = line.replace(/^\{[^}]+\}\s+\S+\s*/, "").substring(0, 400);
  const level = labels.level || labels.severity || (message.match(/\blevel[=:\s]+(\w+)/i)?.[1] || "info");
  const isError = /error|critical/i.test(level);
  return {
    timestamp: new Date(),
    source: "loki",
    level: isError ? "error" : /warn/i.test(level) ? "warn" : "info",
    category: "application",
    message: `[Loki] job=${labels.job || labels.service_name || ""} instance=${labels.instance || ""} ${message}`,
    hostname: labels.instance,
    action: "allow",
    rawLine: line,
    parserUsed: "grafana-loki",
  };
}

// OpenTelemetry trace span syslog (OTLP text export / collector log)
//   otelcol: traceId=... spanId=... parentSpanId=... name=... status=OK|ERROR duration=...
function parseOpenTelemetry(line: string): NormalizedLog | null {
  if (!/opentelemetry|otelcol|otlp|OTLP|otel\./i.test(line)) return null;
  if (!/traceId=|spanId=|trace_id|span_id|service\.name/i.test(line)) return null;
  const traceId = line.match(/\btraceId[=:\s]+([a-f0-9]{32})/i)?.[1] || line.match(/\btrace_id[=:\s]+([a-f0-9]{32})/i)?.[1];
  const spanName = line.match(/\bname[=:\s]+"?([^"\s,;]+)"?/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(\w+)/i)?.[1];
  const service = line.match(/\bservice\.name[=:\s]+"?([^"\s,;]+)"?/i)?.[1];
  const isError = /ERROR|UNSET/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "opentelemetry",
    level: isError ? "error" : "info",
    category: "application",
    message: `[OpenTelemetry] service=${service || ""} span=${spanName || ""} traceId=${traceId || ""} status=${status || ""}`,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "opentelemetry",
  };
}

// ── Batch 24 text parsers ─────────────────────────────────────────────────────

// Kaspersky Security Center (KSC) / Kaspersky Endpoint Security syslog
//   KES: host=... event=... severity=... threat=... result=Blocked|Allowed|Cleaned
//   KSC: Computer=... Event=... TaskName=... Description=...
function parseKaspersky(line: string): NormalizedLog | null {
  if (!/kaspersky|Kaspersky|KES\d*|KSC\d*|KLMS|KATA/i.test(line)) return null;
  if (!/event=|threat=|result=|TaskName=|Computer=|malware|detection/i.test(line)) return null;
  const computer = line.match(/\bComputer[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bhost[=:\s]+([^\s,;]+)/i)?.[1];
  const event = line.match(/\bEvent[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bevent[=:\s]+([^\s,;]+)/i)?.[1];
  const threat = line.match(/\bthreat[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bmalware[=:\s]+([^\s,;]+)/i)?.[1];
  const result = line.match(/\bresult[=:\s]+(\w+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const isBlocked = /blocked|quarantine|cleaned|denied/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "kaspersky",
    level: /critical|high/i.test(severity || "") || /malware|ransomware|trojan/i.test(threat || "") ? "error" : "warn",
    category: "threat",
    message: `[Kaspersky] event=${event || ""} threat="${threat || ""}" computer=${computer || ""} result=${result || ""}`,
    hostname: computer,
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "kaspersky",
  };
}

// AWS Macie security finding syslog (CloudWatch Logs text export)
//   AWS Macie: accountId=... region=... type=SensitiveData:S3Object/Multiple severity=HIGH bucket=...
function parseAWSMacieSyslog(line: string): NormalizedLog | null {
  if (!/macie|Macie|SensitiveData.*S3|AWS.*data.*classification/i.test(line)) return null;
  if (!/accountId=|severity=|bucket=|SensitiveData|policyType|classificationJobId/i.test(line)) return null;
  const account = line.match(/\baccountId[=:\s]+([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const bucket = line.match(/\bbucket[=:\s]+([^\s,;]+)/i)?.[1];
  const findingType = line.match(/\btype[=:\s]+([^\s,;]+)/i)?.[1];
  const region = line.match(/\bregion[=:\s]+([^\s,;]+)/i)?.[1];
  const isHigh = /HIGH|CRITICAL/i.test(severity || "");
  return {
    timestamp: new Date(),
    source: "aws-macie",
    level: isHigh ? "error" : "warn",
    category: "cloud",
    message: `[AWS Macie] type=${findingType || ""} severity=${severity || ""} bucket=${bucket || ""} account=${account || ""} region=${region || ""}`,
    action: "deny",
    rawLine: line,
    parserUsed: "aws-macie-syslog",
  };
}

// AWS Inspector v2 finding syslog (EventBridge / CloudWatch Logs text)
//   AWSInspector: findingArn=... packageVulnerabilityDetails.cvss=... severity=CRITICAL|HIGH|MEDIUM
function parseAWSInspectorSyslog(line: string): NormalizedLog | null {
  if (!/inspector|Inspector|aws.*inspector/i.test(line)) return null;
  if (!/findingArn=|packageVulnerabilityDetails|cvss|severity=|cve.*inspector/i.test(line)) return null;
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const cvss = line.match(/\bcvssScore[=:\s]+([\d.]+)/i)?.[1];
  const cve = line.match(/\b(CVE-\d{4}-\d+)/i)?.[1];
  const resource = line.match(/\bresourceId[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\binstanceId[=:\s]+([^\s,;]+)/i)?.[1];
  const isHigh = /CRITICAL|HIGH/i.test(severity || "");
  return {
    timestamp: new Date(),
    source: "aws-inspector",
    level: isHigh ? "error" : "warn",
    category: "vulnerability",
    message: `[AWS Inspector] ${cve ? cve + " " : ""}severity=${severity || ""} cvss=${cvss || ""} resource=${resource || ""}`,
    action: "deny",
    rawLine: line,
    parserUsed: "aws-inspector-syslog",
  };
}

// AWS Network Firewall stateful/stateless rule action syslog
//   AWSNetworkFirewall: firewall-name=... type=alert|drop src=... dst=... action=PASS|DROP|ALERT
function parseAWSNetworkFirewallSyslog(line: string): NormalizedLog | null {
  if (!/aws.*network.*firewall|AWSNetworkFirewall|Network Firewall/i.test(line)) return null;
  if (!/firewall.name=|type=alert|type=drop|action=PASS|action=DROP/i.test(line)) return null;
  const srcIp = line.match(/\bsrc[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bsrcaddr[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdst[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bdestaddr[=:\s]+([\d.]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const protocol = line.match(/\bproto[=:\s]+(\w+)/i)?.[1];
  const isDeny = /DROP|REJECT|ALERT/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "aws-network-firewall",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[AWS Network Firewall] action=${action || ""} src=${srcIp || ""} dst=${dstIp || ""} proto=${protocol || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "aws-network-firewall-syslog",
  };
}

// Azure Key Vault audit log (diagnostic log text export)
//   AzureKeyVault: operationName=VaultGet|SecretGet|CertificateGet resultType=Success|Failed
//   callerIpAddress=... userId=... resourceId=...
function parseAzureKeyVault(line: string): NormalizedLog | null {
  if (!/azure.*key.*vault|AzureKeyVault|vaults\/[^/]+\//i.test(line)) return null;
  if (!/operationName=|resultType=|SecretGet|CertificateGet|KeyGet|VaultGet/i.test(line)) return null;
  const operation = line.match(/\boperationName[=:\s]+([^\s,;]+)/i)?.[1];
  const result = line.match(/\bresultType[=:\s]+(\w+)/i)?.[1];
  const srcIp = line.match(/\bcallerIpAddress[=:\s]+([\d.]+)/i)?.[1];
  const user = line.match(/\buserId[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bidentity\.[^\s]*?=([^\s,;]+)/i)?.[1];
  const isFailure = /Failed|Unauthorized|Forbidden/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "azure-key-vault",
    level: isFailure ? "warn" : "info",
    category: "cloud",
    message: `[Azure Key Vault] operation=${operation || ""} result=${result || ""} src=${srcIp || ""} user=${user || ""}`,
    sourceIp: srcIp,
    user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "azure-key-vault",
  };
}

// Azure Front Door WAF policy syslog
//   AzureFrontDoor-WAF: clientIP=... requestUri=... action=Block|Detect|Allow ruleName=... ruleGroupName=...
function parseAzureFrontDoor(line: string): NormalizedLog | null {
  if (!/azure.*front.*door|AzureFrontDoor|FrontDoor.*WAF/i.test(line)) return null;
  if (!/action=(Block|Detect|Allow)|clientIP=|ruleName=|trackingReference=/i.test(line)) return null;
  const srcIp = line.match(/\bclientIP[=:\s]+([\d.]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const rule = line.match(/\bruleName[=:\s]+([^\s,;]+)/i)?.[1];
  const uri = line.match(/\brequestUri[=:\s]+([^\s,;]+)/i)?.[1];
  const isBlocked = /block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "azure-front-door",
    level: isBlocked ? "warn" : "info",
    category: "firewall",
    message: `[Azure Front Door WAF] action=${action || ""} src=${srcIp || ""} rule=${rule || ""} uri=${uri || ""}`,
    sourceIp: srcIp,
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "azure-front-door",
  };
}

// Cisco Firepower Management Center (FMC) event syslog
//   FMC: Priority=<N> DeviceUUID=... EventType=... Classification=... SrcIP=... DstIP=...
function parseCiscoFMC(line: string): NormalizedLog | null {
  if (!/cisco.*fmc|FirepowerManagement|FMC\b/i.test(line)) return null;
  if (!/DeviceUUID=|EventType=|Classification=|Priority=|SrcIP=|DstIP=/i.test(line)) return null;
  const srcIp = line.match(/\bSrcIP[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bDstIP[=:\s]+([\d.]+)/i)?.[1];
  const eventType = line.match(/\bEventType[=:\s]+([^\s,;]+)/i)?.[1];
  const classification = line.match(/\bClassification[=:\s]+([^\s,;]+)/i)?.[1];
  const priority = line.match(/\bPriority[=:\s]+(\d+)/i)?.[1];
  const action = line.match(/\bAction[=:\s]+([^\s,;]+)/i)?.[1];
  const isThreat = /intrusion|malware|threat|block/i.test(eventType || classification || "");
  return {
    timestamp: new Date(),
    source: "cisco-fmc",
    level: isThreat ? "error" : priority && parseInt(priority) <= 2 ? "warn" : "info",
    category: isThreat ? "threat" : "firewall",
    message: `[Cisco FMC] type=${eventType || ""} classification=${classification || ""} src=${srcIp || ""} dst=${dstIp || ""} action=${action || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    action: /block|deny|drop/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cisco-fmc",
  };
}

// Amazon CloudFront access log (standard W3C format)
//   date time x-edge-location sc-bytes c-ip cs-method cs-host cs-uri-stem sc-status
//   cs-referer cs-ua cs-query-string x-edge-result-type x-edge-request-id
function parseCloudFrontAccessLog(line: string): NormalizedLog | null {
  if (/^#/.test(line.trim())) return null;
  const parts = line.split(/\t/);
  if (parts.length < 12) return null;
  const [date, time, edgeLoc, scBytes, clientIp, csMethod, csHost, csUri, scStatus] = parts;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date || "") || !/^\d{2}:\d{2}:\d{2}$/.test(time || "")) return null;
  const status = parseInt(scStatus || "0");
  if (!csHost || !clientIp || !csMethod) return null;
  if (!/^[A-Z]{3,8}$/.test(csMethod)) return null;
  const isError = status >= 400;
  return {
    timestamp: new Date(`${date}T${time}Z`),
    source: "cloudfront",
    level: status >= 500 ? "error" : isError ? "warn" : "info",
    category: "network",
    message: `[CloudFront] ${csMethod} ${csHost}${csUri || ""} status=${scStatus || ""} bytes=${scBytes || ""} edge=${edgeLoc || ""}`,
    sourceIp: /^\d+\.\d+\.\d+\.\d+$/.test(clientIp || "") ? clientIp : undefined,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cloudfront",
  };
}

// ── Batch 23 text parsers ─────────────────────────────────────────────────────

// OPNsense (FreeBSD-based open-source firewall/router) filterlog
//   <priority>timestamp hostname filterlog[...]: rule,subrule,anchor,tracker,int,dir,proto,src,dst,sport,dport,flags
function parseOPNsense(line: string): NormalizedLog | null {
  if (!/opnsense|OPNsense|filterlog/i.test(line)) return null;
  if (!/\bfilterlog\b|ruleset=|in\b.*\bout\b|\bpass\b|\bblock\b/i.test(line)) return null;
  const parts = line.split(",");
  const action = /block/i.test(parts[0] || line) ? "deny" : "allow";
  const protocol = parts[7] || "";
  const srcIp = parts[8] || "";
  const dstIp = parts[9] || "";
  const srcPort = parts[10] || "";
  const dstPort = parts[11] || "";
  const iface = parts[4] || "";
  const isDeny = action === "deny";
  return {
    timestamp: new Date(),
    source: "opnsense",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[OPNsense] action=${action} proto=${protocol} src=${srcIp}:${srcPort} dst=${dstIp}:${dstPort} iface=${iface}`,
    sourceIp: /^\d+\.\d+\.\d+\.\d+$/.test(srcIp) ? srcIp : undefined,
    destinationIp: /^\d+\.\d+\.\d+\.\d+$/.test(dstIp) ? dstIp : undefined,
    port: /^\d+$/.test(dstPort) ? parseInt(dstPort) : undefined,
    protocol: protocol || undefined,
    action,
    rawLine: line,
    parserUsed: "opnsense",
  };
}

// Stormshield Network Security (NETASQ) syslog
//   id=... time=... fw=... pri=... src=... dst=... srcport=... dstport=... proto=... action=pass|block
function parseStormshield(line: string): NormalizedLog | null {
  if (!/stormshield|Stormshield|NETASQ|netasq/i.test(line)) return null;
  const kv: Record<string, string> = {};
  line.replace(/(\w+)="([^"]*?)"/g, (_, k, v) => { kv[k] = v; return ""; });
  line.replace(/(\w+)=([^\s"]+)/g, (_, k, v) => { kv[k] = kv[k] || v; return ""; });
  const srcIp = kv.src || kv.srcip;
  const dstIp = kv.dst || kv.dstip;
  const action = kv.action || kv.op || "";
  const isDeny = /block|deny|drop/i.test(action);
  return {
    timestamp: kv.time ? new Date(kv.time) : new Date(),
    source: "stormshield",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[Stormshield] action=${action} src=${srcIp || ""} dst=${dstIp || ""} proto=${kv.proto || ""} srcport=${kv.srcport || ""} dstport=${kv.dstport || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    port: kv.dstport ? parseInt(kv.dstport) : undefined,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "stormshield",
  };
}

// Tufin SecureTrack / SecureChange firewall policy management syslog
//   Tufin: policy_name=... rule_change=... device=... user=... action=approve|deny|create|delete
function parseTufin(line: string): NormalizedLog | null {
  if (!/tufin|Tufin|SecureTrack|SecureChange/i.test(line)) return null;
  if (!/policy|rule_change=|device=|change_request|ticket/i.test(line)) return null;
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const device = line.match(/\bdevice[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const policy = line.match(/\bpolicy_?name[=:\s]+([^\s,;]+)/i)?.[1];
  const ticket = line.match(/\bticket[=:\s]+([^\s,;]+)/i)?.[1];
  const isDenied = /deny|reject|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "tufin",
    level: isDenied ? "warn" : "info",
    category: "application",
    message: `[Tufin] action=${action || ""} policy="${policy || ""}" device=${device || ""} user=${user || ""} ticket=${ticket || ""}`,
    user,
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "tufin",
  };
}

// OpenStack Keystone identity service auth log
//   keystone: User <user> authenticated successfully from <ip>
//   keystone.common.wsgi ERROR ... Unauthorized ...
function parseOpenStackKeystone(line: string): NormalizedLog | null {
  if (!/keystone|Keystone/i.test(line)) return null;
  if (!/authenticated|Unauthorized|token|user_id|project_id|ERROR|WARNING|audit/i.test(line)) return null;
  const user = line.match(/\buser(?:_id)?\s*[=:]\s*([^\s,;]+)/i)?.[1] || line.match(/User\s+([^\s]+)\s+authenticated/i)?.[1];
  const srcIp = line.match(/from\s+([\d.]+)/i)?.[1] || line.match(/\bclient_ip[=:\s]+([\d.]+)/i)?.[1];
  const isError = /Unauthorized|ERROR|CRITICAL|authentication fail/i.test(line);
  return {
    timestamp: new Date(),
    source: "openstack-keystone",
    level: isError ? "warn" : "info",
    category: "authentication",
    message: `[Keystone] ${line.replace(/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}.*?\s+/, "").substring(0, 300)}`,
    sourceIp: srcIp,
    user,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "openstack-keystone",
  };
}

// Proxmox VE (Virtual Environment) cluster syslog
//   pve: cluster: corosync|pveproxy|pvedaemon|pvenetcommit log entries
//   pvedaemon[pid]: user <user>@pve: authentication failure
function parseProxmoxVE(line: string): NormalizedLog | null {
  if (!/proxmox|Proxmox|pveproxy|pvedaemon|pvenetcommit|pve-manager|corosync.*proxmox/i.test(line)) return null;
  if (!/authentication|task|backup|migration|create|delete|start|stop|shutdown|qemu|lxc/i.test(line)) return null;
  const user = line.match(/user\s+([^\s@]+@\w+)/i)?.[1] || line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const vmId = line.match(/\bvmid[=:\s]+(\d+)/i)?.[1] || line.match(/\bVM\s+(\d+)/i)?.[1];
  const action = line.match(/\btask[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\boperation[=:\s]+([^\s,;]+)/i)?.[1];
  const isError = /authentication failure|error|fail|denied/i.test(line);
  return {
    timestamp: new Date(),
    source: "proxmox",
    level: isError ? "warn" : "info",
    category: "system",
    message: `[Proxmox VE] ${line.substring(0, 300)}`,
    user,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "proxmox",
  };
}

// VMware ESXi / vSphere hostd/vpxa syslog
//   hostd: Hostd: verbose ... or vpxa: VpxaHalVmPowerOpHandler ...
//   esxi: <pid> <sev> <daemon>: <message>
function parseVMwareESXi(line: string): NormalizedLog | null {
  if (!/vmware|esxi|ESXi|hostd|vpxa|vmkernel|vobd|vpxd|vmx\[/i.test(line)) return null;
  if (!/hostd|vpxa|vmkernel|vobd|vpxd|vmx\[|esxcfg|esxcli|esxi/i.test(line)) return null;
  const vm = line.match(/\bvm[:\s]+"([^"]+)"/i)?.[1] || line.match(/\bvmx[=:\s]+([^\s,;]+)/i)?.[1];
  const isError = /error|fail|critical|panic|warning/i.test(line);
  return {
    timestamp: new Date(),
    source: "vmware-esxi",
    level: /error|critical|panic/i.test(line) ? "error" : isError ? "warn" : "info",
    category: "system",
    message: `[VMware ESXi] ${line.substring(0, 300)}`,
    hostname: vm,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "vmware-esxi",
  };
}

// Microsoft Hyper-V / Windows Server virtualization event (from Windows Event Log text export)
//   Hyper-V-Worker event id=... VirtualMachineName=... GuestOSType=... Result=...
function parseHyperV(line: string): NormalizedLog | null {
  if (!/hyper.?v|Hyper-V|VMMS|VirtualMachine/i.test(line)) return null;
  if (!/VirtualMachineName=|EventID=|vmid=|GuestOS|checkpoint|snapshot|migration|start|stop|fail/i.test(line)) return null;
  const vmName = line.match(/\bVirtualMachineName[=:\s]+([^\s,;]+)/i)?.[1];
  const eventId = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  const result = line.match(/\bResult[=:\s]+(\w+)/i)?.[1];
  const isError = /fail|error|denied/i.test(result || line);
  return {
    timestamp: new Date(),
    source: "hyper-v",
    level: isError ? "error" : "info",
    category: "system",
    message: `[Hyper-V] eventId=${eventId || ""} vm="${vmName || ""}" result=${result || ""} ${line.substring(0, 200)}`,
    hostname: vmName,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "hyper-v",
  };
}

// Cohesity DataProtect backup/recovery platform syslog
//   cohesity: cluster=... policy=... job_name=... status=Success|Failed|Canceled bytes_transferred=...
function parseCohesity(line: string): NormalizedLog | null {
  if (!/cohesity|Cohesity/i.test(line)) return null;
  if (!/job_name=|policy=|backup|recovery|cluster=|status=|protection/i.test(line)) return null;
  const cluster = line.match(/\bcluster[=:\s]+([^\s,;]+)/i)?.[1];
  const job = line.match(/\bjob_?name[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(\w+)/i)?.[1];
  const policy = line.match(/\bpolicy[=:\s]+([^\s,;]+)/i)?.[1];
  const bytes = line.match(/\bbytes_?transferred[=:\s]+(\d+)/i)?.[1];
  const isFailure = /fail|error|cancel/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "cohesity",
    level: isFailure ? "error" : "info",
    category: "application",
    message: `[Cohesity] job="${job || ""}" status=${status || ""} cluster=${cluster || ""} policy=${policy || ""} bytes=${bytes || ""}`,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cohesity",
  };
}

// ── Batch 22 text parsers ─────────────────────────────────────────────────────

// SELinux AVC denial (audit.log / /var/log/audit/audit.log)
//   type=AVC msg=audit(1704067200.123:456): avc: denied { read } for pid=1234 comm="bash"
//   path="/etc/shadow" dev="sda1" ino=12345 scontext=... tcontext=...
function parseSELinuxAVC(line: string): NormalizedLog | null {
  if (!/type=AVC/i.test(line) || !/avc:\s+(denied|granted)/i.test(line)) return null;
  const action = line.match(/avc:\s+(denied|granted)/i)?.[1];
  const pid = line.match(/\bpid=(\d+)/)?.[1];
  const comm = line.match(/\bcomm="([^"]+)"/)?.[1] || line.match(/\bcomm=([^\s]+)/)?.[1];
  const path = line.match(/\bpath="([^"]+)"/)?.[1];
  const perm = line.match(/\{\s+([^}]+)\s+\}/)?.[1]?.trim();
  const ts = line.match(/audit\((\d+)\.\d+:\d+\)/)?.[1];
  const isDenied = /denied/i.test(action || "");
  return {
    timestamp: ts ? new Date(parseInt(ts) * 1000) : new Date(),
    source: "selinux",
    level: isDenied ? "warn" : "info",
    category: "system",
    message: `[SELinux AVC] ${action || "denied"} { ${perm || ""} } comm="${comm || ""}" path="${path || ""}" pid=${pid || ""}`,
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "selinux-avc",
  };
}

// AppArmor syslog denial / audit record
//   kernel: apparmor="DENIED" operation="open" profile="/usr/sbin/apache2" name="/etc/shadow"
//   pid=1234 comm="apache2" requested_mask="r" denied_mask="r" fsuid=33 ouid=0
function parseAppArmor(line: string): NormalizedLog | null {
  if (!/apparmor=/i.test(line)) return null;
  if (!/"(?:DENIED|AUDIT|ALLOWED)"/i.test(line)) return null;
  const verdict = line.match(/apparmor="(\w+)"/i)?.[1];
  const operation = line.match(/operation="([^"]+)"/i)?.[1];
  const profile = line.match(/profile="([^"]+)"/i)?.[1];
  const name = line.match(/\bname="([^"]+)"/i)?.[1];
  const pid = line.match(/\bpid=(\d+)/)?.[1];
  const isDenied = /DENIED/i.test(verdict || "");
  return {
    timestamp: new Date(),
    source: "apparmor",
    level: isDenied ? "warn" : "info",
    category: "system",
    message: `[AppArmor] ${verdict || "DENIED"} operation="${operation || ""}" profile="${profile || ""}" name="${name || ""}" pid=${pid || ""}`,
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "apparmor",
  };
}

// Microsoft Windows DNS Server debug/analytical log (text export)
//   DNS Server log: PACKET client=<ip> query=<name> type=A result=NOERROR|NXDOMAIN|SERVFAIL
function parseMicrosoftDNS(line: string): NormalizedLog | null {
  if (!/\bDNS\b.*\bServer\b|W-DNS|microsoft.*dns/i.test(line)) return null;
  if (!/PACKET|query=|QNAME|NXDOMAIN|SERVFAIL|NOERROR|QueryLogging/i.test(line)) return null;
  const clientIp = line.match(/client[=:\s]+([\d.]+)/i)?.[1] || line.match(/ClientIP[=:\s]+([\d.]+)/i)?.[1];
  const query = line.match(/\bquery[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bQNAME[=:\s]+([^\s,;]+)/i)?.[1];
  const result = line.match(/\bresult[=:\s]+(\w+)/i)?.[1] || line.match(/\b(NXDOMAIN|SERVFAIL|NOERROR|REFUSED)\b/i)?.[1];
  const isError = /NXDOMAIN|SERVFAIL|REFUSED|FORMERR/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "microsoft-dns",
    level: isError ? "warn" : "info",
    category: "dns",
    message: `[MS DNS] client=${clientIp || ""} query="${query || ""}" result=${result || ""}`,
    sourceIp: clientIp,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "microsoft-dns",
  };
}

// Microsoft Windows DHCP Server log (standard DHCP log CSV format)
//   ID,Date,Time,Description,IP Address,Host Name,MAC Address,...
//   10,01/01/2024,12:00:00,Assign,192.168.1.100,client-pc,00-11-22-33-44-55
function parseMicrosoftDHCP(line: string): NormalizedLog | null {
  if (!/dhcp.*\d+,\d{2}\/\d{2}\/\d{4}|DhcpSrv|DHCP.*Assign|DHCP.*Release|DHCP.*Deny/i.test(line)) return null;
  const parts = line.split(",");
  if (parts.length < 5) return null;
  const eventId = parts[0]?.trim();
  const ip = parts[3]?.trim() || parts[4]?.trim();
  const host = parts[4]?.trim() || parts[5]?.trim();
  const mac = parts[5]?.trim() || parts[6]?.trim();
  const desc = parts[2]?.trim() || parts[3]?.trim();
  const isDenied = /deny|decline|nack/i.test(eventId || desc || "");
  if (!/^\d+$/.test(eventId)) return null;
  return {
    timestamp: new Date(),
    source: "microsoft-dhcp",
    level: isDenied ? "warn" : "info",
    category: "network",
    message: `[MS DHCP] id=${eventId} action="${desc || ""}" ip=${ip || ""} host=${host || ""} mac=${mac || ""}`,
    destinationIp: /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip : undefined,
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "microsoft-dhcp",
  };
}

// Kandji Apple MDM platform audit / event syslog
//   kandji: device_id=... blueprint=... event_type=... user=... compliance_status=...
function parseKandji(line: string): NormalizedLog | null {
  if (!/kandji|Kandji/i.test(line)) return null;
  if (!/device_id=|blueprint=|event_type=|compliance_status=|managed_device/i.test(line)) return null;
  const deviceId = line.match(/\bdevice_id[=:\s]+([^\s,;]+)/i)?.[1];
  const blueprint = line.match(/\bblueprint[=:\s]+([^\s,;]+)/i)?.[1];
  const eventType = line.match(/\bevent_type[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const compliance = line.match(/\bcompliance_status[=:\s]+([^\s,;]+)/i)?.[1];
  const isNonCompliant = /fail|non.?compliant|blocked/i.test(compliance || eventType || "");
  return {
    timestamp: new Date(),
    source: "kandji",
    level: isNonCompliant ? "warn" : "info",
    category: "application",
    message: `[Kandji MDM] event=${eventType || ""} device=${deviceId || ""} blueprint=${blueprint || ""} compliance=${compliance || ""} user=${user || ""}`,
    user,
    action: isNonCompliant ? "deny" : "allow",
    rawLine: line,
    parserUsed: "kandji",
  };
}

// Hexnode UEM (Unified Endpoint Management) syslog
//   hexnode: device=... user=... action=lock|wipe|enroll policy=... platform=... status=...
function parseHexnode(line: string): NormalizedLog | null {
  if (!/hexnode|Hexnode/i.test(line)) return null;
  if (!/action=|policy=|device=|platform=|enrollment|compliance/i.test(line)) return null;
  const device = line.match(/\bdevice[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const policy = line.match(/\bpolicy[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(\w+)/i)?.[1];
  const isAlert = /wipe|lock|quarantine|blocked|fail/i.test(action || status || "");
  return {
    timestamp: new Date(),
    source: "hexnode",
    level: isAlert ? "warn" : "info",
    category: "application",
    message: `[Hexnode UEM] action=${action || ""} device=${device || ""} user=${user || ""} policy=${policy || ""} status=${status || ""}`,
    user,
    action: /wipe|lock|deny|block/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "hexnode",
  };
}

// FortiSIEM (Fortinet SIEM) correlation alert / incident syslog
//   FortiSIEM: incidentId=... ruleName=... severity=... srcIp=... dstIp=... action=...
function parseFortiSIEMAlert(line: string): NormalizedLog | null {
  if (!/fortisiem|FortiSIEM|FSM\d+/i.test(line)) return null;
  if (!/incidentId=|ruleName=|correlation|incident|alert/i.test(line)) return null;
  const incId = line.match(/\bincidentId[=:\s]+([^\s,;]+)/i)?.[1];
  const rule = line.match(/\bruleName[=:\s]+([^\s,;]+)/i)?.[1];
  const sev = line.match(/\bseverity[=:\s]+(\d+)/i)?.[1];
  const srcIp = line.match(/\bsrcIp[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdstIp[=:\s]+([\d.]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const sevNum = parseInt(sev || "0");
  return {
    timestamp: new Date(),
    source: "fortisiem",
    level: sevNum >= 8 ? "error" : sevNum >= 5 ? "warn" : "info",
    category: "threat",
    message: `[FortiSIEM] incident=${incId || ""} rule="${rule || ""}" severity=${sev || ""} src=${srcIp || ""} dst=${dstIp || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    action: /block|deny|drop/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortisiem-alert",
  };
}

// Cisco Umbrella DNS Security / WLAN syslog
//   umbrella: identity=... identities=... categories=... verdict=Allowed|Blocked url=... domain=...
function parseCiscoUmbrellaDNS(line: string): NormalizedLog | null {
  if (!/umbrella|Umbrella/i.test(line)) return null;
  if (!/verdict=|categories=|domain=|identity=/i.test(line)) return null;
  const domain = line.match(/\bdomain[=:\s]+([^\s,;]+)/i)?.[1];
  const verdict = line.match(/\bverdict[=:\s]+(\w+)/i)?.[1];
  const categories = line.match(/\bcategories[=:\s]+([^\s;]+)/i)?.[1];
  const identity = line.match(/\bidentit(?:y|ies)[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsrcip[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bsrc[=:\s]+([\d.]+)/i)?.[1];
  const isBlocked = /blocked|deny/i.test(verdict || "");
  return {
    timestamp: new Date(),
    source: "cisco-umbrella",
    level: isBlocked ? "warn" : "info",
    category: "dns",
    message: `[Umbrella DNS] verdict=${verdict || ""} domain=${domain || ""} identity=${identity || ""} categories=${categories || ""}`,
    sourceIp: srcIp,
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cisco-umbrella-dns",
  };
}

// ── Batch 21 text parsers ─────────────────────────────────────────────────────

// FortiMail (Fortinet email security gateway) syslog
//   date=2024-01-01 time=12:00:00 devname=FML device_id=... type=event subtype=smtp
//   action=pass|block|quarantine sender=... recipient=... subject=...
function parseFortiMail(line: string): NormalizedLog | null {
  if (!/fortimail|FortiMail|FML\d+/i.test(line)) return null;
  if (!/type=.*mail|subtype=smtp|sender=|recipient=|action=.*(?:pass|block|quarantine|reject)/i.test(line)) return null;
  const kv: Record<string, string> = {};
  line.replace(/(\w+)="([^"]*?)"/g, (_, k, v) => { kv[k] = v; return ""; });
  line.replace(/(\w+)=([^\s"]+)/g, (_, k, v) => { kv[k] = kv[k] || v; return ""; });
  const isDeny = /block|quarantine|reject|deny/i.test(kv.action || "");
  return {
    timestamp: kv.date && kv.time ? new Date(`${kv.date}T${kv.time}`) : new Date(),
    source: "fortimail",
    level: isDeny ? "warn" : "info",
    category: "email",
    message: `[FortiMail] action=${kv.action || ""} from=${kv.sender || ""} to=${kv.recipient || ""} subject="${kv.subject || ""}"`,
    sourceIp: kv.srcip,
    user: kv.sender,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortimail",
  };
}

// FortiSandbox (Fortinet cloud sandbox / ATP) syslog
//   date=... time=... devname=... type=event subtype=submitfile|result
//   filename=... checksum=... verdict=clean|malicious|suspicious rating=...
function parseFortiSandbox(line: string): NormalizedLog | null {
  if (!/fortisandbox|FortiSandbox|FSA\d+/i.test(line)) return null;
  if (!/verdict=|checksum=|filename=|submitfile|malicious|suspicious/i.test(line)) return null;
  const kv: Record<string, string> = {};
  line.replace(/(\w+)="([^"]*?)"/g, (_, k, v) => { kv[k] = v; return ""; });
  line.replace(/(\w+)=([^\s"]+)/g, (_, k, v) => { kv[k] = kv[k] || v; return ""; });
  const verdict = kv.verdict || (line.match(/\bverdict[=:\s]+(\w+)/i)?.[1] || "");
  const isMalicious = /malicious|suspicious/i.test(verdict);
  return {
    timestamp: kv.date && kv.time ? new Date(`${kv.date}T${kv.time}`) : new Date(),
    source: "fortisandbox",
    level: isMalicious ? "error" : "info",
    category: "threat",
    message: `[FortiSandbox] verdict=${verdict} file="${kv.filename || ""}" sha256=${kv.checksum || ""}`,
    action: isMalicious ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortisandbox",
  };
}

// FortiEDR (Fortinet endpoint detection & response) syslog
//   FortiEDR: DeviceName=... Classification=Ransomware|Malware|... RuleName=... Action=block|log
function parseFortiEDR(line: string): NormalizedLog | null {
  if (!/fortiedr|FortiEDR/i.test(line)) return null;
  if (!/Classification=|RuleName=|EventType=|Action=/i.test(line)) return null;
  const host = line.match(/\bDeviceName[=:\s]+([^\s,;]+)/i)?.[1];
  const classification = line.match(/\bClassification[=:\s]+([^\s,;]+)/i)?.[1];
  const rule = line.match(/\bRuleName[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\bAction[=:\s]+(\w+)/i)?.[1];
  const process = line.match(/\bProcess[=:\s]+([^\s,;]+)/i)?.[1];
  const isThreat = /ransomware|malware|exploit|suspicious/i.test(classification || "");
  return {
    timestamp: new Date(),
    source: "fortiedr",
    level: isThreat ? "error" : "warn",
    category: "threat",
    message: `[FortiEDR] classification=${classification || ""} rule=${rule || ""} host=${host || ""} process=${process || ""} action=${action || ""}`,
    hostname: host,
    action: /block|deny/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortiedr",
  };
}

// FortiAnalyzer (Fortinet log management platform) forwarded syslog
//   FAZ-... devid=... type=traffic|event|utm subtype=... sessionid=... action=...
function parseFortiAnalyzer(line: string): NormalizedLog | null {
  if (!/fortianalyzer|FortiAnalyzer|FAZ\d+/i.test(line)) return null;
  if (!/devid=|devname=|type=|subtype=/i.test(line)) return null;
  const kv: Record<string, string> = {};
  line.replace(/(\w+)="([^"]*?)"/g, (_, k, v) => { kv[k] = v; return ""; });
  line.replace(/(\w+)=([^\s"]+)/g, (_, k, v) => { kv[k] = kv[k] || v; return ""; });
  const isDeny = /deny|block|drop/i.test(kv.action || "");
  return {
    timestamp: kv.date && kv.time ? new Date(`${kv.date}T${kv.time}`) : new Date(),
    source: "fortianalyzer",
    level: isDeny ? "warn" : "info",
    category: kv.type === "traffic" ? "firewall" : kv.type === "utm" ? "threat" : "application",
    message: `[FortiAnalyzer] type=${kv.type || ""} subtype=${kv.subtype || ""} devname=${kv.devname || ""} action=${kv.action || ""}`,
    sourceIp: kv.srcip,
    destinationIp: kv.dstip,
    port: kv.dstport ? parseInt(kv.dstport) : undefined,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortianalyzer",
  };
}

// Oracle Cloud Infrastructure (OCI) audit log (text/syslog format)
//   oci: eventType=com.oraclecloud... resourceName=... compartmentName=... principalId=...
function parseOCIAudit(line: string): NormalizedLog | null {
  if (!/\boci\b|oraclecloud|OracleCloud|com\.oraclecloud/i.test(line)) return null;
  if (!/eventType=|compartmentName=|principalId=|resourceName=|requestId=/i.test(line)) return null;
  const event = line.match(/\beventType[=:\s]+([^\s,;]+)/i)?.[1];
  const resource = line.match(/\bresourceName[=:\s]+([^\s,;]+)/i)?.[1];
  const principal = line.match(/\bprincipalId[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\buserName[=:\s]+([^\s,;]+)/i)?.[1];
  const compartment = line.match(/\bcompartmentName[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsourceIpAddress[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bcallerIpAddress[=:\s]+([\d.]+)/i)?.[1];
  const isError = /error|fail|denied|unauthorized/i.test(line);
  return {
    timestamp: new Date(),
    source: "oci-audit",
    level: isError ? "warn" : "info",
    category: "cloud",
    message: `[OCI Audit] event=${event || ""} resource=${resource || ""} principal=${principal || ""} compartment=${compartment || ""}`,
    sourceIp: srcIp,
    user: principal,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "oci-audit",
  };
}

// Tencent Cloud CloudAudit / CLS syslog/text event
//   tencent: eventName=... secretId=... sourceIPAddress=... errorCode=... region=...
function parseTencentCloud(line: string): NormalizedLog | null {
  if (!/tencent|Tencent|qcloud|CloudAudit|tencentyun/i.test(line)) return null;
  if (!/eventName=|secretId=|sourceIPAddress=|region=|errorCode=/i.test(line)) return null;
  const event = line.match(/\beventName[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsourceIPAddress[=:\s]+([\d.]+)/i)?.[1];
  const user = line.match(/\buserName[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bsecretId[=:\s]+([^\s,;]+)/i)?.[1];
  const errCode = line.match(/\berrorCode[=:\s]+([^\s,;]+)/i)?.[1];
  const region = line.match(/\bregion[=:\s]+([^\s,;]+)/i)?.[1];
  const isError = errCode && errCode !== "0" && errCode !== "Success";
  return {
    timestamp: new Date(),
    source: "tencent-cloud",
    level: isError ? "warn" : "info",
    category: "cloud",
    message: `[Tencent Cloud] event=${event || ""} user=${user || ""} src=${srcIp || ""} region=${region || ""} errCode=${errCode || "0"}`,
    sourceIp: srcIp,
    user,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "tencent-cloud",
  };
}

// IBM Cloud Activity Tracker (AT/LogDNA) syslog event
//   IBM Cloud: action=... outcome=success|failure initiator.id=... requestData.resource=...
function parseIBMCloud(line: string): NormalizedLog | null {
  if (!/ibm.*cloud|ibmcloud|IBM Cloud|activity.?tracker|logdna.*ibm/i.test(line)) return null;
  if (!/action=|outcome=|initiator\.|requestData\.|target\./i.test(line)) return null;
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const outcome = line.match(/\boutcome[=:\s]+(\w+)/i)?.[1];
  const initiator = line.match(/\binitiator\.id[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\binitiator\.name[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\binitiator\.host\.address[=:\s]+([\d.]+)/i)?.[1];
  const resource = line.match(/\btarget\.name[=:\s]+([^\s,;]+)/i)?.[1];
  const isFailure = /failure|fail|denied/i.test(outcome || "");
  return {
    timestamp: new Date(),
    source: "ibm-cloud",
    level: isFailure ? "warn" : "info",
    category: "cloud",
    message: `[IBM Cloud] action=${action || ""} initiator=${initiator || ""} resource=${resource || ""} outcome=${outcome || ""}`,
    sourceIp: srcIp,
    user: initiator,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "ibm-cloud",
  };
}

// iboss Cloud SASE / SWG syslog
//   iboss: src=... dst=... url=... action=Allow|Block|Bypass category=... user=... policy=...
function parseIboss(line: string): NormalizedLog | null {
  if (!/iboss|iBoss/i.test(line)) return null;
  if (!/action=(Allow|Block|Bypass|Monitor)|category=|policy=/i.test(line)) return null;
  const srcIp = line.match(/\bsrc[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdst[=:\s]+([\d.]+)/i)?.[1];
  const url = line.match(/\burl[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const category = line.match(/\bcategory[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const isDeny = /block|deny/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "iboss",
    level: isDeny ? "warn" : "info",
    category: "proxy",
    message: `[iboss] action=${action || ""} src=${srcIp || ""} url=${url || ""} category=${category || ""} user=${user || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    user,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "iboss",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 20 JSON parsers ─────────────────────────────────────────────────────

// JFrog Xray vulnerability/license violation JSON (REST alert payload)
//   { "issues": [{ "cve": "CVE-...", "severity": "Critical|High|Medium|Low",
//     "components": ["..."], "summary": "..." }], "artifacts": ["..."] }
function parseJFrogXrayJson(obj: any): NormalizedLog | null {
  if (!obj?.issues || !Array.isArray(obj.issues) || obj.issues.length === 0) return null;
  if (!obj?.artifacts || !obj?.issues[0]?.severity) return null;
  const issue = obj.issues[0];
  if (!/Critical|High|Medium|Low|Unknown/i.test(issue.severity)) return null;
  const cve = issue.cve || issue.issueId || "";
  const artifact = Array.isArray(obj.artifacts) ? obj.artifacts[0] : obj.artifacts || "";
  return {
    timestamp: obj.created ? new Date(obj.created) : new Date(),
    source: "jfrog-xray",
    level: /Critical|High/i.test(issue.severity) ? "error" : /Medium/i.test(issue.severity) ? "warn" : "info",
    category: "vulnerability",
    message: `[JFrog Xray] ${cve} severity=${issue.severity} artifact=${artifact} summary="${(issue.summary || "").substring(0, 100)}"`,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "jfrog-xray-json",
  };
}

// Sonatype Nexus IQ policy violation JSON (REST webhook payload)
//   { "applicationId": "...", "applicationName": "...", "policyName": "...",
//     "threatLevel": 10, "componentName": "...", "stage": "build|release" }
function parseSonatypeNexusJson(obj: any): NormalizedLog | null {
  if (!obj?.applicationId || !obj?.policyName) return null;
  if (obj?.threatLevel === undefined || typeof obj.threatLevel !== "number") return null;
  if (!obj?.stage && !obj?.componentName) return null;
  return {
    timestamp: obj.reportDate ? new Date(obj.reportDate) : new Date(),
    source: "sonatype-nexus",
    level: obj.threatLevel >= 8 ? "error" : obj.threatLevel >= 4 ? "warn" : "info",
    category: "vulnerability",
    message: `[Sonatype Nexus IQ] app="${obj.applicationName || obj.applicationId}" policy="${obj.policyName}" threat=${obj.threatLevel} component=${obj.componentName || ""} stage=${obj.stage || ""}`,
    action: obj.threatLevel >= 4 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sonatype-nexus-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 34 JSON parsers — SAST/DAST, DevSecOps, Observability ───────────────

// Checkmarx SAST JSON (REST API result)
//   { "query": { "name": "..." }, "severity": "HIGH", "status": "NEW", "language": "...", "pathId": 1 }
function parseCheckmarxJson(obj: any): NormalizedLog | null {
  if (!obj?.query?.name && !obj?.queryName) return null;
  if (!obj?.severity && !obj?.Severity) return null;
  if (!obj?.status && !obj?.Status) return null;
  const queryName = String(obj.query?.name ?? obj.queryName ?? "");
  const severity = String(obj.severity ?? obj.Severity ?? "").toUpperCase();
  const status = String(obj.status ?? obj.Status ?? "");
  const language = String(obj.language ?? obj.Language ?? "");
  const project = String(obj.projectName ?? obj.project?.name ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFO: "info",
  };
  return {
    timestamp: new Date(obj.detectionDate ?? obj.date ?? Date.now()),
    source: "checkmarx",
    level: sevMap[severity] ?? "info",
    category: "application_security",
    message: `Checkmarx SAST: [${severity}] ${queryName}${project ? ` in ${project}` : ""}${language ? ` (${language})` : ""} — ${status}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "checkmarx-json",
  };
}

// Veracode JSON webhook/findings
//   { "issue_summary": "...", "severity": 5, "cwe_id": 89, "module_name": "...", "status": "..." }
function parseVeracode(obj: any): NormalizedLog | null {
  if (!obj?.issue_summary && !obj?.issueSummary && !obj?.flaw_details_link) return null;
  if (obj?.severity === undefined && obj?.issue_count === undefined) return null;
  const summary = String(obj.issue_summary ?? obj.issueSummary ?? obj.categoryName ?? "");
  const severity = Number(obj.severity ?? 0);
  const cweId = String(obj.cwe_id ?? obj.cweId ?? "");
  const module = String(obj.module_name ?? obj.moduleName ?? "");
  const appName = String(obj.app_name ?? obj.appName ?? obj.application_name ?? "");
  // Veracode severity: 5=Very High, 4=High, 3=Medium, 2=Low, 1=VeryLow
  const level: "error" | "warn" | "info" = severity >= 4 ? "error" : severity >= 2 ? "warn" : "info";
  return {
    timestamp: new Date(obj.date ?? obj.last_updated ?? Date.now()),
    source: "veracode",
    level,
    category: "application_security",
    message: `Veracode: severity-${severity} ${summary}${cweId ? ` (CWE-${cweId})` : ""}${module ? ` in ${module}` : ""}${appName ? ` — ${appName}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "veracode-json",
  };
}

// SonarQube JSON (webhook or Issues API)
//   { "key": "...", "severity": "CRITICAL", "type": "VULNERABILITY", "rule": "...", "component": "...", "project": "..." }
function parseSonarQube(obj: any): NormalizedLog | null {
  const issue = obj?.issue ?? obj;
  if (!issue?.rule && !issue?.key) return null;
  if (!issue?.severity && !issue?.impacts) return null;
  if (!issue?.type && !issue?.component) return null;
  const severity = String(issue.severity ?? "MAJOR").toUpperCase();
  const type = String(issue.type ?? "BUG").toUpperCase();
  const rule = String(issue.rule ?? "");
  const component = String(issue.component ?? issue.filePath ?? "");
  const project = String(issue.project ?? obj.project?.key ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    BLOCKER: "error", CRITICAL: "error", MAJOR: "warn", MINOR: "info", INFO: "info",
  };
  return {
    timestamp: new Date(issue.creationDate ?? obj.analysiDate ?? Date.now()),
    source: "sonarqube",
    level: sevMap[severity] ?? "info",
    category: "application_security",
    message: `SonarQube: [${severity}] ${type} — ${rule}${component ? ` in ${component}` : ""}${project ? ` (${project})` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "sonarqube-json",
  };
}

// Fortify SSC JSON (Software Security Center REST finding)
//   { "friority": "Critical", "kingdom": "...", "issueType": "...", "analyzer": "...", "fullFileName": "..." }
function parseFortifySSC(obj: any): NormalizedLog | null {
  if (!obj?.kingdom && !obj?.issueType) return null;
  if (!obj?.friority && !obj?.severity) return null;
  if (!obj?.analyzer && !obj?.fullFileName) return null;
  const priority = String(obj.friority ?? obj.severity ?? "").toUpperCase();
  const kingdom = String(obj.kingdom ?? "");
  const issueType = String(obj.issueType ?? obj.subtype ?? "");
  const analyzer = String(obj.analyzer ?? "");
  const fileName = String(obj.fullFileName ?? obj.file ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info",
  };
  return {
    timestamp: new Date(obj.foundDate ?? obj.lastScanDate ?? Date.now()),
    source: "fortify-ssc",
    level: sevMap[priority] ?? "info",
    category: "application_security",
    message: `Fortify: [${priority}] ${issueType}${kingdom ? ` [${kingdom}]` : ""}${fileName ? ` in ${fileName}` : ""}${analyzer ? ` (${analyzer})` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "fortify-ssc-json",
  };
}

// Contrast Security IAST/RASP JSON
//   { "severity": "CRITICAL", "rule_name": "...", "application": { "name": "..." }, "status": "REPORTED" }
function parseContrastSecurity(obj: any): NormalizedLog | null {
  if (!obj?.rule_name && !obj?.ruleName) return null;
  if (!obj?.severity && !obj?.Severity) return null;
  if (!obj?.application?.name && !obj?.app_name && !obj?.status) return null;
  const rule = String(obj.rule_name ?? obj.ruleName ?? "");
  const severity = String(obj.severity ?? obj.Severity ?? "").toUpperCase();
  const appName = String(obj.application?.name ?? obj.app_name ?? "");
  const status = String(obj.status ?? "");
  const cwe = String(obj.cwe ?? obj.cweId ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", NOTE: "info",
  };
  return {
    timestamp: new Date(obj.timestamp ?? obj.created ?? Date.now()),
    source: "contrast-security",
    level: sevMap[severity] ?? "info",
    category: "application_security",
    message: `Contrast Security: [${severity}] ${rule}${appName ? ` in ${appName}` : ""}${cwe ? ` (CWE-${cwe})` : ""} — ${status}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "contrast-security-json",
  };
}

// GitHub Advanced Security / Code Scanning (GHAS) JSON webhook
//   { "alert": { "number": 1, "rule": { "id": "...", "severity": "..." }, "state": "open", "tool": { "name": "CodeQL" } },
//     "repository": { "name": "...", "full_name": "..." } }
function parseGitHubAdvancedSecurity(obj: any): NormalizedLog | null {
  const alert = obj?.alert ?? obj;
  if (!alert?.rule?.id && !alert?.number) return null;
  if (!alert?.state && !alert?.tool) return null;
  if (!obj?.repository && !alert?.html_url) return null;
  const ruleId = String(alert.rule?.id ?? "");
  const ruleSeverity = String(alert.rule?.severity ?? alert.rule?.security_severity_level ?? "").toUpperCase();
  const state = String(alert.state ?? "");
  const tool = String(alert.tool?.name ?? "CodeQL");
  const repo = String(obj.repository?.full_name ?? obj.repository?.name ?? "");
  const alertType = String(obj.action ?? "scanning_alert");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", WARNING: "warn", NOTE: "info",
  };
  return {
    timestamp: new Date(alert.created_at ?? alert.updated_at ?? Date.now()),
    source: "github-advanced-security",
    level: sevMap[ruleSeverity] ?? (state === "open" ? "warn" : "info"),
    category: "application_security",
    message: `GitHub Advanced Security: ${tool} [${ruleSeverity || state}] ${ruleId}${repo ? ` in ${repo}` : ""} — ${state}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "github-advanced-security-json",
  };
}

// GitGuardian secrets detection JSON webhook
//   { "type": "policy_break_created", "status": "TRIGGERED", "detector_name": "...", "repository": { "name": "..." } }
function parseGitGuardian(obj: any): NormalizedLog | null {
  if (!obj?.detector_name && !obj?.policy_break_count) return null;
  if (!obj?.type && !obj?.status) return null;
  if (!obj?.repository && !obj?.secret_hash) return null;
  const detector = String(obj.detector_name ?? obj.incident_type ?? "");
  const status = String(obj.status ?? "");
  const repo = String(obj.repository?.name ?? obj.repository ?? "");
  const author = String(obj.author?.login ?? obj.author_name ?? "");
  const eventType = String(obj.type ?? "");
  return {
    timestamp: new Date(obj.created_at ?? obj.date ?? Date.now()),
    source: "gitguardian",
    level: "warn",
    category: "secrets_detection",
    message: `GitGuardian: ${eventType || "policy_break"} — ${detector}${repo ? ` in ${repo}` : ""}${author ? ` by ${author}` : ""} [${status}]`,
    user: author || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "gitguardian-json",
  };
}

// Trivy container/filesystem vulnerability scan JSON
//   { "Results": [{ "Target": "...", "Vulnerabilities": [{ "VulnerabilityID": "CVE-...", "Severity": "CRITICAL", "PkgName": "..." }] }] }
function parseTrivyJson(obj: any): NormalizedLog | null {
  if (!obj?.Results || !Array.isArray(obj.Results)) return null;
  if (!obj?.ArtifactName && !obj?.artifact_name && !obj?.Results?.[0]?.Target) return null;
  const artifactName = String(obj.ArtifactName ?? obj.artifact_name ?? obj.Results[0]?.Target ?? "");
  const allVulns = obj.Results.flatMap((r: any) => r.Vulnerabilities ?? []);
  if (allVulns.length === 0) return null;
  const criticalCount = allVulns.filter((v: any) => /critical/i.test(v.Severity ?? "")).length;
  const highCount = allVulns.filter((v: any) => /high/i.test(v.Severity ?? "")).length;
  const topVuln = allVulns.find((v: any) => /critical/i.test(v.Severity ?? "")) ?? allVulns[0];
  const level: "error" | "warn" | "info" = criticalCount > 0 ? "error" : highCount > 0 ? "warn" : "info";
  return {
    timestamp: new Date(obj.CreatedAt ?? obj.created_at ?? Date.now()),
    source: "trivy",
    level,
    category: "vulnerability_management",
    message: `Trivy scan: ${artifactName} — ${criticalCount} critical, ${highCount} high (${allVulns.length} total)${topVuln?.VulnerabilityID ? `; top: ${topVuln.VulnerabilityID} in ${topVuln.PkgName ?? "?"}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "trivy-json",
  };
}

// Dynatrace problem JSON (webhook / Events API)
//   { "problemId": "...", "severity": "AVAILABILITY", "title": "...", "status": "OPEN", "affectedEntities": [...] }
function parseDynatrace(obj: any): NormalizedLog | null {
  if (!obj?.problemId && !obj?.ProblemID && !obj?.eventType) return null;
  if (!obj?.severity && !obj?.Severity && !obj?.status) return null;
  if (!obj?.title && !obj?.Title && !obj?.impactLevel) return null;
  const problemId = String(obj.problemId ?? obj.ProblemID ?? "");
  const severity = String(obj.severity ?? obj.Severity ?? "").toUpperCase();
  const title = String(obj.title ?? obj.Title ?? obj.displayName ?? "");
  const status = String(obj.status ?? obj.State ?? "");
  const affectedCount = Array.isArray(obj.affectedEntities) ? obj.affectedEntities.length : 0;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    AVAILABILITY: "error", ERROR: "error", PERFORMANCE: "warn", RESOURCE_CONTENTION: "warn",
    CUSTOM_ALERT: "info", INFO: "info",
  };
  return {
    timestamp: new Date(obj.startTime ?? obj.timestamp ?? obj.ProblemOpenTime ?? Date.now()),
    source: "dynatrace",
    level: sevMap[severity] ?? "warn",
    category: "observability",
    message: `Dynatrace: [${severity}] ${title}${problemId ? ` (${problemId})` : ""} — ${status}${affectedCount ? ` (${affectedCount} affected)` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "dynatrace-json",
  };
}

// Jira webhook JSON (issue create/update — security-relevant)
//   { "issue": { "key": "SEC-123", "fields": { "priority": { "name": "High" }, "issuetype": { "name": "Bug" }, "summary": "..." } } }
function parseJiraWebhook(obj: any): NormalizedLog | null {
  if (!obj?.issue?.key && !obj?.issue?.id) return null;
  if (!obj?.issue?.fields?.summary && !obj?.issue?.fields?.issuetype) return null;
  const issueKey = String(obj.issue.key ?? "");
  const summary = String(obj.issue.fields?.summary ?? "");
  const priority = String(obj.issue.fields?.priority?.name ?? "Medium").toUpperCase();
  const issueType = String(obj.issue.fields?.issuetype?.name ?? "");
  const status = String(obj.issue.fields?.status?.name ?? "");
  const reporter = String(obj.issue.fields?.reporter?.displayName ?? obj.user?.displayName ?? "");
  const eventType = String(obj.webhookEvent ?? "issue_event");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    HIGHEST: "error", HIGH: "error", CRITICAL: "error", MEDIUM: "warn", LOW: "info", LOWEST: "info",
  };
  return {
    timestamp: new Date(obj.timestamp ?? obj.issue?.fields?.created ?? Date.now()),
    source: "jira",
    level: sevMap[priority] ?? "info",
    category: "incident_management",
    message: `Jira ${eventType}: [${priority}] ${issueKey} — ${summary}${issueType ? ` (${issueType})` : ""}${status ? ` [${status}]` : ""}`,
    user: reporter || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "jira-webhook-json",
  };
}

// Mend / WhiteSource SCA JSON vulnerability finding
//   { "policy": { "name": "..." }, "vulnerability": { "name": "CVE-...", "severity": "high", "cvss3_score": 9.8 },
//     "product": { "name": "..." }, "library": { "artifactId": "..." } }
function parseMend(obj: any): NormalizedLog | null {
  if (!obj?.vulnerability?.name && !obj?.cve && !obj?.policy?.name) return null;
  if (!obj?.product?.name && !obj?.project?.name && !obj?.library) return null;
  const vulnName = String(obj.vulnerability?.name ?? obj.cve ?? "");
  const severity = String(obj.vulnerability?.severity ?? obj.severity ?? "").toUpperCase();
  const cvss = Number(obj.vulnerability?.cvss3_score ?? obj.vulnerability?.cvssScore ?? 0);
  const product = String(obj.product?.name ?? obj.project?.name ?? "");
  const library = String(obj.library?.artifactId ?? obj.library?.name ?? "");
  const policy = String(obj.policy?.name ?? "");
  const level: "error" | "warn" | "info" = cvss >= 9 || severity === "CRITICAL" ? "error"
    : cvss >= 7 || severity === "HIGH" ? "error"
    : cvss >= 4 || severity === "MEDIUM" ? "warn" : "info";
  return {
    timestamp: new Date(obj.date ?? obj.creationTime ?? Date.now()),
    source: "mend",
    level,
    category: "vulnerability_management",
    message: `Mend/WhiteSource: [${severity}] ${vulnName}${cvss ? ` (CVSS ${cvss})` : ""}${library ? ` in ${library}` : ""}${product ? ` — ${product}` : ""}${policy ? ` [policy: ${policy}]` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "mend-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 33 JSON parsers — Email Security, PAM, Identity, Cloud Security ────

// Proofpoint TAP SIEM API JSON
//   { "messagesDelivered": [...] } or single event:
//   { "GUID": "...", "threatType": "...", "classification": "...", "sender": "...", "recipient": [...] }
function parseProofpointTAPJson(obj: any): NormalizedLog | null {
  if (!obj?.threatType && !obj?.classification && !obj?.messagesDelivered && !obj?.messagesBlocked) return null;
  if (obj?.messagesDelivered || obj?.messagesBlocked) {
    const arr = obj.messagesDelivered ?? obj.messagesBlocked ?? [];
    const first = Array.isArray(arr) ? arr[0] : arr;
    if (!first) return null;
    return parseProofpointTAPJson(first);
  }
  if (!obj?.sender && !obj?.threatType) return null;
  const threatType = String(obj.threatType ?? obj.classification ?? "email");
  const sender = String(obj.sender ?? "unknown");
  const recipients = Array.isArray(obj.recipients ?? obj.recipient)
    ? (obj.recipients ?? obj.recipient).join(", ")
    : String(obj.recipients ?? obj.recipient ?? "");
  const disposition = String(obj.disposition ?? obj.spamScore ?? "");
  const subject = String(obj.subject ?? "");
  return {
    timestamp: new Date(obj.messageTime ?? obj.eventTime ?? Date.now()),
    source: "proofpoint-tap",
    level: "warn",
    category: "email_security",
    message: `Proofpoint TAP: ${threatType} from ${sender}${subject ? ` — ${subject}` : ""}${disposition ? ` [${disposition}]` : ""}`,
    user: recipients || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "proofpoint-tap-json",
  };
}


// BeyondTrust Password Safe / Privilege Management JSON
//   { "session_id": "...", "policy_name": "...", "status": "...", "user": "...", "application": "..." }
function parseBeyondTrustJson(obj: any): NormalizedLog | null {
  if (!obj?.policy_name && !obj?.PolicyName) return null;
  if (!obj?.session_id && !obj?.SessionId && !obj?.status && !obj?.Status) return null;
  const policy = String(obj.policy_name ?? obj.PolicyName ?? "");
  const status = String(obj.status ?? obj.Status ?? "");
  const user = String(obj.user ?? obj.User ?? obj.username ?? "unknown");
  const app = String(obj.application ?? obj.Application ?? obj.program ?? "");
  const srcIp = String(obj.source_ip ?? obj.SourceIp ?? obj.ClientIp ?? "");
  const isDenied = /deny|block|rejected|failed/i.test(status);
  return {
    timestamp: new Date(obj.timestamp ?? obj.EventTime ?? Date.now()),
    source: "beyondtrust-pm",
    level: isDenied ? "warn" : "info",
    category: "privileged_access",
    message: `BeyondTrust: ${status || "event"} — policy "${policy}"${app ? ` for ${app}` : ""} by ${user}`,
    sourceIp: srcIp || undefined,
    user,
    rawLine: JSON.stringify(obj),
    parserUsed: "beyondtrust-pm-json",
  };
}

// GCP Security Command Center (SCC) JSON
//   { "finding": { "name": "...", "category": "...", "severity": "...", "state": "...", "resourceName": "..." } }
function parseGCPSecurityCommandCenter(obj: any): NormalizedLog | null {
  const finding = obj?.finding ?? obj;
  if (!finding?.category || !finding?.severity) return null;
  if (!finding?.resourceName && !finding?.name) return null;
  const category = String(finding.category ?? "");
  const severity = String(finding.severity ?? "LOW").toUpperCase();
  const state = String(finding.state ?? "ACTIVE");
  const resource = String(finding.resourceName ?? finding.name ?? "");
  const projectId = resource.match(/projects\/([^/]+)/)?.[1] ?? "";
  const levelMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info",
  };
  return {
    timestamp: new Date(finding.createTime ?? finding.eventTime ?? obj.eventTime ?? Date.now()),
    source: "gcp-scc",
    level: levelMap[severity] ?? "info",
    category: "cloud_security",
    message: `GCP SCC: ${category} — ${severity} ${state}${projectId ? ` in project ${projectId}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "gcp-scc-json",
  };
}

// Ping Identity / PingFederate JSON audit log
//   { "event": { "type": "...", "result": "...", "subject": "...", "client": "..." } }
function parsePingIdentityJson(obj: any): NormalizedLog | null {
  const event = obj?.event ?? obj;
  if (!event?.type && !event?.eventType) return null;
  if (!event?.result && !event?.status) return null;
  if (!event?.subject && !event?.client && !event?.trackingId) return null;
  const type = String(event.type ?? event.eventType ?? "");
  const result = String(event.result ?? event.status ?? "");
  const subject = String(event.subject ?? event.userId ?? "");
  const client = String(event.client?.clientId ?? event.client ?? event.clientId ?? "");
  const srcIp = String(event.ipAddress ?? event.ip ?? "");
  const isFail = /fail|error|denied|rejected/i.test(result);
  return {
    timestamp: new Date(event.timestamp ?? event.time ?? obj.timestamp ?? Date.now()),
    source: "ping-identity",
    level: isFail ? "warn" : "info",
    category: "authentication",
    message: `PingFederate: ${type} — ${result} for ${subject || client || "unknown"}`,
    sourceIp: srcIp || undefined,
    user: subject || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "ping-identity-json",
  };
}

// OneLogin JSON event
//   { "event_type_id": 5, "user_name": "...", "ipaddr": "...", "app_name": "...", "policy_name": "..." }
function parseOneLoginJson(obj: any): NormalizedLog | null {
  if (obj?.event_type_id === undefined && !obj?.event_type) return null;
  if (!obj?.user_name && !obj?.actor_user_name) return null;
  const typeId = Number(obj.event_type_id ?? 0);
  const typeName = String(obj.event_type ?? obj.type ?? `event_${typeId}`);
  const user = String(obj.user_name ?? obj.actor_user_name ?? "unknown");
  const ipAddr = String(obj.ipaddr ?? obj.ip_addr ?? "");
  const appName = String(obj.app_name ?? obj.service_directory_id ?? "");
  const policyName = String(obj.policy_name ?? "");
  // type IDs 5=login_fail, 6=login, 8=mfa_denied
  const isFail = typeId === 5 || typeId === 8 || /fail|denied|error/i.test(typeName);
  return {
    timestamp: new Date(obj.created_at ?? obj.timestamp ?? Date.now()),
    source: "onelogin",
    level: isFail ? "warn" : "info",
    category: "authentication",
    message: `OneLogin: ${typeName} by ${user}${appName ? ` on ${appName}` : ""}${policyName ? ` [${policyName}]` : ""}`,
    sourceIp: ipAddr || undefined,
    user,
    rawLine: JSON.stringify(obj),
    parserUsed: "onelogin-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 32 JSON parsers — SOAR, Threat Intelligence, Dark Web Monitoring ───

// Siemplify / Chronicle SOAR case/alert JSON
//   { "caseId": 12345, "severity": "Critical", "ruleName": "...", "environment": "...",
//     "status": "InProgress", "assignedUser": "...", "alerts": [...] }
function parseSiemplifyJson(obj: any): NormalizedLog | null {
  if (!obj?.caseId && !obj?.case_id && !obj?.alertId) return null;
  if (!obj?.severity || !obj?.status) return null;
  if (!obj?.ruleName && !obj?.rule_name && !obj?.title && !obj?.displayId) return null;
  const caseId = obj.caseId ?? obj.case_id ?? obj.alertId;
  const severity = obj.severity;
  const ruleName = obj.ruleName ?? obj.rule_name ?? obj.title;
  const status = obj.status;
  const analyst = obj.assignedUser ?? obj.assigned_user ?? obj.analyst;
  const environment = obj.environment;
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.creationTime ? new Date(obj.creationTime) : new Date(),
    source: "siemplify",
    level,
    category: "security",
    message: `Siemplify SOAR: case=${caseId} rule="${ruleName}" [${severity}] status=${status}${analyst ? ` analyst=${analyst}` : ""}${environment ? ` env=${environment}` : ""}`,
    user: analyst,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "siemplify-json",
  };
}

// Torq security automation workflow execution JSON
//   { "workflow_id": "...", "workflow_name": "Block IP", "trigger": "alert", "status": "success",
//     "actions_taken": ["...", "..."], "entity": "...", "run_time_ms": 120 }
function parseTorqJson(obj: any): NormalizedLog | null {
  if (!obj?.workflow_id && !obj?.workflow_name) return null;
  if (!obj?.trigger && !obj?.status) return null;
  if (!obj?.actions_taken && !obj?.entity && !obj?.steps) return null;
  const workflowName = obj.workflow_name;
  const trigger = obj.trigger;
  const status = obj.status;
  const actions = Array.isArray(obj.actions_taken) ? obj.actions_taken.slice(0, 3).join(", ") : "";
  const entity = obj.entity;
  const isFailed = /failed|error/i.test(status ?? "");
  return {
    timestamp: obj.started_at ? new Date(obj.started_at) : new Date(),
    source: "torq",
    level: isFailed ? "warn" : "info",
    category: "security",
    message: `Torq: ${workflowName ?? "workflow"} trigger=${trigger ?? "?"} status=${status ?? "?"}${actions ? ` actions=${actions}` : ""}${entity ? ` entity=${entity}` : ""}`,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "torq-json",
  };
}

// IBM Resilient (IBM Security QRadar SOAR) incident JSON
//   { "id": 1234, "name": "...", "severity_code": { "name": "High" }, "status": { "name": "Active" },
//     "incident_type_ids": [22], "owner_id": "...", "description": "..." }
function parseIBMResilientJson(obj: any): NormalizedLog | null {
  if (typeof obj?.id !== "number" || !obj?.name) return null;
  if (!obj?.severity_code && !obj?.severity) return null;
  if (!obj?.status && !obj?.phase_id) return null;
  const incidentId = obj.id;
  const name = obj.name;
  const severity = obj.severity_code?.name ?? obj.severity ?? "Medium";
  const status = obj.status?.name ?? obj.status ?? "Active";
  const owner = obj.owner_id ?? obj.owner?.name;
  const plan_status = obj.plan_status ?? obj.phase_id;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.create_date ? new Date(obj.create_date) : new Date(),
    source: "ibm-resilient",
    level,
    category: "security",
    message: `IBM Resilient SOAR: incident #${incidentId} "${name}" [${severity}] status=${status}${owner ? ` owner=${owner}` : ""}`,
    user: owner,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "ibm-resilient-json",
  };
}

// Flashpoint threat intelligence API alert JSON
//   { "id": "...", "alert_type": "search_alert", "sources": [{ "site_title": "...", "category": "Forums" }],
//     "highlight_text": "...", "severity": "high", "created_at": "..." }
function parseFlashpointJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_type && !obj?.indicator_type) return null;
  if (!obj?.sources && !obj?.community && !obj?.site) return null;
  if (!obj?.severity && !obj?.confidence && !obj?.created_at) return null;
  const alertType = obj.alert_type ?? obj.type;
  const severity = obj.severity ?? obj.criticality ?? "medium";
  const sources = Array.isArray(obj.sources) ? obj.sources[0]?.site_title ?? obj.sources[0]?.name : obj.community ?? obj.site;
  const highlight = obj.highlight_text ?? obj.value ?? obj.indicator ?? "";
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "flashpoint",
    level,
    category: "threat_intel",
    message: `Flashpoint: ${alertType ?? "alert"} [${severity}] source="${sources ?? "?"}" text="${highlight.substring(0, 80)}"`,
    action: alertType,
    rawLine: JSON.stringify(obj),
    parserUsed: "flashpoint-json",
  };
}

// Cybersixgill dark web intelligence API alert JSON
//   { "id": "...", "alert_name": "...", "actor": "...", "site": "...", "severity": "HIGH",
//     "threat_type": "...", "keyword": "...", "created_at": "..." }
function parseCybersixgillJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_name || !obj?.threat_type) return null;
  if (!obj?.site && !obj?.community_name) return null;
  if (!obj?.severity && !obj?.confidence) return null;
  const alertName = obj.alert_name;
  const threatType = obj.threat_type;
  const actor = obj.actor ?? obj.actor_handle;
  const site = obj.site ?? obj.community_name;
  const severity = obj.severity ?? "MEDIUM";
  const keyword = obj.keyword ?? obj.matched_term;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "cybersixgill",
    level,
    category: "threat_intel",
    message: `Cybersixgill: ${alertName} [${severity}] type=${threatType} site=${site}${actor ? ` actor=${actor}` : ""}${keyword ? ` keyword=${keyword}` : ""}`,
    action: threatType,
    rawLine: JSON.stringify(obj),
    parserUsed: "cybersixgill-json",
  };
}

// Anomali ThreatStream observable/intelligence JSON
//   { "itype": "mal_ip", "value": "1.2.3.4", "confidence": 75, "severity": "high",
//     "tlp": "red", "source": "...", "status": "active", "modified_ts": "..." }
function parseAnomaliJson(obj: any): NormalizedLog | null {
  if (!obj?.itype && !obj?.indicator_type) return null;
  if (!obj?.value && !obj?.indicator) return null;
  if (typeof obj?.confidence !== "number" && !obj?.severity) return null;
  const itype = obj.itype ?? obj.indicator_type;
  const value = obj.value ?? obj.indicator;
  const confidence = obj.confidence ?? 50;
  const severity = obj.severity ?? (confidence >= 75 ? "high" : confidence >= 50 ? "medium" : "low");
  const tlp = obj.tlp ?? obj.classification;
  const source = obj.source ?? obj.feed_name;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.modified_ts ? new Date(obj.modified_ts) : new Date(),
    source: "anomali",
    level,
    category: "threat_intel",
    message: `Anomali ThreatStream: ${itype} ${value} confidence=${confidence} [${severity}]${tlp ? ` TLP=${tlp}` : ""}${source ? ` src=${source}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "anomali-json",
  };
}

// ThreatQ intelligence platform indicator/event JSON
//   { "type": "IP Address", "value": "1.2.3.4", "score": 8.5, "status": "Active",
//     "sources": [{ "name": "..." }], "attributes": [...], "related_incidents": [...] }
function parseThreatQJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.value) return null;
  if (typeof obj?.score !== "number" && !obj?.status) return null;
  if (!obj?.sources && !obj?.attributes && !obj?.related_incidents) return null;
  const indicatorType = obj.type;
  const value = obj.value;
  const score = obj.score ?? 0;
  const status = obj.status ?? "Active";
  const sources = Array.isArray(obj.sources) ? obj.sources.map((s: any) => s.name).join(",") : "";
  const level: "error" | "warn" | "info" = score >= 8 ? "error" : score >= 5 ? "warn" : "info";
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "threatq",
    level,
    category: "threat_intel",
    message: `ThreatQ: ${indicatorType} ${value} score=${score} status=${status}${sources ? ` sources=${sources}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "threatq-json",
  };
}

// ZeroFox social media threat detection JSON
//   { "alert_id": 12345, "entity_name": "...", "entity_term": "...", "severity": 5,
//     "network": "twitter", "status": "alert_sent", "alert_type": "...", "offending_content_url": "..." }
function parseZeroFoxJson(obj: any): NormalizedLog | null {
  if (typeof obj?.alert_id !== "number") return null;
  if (!obj?.entity_name && !obj?.entity_term) return null;
  if (!obj?.network && !obj?.alert_type) return null;
  const alertId = obj.alert_id;
  const entityName = obj.entity_name ?? obj.entity_term;
  const alertType = obj.alert_type ?? obj.type;
  const severity = obj.severity ?? 3;
  const network = obj.network ?? obj.platform;
  const status = obj.status ?? obj.assignee_status;
  const url = obj.offending_content_url ?? obj.url;
  const level: "error" | "warn" | "info" = severity >= 7 ? "error" : severity >= 4 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "zerofox",
    level,
    category: "threat_intel",
    message: `ZeroFox: ${alertType ?? "alert"} [#${alertId}] entity="${entityName}" network=${network ?? "?"} severity=${severity} status=${status ?? "?"}`,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "zerofox-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 31 JSON parsers — IoT/OT Security, NAC, Breach Simulation, Mandiant ─

// Armis Asset Intelligence API alert JSON
//   { "title": "...", "severity": "High", "device": { "name": "...", "type": "Camera", "ipAddress": "..." },
//     "category": "...", "status": "Unresolved" }
function parseArmisJson(obj: any): NormalizedLog | null {
  if (!obj?.title || !obj?.severity) return null;
  if (!obj?.device?.name && !obj?.device?.ipAddress) return null;
  if (!obj?.category && !obj?.status) return null;
  const title = obj.title;
  const severity = obj.severity;
  const deviceName = obj.device?.name ?? obj.device?.hostname;
  const deviceType = obj.device?.type ?? obj.device?.deviceType;
  const ipAddr = obj.device?.ipAddress ?? obj.device?.ip;
  const category = obj.category;
  const status = obj.status ?? obj.alertStatus;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "armis",
    level,
    category: "asset_management",
    message: `Armis: ${title} [${severity}] device=${deviceName ?? "?"} type=${deviceType ?? "?"} category=${category ?? "?"} status=${status ?? "?"}`,
    sourceIp: ipAddr,
    hostname: deviceName,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "armis-json",
  };
}

// Asimily Medical IoT Security API alert JSON
//   { "alert_type": "Vulnerability", "device": "GE Vivid Ultrasound", "department": "Radiology",
//     "ip_address": "...", "cve_id": "CVE-...", "severity": "HIGH", "risk_score": 8.5 }
function parseAsimilyJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_type && !obj?.device_class) return null;
  if (!obj?.device && !obj?.device_name) return null;
  if (!obj?.severity && !obj?.risk_score) return null;
  const alertType = obj.alert_type ?? obj.category;
  const device = obj.device ?? obj.device_name;
  const department = obj.department ?? obj.location;
  const ipAddr = obj.ip_address ?? obj.device_ip;
  const cveId = obj.cve_id ?? obj.cve;
  const severity = obj.severity ?? (obj.risk_score >= 9 ? "CRITICAL" : obj.risk_score >= 7 ? "HIGH" : "MEDIUM");
  const level: "error" | "warn" | "info" = /high|critical/i.test(String(severity)) ? "error" : /medium/i.test(String(severity)) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "asimily",
    level,
    category: "asset_management",
    message: `Asimily Medical IoT: ${alertType ?? "alert"} device="${device}" [${severity}]${department ? ` dept=${department}` : ""}${cveId ? ` ${cveId}` : ""}`,
    sourceIp: ipAddr,
    hostname: device,
    rawLine: JSON.stringify(obj),
    parserUsed: "asimily-json",
  };
}

// FortiNAC Network Access Control event JSON
//   { "event_type": "Isolation", "host_name": "...", "mac": "...", "ip": "...",
//     "user": "...", "action": "Quarantine", "policy": "...", "status": "..." }
function parseFortinacJson(obj: any): NormalizedLog | null {
  if (!obj?.event_type && !obj?.nac_event) return null;
  if (!obj?.mac && !obj?.host_name) return null;
  if (!obj?.action && !obj?.policy) return null;
  const eventType = obj.event_type ?? obj.nac_event;
  const hostName = obj.host_name ?? obj.hostname;
  const mac = obj.mac;
  const ipAddr = obj.ip ?? obj.ip_address;
  const user = obj.user ?? obj.username;
  const action = obj.action ?? obj.enforcement;
  const policy = obj.policy ?? obj.policy_name;
  const level: "error" | "warn" | "info" = /quarantine|block|isolate|deny/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "fortinac",
    level,
    category: "authentication",
    message: `FortiNAC: ${eventType ?? "event"} host=${hostName ?? mac ?? "?"} user=${user ?? "?"} action=${action ?? "?"}${policy ? ` policy=${policy}` : ""}`,
    sourceIp: ipAddr,
    user,
    hostname: hostName,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "fortinac-json",
  };
}

// Trellix Network Security (NX) API alert JSON
//   { "alert_type": "malware-object", "severity": "majr", "src_ip": "...", "dst_ip": "...",
//     "malware": { "name": "..." }, "action": "block", "protocol": "http" }
function parseTrellixNXJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_type || !obj?.severity) return null;
  if (!obj?.src_ip && !obj?.srcIp) return null;
  if (!obj?.malware && !obj?.signature && !obj?.cnc_host) return null;
  const alertType = obj.alert_type;
  const severity = obj.severity;
  const srcIp = obj.src_ip ?? obj.srcIp;
  const dstIp = obj.dst_ip ?? obj.dstIp;
  const malwareName = obj.malware?.name ?? obj.signature ?? obj.threat;
  const action = obj.action;
  const protocol = obj.protocol;
  const level: "error" | "warn" | "info" = /crit|majr|high/i.test(severity) ? "error" : /min|medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.occurred ? new Date(obj.occurred) : new Date(),
    source: "trellix-nx",
    level,
    category: "network",
    message: `Trellix NX: ${alertType} [${severity}] malware=${malwareName ?? "?"} src=${srcIp} dst=${dstIp ?? "?"}${action ? ` action=${action}` : ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    protocol,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "trellix-nx-json",
  };
}

// Orca Security cloud security alert JSON
//   { "type_string": "...", "state": { "severity": "critical", "status": "Open" },
//     "asset_id": "...", "cloud_provider": "aws", "account_id": "...", "subject": { "name": "..." } }
function parseOrcaSecurityJson(obj: any): NormalizedLog | null {
  if (!obj?.type_string || !obj?.state?.severity) return null;
  if (!obj?.asset_id && !obj?.cloud_provider) return null;
  const alertType = obj.type_string;
  const severity = obj.state?.severity;
  const status = obj.state?.status ?? obj.status;
  const assetId = obj.asset_id ?? obj.subject?.name ?? obj.subject?.asset_name;
  const cloudProvider = obj.cloud_provider ?? obj.cloud_vendor;
  const accountId = obj.account_id ?? obj.cloud_account_id;
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: obj.state?.alert_time ? new Date(obj.state.alert_time) : new Date(),
    source: "orca-security",
    level,
    category: "cloud",
    message: `Orca Security: ${alertType} [${severity}] asset=${assetId ?? "?"} cloud=${cloudProvider ?? "?"}${accountId ? ` account=${accountId}` : ""} status=${status ?? "?"}`,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "orca-security-json",
  };
}

// AttackIQ Breach & Attack Simulation result JSON
//   { "scenario_name": "...", "technique_id": "T1059", "result": "failed", "severity": "high",
//     "asset": "...", "control": "...", "description": "..." }
function parseAttackIQJson(obj: any): NormalizedLog | null {
  if (!obj?.scenario_name && !obj?.test_name) return null;
  if (!obj?.result || !obj?.technique_id) return null;
  const scenarioName = obj.scenario_name ?? obj.test_name;
  const techniqueId = obj.technique_id;
  const result = obj.result;
  const severity = obj.severity ?? obj.risk_level;
  const asset = obj.asset ?? obj.asset_name ?? obj.target;
  const control = obj.control ?? obj.control_name;
  const isGap = /fail|not.blocked|not.detected|through/i.test(result);
  const level: "error" | "warn" | "info" = isGap ? (severity && /high|critical/i.test(severity) ? "error" : "warn") : "info";
  return {
    timestamp: obj.run_time ? new Date(obj.run_time) : new Date(),
    source: "attackiq",
    level,
    category: "security",
    message: `AttackIQ BAS: ${scenarioName} [${techniqueId}] result=${result}${severity ? ` severity=${severity}` : ""}${asset ? ` asset=${asset}` : ""}${isGap ? " [CONTROL GAP]" : ""}`,
    hostname: asset,
    action: result,
    rawLine: JSON.stringify(obj),
    parserUsed: "attackiq-json",
  };
}

// SafeBreach Security Control Validation result JSON
//   { "test_name": "...", "tactic": "Exfiltration", "technique": "T1048", "result": "not_blocked",
//     "attack_surface": "Network", "asset": "...", "severity": "medium" }
function parseSafeBreachJson(obj: any): NormalizedLog | null {
  if (!obj?.test_name || !obj?.result) return null;
  if (!obj?.tactic && !obj?.technique && !obj?.attack_surface) return null;
  const testName = obj.test_name;
  const tactic = obj.tactic;
  const technique = obj.technique;
  const result = obj.result;
  const attackSurface = obj.attack_surface ?? obj.category;
  const severity = obj.severity ?? obj.risk;
  const asset = obj.asset ?? obj.target_host;
  const isGap = /not_blocked|passed.*through|undetected|not_detected/i.test(result);
  const level: "error" | "warn" | "info" = isGap ? "error" : "info";
  return {
    timestamp: obj.run_date ? new Date(obj.run_date) : new Date(),
    source: "safebreach",
    level,
    category: "security",
    message: `SafeBreach: ${testName} tactic=${tactic ?? "?"} technique=${technique ?? "?"} result=${result} surface=${attackSurface ?? "?"}${isGap ? " [CONTROL GAP]" : ""}`,
    hostname: asset,
    action: result,
    rawLine: JSON.stringify(obj),
    parserUsed: "safebreach-json",
  };
}

// Mandiant Advantage / Google Threat Intelligence API alert JSON
//   { "id": "...", "type": "indicator", "indicator": "1.2.3.4", "confidence": "high",
//     "threat_rating": { "severity": "critical" }, "actors": [{ "name": "APT29" }] }
function parseMandiantJson(obj: any): NormalizedLog | null {
  if (!obj?.indicator && !obj?.alert_type && !obj?.type) return null;
  if (!obj?.confidence && !obj?.threat_rating && !obj?.severity) return null;
  if (!obj?.id && !obj?.mandiant_id) return null;
  const indicator = obj.indicator ?? obj.value ?? obj.id;
  const confidence = obj.confidence ?? obj.threat_rating?.confidence;
  const severity = obj.threat_rating?.severity ?? obj.severity ?? obj.threat_score;
  const actors = Array.isArray(obj.actors) ? obj.actors.map((a: any) => a.name).join(",") : obj.threat_actor ?? "";
  const indicatorType = obj.type ?? obj.indicator_type;
  const level: "error" | "warn" | "info" = /critical|high/i.test(String(severity)) ? "error" : /medium/i.test(String(severity)) ? "warn" : "info";
  return {
    timestamp: obj.last_updated ? new Date(obj.last_updated) : new Date(),
    source: "mandiant",
    level,
    category: "threat_intel",
    message: `Mandiant: ${indicatorType ?? "indicator"} ${indicator} confidence=${confidence ?? "?"} severity=${severity ?? "?"}${actors ? ` actors=${actors}` : ""}`,
    action: String(severity),
    rawLine: JSON.stringify(obj),
    parserUsed: "mandiant-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 30 JSON parsers — Data Governance, IGA, Asset Management ───────────

// Varonis DatAdvantage / DatAlert API alert JSON
//   { "alert_name": "...", "severity": "High", "rule_name": "...", "user_name": "...",
//     "path": "...", "action_type": "...", "alert_id": "...", "device_name": "..." }
function parseVaronisJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_name && !obj?.rule_name) return null;
  if (!obj?.user_name && !obj?.by_user) return null;
  if (!obj?.severity && !obj?.alert_id) return null;
  const alertName = obj.alert_name ?? obj.rule_name;
  const severity = obj.severity ?? obj.risk_level ?? "Medium";
  const user = obj.user_name ?? obj.by_user ?? obj.actor;
  const path = obj.path ?? obj.resource_path ?? obj.file_path;
  const action = obj.action_type ?? obj.action ?? obj.event_type;
  const device = obj.device_name ?? obj.hostname;
  const srcIp = obj.device_ip ?? obj.src_ip ?? obj.ip_address;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.alert_time ? new Date(obj.timestamp ?? obj.alert_time) : new Date(),
    source: "varonis",
    level,
    category: "data_access",
    message: `Varonis DatAlert: ${alertName} [${severity}] user=${user ?? "?"} action=${action ?? "?"}${path ? ` path=${path}` : ""}`,
    sourceIp: srcIp,
    user,
    hostname: device,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "varonis-json",
  };
}

// Netwrix Auditor API event JSON
//   { "ObjectType": "User", "Action": "Modified", "Who": "DOMAIN\\admin",
//     "Where": "DC01.corp.local", "ObjectName": "jdoe", "What": "Password Reset" }
function parseNetwrixJson(obj: any): NormalizedLog | null {
  if (!obj?.ObjectType || !obj?.Action) return null;
  if (!obj?.Who || !obj?.Where) return null;
  const objectType = obj.ObjectType;
  const action = obj.Action;
  const who = obj.Who;
  const where = obj.Where;
  const objectName = obj.ObjectName ?? obj.Object;
  const what = obj.What ?? obj.DataBefore ?? obj.DataAfter;
  const isSensitive = /Remove|Delete|Failed|Add|Password Reset|Group Membership/i.test(action + (what ?? ""));
  return {
    timestamp: obj.When ? new Date(obj.When) : new Date(),
    source: "netwrix",
    level: isSensitive ? "warn" : "info",
    category: "audit",
    message: `Netwrix: ${action} [${objectType}] who=${who} where=${where} object=${objectName ?? "?"}${what ? ` what=${what}` : ""}`,
    user: who,
    hostname: where,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "netwrix-json",
  };
}

// IBM Guardium REST API policy violation JSON
//   { "policyName": "...", "categoryName": "...", "dbUser": "...", "clientIp": "...",
//     "serverHostname": "...", "sql": "...", "severity": "HIGH" }
function parseIBMGuardiumJson(obj: any): NormalizedLog | null {
  if (!obj?.policyName && !obj?.categoryName) return null;
  if (!obj?.dbUser && !obj?.db_user) return null;
  if (!obj?.serverHostname && !obj?.server_hostname && !obj?.serverHost) return null;
  const policy = obj.policyName ?? obj.policy_name;
  const category = obj.categoryName ?? obj.category_name;
  const dbUser = obj.dbUser ?? obj.db_user;
  const server = obj.serverHostname ?? obj.server_hostname ?? obj.serverHost;
  const clientIp = obj.clientIp ?? obj.client_ip;
  const sql = obj.sql ?? obj.sqlString;
  const severity = obj.severity ?? obj.riskLevel ?? "MEDIUM";
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "ibm-guardium",
    level,
    category: "database",
    message: `IBM Guardium: ${policy} [${category ?? "?"}] user=${dbUser} server=${server}${sql ? ` sql=${sql.substring(0, 80)}` : ""}`,
    sourceIp: clientIp,
    user: dbUser,
    hostname: server,
    rawLine: JSON.stringify(obj),
    parserUsed: "ibm-guardium-json",
  };
}

// Silverfort zero trust MFA / risk-based auth API event JSON
//   { "user": "...", "resource": "...", "protocol": "Kerberos", "risk_level": "High",
//     "action": "Block", "reason": "Impossible travel", "source_ip": "..." }
function parseSilverfortJson(obj: any): NormalizedLog | null {
  if (!obj?.resource || !obj?.risk_level) return null;
  if (!obj?.user && !obj?.user_upn) return null;
  if (!obj?.action && !obj?.policy_action) return null;
  const user = obj.user ?? obj.user_upn;
  const resource = obj.resource;
  const riskLevel = obj.risk_level;
  const action = obj.action ?? obj.policy_action;
  const protocol = obj.protocol ?? obj.auth_protocol;
  const reason = obj.reason ?? obj.risk_reason;
  const srcIp = obj.source_ip ?? obj.src_ip;
  const level: "error" | "warn" | "info" = /high|critical/i.test(riskLevel) ? "error" : /medium/i.test(riskLevel) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "silverfort",
    level,
    category: "authentication",
    message: `Silverfort: ${action} user=${user} resource=${resource} risk=${riskLevel} protocol=${protocol ?? "?"}${reason ? ` reason=${reason}` : ""}`,
    sourceIp: srcIp,
    user,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "silverfort-json",
  };
}

// Saviynt IGA/PAM API event JSON
//   { "task_type": "AccessCertification", "status": "Revoked", "username": "jdoe",
//     "endpoint": "Salesforce", "access_name": "Admin Role", "risk_score": 85, "decision": "Revoke" }
function parseSaviyntJson(obj: any): NormalizedLog | null {
  if (!obj?.task_type && !obj?.certificationid) return null;
  if (!obj?.username && !obj?.user_name && !obj?.requestedFor) return null;
  if (!obj?.endpoint && !obj?.system_name) return null;
  const taskType = obj.task_type ?? obj.requestType;
  const status = obj.status ?? obj.decision ?? "unknown";
  const username = obj.username ?? obj.user_name ?? obj.requestedFor;
  const endpoint = obj.endpoint ?? obj.system_name;
  const accessName = obj.access_name ?? obj.rolename ?? obj.entitlement;
  const riskScore = obj.risk_score ?? obj.riskScore;
  const level: "error" | "warn" | "info" = riskScore >= 75 ? "error" : riskScore >= 50 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.createDate ? new Date(obj.timestamp ?? obj.createDate) : new Date(),
    source: "saviynt",
    level,
    category: "identity",
    message: `Saviynt IGA: ${taskType ?? "event"} user=${username} access=${accessName ?? "?"} endpoint=${endpoint} status=${status}${riskScore ? ` risk=${riskScore}` : ""}`,
    user: username,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "saviynt-json",
  };
}

// Bitsight Security Rating change / finding JSON
//   { "company": "...", "rating": 680, "rating_date": "...", "category": "Application Security",
//     "finding_type": "...", "severity": "MEDIUM", "assets": [{ "asset": "...", "affected": true }] }
function parseBitsightJson(obj: any): NormalizedLog | null {
  if (!obj?.rating && !obj?.finding_type) return null;
  if (!obj?.company && !obj?.company_name) return null;
  if (!obj?.rating_date && !obj?.evidence_key && !obj?.severity) return null;
  const company = obj.company ?? obj.company_name;
  const rating = obj.rating ?? obj.grade;
  const category = obj.category ?? obj.risk_category;
  const findingType = obj.finding_type ?? obj.vulnerability;
  const severity = obj.severity ?? (rating < 600 ? "HIGH" : rating < 700 ? "MEDIUM" : "LOW");
  const assets = Array.isArray(obj.assets) ? obj.assets.length : 0;
  const level: "error" | "warn" | "info" = /high|critical/i.test(String(severity)) ? "error" : /medium/i.test(String(severity)) ? "warn" : "info";
  return {
    timestamp: obj.rating_date ? new Date(obj.rating_date) : new Date(),
    source: "bitsight",
    level,
    category: "vulnerability",
    message: `Bitsight: ${company} rating=${rating} [${severity}] category=${category ?? "?"} finding=${findingType ?? "?"}${assets ? ` assets=${assets}` : ""}`,
    action: severity,
    rawLine: JSON.stringify(obj),
    parserUsed: "bitsight-json",
  };
}

// Axonius Asset Management policy violation / device alert JSON
//   { "adapter_count": 3, "name": "...", "asset_type": "Device", "os": "Windows 10",
//     "compliance_status": "non_compliant", "policy_name": "...", "severity": "High" }
function parseAxoniusJson(obj: any): NormalizedLog | null {
  if (!obj?.compliance_status && !obj?.policy_name) return null;
  if (!obj?.asset_type && !obj?.name) return null;
  if (!obj?.adapter_count && !obj?.os && !obj?.severity) return null;
  const assetName = obj.name ?? obj.hostname ?? obj.asset_name;
  const assetType = obj.asset_type ?? "Device";
  const complianceStatus = obj.compliance_status ?? obj.status;
  const policyName = obj.policy_name;
  const severity = obj.severity ?? (complianceStatus === "non_compliant" ? "Medium" : "Low");
  const os = obj.os ?? obj.operating_system;
  const isFailing = /non.compliant|fail|violation/i.test(complianceStatus ?? "");
  return {
    timestamp: obj.updated_at ? new Date(obj.updated_at) : new Date(),
    source: "axonius",
    level: isFailing ? "warn" : "info",
    category: "asset_management",
    message: `Axonius: ${assetType} ${assetName ?? "?"} compliance=${complianceStatus ?? "?"}${policyName ? ` policy=${policyName}` : ""}${os ? ` os=${os}` : ""}`,
    hostname: assetName,
    action: complianceStatus,
    rawLine: JSON.stringify(obj),
    parserUsed: "axonius-json",
  };
}

// RunZero network discovery asset change JSON
//   { "id": "...", "type": "asset", "change_type": "new|changed", "asset": { "name": "...",
//     "addresses": ["..."], "os": "...", "open_ports": [22, 80, 443] } }
function parseRunZeroJson(obj: any): NormalizedLog | null {
  if (!obj?.change_type && !obj?.asset?.addresses) return null;
  if (!obj?.asset && !obj?.type) return null;
  if (!obj?.asset?.addresses && !obj?.asset?.name && !obj?.asset?.open_ports) return null;
  const changeType = obj.change_type ?? obj.type;
  const asset = obj.asset ?? obj;
  const assetName = asset.name ?? asset.hostname;
  const addresses = Array.isArray(asset.addresses) ? asset.addresses.slice(0, 3).join(",") : asset.addresses;
  const os = asset.os ?? asset.operating_system;
  const openPorts = Array.isArray(asset.open_ports) ? asset.open_ports.slice(0, 10).join(",") : "";
  const isNew = /new|added/i.test(changeType ?? "");
  return {
    timestamp: obj.discovered_at ? new Date(obj.discovered_at) : new Date(),
    source: "runzero",
    level: isNew ? "warn" : "info",
    category: "asset_management",
    message: `RunZero: ${changeType ?? "asset"} ${assetName ?? addresses ?? "unknown"}${os ? ` os=${os}` : ""}${openPorts ? ` ports=${openPorts}` : ""}`,
    sourceIp: addresses?.split(",")[0],
    hostname: assetName,
    action: changeType,
    rawLine: JSON.stringify(obj),
    parserUsed: "runzero-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 29 JSON parsers — Microsoft Cloud Security Products ────────────────

// Microsoft Defender for Cloud Apps (MCAS) alert JSON
//   { "activityId": "...", "severity": "High", "policyId": "...", "user": { "userName": "..." }, "IP": { "address": "..." } }
function parseMCASAlert(obj: any): NormalizedLog | null {
  if (!obj?.activityId && !obj?.alertId) return null;
  if (!obj?.user?.userName && !obj?.resolveTime && !obj?.policyId) return null;
  if (!obj?.severity && !obj?.status) return null;
  const alertId = obj.alertId ?? obj.activityId;
  const severity = obj.severity ?? obj.riskScore ?? "Medium";
  const policy = obj.policyId ?? obj.policy?.name ?? obj.title;
  const user = obj.user?.userName ?? obj.userId ?? obj.actor?.name;
  const ipAddr = obj.IP?.address ?? obj.ipAddress ?? obj.clientIp;
  const status = obj.status ?? obj.resolutionStatus ?? "active";
  const level: "error" | "warn" | "info" = /high|critical/i.test(String(severity)) ? "error" : /medium/i.test(String(severity)) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "mcas",
    level,
    category: "cloud",
    message: `MCAS Alert: ${policy ?? "unknown policy"} [${severity}] user=${user ?? "?"} status=${status}`,
    sourceIp: ipAddr,
    user,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "mcas-alert",
  };
}

// Microsoft 365 Defender (unified XDR) incident/alert JSON
//   { "incidentId": 12345, "displayName": "...", "severity": "High", "status": "Active",
//     "assignedTo": "analyst@...", "entities": [{ "entityType": "User", "accountName": "..." }] }
function parseM365DefenderIncident(obj: any): NormalizedLog | null {
  if (typeof obj?.incidentId !== "number" && !obj?.alertId) return null;
  if (!obj?.displayName || !obj?.severity) return null;
  if (!obj?.status && !obj?.determination && !obj?.classification) return null;
  const incidentId = obj.incidentId ?? obj.alertId;
  const severity = obj.severity;
  const status = obj.status ?? "active";
  const name = obj.displayName ?? obj.title;
  const classification = obj.classification ?? obj.determination;
  const entities = obj.entities ?? obj.evidence ?? [];
  const userEntity = Array.isArray(entities) ? entities.find((e: any) => /user/i.test(e.entityType ?? "")) : undefined;
  const user = userEntity?.accountName ?? userEntity?.upn ?? obj.assignedTo;
  const srcIp = (Array.isArray(entities) ? entities.find((e: any) => /ip/i.test(e.entityType ?? "")) : undefined)?.ipAddress;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.createdTime ? new Date(obj.createdTime) : new Date(),
    source: "m365-defender",
    level,
    category: "endpoint",
    message: `M365 Defender: ${name} [${severity}] status=${status}${classification ? ` classification=${classification}` : ""}${user ? ` assigned=${obj.assignedTo ?? user}` : ""}`,
    sourceIp: srcIp,
    user,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "m365-defender-incident",
  };
}

// Microsoft Purview DLP alert/activity JSON
//   { "Workload": "Exchange", "Operation": "DlpRuleMatch", "PolicyName": "...",
//     "UserId": "user@...", "SensitiveInfoType": [{ "name": "Credit Card" }] }
function parseMicrosoftPurview(obj: any): NormalizedLog | null {
  if (!obj?.Operation || !obj?.PolicyName) return null;
  if (!/DlpRuleMatch|DlpPolicyMatch|DlpIncident|DataSensitivity/i.test(obj.Operation)) return null;
  const operation = obj.Operation;
  const policy = obj.PolicyName ?? obj.DlpPolicy;
  const workload = obj.Workload ?? obj.RecordType;
  const userId = obj.UserId ?? obj.userPrincipalName;
  const sensInfoTypes = Array.isArray(obj.SensitiveInfoType)
    ? obj.SensitiveInfoType.map((s: any) => s.name ?? s.Name).join(", ")
    : obj.SensitiveInfoTypeName ?? "";
  const action = obj.RuleAction ?? obj.Action ?? "Detect";
  const level: "error" | "warn" | "info" = /Block|Quarantine/i.test(action) ? "warn" : "info";
  return {
    timestamp: obj.CreationTime ? new Date(obj.CreationTime) : new Date(),
    source: "purview-dlp",
    level,
    category: "data_loss_prevention",
    message: `Purview DLP: ${policy} [${operation}] types="${sensInfoTypes}" workload=${workload ?? "?"} action=${action}`,
    user: userId,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "purview-dlp",
  };
}

// Microsoft Entra ID Protection risk detection JSON (formerly Azure AD Identity Protection)
//   { "id": "...", "riskEventType": "unfamiliarFeatures", "riskLevel": "high",
//     "userPrincipalName": "...", "ipAddress": "...", "detectionTimingType": "realtime" }
function parseEntraIDProtection(obj: any): NormalizedLog | null {
  if (!obj?.riskEventType || !obj?.riskLevel) return null;
  if (!obj?.userPrincipalName && !obj?.userId) return null;
  if (!/low|medium|high|none/i.test(obj.riskLevel)) return null;
  const eventType = obj.riskEventType;
  const riskLevel = obj.riskLevel;
  const upn = obj.userPrincipalName ?? obj.userId;
  const ipAddr = obj.ipAddress ?? obj.location?.ipAddress;
  const city = obj.location?.city;
  const country = obj.location?.countryOrRegion;
  const status = obj.status ?? obj.riskState ?? "active";
  const level: "error" | "warn" | "info" = /high/i.test(riskLevel) ? "error" : /medium/i.test(riskLevel) ? "warn" : "info";
  return {
    timestamp: obj.activityDateTime ? new Date(obj.activityDateTime) : new Date(),
    source: "entra-id-protection",
    level,
    category: "authentication",
    message: `Entra ID Protection: ${eventType} [${riskLevel}] user=${upn}${ipAddr ? ` src=${ipAddr}` : ""}${city ? ` ${city},${country ?? ""}` : ""} status=${status}`,
    sourceIp: ipAddr,
    user: upn,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "entra-id-protection",
  };
}

// SharePoint Online audit log JSON (Office 365 Management API)
//   { "Workload": "SharePoint", "Operation": "FileAccessedExtended", "UserId": "...",
//     "ObjectId": "https://tenant.sharepoint.com/.../doc.docx", "SiteUrl": "..." }
function parseSharePointAudit(obj: any): NormalizedLog | null {
  if (obj?.Workload !== "SharePoint" && obj?.Workload !== "OneDrive") return null;
  if (!obj?.Operation || !obj?.ObjectId) return null;
  if (!obj?.UserId && !obj?.userPrincipalName) return null;
  const operation = obj.Operation;
  const userId = obj.UserId ?? obj.userPrincipalName;
  const objectId = obj.ObjectId;
  const siteUrl = obj.SiteUrl ?? obj.WebUrl;
  const ipAddr = obj.ClientIP ?? obj.ActorIpAddress;
  const isSensitive = /Delete|Move|AnonymousLink|ExternalShare|Download|AccessDenied|PermissionChange/i.test(operation);
  const level: "error" | "warn" | "info" = isSensitive ? "warn" : "info";
  return {
    timestamp: obj.CreationTime ? new Date(obj.CreationTime) : new Date(),
    source: "sharepoint-audit",
    level,
    category: "data_access",
    message: `SharePoint: ${operation} by ${userId} object=${objectId.split("/").pop() ?? objectId}${siteUrl ? ` site=${siteUrl}` : ""}`,
    sourceIp: ipAddr,
    user: userId,
    action: operation,
    rawLine: JSON.stringify(obj),
    parserUsed: "sharepoint-audit",
  };
}

// Exchange Online Protection (EOP) threat detection JSON
//   { "MessageId": "<...>", "SenderAddress": "...", "RecipientAddress": ["..."],
//     "ThreatName": "Phish", "DeliveryAction": "Quarantine", "NetworkMessageId": "..." }
function parseEOPAlert(obj: any): NormalizedLog | null {
  if (!obj?.MessageId && !obj?.NetworkMessageId) return null;
  if (!obj?.SenderAddress || !obj?.ThreatName) return null;
  if (!obj?.DeliveryAction && !obj?.LatestDeliveryLocation) return null;
  const threatName = obj.ThreatName ?? obj.ThreatType;
  const action = obj.DeliveryAction ?? obj.LatestDeliveryLocation ?? "Unknown";
  const sender = obj.SenderAddress;
  const recipients = Array.isArray(obj.RecipientAddress) ? obj.RecipientAddress.slice(0, 3).join(",") : obj.RecipientAddress;
  const subject = obj.Subject ?? obj.EmailSubject;
  const isBlocked = /quarantine|block|delete/i.test(action);
  const level: "error" | "warn" | "info" = /phish|malware|ransomware/i.test(threatName) ? "error" : isBlocked ? "warn" : "info";
  return {
    timestamp: obj.DeliveryTime ? new Date(obj.DeliveryTime) : new Date(),
    source: "exchange-eop",
    level,
    category: "email",
    message: `EOP: ${threatName} from=${sender} to=${recipients ?? "?"} action=${action}${subject ? ` subject="${subject}"` : ""}`,
    user: recipients,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "exchange-eop",
  };
}

// Azure Logic Apps workflow run audit JSON
//   { "resourceId": "...WORKFLOWS/MYAPP/RUNS/08...", "operationName": "Microsoft.Logic/workflows/workflowRunStarted",
//     "status": "Succeeded|Failed", "properties": { "actions": { ... } } }
function parseAzureLogicApps(obj: any): NormalizedLog | null {
  if (!obj?.resourceId || !obj?.operationName) return null;
  if (!/logic.*workflow|workflows\/.*\/runs/i.test(obj.resourceId + obj.operationName)) return null;
  if (!obj?.status && !obj?.level) return null;
  const operationName = obj.operationName;
  const status = obj.status ?? obj.properties?.status ?? "Unknown";
  const workflowName = obj.resourceId?.split("/").find((_: string, i: number, a: string[]) => /WORKFLOWS/i.test(a[i - 1]));
  const runId = obj.resourceId?.split("/").pop();
  const caller = obj.properties?.createdBy ?? obj.caller ?? obj.identity?.principalId;
  const isFailed = /failed|fault/i.test(status);
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "azure-logic-apps",
    level: isFailed ? "warn" : "info",
    category: "cloud",
    message: `Azure Logic Apps: ${operationName} workflow=${workflowName ?? "?"} run=${runId ?? "?"} status=${status}${caller ? ` by=${caller}` : ""}`,
    user: caller,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "azure-logic-apps",
  };
}

// Microsoft Power Platform (Power Automate / Power Apps) audit log JSON
//   { "Workload": "MicrosoftFlow", "Operation": "CreateFlow", "UserId": "...",
//     "FlowName": "...", "FlowConnectors": ["...", "..."] }
function parsePowerPlatformAudit(obj: any): NormalizedLog | null {
  if (!obj?.Workload || !obj?.Operation) return null;
  if (!/MicrosoftFlow|PowerApps|PowerPlatform|CDS|Dataverse/i.test(obj.Workload)) return null;
  if (!obj?.UserId && !obj?.userPrincipalName) return null;
  const operation = obj.Operation;
  const workload = obj.Workload;
  const userId = obj.UserId ?? obj.userPrincipalName;
  const flowName = obj.FlowName ?? obj.AppName ?? obj.EntityName ?? obj.ObjectId;
  const connectors = Array.isArray(obj.FlowConnectors) ? obj.FlowConnectors.slice(0, 3).join(",") : "";
  const isSensitive = /Delete|Export|Share|Permission|Grant/i.test(operation);
  return {
    timestamp: obj.CreationTime ? new Date(obj.CreationTime) : new Date(),
    source: "power-platform",
    level: isSensitive ? "warn" : "info",
    category: "cloud",
    message: `Power Platform [${workload}]: ${operation} by ${userId}${flowName ? ` item=${flowName}` : ""}${connectors ? ` connectors=${connectors}` : ""}`,
    user: userId,
    action: operation,
    rawLine: JSON.stringify(obj),
    parserUsed: "power-platform-audit",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 28 JSON parsers — Windows Security Event formats ───────────────────

// NXLog JSON Windows Event (NXLog Community/Enterprise EventLog collector)
//   { "EventID": 4625, "Channel": "Security", "SourceName": "Microsoft-Windows-Security-Auditing",
//     "EventData": { "TargetUserName": "john", "IpAddress": "1.2.3.4", "LogonType": "3" } }
function parseNXLogWindowsEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number" && typeof obj?.EventID !== "string") return null;
  if (!obj?.Channel && !obj?.SourceName) return null;
  if (!obj?.EventData && !obj?.Message) return null;
  const eidStr = String(obj.EventID);
  const eid = Number(eidStr);
  if (isNaN(eid) || eid < 1000) return null;
  const ed = obj.EventData ?? {};
  const computer = obj.Hostname ?? obj.Computer ?? obj.hostname;
  const user = ed.TargetUserName ?? ed.SubjectUserName ?? ed.AccountName ?? ed.UserName;
  const srcIp = ed.IpAddress ?? ed.SourceAddress ?? ed.WorkstationName;
  const domain = ed.TargetDomainName ?? ed.SubjectDomainName;
  const fullUser = domain && user ? `${domain}\\${user}` : user;
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "windows", desc: `Windows Event ${eidStr}` };
  return {
    timestamp: obj.EventTime ? new Date(obj.EventTime) : new Date(),
    source: computer ?? "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${fullUser ? ` — user=${fullUser}` : ""}${srcIp ? ` src=${srcIp}` : ""}`,
    sourceIp: srcIp,
    user: fullUser,
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "nxlog-windows-event",
  };
}

// Elastic Agent / Winlogbeat ECS Windows event (v8 format)
//   { "event": { "code": "4625", "action": "logon-failed" }, "winlog": { "channel": "Security",
//     "event_data": { "TargetUserName": "...", "IpAddress": "..." } }, "host": { "name": "..." } }
function parseElasticAgentWindowsEvent(obj: any): NormalizedLog | null {
  if (!obj?.event?.code || !obj?.winlog?.channel) return null;
  if (!obj?.winlog?.event_data && !obj?.winlog?.provider_name) return null;
  const eidStr = String(obj.event.code);
  const eid = Number(eidStr);
  if (isNaN(eid)) return null;
  const ed = obj.winlog.event_data ?? {};
  const computer = obj.host?.name ?? obj.winlog?.computer_name;
  const user = ed.TargetUserName ?? ed.SubjectUserName ?? ed.AccountName
    ?? obj.user?.name ?? obj.winlog?.user?.name;
  const srcIp = ed.IpAddress ?? ed.SourceAddress ?? obj.source?.ip;
  const domain = ed.TargetDomainName ?? ed.SubjectDomainName ?? obj.user?.domain;
  const fullUser = domain && user ? `${domain}\\${user}` : user;
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "windows", desc: `Windows Event ${eidStr}` };
  return {
    timestamp: obj["@timestamp"] ? new Date(obj["@timestamp"]) : new Date(),
    source: computer ?? "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${fullUser ? ` — user=${fullUser}` : ""}${srcIp ? ` src=${srcIp}` : ""}`,
    sourceIp: srcIp,
    user: fullUser,
    hostname: computer,
    action: obj.event?.action,
    rawLine: JSON.stringify(obj),
    parserUsed: "elastic-agent-windows-event",
  };
}

// Microsoft Sentinel SecurityEvent table JSON (Log Analytics workspace export)
//   { "EventID": 4625, "Account": "DOMAIN\\user", "Computer": "DC01",
//     "IpAddress": "...", "LogonType": 3, "Activity": "4625 - An account failed..." }
function parseMicrosoftSentinelSecurityEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number") return null;
  if (!obj?.Computer || !obj?.Activity) return null;
  if (!obj?.Account && !obj?.TargetAccount && !obj?.SubjectAccount) return null;
  const eidStr = String(obj.EventID);
  const computer = obj.Computer;
  const account = obj.Account ?? obj.TargetAccount ?? obj.SubjectAccount;
  const ipAddr = obj.IpAddress ?? obj.WorkstationName;
  const logonType = obj.LogonType;
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "windows", desc: "" };
  const desc = evt.desc || obj.Activity?.replace(/^\d+ - /, "") || `Windows Event ${eidStr}`;
  return {
    timestamp: obj.TimeGenerated ? new Date(obj.TimeGenerated) : new Date(),
    source: computer,
    level: evt.level,
    category: evt.category,
    message: `[EventID ${obj.EventID}] ${desc}${account ? ` — account=${account}` : ""}${logonType ? ` logonType=${logonType}` : ""}`,
    sourceIp: ipAddr,
    user: account,
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "sentinel-security-event",
  };
}

// Windows Defender / Microsoft Defender Antivirus event JSON
//   { "EventID": 1116, "ThreatName": "Ransom:Win32/...", "SeverityName": "Severe",
//     "ActionName": "Quarantine", "ComputerName": "HOST01", "Path": "C:\\..." }
function parseWindowsDefenderJson(obj: any): NormalizedLog | null {
  if (!obj?.ThreatName && !obj?.ThreatID) return null;
  if (!obj?.ComputerName && !obj?.Computer) return null;
  if (!obj?.SeverityName && !obj?.ActionName && !obj?.DetectionSource) return null;
  const eidStr = String(obj.EventID ?? "");
  const computer = obj.ComputerName ?? obj.Computer;
  const threatName = obj.ThreatName ?? obj.ThreatID;
  const severity = obj.SeverityName ?? obj.Severity ?? "Unknown";
  const action = obj.ActionName ?? obj.Action ?? "Detected";
  const path = obj.Path ?? obj.FilePath ?? obj.ResourcePath;
  const user = obj.UserName ?? obj.DetectionUser ?? obj.User;
  const srcIp = obj.ProcessIP ?? obj.SourceIP;
  const level: "error" | "warn" | "info" = /severe|high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.DetectionTime ? new Date(obj.DetectionTime) : new Date(),
    source: computer ?? "windows-defender",
    level,
    category: "endpoint",
    message: `Windows Defender: ${threatName} [${severity}] → ${action}${path ? ` path=${path}` : ""}`,
    user,
    hostname: computer,
    sourceIp: srcIp,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "windows-defender-json",
  };
}

// Windows Remote Desktop (RDP) session event JSON
//   { "EventID": 4825, "TargetUserName": "...", "IpAddress": "...", "Computer": "..." }
//   or Elastic ECS: { "event": { "code": "4625" }, "source": { "ip": "..." }, "destination": { "ip": "..." } }
function parseWindowsRDPEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number" && typeof obj?.EventID !== "string") return null;
  const eid = Number(obj.EventID);
  const RDP_EIDS = new Set([4778, 4779, 4800, 4801, 4825, 1148, 1149, 1158, 4624, 4625]);
  if (!RDP_EIDS.has(eid)) return null;
  if (!obj?.IpAddress && !obj?.ClientAddress && !obj?.SessionID) return null;
  const computer = obj.Computer ?? obj.ComputerName ?? obj.hostname;
  const user = obj.TargetUserName ?? obj.UserName ?? obj.AccountName;
  const srcIp = obj.IpAddress ?? obj.ClientAddress ?? obj.SourceAddress;
  const sessionId = obj.SessionID ?? obj.TargetSessionId;
  const eidStr = String(eid);
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "authentication", desc: `RDP Event ${eidStr}` };
  return {
    timestamp: obj.TimeGenerated ?? obj.TimeCreated ? new Date(obj.TimeGenerated ?? obj.TimeCreated) : new Date(),
    source: computer ?? "windows-rdp",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${user ? ` — user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${sessionId ? ` session=${sessionId}` : ""}`,
    sourceIp: srcIp,
    user,
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "windows-rdp-event",
  };
}

// Windows Service installation / modification event JSON (4697, 7045)
//   { "EventID": 4697, "ServiceName": "evilsvc", "ServiceFileName": "C:\\...", "Computer": "..." }
function parseWindowsServiceEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number" && typeof obj?.EventID !== "string") return null;
  const eid = Number(obj.EventID);
  if (![4697, 7045, 7040].includes(eid)) return null;
  if (!obj?.ServiceName && !obj?.param1) return null;
  const computer = obj.Computer ?? obj.ComputerName ?? obj.hostname;
  const serviceName = obj.ServiceName ?? obj.param1;
  const serviceFile = obj.ServiceFileName ?? obj.ServiceType ?? obj.param2;
  const serviceType = obj.ServiceType ?? obj.ServiceStartType;
  const user = obj.SubjectUserName ?? obj.AccountName;
  const eidStr = String(eid);
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "warn" as const, category: "persistence", desc: `Windows Service Event ${eidStr}` };
  return {
    timestamp: obj.TimeGenerated ?? obj.TimeCreated ? new Date(obj.TimeGenerated ?? obj.TimeCreated) : new Date(),
    source: computer ?? "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc} — service=${serviceName}${serviceFile ? ` file=${serviceFile}` : ""}${serviceType ? ` type=${serviceType}` : ""}${user ? ` by=${user}` : ""}`,
    user,
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "windows-service-event",
  };
}

// Windows Scheduled Task event JSON (4698-4702)
//   { "EventID": 4698, "TaskName": "\\Microsoft\\...\\EvilTask", "Computer": "...", "SubjectUserName": "..." }
function parseWindowsScheduledTaskEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number" && typeof obj?.EventID !== "string") return null;
  const eid = Number(obj.EventID);
  if (![4698, 4699, 4700, 4701, 4702].includes(eid)) return null;
  if (!obj?.TaskName) return null;
  const computer = obj.Computer ?? obj.ComputerName ?? obj.hostname;
  const taskName = obj.TaskName;
  const user = obj.SubjectUserName ?? obj.AccountName;
  const taskContent = obj.TaskContent ?? obj.TaskDescription;
  const eidStr = String(eid);
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "warn" as const, category: "persistence", desc: `Scheduled Task Event ${eidStr}` };
  const isSuspicious = /\\AppData|Temp\\|\\Public\\|PowerShell|cmd\.exe|wscript|cscript|mshta/i.test(taskName + (taskContent ?? ""));
  return {
    timestamp: obj.TimeGenerated ?? obj.TimeCreated ? new Date(obj.TimeGenerated ?? obj.TimeCreated) : new Date(),
    source: computer ?? "windows",
    level: isSuspicious ? "error" : evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc} — task=${taskName}${user ? ` by=${user}` : ""}`,
    user,
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "windows-scheduled-task",
  };
}

// Windows Group Policy processing event JSON (4819, 6144, 6145)
//   { "EventID": 6145, "Computer": "...", "GPOList": "Default Domain Policy", "ErrorCode": "..." }
function parseWindowsGPOEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number" && typeof obj?.EventID !== "string") return null;
  const eid = Number(obj.EventID);
  if (![4819, 6144, 6145].includes(eid)) return null;
  if (!obj?.Computer && !obj?.ComputerName && !obj?.hostname) return null;
  const computer = obj.Computer ?? obj.ComputerName ?? obj.hostname;
  const gpoList = obj.GPOList ?? obj.PolicyName ?? obj.GPOName;
  const errorCode = obj.ErrorCode ?? obj.Error;
  const user = obj.SubjectUserName ?? obj.PrincipalSamName;
  const eidStr = String(eid);
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "policy_change", desc: `GPO Event ${eidStr}` };
  return {
    timestamp: obj.TimeGenerated ?? obj.TimeCreated ? new Date(obj.TimeGenerated ?? obj.TimeCreated) : new Date(),
    source: computer ?? "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${gpoList ? ` — gpo=${gpoList}` : ""}${errorCode ? ` error=${errorCode}` : ""}${user ? ` user=${user}` : ""}`,
    user,
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "windows-gpo-event",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 27 JSON parsers — More Endpoint & Email Security ───────────────────

// Harfanglab EDR API alert JSON
//   { "agent_id": "...", "rule": { "name": "...", "score": 95 }, "process": { "name": "..." }, "status": "detected" }
function parseHarfanglabJson(obj: any): NormalizedLog | null {
  if (!obj?.agent_id || !obj?.rule?.name) return null;
  if (typeof obj.rule.score !== "number" && !obj.process?.name) return null;
  const hostname = obj.hostname ?? obj.endpoint ?? obj.host ?? "unknown";
  const ruleName = obj.rule.name;
  const score = obj.rule.score ?? obj.threat_score;
  const processName = obj.process?.name ?? obj.process_name;
  const status = obj.status ?? obj.action ?? "detected";
  const user = obj.username ?? obj.user ?? obj.owner;
  const srcIp = obj.local_ip ?? obj.src_ip ?? obj.ip;
  const level = score >= 80 ? "error" : score >= 50 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "harfanglab",
    level,
    category: "endpoint",
    message: `HarfangLab EDR: ${ruleName} on ${hostname} [${processName ?? ""}] score=${score ?? "?"}`,
    sourceIp: srcIp,
    user,
    hostname,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "harfanglab-json",
  };
}

// Cynet 360 API alert JSON
//   { "alert_type": "Ransomware", "endpoint_name": "...", "threat_name": "...", "severity": "High", "status": "Resolved" }
function parseCynet360Json(obj: any): NormalizedLog | null {
  if (!obj?.alert_type || !obj?.endpoint_name) return null;
  if (!obj?.threat_name && !obj?.cynet_id) return null;
  const alertType = obj.alert_type;
  const endpoint = obj.endpoint_name ?? obj.hostname ?? obj.host;
  const threatName = obj.threat_name ?? alertType;
  const severity = obj.severity ?? obj.risk_level ?? "Medium";
  const status = obj.status ?? obj.resolution ?? "detected";
  const srcIp = obj.ip_address ?? obj.host_ip ?? obj.src_ip;
  const user = obj.username ?? obj.user;
  const level = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "cynet-360",
    level,
    category: "endpoint",
    message: `Cynet 360: ${alertType} — ${threatName} on ${endpoint}`,
    sourceIp: srcIp,
    user,
    hostname: endpoint,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "cynet-360-json",
  };
}

// Blackpoint Cyber MDR webhook JSON
//   { "incident_id": "...", "threat_type": "Lateral Movement", "endpoint": "...", "severity": "High", "status": "Active" }
function parseBlackpointCyberJson(obj: any): NormalizedLog | null {
  if (!obj?.incident_id || !obj?.threat_type) return null;
  if (!obj?.endpoint && !obj?.hostname) return null;
  const incidentId = obj.incident_id;
  const threatType = obj.threat_type;
  const endpoint = obj.endpoint ?? obj.hostname ?? obj.host;
  const severity = obj.severity ?? "Medium";
  const status = obj.status ?? "active";
  const srcIp = obj.ip_address ?? obj.host_ip ?? obj.src_ip;
  const level = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "blackpoint-cyber",
    level,
    category: "endpoint",
    message: `Blackpoint Cyber MDR: ${threatType} [${incidentId}] on ${endpoint}`,
    sourceIp: srcIp,
    hostname: endpoint,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "blackpoint-cyber-json",
  };
}

// Check Point Harmony Endpoint JSON (SmartEvent / Management API alert)
//   { "blade": "Anti-Bot", "protection_name": "...", "host": "...", "severity": "Critical", "action": "Prevent" }
function parseCheckPointHarmonyJson(obj: any): NormalizedLog | null {
  if (!obj?.blade || !obj?.protection_name) return null;
  if (!/Anti-Bot|Anti-Virus|Threat Emulation|Sandblast|Harmony/i.test(obj.blade ?? obj.product ?? "")) return null;
  const blade = obj.blade ?? obj.product;
  const protection = obj.protection_name ?? obj.malware_name;
  const host = obj.host ?? obj.endpoint_name ?? obj.src_machine_name;
  const severity = obj.severity ?? obj.confidence_level ?? "Medium";
  const action = obj.action ?? obj.prevention_key ?? "detect";
  const srcIp = obj.src ?? obj.src_ip ?? obj.origin_ip;
  const user = obj.src_user_name ?? obj.user_name ?? obj.user;
  const level = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.time ? new Date(obj.time * 1000) : obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "checkpoint-harmony-endpoint",
    level,
    category: "endpoint",
    message: `CP Harmony Endpoint [${blade}]: ${protection} on ${host ?? "unknown"}`,
    sourceIp: srcIp,
    user,
    hostname: host,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "checkpoint-harmony-endpoint-json",
  };
}

// Sublime Security API alert JSON
//   { "id": "...", "rule": { "name": "..." }, "message": { "from": { "email": "..." } }, "action": "move_to_spam", "score": 0.93 }
function parseSublimeSecurityJson(obj: any): NormalizedLog | null {
  if (!obj?.rule?.name || !obj?.action) return null;
  if (!obj?.message?.from?.email && !obj?.sender && !obj?.from_address) return null;
  const ruleName = obj.rule.name;
  const action = obj.action;
  const from = obj.message?.from?.email ?? obj.sender ?? obj.from_address;
  const to = obj.message?.to?.[0]?.email ?? obj.recipient ?? obj.to_address;
  const score = obj.score ?? obj.rule?.score;
  const severity = obj.severity ?? (score >= 0.9 ? "high" : score >= 0.6 ? "medium" : "low");
  const level = /block|quarantine|move_to_spam/i.test(action) ? "warn" : "info";
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "sublime-security",
    level,
    category: "email",
    message: `Sublime Security: ${ruleName} → ${action} | from=${from ?? "?"} to=${to ?? "?"}`,
    user: from,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "sublime-security-json",
  };
}

// Cofense Triage / Intelligence API report JSON
//   { "report_id": 1234, "category": "Malicious", "threat_type": "Phishing", "reporter": "user@example.com", "phish_score": 0.95 }
function parseCofenseJson(obj: any): NormalizedLog | null {
  if (!obj?.report_id || !obj?.threat_type) return null;
  if (!obj?.reporter && !obj?.reporter_email) return null;
  const reportId = obj.report_id;
  const threatType = obj.threat_type;
  const category = obj.category ?? obj.classification ?? "unknown";
  const reporter = obj.reporter ?? obj.reporter_email;
  const subject = obj.subject ?? obj.email_subject;
  const score = obj.phish_score ?? obj.score;
  const level = /malicious|phishing/i.test(category) ? "warn" : "info";
  return {
    timestamp: obj.reported_at ? new Date(obj.reported_at) : new Date(),
    source: "cofense",
    level,
    category: "email",
    message: `Cofense: ${threatType} [#${reportId}] from reporter=${reporter} subject="${subject ?? "?"}" score=${score ?? "?"}`,
    user: reporter,
    action: category,
    rawLine: JSON.stringify(obj),
    parserUsed: "cofense-json",
  };
}

// Ironscales API incident JSON
//   { "incident_id": "...", "threat_type": "Phishing", "mailbox": "user@company.com", "severity": "High", "status": "Auto-Remediated" }
function parseIronscalesJson(obj: any): NormalizedLog | null {
  if (!obj?.incident_id || !obj?.threat_type) return null;
  if (!obj?.mailbox && !obj?.recipient) return null;
  const incidentId = obj.incident_id;
  const threatType = obj.threat_type;
  const mailbox = obj.mailbox ?? obj.recipient;
  const severity = obj.severity ?? obj.risk_level ?? "Medium";
  const status = obj.status ?? obj.resolution ?? "detected";
  const level = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "ironscales",
    level,
    category: "email",
    message: `Ironscales: ${threatType} [${incidentId}] mailbox=${mailbox}`,
    user: mailbox,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "ironscales-json",
  };
}

// Sekoia.io Intelligence Center / XDR API alert JSON
//   { "rule": { "uuid": "...", "name": "..." }, "severity": 80, "source": { "ip": "..." }, "status": "ongoing" }
function parseSekoiaIOJson(obj: any): NormalizedLog | null {
  if (!obj?.rule?.uuid || !obj?.rule?.name) return null;
  if (typeof obj.severity === "undefined" && !obj.status) return null;
  const ruleName = obj.rule.name;
  const severity = obj.severity ?? obj.urgency?.value ?? 50;
  const status = obj.status ?? "ongoing";
  const srcIp = obj.source?.ip ?? obj.source_ip ?? obj.src_ip;
  const dstIp = obj.target?.ip ?? obj.destination_ip ?? obj.dst_ip;
  const user = obj.source?.user ?? obj.username ?? obj.user;
  const level = severity >= 80 ? "error" : severity >= 50 ? "warn" : "info";
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "sekoia-io",
    level,
    category: "siem",
    message: `Sekoia.io XDR: ${ruleName} [severity=${severity}] status=${status}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    user,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "sekoia-io-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 26 JSON parsers — Endpoint Security ─────────────────────────────────

// CrowdStrike Falcon Streaming API / Event Stream JSON
//   { "metadata": { "eventType": "DetectionSummaryEvent|AuthActivityAuditEvent|...",
//     "customerIDString": "..." }, "event": { "DetectId": "...", "Severity": N,
//     "ComputerName": "...", "UserName": "...", "FileName": "...",
//     "CommandLine": "...", "PatternDispositionDescription": "..." } }
function parseCrowdStrikeFalconJson(obj: any): NormalizedLog | null {
  if (!obj?.metadata?.eventType || !obj?.event) return null;
  if (!/DetectionSummaryEvent|AuthActivityAuditEvent|UserActivityAuditEvent|IncidentSummaryEvent|NetworkContainEvent|ProcessRollup2/i.test(obj.metadata.eventType)) return null;
  const ev = obj.event;
  const sev = Number(ev.Severity || ev.SeverityName === "Critical" ? 4 : ev.SeverityName === "High" ? 3 : ev.SeverityName === "Medium" ? 2 : 1);
  const isBlocked = /Blocked|Prevented|Killed/i.test(ev.PatternDispositionDescription || ev.Tactic || "");
  return {
    timestamp: ev.ProcessStartTime ? new Date(ev.ProcessStartTime * 1000) : ev.DetectTime ? new Date(ev.DetectTime * 1000) : new Date(),
    source: "crowdstrike-falcon",
    level: sev >= 3 || /Critical|High/i.test(ev.SeverityName || "") ? "error" : sev >= 2 ? "warn" : "info",
    category: /Detection|Incident/i.test(obj.metadata.eventType) ? "threat" : "endpoint",
    message: `[CrowdStrike Falcon] type=${obj.metadata.eventType} host=${ev.ComputerName || ""} user=${ev.UserName || ""} file="${ev.FileName || ""}" severity=${ev.SeverityName || sev} disposition="${(ev.PatternDispositionDescription || "").substring(0, 80)}"`,
    sourceIp: ev.LocalIP || ev.NetworkAccessIP,
    hostname: ev.ComputerName,
    user: ev.UserName,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "crowdstrike-falcon-json",
  };
}

// CrowdStrike Spotlight vulnerability finding JSON (Falcon Spotlight API)
//   { "id": "...", "cve": { "id": "CVE-...", "base_score": 9.8, "severity": "CRITICAL" },
//     "host_info": { "hostname": "...", "local_ip": "...", "platform_name": "Windows" },
//     "status": "open|closed", "remediation": { "ids": ["..."] } }
function parseCrowdStrikeSpotlightJson(obj: any): NormalizedLog | null {
  if (!obj?.cve?.id || !obj?.host_info?.hostname) return null;
  if (!String(obj.cve.id).startsWith("CVE-")) return null;
  if (!obj?.status || !/open|closed|expired|reopen/i.test(obj.status)) return null;
  const score = Number(obj.cve.base_score || 0);
  const severity = obj.cve.severity || (score >= 9 ? "CRITICAL" : score >= 7 ? "HIGH" : score >= 4 ? "MEDIUM" : "LOW");
  return {
    timestamp: obj.updated_timestamp ? new Date(obj.updated_timestamp) : obj.created_timestamp ? new Date(obj.created_timestamp) : new Date(),
    source: "crowdstrike-spotlight",
    level: /CRITICAL|HIGH/i.test(severity) ? "error" : /MEDIUM/i.test(severity) ? "warn" : "info",
    category: "vulnerability",
    message: `[CrowdStrike Spotlight] ${obj.cve.id} cvss=${score} severity=${severity} host=${obj.host_info.hostname} platform=${obj.host_info.platform_name || ""} status=${obj.status}`,
    sourceIp: obj.host_info.local_ip,
    hostname: obj.host_info.hostname,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "crowdstrike-spotlight-json",
  };
}

// CrowdStrike Identity Protection (Falcon Identity Threat Detection) JSON
//   { "id": "...", "alertType": "BruteForce|PasswordSpray|GoldenTicket|DCSync|LateralMovement",
//     "severity": "HIGH|MEDIUM|LOW", "riskScore": 90, "identity": { "primaryDisplayName": "..." },
//     "endpoint": { "hostname": "..." } }
function parseCrowdStrikeIdentityJson(obj: any): NormalizedLog | null {
  if (!obj?.alertType && !obj?.detectionType) return null;
  if (!obj?.identity?.primaryDisplayName && !obj?.identity?.samAccountName) return null;
  if (!obj?.riskScore && !obj?.severity) return null;
  const alertType = obj.alertType || obj.detectionType || "";
  const isIdentityAttack = /BruteForce|PasswordSpray|GoldenTicket|DCSync|LateralMovement|Kerberoasting|PassTheHash|PassTheTicket/i.test(alertType);
  if (!isIdentityAttack && !obj?.severity) return null;
  const riskScore = Number(obj.riskScore || 0);
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : obj.startTime ? new Date(obj.startTime) : new Date(),
    source: "crowdstrike-identity",
    level: riskScore >= 70 || /HIGH/i.test(obj.severity || "") ? "error" : "warn",
    category: "authentication",
    message: `[CrowdStrike Identity] type=${alertType} user="${obj.identity?.primaryDisplayName || obj.identity?.samAccountName}" host=${obj.endpoint?.hostname || ""} risk=${riskScore}`,
    hostname: obj.endpoint?.hostname,
    user: obj.identity?.primaryDisplayName || obj.identity?.samAccountName,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "crowdstrike-identity-json",
  };
}

// Palo Alto Cortex XDR alert JSON (XDR Public API / XSOAR alert)
//   { "alert_id": "...", "name": "...", "severity": "high|medium|low|informational",
//     "endpoint_name": "...", "host_ip": ["..."], "actor_process_image_name": "...",
//     "action_process_image_command_line": "...", "mitre_tactic_id_and_name": ["T1059:..."] }
function parseCortexXDRJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_id || !obj?.name) return null;
  if (!obj?.severity || !/high|medium|low|informational|unknown/i.test(obj.severity)) return null;
  if (!obj?.endpoint_name && !obj?.host_ip) return null;
  const hostIp = Array.isArray(obj.host_ip) ? obj.host_ip[0] : obj.host_ip;
  const mitre = Array.isArray(obj.mitre_tactic_id_and_name) ? obj.mitre_tactic_id_and_name[0] : "";
  const cmdLine = obj.action_process_image_command_line || obj.actor_process_command_line || "";
  return {
    timestamp: obj.detection_timestamp ? new Date(obj.detection_timestamp) : obj.alert_id_time ? new Date(obj.alert_id_time) : new Date(),
    source: "cortex-xdr",
    level: /high/i.test(obj.severity) ? "error" : /medium/i.test(obj.severity) ? "warn" : "info",
    category: "threat",
    message: `[Cortex XDR] id=${obj.alert_id} "${obj.name}" severity=${obj.severity} host=${obj.endpoint_name || ""} ip=${hostIp || ""} mitre="${mitre}" cmd="${cmdLine.substring(0, 80)}"`,
    sourceIp: /^\d+\.\d+\.\d+\.\d+$/.test(hostIp || "") ? hostIp : undefined,
    hostname: obj.endpoint_name,
    action: /prevented|blocked/i.test(obj.action || obj.alert_category || "") ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cortex-xdr-json",
  };
}

// Trellix / McAfee MVision EDR / Trellix EDR alert JSON
//   { "alert_id": "...", "ruleName": "...", "severity": "s1|s2|s3|s4|s5",
//     "deviceName": "...", "deviceIp": "...", "processName": "...",
//     "technique": { "id": "T...", "name": "..." }, "action": "BLOCKED|DETECTED" }
function parseTrellixEDR(obj: any): NormalizedLog | null {
  if (!obj?.ruleName && !obj?.ruleId) return null;
  if (!obj?.deviceName || !obj?.deviceIp) return null;
  if (!obj?.severity || !/^s[1-5]$|Critical|High|Medium|Low/i.test(obj.severity)) return null;
  const technique = obj.technique?.name || obj.mitreTechnique || "";
  const sevNum = /s1|Critical/i.test(obj.severity) ? 5 : /s2|High/i.test(obj.severity) ? 4 : /s3|Medium/i.test(obj.severity) ? 3 : 2;
  const isBlocked = /BLOCKED|PREVENTED/i.test(obj.action || "");
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : obj.time ? new Date(obj.time) : new Date(),
    source: "trellix-edr",
    level: sevNum >= 4 ? "error" : sevNum >= 3 ? "warn" : "info",
    category: "threat",
    message: `[Trellix EDR] rule="${obj.ruleName || obj.ruleId}" severity=${obj.severity} host=${obj.deviceName} ip=${obj.deviceIp || ""} technique="${technique}" action=${obj.action || ""}`,
    sourceIp: obj.deviceIp,
    hostname: obj.deviceName,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "trellix-edr",
  };
}

// Trellix Helix / Trellix XDR alert JSON
//   { "id": "...", "rule_name": "...", "severity": "critical|high|medium|low",
//     "src_ip": "...", "dst_ip": "...", "event_type": "...", "category": "...",
//     "status": "new|acknowledged|closed" }
function parseTrellixHelixJson(obj: any): NormalizedLog | null {
  if (!obj?.rule_name || !obj?.event_type) return null;
  if (!obj?.severity || !/critical|high|medium|low/i.test(obj.severity)) return null;
  if (!obj?.src_ip && !obj?.dst_ip && !obj?.id) return null;
  if (!obj?.status || !/new|acknowledged|closed|open/i.test(obj.status)) return null;
  const isDeny = /block|deny|drop|prevent/i.test(obj.action || "");
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "trellix-helix",
    level: /critical|high/i.test(obj.severity) ? "error" : /medium/i.test(obj.severity) ? "warn" : "info",
    category: "threat",
    message: `[Trellix Helix] rule="${obj.rule_name}" type=${obj.event_type} severity=${obj.severity} src=${obj.src_ip || ""} dst=${obj.dst_ip || ""} status=${obj.status}`,
    sourceIp: obj.src_ip,
    destinationIp: obj.dst_ip,
    action: isDeny ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "trellix-helix-json",
  };
}

// Morphisec Moving Target Defense alert JSON
//   { "id": "...", "alert_type": "Injection|Exploit|RansomwareBehavior|...",
//     "host": "...", "process": "...", "technique": "...",
//     "status": "blocked|detected", "severity": "critical|high|medium|low" }
function parseMorphisecJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_type || !obj?.host) return null;
  if (!obj?.status || !/blocked|detected|allow/i.test(obj.status)) return null;
  if (!obj?.process && !obj?.technique) return null;
  const isBlocked = /blocked/i.test(obj.status);
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "morphisec",
    level: /critical|high/i.test(obj.severity || "") ? "error" : "warn",
    category: "threat",
    message: `[Morphisec MTD] type=${obj.alert_type} technique="${obj.technique || ""}" process=${obj.process || ""} host=${obj.host} status=${obj.status}`,
    hostname: obj.host,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "morphisec-json",
  };
}

// Velociraptor DFIR hunt result / artifact collection JSON
//   { "client_id": "C.xxx", "flow_id": "F.xxx", "artifact": "Windows.Detection.Amcache",
//     "request": { "creator": "admin", "hunt_id": "H.xxx" },
//     "state": "FINISHED|ERROR|RUNNING" }
function parseVelociraptorJson(obj: any): NormalizedLog | null {
  if (!obj?.client_id || !String(obj.client_id).startsWith("C.")) return null;
  if (!obj?.flow_id || !obj?.artifact) return null;
  if (!obj?.state && !obj?.request) return null;
  const isAlert = /Windows\.Detection|MacOS\.Detection|Linux\.Detection|Threat|Suspicious|Malware|Persistence|Privilege/i.test(obj.artifact);
  const isError = /ERROR/i.test(obj.state || "");
  return {
    timestamp: obj.create_time ? new Date(obj.create_time * 1000) : obj.active_time ? new Date(obj.active_time * 1000) : new Date(),
    source: "velociraptor",
    level: isError ? "error" : isAlert ? "warn" : "info",
    category: isAlert ? "threat" : "endpoint",
    message: `[Velociraptor] artifact=${obj.artifact} client=${obj.client_id} flow=${obj.flow_id} hunt=${obj.request?.hunt_id || ""} state=${obj.state || ""}`,
    action: isAlert ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "velociraptor-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 25 JSON parsers ─────────────────────────────────────────────────────

// GCP Cloud Armor security policy violation JSON (Cloud Logging LogEntry)
//   { "jsonPayload": { "securityPolicy": "...", "outcomeReason": "DENY|ALLOW",
//     "responseCodeDetails": "BLOCKED_BY_SECURITY_POLICY" },
//     "httpRequest": { "remoteIp": "...", "requestUrl": "..." } }
function parseGCPCloudArmorJson(obj: any): NormalizedLog | null {
  if (!obj?.jsonPayload?.securityPolicy) return null;
  if (!obj?.jsonPayload?.outcomeReason && !obj?.jsonPayload?.responseCodeDetails) return null;
  const jp = obj.jsonPayload;
  const http = obj.httpRequest || {};
  const isDeny = /DENY|BLOCK/i.test(jp.outcomeReason || jp.responseCodeDetails || "");
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : obj.receiveTimestamp ? new Date(obj.receiveTimestamp) : new Date(),
    source: "gcp-cloud-armor",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[GCP Cloud Armor] policy=${jp.securityPolicy} reason=${jp.outcomeReason || ""} src=${http.remoteIp || ""} url="${http.requestUrl || ""}"`,
    sourceIp: http.remoteIp,
    action: isDeny ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gcp-cloud-armor-json",
  };
}

// MongoDB Atlas audit event JSON (Atlas Activity Feed / Audit Log)
//   { "atype": "authenticate|createCollection|find", "ts": { "$date": "..." },
//     "param": { "user": "...", "db": "...", "mechanism": "..." }, "result": 0 }
function parseMongoDBAtlasJson(obj: any): NormalizedLog | null {
  if (!obj?.atype || !obj?.param) return null;
  if (!obj?.ts?.$date && !obj?.ts && !obj?.timestamp) return null;
  if (!obj?.param?.db && !obj?.param?.user) return null;
  const isFailure = obj.result !== 0 && obj.result !== undefined;
  const ts = obj.ts?.$date || obj.ts || obj.timestamp;
  return {
    timestamp: ts ? new Date(ts) : new Date(),
    source: "mongodb",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: `[MongoDB Atlas] atype=${obj.atype} user=${obj.param?.user || ""} db=${obj.param?.db || ""} result=${obj.result || 0}`,
    user: obj.param?.user,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "mongodb-atlas-json",
  };
}

// MySQL Enterprise Audit JSON (audit_log_format=JSON)
//   { "timestamp": "...", "id": N, "class": "connection|query|table_access",
//     "event": "connect|disconnect|read|write|drop", "account": { "user": "...", "host": "..." },
//     "login": { "user": "...", "os": "...", "ip": "...", "proxy": "..." } }
function parseMySQLAuditJson(obj: any): NormalizedLog | null {
  if (!obj?.class || !obj?.event) return null;
  if (!/connection|query|table_access|general/i.test(obj.class)) return null;
  if (!obj?.account?.user && !obj?.login?.user) return null;
  const user = obj.account?.user || obj.login?.user || "";
  const host = obj.account?.host || obj.login?.ip || "";
  const status = obj.connection?.status || obj.general?.status;
  const isFailure = status && status !== 0;
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "mysql",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: `[MySQL Audit] class=${obj.class} event=${obj.event} user=${user}@${host} status=${status || 0}`,
    user,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "mysql-audit-json",
  };
}

// PostgreSQL pgAudit JSON (pgaudit extension structured output)
//   { "type": "SESSION|OBJECT|RELATION", "subtype": "CONNECT|SELECT|INSERT|UPDATE",
//     "object_type": "TABLE|INDEX|...", "object_name": "...",
//     "statement": "...", "role": "..." }
function parsePostgreSQLAuditJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.subtype) return null;
  if (!/SESSION|OBJECT|RELATION|STATEMENT/i.test(obj.type)) return null;
  if (!obj?.role && !obj?.statement && !obj?.session_line_num) return null;
  const isError = /error|fail|denied/i.test(obj.subtype || obj.error_message || "");
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "postgresql",
    level: isError ? "warn" : "info",
    category: "database",
    message: `[pgAudit] type=${obj.type} subtype=${obj.subtype} role=${obj.role || ""} object="${obj.object_name || ""}" stmt="${(obj.statement || "").substring(0, 100)}"`,
    user: obj.role,
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "postgresql-audit-json",
  };
}

// GCP Cloud Run request log JSON (Cloud Logging LogEntry from Cloud Run service)
//   { "resource": { "type": "cloud_run_revision", "labels": { "service_name": "...", "project_id": "..." } },
//     "httpRequest": { "status": 200, "remoteIp": "...", "requestMethod": "GET", "requestUrl": "..." } }
function parseGCPCloudRun(obj: any): NormalizedLog | null {
  if (!obj?.resource?.type || obj.resource.type !== "cloud_run_revision") return null;
  if (!obj?.httpRequest?.status && !obj?.jsonPayload) return null;
  const service = obj.resource?.labels?.service_name || "";
  const project = obj.resource?.labels?.project_id || "";
  const http = obj.httpRequest || {};
  const status = Number(http.status || 0);
  const isError = status >= 400;
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "gcp-cloud-run",
    level: status >= 500 ? "error" : isError ? "warn" : "info",
    category: "application",
    message: `[GCP Cloud Run] service=${service} ${http.requestMethod || ""} ${http.requestUrl || ""} status=${status} src=${http.remoteIp || ""}`,
    sourceIp: http.remoteIp,
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gcp-cloud-run",
  };
}

// MSSQL Extended Events / Audit JSON (XEL/XESession export)
//   { "name": "sql_statement_completed|login_failed|...", "timestamp": "...",
//     "server_principal_name": "...", "client_hostname": "...",
//     "statement": "...", "result": 0 }
function parseMSSQLExtEventsJson(obj: any): NormalizedLog | null {
  if (!obj?.name || !obj?.timestamp) return null;
  if (!/sql_statement|login_failed|audit_login|object_permission|database_permission|schema_object/i.test(obj.name)) return null;
  if (!obj?.server_principal_name && !obj?.session_server_principal_name) return null;
  const user = obj.server_principal_name || obj.session_server_principal_name || "";
  const isFailure = /login_failed|permission_denied|error/i.test(obj.name) || (obj.result !== 0 && obj.result !== undefined);
  return {
    timestamp: new Date(obj.timestamp),
    source: "mssql",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: `[MSSQL] event=${obj.name} user=${user} host=${obj.client_hostname || ""} stmt="${(obj.statement || "").substring(0, 100)}"`,
    user,
    hostname: obj.client_hostname,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "mssql-extended-events-json",
  };
}

// Grafana Loki push API JSON (batch of streams)
//   { "streams": [{ "stream": { "job": "nginx", "level": "error" },
//     "values": [["1704067200000000000", "error message here"]] }] }
function parseGrafanaLokiJson(obj: any): NormalizedLog | null {
  if (!obj?.streams || !Array.isArray(obj.streams) || obj.streams.length === 0) return null;
  if (!obj.streams[0]?.stream || !obj.streams[0]?.values) return null;
  const stream = obj.streams[0].stream;
  const values = obj.streams[0].values;
  if (!Array.isArray(values) || values.length === 0) return null;
  const logLine = values[0][1] || "";
  const level = stream.level || stream.severity || (logLine.match(/\blevel[=:\s]+(\w+)/i)?.[1] || "info");
  const isError = /error|critical/i.test(level);
  return {
    timestamp: values[0][0] ? new Date(Number(BigInt(values[0][0]) / 1000000n)) : new Date(),
    source: "loki",
    level: isError ? "error" : /warn/i.test(level) ? "warn" : "info",
    category: "application",
    message: `[Loki] job=${stream.job || stream.service_name || ""} level=${level} ${logLine.substring(0, 300)}`,
    hostname: stream.instance || stream.host,
    action: "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "grafana-loki-json",
  };
}

// OpenTelemetry span/trace JSON (OTLP JSON format)
//   { "resourceSpans": [{ "resource": { "attributes": [{"key":"service.name","value":{"stringValue":"..."}}] },
//     "scopeSpans": [{ "spans": [{"traceId":"...","spanId":"...","name":"...","status":{"code":2},"endTimeUnixNano":"..."}] }] }] }
function parseOpenTelemetryJson(obj: any): NormalizedLog | null {
  if (!obj?.resourceSpans || !Array.isArray(obj.resourceSpans)) return null;
  const rs = obj.resourceSpans[0];
  if (!rs?.scopeSpans?.[0]?.spans?.[0]) return null;
  const span = rs.scopeSpans[0].spans[0];
  const attrs = rs.resource?.attributes || [];
  const serviceName = attrs.find((a: any) => a.key === "service.name")?.value?.stringValue || "";
  const statusCode = span.status?.code;
  const isError = statusCode === 2 || statusCode === "STATUS_CODE_ERROR";
  return {
    timestamp: span.endTimeUnixNano ? new Date(Number(BigInt(span.endTimeUnixNano) / 1000000n)) : new Date(),
    source: "opentelemetry",
    level: isError ? "error" : "info",
    category: "application",
    message: `[OpenTelemetry] service=${serviceName} span="${span.name}" traceId=${span.traceId || ""} status=${statusCode || "OK"}`,
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "opentelemetry-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 24 JSON parsers ─────────────────────────────────────────────────────

// Kaspersky Security Center / Kaspersky Endpoint Security event JSON
//   { "computer": "...", "event": "...", "threatName": "...",
//     "detectionResult": "Blocked|Quarantined|Allowed", "severity": "High|Medium|Low",
//     "taskName": "...", "description": "..." }
function parseKasperskyJson(obj: any): NormalizedLog | null {
  if (!obj?.computer || !obj?.event) return null;
  if (!obj?.detectionResult && !obj?.severity) return null;
  if (obj?.threatName === undefined && !obj?.description) return null;
  const isBlocked = /Blocked|Quarantined|Cleaned|Denied/i.test(obj.detectionResult || "");
  return {
    timestamp: obj.eventTime ? new Date(obj.eventTime) : obj.createdAt ? new Date(obj.createdAt) : new Date(),
    source: "kaspersky",
    level: /High/i.test(obj.severity || "") || /malware|ransomware|trojan/i.test(obj.threatName || "") ? "error" : "warn",
    category: "threat",
    message: `[Kaspersky] event=${obj.event} threat="${obj.threatName || ""}" computer=${obj.computer} result=${obj.detectionResult || ""}`,
    hostname: obj.computer,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "kaspersky-json",
  };
}

// AWS Macie finding JSON (Security Hub ASFF-wrapped or raw Macie API)
//   { "type": "SensitiveData:S3Object/Multiple", "severity": { "score": 80, "description": "High" },
//     "resourcesAffected": { "s3Bucket": { "name": "..." } }, "accountId": "...", "region": "..." }
function parseAWSMacieJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !String(obj.type).startsWith("SensitiveData:")) return null;
  if (!obj?.severity?.description && !obj?.severity?.score) return null;
  if (!obj?.resourcesAffected?.s3Bucket && !obj?.accountId) return null;
  const severity = obj.severity?.description || "Medium";
  const bucket = obj.resourcesAffected?.s3Bucket?.name || "";
  const account = obj.accountId || "";
  return {
    timestamp: obj.updatedAt ? new Date(obj.updatedAt) : obj.createdAt ? new Date(obj.createdAt) : new Date(),
    source: "aws-macie",
    level: /High|Critical/i.test(severity) ? "error" : "warn",
    category: "cloud",
    message: `[AWS Macie] type=${obj.type} severity=${severity} bucket=${bucket} account=${account} region=${obj.region || ""}`,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-macie-json",
  };
}

// AWS Inspector v2 finding JSON (EventBridge / API response)
//   { "findingArn": "...", "type": "PACKAGE_VULNERABILITY|NETWORK_REACHABILITY",
//     "severity": "CRITICAL|HIGH|MEDIUM|LOW", "status": "ACTIVE|SUPPRESSED|CLOSED",
//     "packageVulnerabilityDetails": { "cvss": [{ "score": 9.8 }], "vulnerabilityId": "CVE-..." } }
function parseAWSInspectorJson(obj: any): NormalizedLog | null {
  if (!obj?.findingArn || !obj?.type) return null;
  if (!/PACKAGE_VULNERABILITY|NETWORK_REACHABILITY|PACKAGE_VULNERABILITY/i.test(obj.type)) return null;
  if (!obj?.severity || !/CRITICAL|HIGH|MEDIUM|LOW|INFORMATIONAL/i.test(obj.severity)) return null;
  const cvssScore = obj.packageVulnerabilityDetails?.cvss?.[0]?.score;
  const cve = obj.packageVulnerabilityDetails?.vulnerabilityId || "";
  const resource = obj.resources?.[0]?.id || "";
  return {
    timestamp: obj.updatedAt ? new Date(obj.updatedAt) : new Date(),
    source: "aws-inspector",
    level: /CRITICAL|HIGH/i.test(obj.severity) ? "error" : /MEDIUM/i.test(obj.severity) ? "warn" : "info",
    category: "vulnerability",
    message: `[AWS Inspector] ${cve ? cve + " " : ""}type=${obj.type} severity=${obj.severity} cvss=${cvssScore || ""} resource=${resource}`,
    action: /CRITICAL|HIGH/i.test(obj.severity) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-inspector-json",
  };
}

// AWS Network Firewall stateful/stateless alert JSON (CloudWatch Logs)
//   { "firewall_name": "...", "availability_zone": "...", "event": {
//     "alert": { "action": "blocked|alerted", "signature_id": N, "signature": "..." },
//     "src_ip": "...", "dest_ip": "...", "proto": "TCP|UDP" } }
function parseAWSNetworkFirewallJson(obj: any): NormalizedLog | null {
  if (!obj?.firewall_name || !obj?.event) return null;
  if (!obj?.event?.alert && !obj?.event?.src_ip) return null;
  const ev = obj.event;
  const alert = ev.alert || {};
  const isBlocked = /blocked|drop/i.test(alert.action || "");
  return {
    timestamp: obj.event_timestamp ? new Date(Number(obj.event_timestamp) * 1000) : new Date(),
    source: "aws-network-firewall",
    level: isBlocked ? "warn" : "info",
    category: "firewall",
    message: `[AWS Network Firewall] firewall=${obj.firewall_name} action=${alert.action || ""} sig="${alert.signature || ""}" src=${ev.src_ip || ""} dst=${ev.dest_ip || ""}`,
    sourceIp: ev.src_ip,
    destinationIp: ev.dest_ip,
    protocol: ev.proto,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-network-firewall-json",
  };
}

// Azure Key Vault diagnostic log JSON (Log Analytics / Monitor)
//   { "operationName": "SecretGet", "resultType": "Success|Failed", "resultDescription": "...",
//     "callerIpAddress": "...", "identity": { "claim": { "oid": "..." } }, "resourceId": "..." }
function parseAzureKeyVaultJson(obj: any): NormalizedLog | null {
  if (!obj?.operationName || !obj?.resultType) return null;
  if (!/SecretGet|SecretSet|KeyCreate|CertificateGet|VaultGet|AccessPolicy/i.test(obj.operationName)) return null;
  if (!obj?.callerIpAddress && !obj?.resourceId) return null;
  const isFailure = /Failed|Unauthorized|Forbidden/i.test(obj.resultType);
  const user = obj.identity?.claim?.oid || obj.identity?.claim?.appid || obj.identity?.claim?.unique_name;
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "azure-key-vault",
    level: isFailure ? "warn" : "info",
    category: "cloud",
    message: `[Azure Key Vault] operation=${obj.operationName} result=${obj.resultType} src=${obj.callerIpAddress || ""} user=${user || ""}`,
    sourceIp: obj.callerIpAddress,
    user,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-key-vault-json",
  };
}

// Azure Front Door WAF log JSON (diagnostic logs)
//   { "properties": { "clientIp": "...", "requestUri": "...", "action": "Block|Log|Allow",
//     "ruleName": "...", "ruleGroup": "...", "details": [{"matchVariableName":"...","matchVariableValue":"..."}] } }
function parseAzureFrontDoorJson(obj: any): NormalizedLog | null {
  if (!obj?.properties?.clientIp || !obj?.properties?.action) return null;
  if (!/Block|Log|Allow|Redirect/i.test(obj.properties.action)) return null;
  if (!obj?.properties?.requestUri && !obj?.properties?.ruleName) return null;
  const p = obj.properties;
  const isBlocked = /Block/i.test(p.action);
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "azure-front-door",
    level: isBlocked ? "warn" : "info",
    category: "firewall",
    message: `[Azure Front Door WAF] action=${p.action} src=${p.clientIp} rule=${p.ruleName || ""} uri="${p.requestUri || ""}"`,
    sourceIp: p.clientIp,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-front-door-json",
  };
}

// Cisco Firepower Management Center (FMC) / FTD event JSON (REST API / eStreamer)
//   { "eventType": "Intrusion Event|Connection Event|Malware Event",
//     "priority": N, "classification": "...", "srcIp": "...", "dstIp": "...",
//     "blocked": true, "ruleId": N, "message": "..." }
function parseCiscoFMCJson(obj: any): NormalizedLog | null {
  if (!obj?.eventType || !obj?.srcIp) return null;
  if (!/Intrusion|Connection|Malware|File Event|Security Intel/i.test(obj.eventType)) return null;
  if (!obj?.priority === undefined && !obj?.ruleId) return null;
  const isThreat = /Intrusion|Malware|File/i.test(obj.eventType);
  const isBlocked = Boolean(obj.blocked) || /blocked|deny/i.test(obj.action || "");
  return {
    timestamp: obj.eventTime ? new Date(obj.eventTime) : obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "cisco-fmc",
    level: isThreat ? "error" : "warn",
    category: isThreat ? "threat" : "firewall",
    message: `[Cisco FMC] type=${obj.eventType} classification="${obj.classification || ""}" src=${obj.srcIp} dst=${obj.dstIp || ""} blocked=${obj.blocked || false}`,
    sourceIp: obj.srcIp,
    destinationIp: obj.dstIp,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-fmc-json",
  };
}

// Amazon CloudFront Logpush / real-time log JSON (distinct from access-log TSV format)
//   { "timestamp": N, "c-ip": "...", "cs-method": "GET", "cs-host": "...",
//     "cs-uri-stem": "...", "sc-status": 200, "x-edge-result-type": "Hit|Miss|Error" }
function parseCloudFrontJson(obj: any): NormalizedLog | null {
  if (!obj?.["c-ip"] || !obj?.["cs-method"]) return null;
  if (!obj?.["cs-host"] || !obj?.["sc-status"]) return null;
  if (!obj?.["x-edge-result-type"] && !obj?.["x-edge-location"]) return null;
  const status = Number(obj["sc-status"]);
  const isError = status >= 400;
  return {
    timestamp: obj.timestamp ? new Date(Number(obj.timestamp) * 1000) : new Date(),
    source: "cloudfront",
    level: status >= 500 ? "error" : isError ? "warn" : "info",
    category: "network",
    message: `[CloudFront JSON] ${obj["cs-method"]} ${obj["cs-host"]}${obj["cs-uri-stem"] || ""} status=${obj["sc-status"]} result=${obj["x-edge-result-type"] || ""}`,
    sourceIp: obj["c-ip"],
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cloudfront-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 23 JSON parsers ─────────────────────────────────────════════════════

// AlgoSec Firewall Analyzer policy/change JSON
//   { "changeRequestId": "...", "deviceName": "...", "changeType": "...",
//     "riskLevel": "Critical|High|Medium|Low", "status": "Approved|Pending|Rejected" }
function parseAlgoSec(obj: any): NormalizedLog | null {
  if (!obj?.changeRequestId && !obj?.requestId) return null;
  if (!obj?.deviceName || !obj?.riskLevel) return null;
  if (!/Critical|High|Medium|Low|None/i.test(obj.riskLevel)) return null;
  const isHigh = /Critical|High/i.test(obj.riskLevel);
  const isRejected = /Rejected|Denied/i.test(obj.status || "");
  return {
    timestamp: obj.createdAt ? new Date(obj.createdAt) : new Date(),
    source: "algosec",
    level: isHigh ? "error" : /Medium/i.test(obj.riskLevel) ? "warn" : "info",
    category: "firewall",
    message: `[AlgoSec] changeId=${obj.changeRequestId || obj.requestId} device=${obj.deviceName} risk=${obj.riskLevel} type=${obj.changeType || ""} status=${obj.status || ""}`,
    action: isRejected ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "algosec",
  };
}

// FireMon Security Intelligence / Policy Manager JSON
//   { "ruleId": "...", "device": "...", "risk": {...}, "violations": [...],
//     "lastUsed": "...", "hitCount": N, "unusedDays": N }
function parseFireMon(obj: any): NormalizedLog | null {
  if (!obj?.ruleId || !obj?.device) return null;
  if (!obj?.risk && !obj?.violations && obj?.hitCount === undefined) return null;
  if (obj?.rule && !obj?.ruleId) return null;
  const riskLevel = obj.risk?.level || obj.riskLevel || (obj.violations?.length > 0 ? "High" : "Low");
  const isHigh = /Critical|High/i.test(riskLevel);
  return {
    timestamp: obj.lastModified ? new Date(obj.lastModified) : new Date(),
    source: "firemon",
    level: isHigh ? "warn" : "info",
    category: "firewall",
    message: `[FireMon] ruleId=${obj.ruleId} device=${obj.device} risk=${riskLevel} violations=${obj.violations?.length || 0} hitCount=${obj.hitCount || 0}`,
    action: "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "firemon",
  };
}

// Rapid7 InsightVM / Nexpose vulnerability scan JSON (site scan result)
//   { "id": "...", "type": "site-scan|asset-scan", "status": "...",
//     "assets": N, "vulnerabilities": { "critical": N, "severe": N, "moderate": N } }
function parseInsightVM(obj: any): NormalizedLog | null {
  if (!obj?.vulnerabilities?.critical === undefined && !obj?.vulnerabilities?.severe === undefined) return null;
  if (!obj?.type || !/site.scan|asset.scan|nexpose|insightvm/i.test(obj.type)) return null;
  if (!obj?.status) return null;
  const crit = Number(obj.vulnerabilities?.critical || 0);
  const severe = Number(obj.vulnerabilities?.severe || 0);
  const mod = Number(obj.vulnerabilities?.moderate || 0);
  return {
    timestamp: obj.startTime ? new Date(obj.startTime) : new Date(),
    source: "insightvm",
    level: crit > 0 ? "error" : severe > 0 ? "warn" : "info",
    category: "vulnerability",
    message: `[InsightVM] type=${obj.type} assets=${obj.assets || 0} critical=${crit} severe=${severe} moderate=${mod} status=${obj.status}`,
    action: crit > 0 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "insightvm",
  };
}

// OpenStack Keystone audit event JSON (oslo.messaging / CADF format)
//   { "typeURI": "http://schemas.dmtf.org/cloud/audit/1.0/event",
//     "action": "authenticate|create|delete", "outcome": "success|failure",
//     "initiator": { "id": "...", "host": { "address": "..." } },
//     "target": { "id": "...", "typeURI": "service/security/account/user" } }
function parseOpenStackKeystoneJson(obj: any): NormalizedLog | null {
  if (!obj?.typeURI || !String(obj.typeURI).includes("cloud/audit")) return null;
  if (!obj?.action || !obj?.outcome) return null;
  if (!obj?.initiator?.id && !obj?.initiator?.host) return null;
  const isFailure = /failure|fail|denied/i.test(obj.outcome);
  return {
    timestamp: obj.eventTime ? new Date(obj.eventTime) : new Date(),
    source: "openstack-keystone",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `[Keystone CADF] action=${obj.action} outcome=${obj.outcome} initiator=${obj.initiator?.id || ""} target=${obj.target?.typeURI || ""}`,
    sourceIp: obj.initiator?.host?.address,
    user: obj.initiator?.id || obj.initiator?.name,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "openstack-keystone-json",
  };
}

// Proxmox VE API / task log JSON
//   { "upid": "UPID:node:pid:start:type:id:user@realm:",
//     "status": "OK|FAILED|stopped", "exitstatus": "OK|error: ...",
//     "type": "qmcreate|qmstart|vzdump|...", "node": "...", "user": "..." }
function parseProxmoxJson(obj: any): NormalizedLog | null {
  if (!obj?.upid || !String(obj.upid).startsWith("UPID:")) return null;
  if (!obj?.type && !obj?.status) return null;
  const upidParts = String(obj.upid).split(":");
  const node = upidParts[1] || obj.node || "";
  const user = upidParts[7] || obj.user || "";
  const type = upidParts[5] || obj.type || "";
  const isFailure = /FAILED|error/i.test(obj.exitstatus || obj.status || "");
  return {
    timestamp: obj.starttime ? new Date(Number(obj.starttime) * 1000) : new Date(),
    source: "proxmox",
    level: isFailure ? "error" : "info",
    category: "system",
    message: `[Proxmox VE] type=${type} node=${node} user=${user} status=${obj.exitstatus || obj.status || ""}`,
    hostname: node,
    user,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "proxmox-json",
  };
}

// VMware vSphere / vCenter event JSON (REST API / EventManager)
//   { "event_type": "VmPoweredOnEvent|VmMigratedEvent|...",
//     "datacenter": {"name": "..."}, "computeResource": {"name": "..."},
//     "vm": {"name": "..."}, "userName": "...", "createdTime": "..." }
function parseVMwarevCenter(obj: any): NormalizedLog | null {
  if (!obj?.event_type || !obj?.userName) return null;
  if (!obj?.vm?.name && !obj?.datacenter?.name) return null;
  if (!/Event$/i.test(obj.event_type)) return null;
  const isError = /Error|Fail|Unauthorized|Denied/i.test(obj.event_type || "");
  return {
    timestamp: obj.createdTime ? new Date(obj.createdTime) : new Date(),
    source: "vmware-vcenter",
    level: isError ? "error" : "info",
    category: "system",
    message: `[vCenter] event=${obj.event_type} vm="${obj.vm?.name || ""}" user=${obj.userName} datacenter=${obj.datacenter?.name || ""} host=${obj.host?.name || ""}`,
    user: obj.userName,
    hostname: obj.vm?.name || obj.host?.name,
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "vmware-vcenter",
  };
}

// Cohesity DataProtect backup/recovery alert JSON (REST API alert)
//   { "id": 12345, "alertType": "kProtectionJobFailed|kSoftwareUpgrade...",
//     "severity": "kCritical|kWarning|kInfo", "alertState": "kOpen|kResolved",
//     "propertyList": [{"key": "jobName", "value": "..."}] }
function parseCohesityJson(obj: any): NormalizedLog | null {
  if (!obj?.alertType || !obj?.severity) return null;
  if (!/kCritical|kWarning|kInfo|kMedium|kHigh/i.test(obj.severity)) return null;
  if (!obj?.alertState || !/kOpen|kResolved|kSuppressed/i.test(obj.alertState)) return null;
  const jobName = (obj.propertyList || []).find((p: any) => p.key === "jobName")?.value || "";
  const cluster = (obj.propertyList || []).find((p: any) => p.key === "clusterName")?.value || "";
  const isCritical = /kCritical|kWarning/i.test(obj.severity);
  return {
    timestamp: obj.latestTimestampUsecs ? new Date(obj.latestTimestampUsecs / 1000) : new Date(),
    source: "cohesity",
    level: /kCritical/i.test(obj.severity) ? "error" : /kWarning/i.test(obj.severity) ? "warn" : "info",
    category: "application",
    message: `[Cohesity] alert=${obj.alertType} severity=${obj.severity} state=${obj.alertState} job="${jobName}" cluster=${cluster}`,
    action: isCritical ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cohesity-json",
  };
}

// Nessus / Tenable.io vulnerability scan result JSON
//   { "scan_id": "...", "scan_end": timestamp, "hosts": [{"hostname":"...","critical":N,"high":N}],
//     "hosts_total": N, "critical": N, "high": N }
function parseNessusScanJson(obj: any): NormalizedLog | null {
  if (!obj?.scan_id || !obj?.hosts_total === undefined) return null;
  if (!obj?.hosts || !Array.isArray(obj.hosts)) return null;
  if (obj?.critical === undefined && obj?.high === undefined) return null;
  const crit = Number(obj.critical || 0);
  const high = Number(obj.high || 0);
  const medium = Number(obj.medium || 0);
  const hostCount = Number(obj.hosts_total || obj.hosts.length);
  return {
    timestamp: obj.scan_end ? new Date(Number(obj.scan_end) * 1000) : new Date(),
    source: "nessus",
    level: crit > 0 ? "error" : high > 0 ? "warn" : "info",
    category: "vulnerability",
    message: `[Nessus] scanId=${obj.scan_id} hosts=${hostCount} critical=${crit} high=${high} medium=${medium}`,
    action: crit > 0 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nessus-scan-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 22 JSON parsers ─────────────────────────────────────────────────────

// Check Point CloudGuard / Harmony Endpoint alert JSON
//   { "blade": "...", "action": "prevent|detect", "matchedKey": "...",
//     "verdict": "Malicious|Suspicious", "severity": "Critical|High|Medium|Low",
//     "src": "...", "computer_name": "..." }
function parseCheckPointCloudGuard(obj: any): NormalizedLog | null {
  if (!obj?.blade || !obj?.verdict) return null;
  if (!/Malicious|Suspicious|Benign/i.test(obj.verdict)) return null;
  if (!obj?.action && !obj?.matchedKey) return null;
  const isMalicious = /Malicious/i.test(obj.verdict);
  return {
    timestamp: obj.time ? new Date(obj.time * 1000) : obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "checkpoint-cloudguard",
    level: isMalicious ? "error" : "warn",
    category: "threat",
    message: `[CheckPoint CloudGuard] blade=${obj.blade} verdict=${obj.verdict} severity=${obj.severity || ""} src=${obj.src || ""} computer=${obj.computer_name || ""}`,
    sourceIp: obj.src,
    hostname: obj.computer_name,
    action: /prevent|block/i.test(obj.action || "") ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "checkpoint-cloudguard",
  };
}

// Sophos Intercept X / EDR alert JSON (Central API)
//   { "type": "Event::Endpoint::Threat::Detected", "name": "...",
//     "severity": "high|medium|low", "source": { "ip": "..." },
//     "endpoint_id": "...", "endpoint_hostname": "..." }
function parseSophosInterceptX(obj: any): NormalizedLog | null {
  if (!obj?.endpoint_id || !obj?.endpoint_hostname) return null;
  if (!obj?.type || !String(obj.type).startsWith("Event::Endpoint")) return null;
  if (!obj?.severity && !obj?.name) return null;
  const isThreat = /Threat|Malware|Exploit|Ransomware/i.test(obj.type || "");
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : obj.when ? new Date(obj.when) : new Date(),
    source: "sophos-intercept-x",
    level: /high|critical/i.test(obj.severity || "") ? "error" : /medium/i.test(obj.severity || "") ? "warn" : "info",
    category: isThreat ? "threat" : "application",
    message: `[Sophos Intercept X] type=${obj.type} name="${obj.name || ""}" severity=${obj.severity || ""} host=${obj.endpoint_hostname}`,
    sourceIp: obj.source?.ip,
    hostname: obj.endpoint_hostname,
    action: isThreat ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sophos-intercept-x",
  };
}

// Winlogbeat / Elastic ECS Windows event log JSON
//   { "winlog": { "event_id": 4625, "channel": "Security", "provider_name": "...",
//     "event_data": { "TargetUserName": "...", "IpAddress": "..." } },
//     "event": { "code": "4625", "category": "authentication" } }
function parseWinlogbeat(obj: any): NormalizedLog | null {
  if (!obj?.winlog?.event_id) return null;
  if (!obj?.winlog?.channel && !obj?.winlog?.provider_name) return null;
  const wl = obj.winlog;
  const eventId = Number(wl.event_id);
  const ed = wl.event_data || {};
  const user = ed.TargetUserName || ed.SubjectUserName || ed.UserName;
  const srcIp = ed.IpAddress || ed.SourceAddress || ed.ClientAddress;
  const isAuthFail = [4625, 4771, 4776].includes(eventId);
  const isPrivEsc = [4672, 4673, 4697, 4698].includes(eventId);
  const isSuspicious = isAuthFail || isPrivEsc || [4688, 4689, 7045, 7040].includes(eventId);
  return {
    timestamp: obj["@timestamp"] ? new Date(obj["@timestamp"]) : new Date(),
    source: "winlogbeat",
    level: isAuthFail || isPrivEsc ? "warn" : "info",
    category: wl.channel === "Security" ? "authentication" : "system",
    message: `[Winlogbeat] EventId=${eventId} channel=${wl.channel || ""} user=${user || ""} src=${srcIp || ""} provider=${wl.provider_name || ""}`,
    sourceIp: srcIp,
    user,
    action: isSuspicious ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "winlogbeat",
  };
}

// Shodan host data JSON (search API / host API result)
//   { "ip_str": "1.2.3.4", "ports": [22,80,443], "vulns": { "CVE-..": {...} },
//     "org": "...", "country_name": "...", "os": "..." }
function parseShodanHost(obj: any): NormalizedLog | null {
  if (!obj?.ip_str || !obj?.ports) return null;
  if (!obj?.org && !obj?.country_name && !obj?.os) return null;
  if (!Array.isArray(obj.ports)) return null;
  const vulnCount = obj.vulns ? Object.keys(obj.vulns).length : 0;
  const critCVEs = obj.vulns ? Object.entries(obj.vulns as Record<string, any>).filter(([, v]) => /critical|high/i.test(v?.cvss || v?.severity || "")).length : 0;
  return {
    timestamp: obj.last_update ? new Date(obj.last_update) : new Date(),
    source: "shodan",
    level: critCVEs > 0 ? "error" : vulnCount > 0 ? "warn" : "info",
    category: "vulnerability",
    message: `[Shodan] ip=${obj.ip_str} ports=[${obj.ports.slice(0, 10).join(",")}] org="${obj.org || ""}" vulns=${vulnCount} critCVEs=${critCVEs} os="${obj.os || ""}"`,
    destinationIp: obj.ip_str,
    action: critCVEs > 0 || vulnCount > 0 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "shodan",
  };
}

// Censys host data JSON (v2 API)
//   { "ip": "1.2.3.4", "services": [{ "port": 22, "service_name": "SSH", "transport_protocol": "TCP" }],
//     "location": { "country": "...", "country_code": "..." } }
function parseCensysHost(obj: any): NormalizedLog | null {
  if (!obj?.ip || !obj?.services) return null;
  if (!Array.isArray(obj.services) || obj.services.length === 0) return null;
  if (!obj?.services[0]?.port || !obj?.services[0]?.service_name) return null;
  const ports = obj.services.map((s: any) => s.port).filter(Boolean);
  const services = obj.services.map((s: any) => s.service_name).filter(Boolean);
  return {
    timestamp: obj.last_updated_at ? new Date(obj.last_updated_at) : new Date(),
    source: "censys",
    level: "info",
    category: "vulnerability",
    message: `[Censys] ip=${obj.ip} services=[${services.slice(0, 8).join(",")}] ports=[${ports.slice(0, 8).join(",")}] country=${obj.location?.country_code || ""}`,
    destinationIp: obj.ip,
    action: "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "censys",
  };
}

// Pulsedive threat intelligence feed JSON
//   { "indicator": "...", "type": "ip|domain|url", "risk": "critical|high|medium|low|none",
//     "stamp_updated": "...", "threats": [{"name":"..."}] }
function parsePulsedive(obj: any): NormalizedLog | null {
  if (!obj?.indicator || !obj?.type || !obj?.risk) return null;
  if (!/ip|domain|url/i.test(obj.type)) return null;
  if (!/critical|high|medium|low|none|unknown/i.test(obj.risk)) return null;
  const threatNames = Array.isArray(obj.threats) ? obj.threats.map((t: any) => t.name).join(",") : "";
  const isHigh = /critical|high/i.test(obj.risk);
  return {
    timestamp: obj.stamp_updated ? new Date(obj.stamp_updated) : new Date(),
    source: "pulsedive",
    level: isHigh ? "error" : /medium/i.test(obj.risk) ? "warn" : "info",
    category: "threat",
    message: `[Pulsedive] indicator=${obj.indicator} type=${obj.type} risk=${obj.risk} threats="${threatNames}"`,
    sourceIp: /ip/i.test(obj.type) ? obj.indicator : undefined,
    action: isHigh ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "pulsedive",
  };
}

// FortiSIEM correlation incident JSON (REST API export)
//   { "incidentId": 12345, "ruleName": "...", "status": "active|cleared",
//     "eventSeverity": 10, "srcIpAddr": "...", "dstIpAddr": "...", "category": "..." }
function parseFortiSIEMJson(obj: any): NormalizedLog | null {
  if (!obj?.incidentId || !obj?.ruleName) return null;
  if (!obj?.eventSeverity === undefined && !obj?.incidentRiskScore === undefined) return null;
  if (!obj?.status || !/active|cleared|closed/i.test(obj.status)) return null;
  const sev = Number(obj.eventSeverity || obj.incidentRiskScore || 0);
  return {
    timestamp: obj.firstSeenTime ? new Date(obj.firstSeenTime * 1000) : obj.eventTime ? new Date(obj.eventTime) : new Date(),
    source: "fortisiem",
    level: sev >= 8 ? "error" : sev >= 5 ? "warn" : "info",
    category: "threat",
    message: `[FortiSIEM] incident=${obj.incidentId} rule="${obj.ruleName}" severity=${sev} status=${obj.status} src=${obj.srcIpAddr || ""} dst=${obj.dstIpAddr || ""}`,
    sourceIp: obj.srcIpAddr,
    destinationIp: obj.dstIpAddr,
    action: sev >= 5 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "fortisiem-json",
  };
}

// Microsoft Defender for Endpoint alert JSON (Graph Security API / SIEM connector)
//   { "alertType": "...", "title": "...", "severity": "High|Medium|Low|Informational",
//     "status": "New|InProgress|Resolved", "machineId": "...", "computerDnsName": "..." }
function parseMSDefenderEndpoint(obj: any): NormalizedLog | null {
  if (!obj?.machineId || !obj?.computerDnsName) return null;
  if (!obj?.alertType && !obj?.detectionSource) return null;
  if (!obj?.severity || !/High|Medium|Low|Informational/i.test(obj.severity)) return null;
  if (!obj?.status || !/New|InProgress|Resolved|Suppressed/i.test(obj.status)) return null;
  const isHigh = /High/i.test(obj.severity);
  return {
    timestamp: obj.alertCreationTime ? new Date(obj.alertCreationTime) : new Date(),
    source: "ms-defender-endpoint",
    level: isHigh ? "error" : /Medium/i.test(obj.severity) ? "warn" : "info",
    category: "threat",
    message: `[MDE] alert="${obj.title || obj.alertType}" severity=${obj.severity} host=${obj.computerDnsName} status=${obj.status} detection=${obj.detectionSource || ""}`,
    hostname: obj.computerDnsName,
    sourceIp: obj.evidence?.[0]?.ipAddress,
    action: isHigh ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "ms-defender-endpoint",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 21 JSON parsers ─────────────────────────────────────────────────────

// AbuseIPDB report check API JSON
//   { "data": { "ipAddress": "...", "abuseConfidenceScore": 80, "countryCode": "US",
//     "usageType": "...", "isp": "...", "lastReportedAt": "..." } }
function parseAbuseIPDB(obj: any): NormalizedLog | null {
  if (!obj?.data?.ipAddress || obj?.data?.abuseConfidenceScore === undefined) return null;
  if (!obj?.data?.countryCode && !obj?.data?.isp) return null;
  const d = obj.data;
  const score = Number(d.abuseConfidenceScore);
  return {
    timestamp: d.lastReportedAt ? new Date(d.lastReportedAt) : new Date(),
    source: "abuseipdb",
    level: score >= 80 ? "error" : score >= 40 ? "warn" : "info",
    category: "threat",
    message: `[AbuseIPDB] ip=${d.ipAddress} confidence=${score}% country=${d.countryCode || ""} isp="${d.isp || ""}" usage=${d.usageType || ""}`,
    sourceIp: d.ipAddress,
    action: score >= 40 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "abuseipdb",
  };
}

// GreyNoise IP context / noise API JSON
//   { "ip": "...", "noise": true, "riot": false, "classification": "malicious|benign|unknown",
//     "name": "...", "link": "...", "last_seen": "..." }
function parseGreyNoise(obj: any): NormalizedLog | null {
  if (!obj?.ip || obj?.noise === undefined || obj?.classification === undefined) return null;
  if (!obj?.last_seen && !obj?.first_seen) return null;
  const isMalicious = obj.classification === "malicious";
  return {
    timestamp: obj.last_seen ? new Date(obj.last_seen) : new Date(),
    source: "greynoise",
    level: isMalicious ? "error" : obj.noise ? "warn" : "info",
    category: "threat",
    message: `[GreyNoise] ip=${obj.ip} classification=${obj.classification} noise=${obj.noise} name="${obj.name || ""}"`,
    sourceIp: obj.ip,
    action: isMalicious ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "greynoise",
  };
}

// VirusTotal file/URL report JSON
//   { "data": { "id": "...", "type": "file|url", "attributes": { "last_analysis_stats": {
//     "malicious": N, "suspicious": N }, "meaningful_name": "..." } } }
function parseVirusTotal(obj: any): NormalizedLog | null {
  if (!obj?.data?.attributes?.last_analysis_stats) return null;
  if (!obj?.data?.type || !/file|url|domain|ip_address/i.test(obj.data.type)) return null;
  const stats = obj.data.attributes.last_analysis_stats;
  if (stats.malicious === undefined) return null;
  const malicious = Number(stats.malicious || 0);
  const suspicious = Number(stats.suspicious || 0);
  const name = obj.data.attributes.meaningful_name || obj.data.attributes.name || obj.data.id || "";
  return {
    timestamp: obj.data.attributes.last_analysis_date ? new Date(obj.data.attributes.last_analysis_date * 1000) : new Date(),
    source: "virustotal",
    level: malicious > 5 ? "error" : malicious > 0 || suspicious > 0 ? "warn" : "info",
    category: "threat",
    message: `[VirusTotal] type=${obj.data.type} name="${name}" malicious=${malicious}/${(stats.harmless || 0) + malicious + suspicious} suspicious=${suspicious}`,
    action: malicious > 0 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "virustotal",
  };
}

// AlienVault OTX threat intelligence pulse/indicator JSON
//   { "pulse_info": { "count": N, "pulses": [{"name":"...","tags":["..."]}] },
//     "indicator": "...", "type": "IPv4|domain|URL|FileHash-SHA256", "reputation": N }
function parseAlienVaultOTX(obj: any): NormalizedLog | null {
  if (!obj?.indicator || !obj?.type) return null;
  if (!obj?.pulse_info?.count === undefined && !obj?.reputation) return null;
  if (!/IPv4|IPv6|domain|hostname|URL|FileHash/i.test(obj.type)) return null;
  const pulseCount = obj.pulse_info?.count || 0;
  const reputation = Number(obj.reputation || 0);
  const isThreat = pulseCount > 0 || reputation < -1;
  return {
    timestamp: obj.whois ? new Date() : new Date(),
    source: "alienvault-otx",
    level: pulseCount > 5 || reputation < -3 ? "error" : isThreat ? "warn" : "info",
    category: "threat",
    message: `[OTX] indicator=${obj.indicator} type=${obj.type} pulses=${pulseCount} reputation=${reputation}`,
    sourceIp: /IPv4|IPv6/i.test(obj.type) ? obj.indicator : undefined,
    action: isThreat ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "alienvault-otx",
  };
}

// Oracle Cloud Infrastructure (OCI) audit event JSON
//   { "eventType": "com.oraclecloud...", "cloudEventsVersion": "0.1",
//     "data": { "compartmentName": "...", "resourceName": "...", "identity": { "principalId": "..." } } }
function parseOCIAuditJson(obj: any): NormalizedLog | null {
  if (!obj?.eventType || !String(obj.eventType).startsWith("com.oraclecloud")) return null;
  if (!obj?.data?.compartmentName && !obj?.data?.resourceName) return null;
  const d = obj.data;
  const identity = d?.identity || {};
  const srcIp = identity.ipAddress || d?.request?.headers?.["x-forwarded-for"]?.[0];
  const errCode = d?.response?.status;
  const isError = errCode && Number(errCode) >= 400;
  return {
    timestamp: obj.eventTime ? new Date(obj.eventTime) : new Date(),
    source: "oci-audit",
    level: isError ? "warn" : "info",
    category: "cloud",
    message: `[OCI] event=${obj.eventType} resource=${d.resourceName || ""} compartment=${d.compartmentName || ""} principal=${identity.principalId || ""}`,
    sourceIp: srcIp,
    user: identity.principalName || identity.principalId,
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "oci-audit-json",
  };
}

// Tencent Cloud CloudAudit event JSON
//   { "ActionType": "Read|Write", "EventName": "...", "EventTime": epoch,
//     "SourceIPAddress": "...", "Username": "...", "ErrorCode": 0 }
function parseTencentCloudJson(obj: any): NormalizedLog | null {
  if (!obj?.EventName || !obj?.SourceIPAddress) return null;
  if (!obj?.ActionType || !/Read|Write/i.test(obj.ActionType)) return null;
  if (obj?.EventRegion === undefined && obj?.Region === undefined && obj?.ResourceName === undefined) return null;
  const isError = obj.ErrorCode && obj.ErrorCode !== 0 && obj.ErrorCode !== "Success";
  return {
    timestamp: obj.EventTime ? new Date(Number(obj.EventTime) * 1000) : new Date(),
    source: "tencent-cloud",
    level: isError ? "warn" : "info",
    category: "cloud",
    message: `[Tencent Cloud] event=${obj.EventName} user=${obj.Username || ""} src=${obj.SourceIPAddress} region=${obj.EventRegion || obj.Region || ""} err=${obj.ErrorCode || 0}`,
    sourceIp: obj.SourceIPAddress,
    user: obj.Username,
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "tencent-cloud-json",
  };
}

// IBM Cloud Activity Tracker event JSON
//   { "action": "iam-identity.user.login", "outcome": "success|failure",
//     "initiator": { "id": "...", "name": "...", "host": { "address": "..." } },
//     "target": { "id": "...", "name": "..." } }
function parseIBMCloudJson(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.outcome) return null;
  if (!obj?.initiator?.id && !obj?.initiator?.name) return null;
  if (!obj?.target?.id && !obj?.target?.name) return null;
  if (!/success|failure|pending/i.test(obj.outcome)) return null;
  const isFailure = /failure|fail|denied/i.test(obj.outcome);
  return {
    timestamp: obj.eventTime ? new Date(obj.eventTime) : new Date(),
    source: "ibm-cloud",
    level: isFailure ? "warn" : "info",
    category: "cloud",
    message: `[IBM Cloud AT] action=${obj.action} initiator=${obj.initiator?.name || obj.initiator?.id} target=${obj.target?.name || ""} outcome=${obj.outcome}`,
    sourceIp: obj.initiator?.host?.address,
    user: obj.initiator?.name || obj.initiator?.id,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "ibm-cloud-json",
  };
}

// Lookout Mobile Security alert JSON
//   { "deviceId": "...", "deviceFriendlyName": "...", "platform": "iOS|Android",
//     "threat": { "name": "...", "severity": "Critical|High|Medium|Low", "type": "..." } }
function parseLookout(obj: any): NormalizedLog | null {
  if (!obj?.deviceId || !obj?.threat?.name) return null;
  if (!obj?.platform || !/iOS|Android|Windows Phone/i.test(obj.platform)) return null;
  if (!obj?.threat?.severity) return null;
  const threat = obj.threat;
  const isCritical = /Critical|High/i.test(threat.severity);
  return {
    timestamp: obj.detectedAt ? new Date(obj.detectedAt) : new Date(),
    source: "lookout",
    level: isCritical ? "error" : "warn",
    category: "threat",
    message: `[Lookout] device=${obj.deviceFriendlyName || obj.deviceId} platform=${obj.platform} threat="${threat.name}" severity=${threat.severity} type=${threat.type || ""}`,
    hostname: obj.deviceFriendlyName || obj.deviceId,
    user: obj.userEmail || obj.userName,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "lookout",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 19 JSON parsers ─────────────────────────────────────────────────────

// Zabbix monitoring alert JSON (webhook)
//   { "triggerName": "...", "hostName": "...", "severity": "Disaster|High|Average|Warning|Information",
//     "status": "PROBLEM|OK", "eventDate": "...", "eventTime": "..." }
function parseZabbixJson(obj: any): NormalizedLog | null {
  if (!obj?.triggerName || !obj?.hostName || !obj?.severity) return null;
  if (!/Disaster|High|Average|Warning|Information|Not_classified/i.test(obj.severity)) return null;
  const isProblem = /PROBLEM/i.test(obj.status || "");
  return {
    timestamp: obj.eventDate && obj.eventTime ? new Date(`${obj.eventDate} ${obj.eventTime}`) : new Date(),
    source: "zabbix",
    level: /Disaster|High/i.test(obj.severity) ? "error" : /Average|Warning/i.test(obj.severity) ? "warn" : "info",
    category: "monitoring",
    message: `[Zabbix] ${isProblem ? "PROBLEM" : "RECOVERY"} trigger="${obj.triggerName}" host=${obj.hostName} sev=${obj.severity}`,
    hostname: obj.hostName,
    sourceIp: obj.hostIP,
    action: isProblem ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "zabbix-json",
  };
}

// Nagios / Icinga monitoring alert JSON (Nagstamon/REST)
//   { "type": "SERVICE|HOST", "name": "...", "state": "OK|WARNING|CRITICAL|UNKNOWN|UP|DOWN",
//     "host": "...", "message": "...", "timestamp": N }
function parseNagiosJson(obj: any): NormalizedLog | null {
  if (!obj?.state || !obj?.host || !obj?.message) return null;
  if (!/OK|WARNING|CRITICAL|UNKNOWN|UP|DOWN|UNREACHABLE/i.test(obj.state)) return null;
  if (!obj?.type || !/SERVICE|HOST|service|host/i.test(obj.type)) return null;
  return {
    timestamp: obj.timestamp ? new Date(typeof obj.timestamp === "number" ? obj.timestamp * 1000 : obj.timestamp) : new Date(),
    source: "nagios",
    level: /CRITICAL|DOWN|UNREACHABLE/i.test(obj.state) ? "error" : /WARNING/i.test(obj.state) ? "warn" : "info",
    category: "monitoring",
    message: `[Nagios] ${obj.state} ${obj.type}=${obj.name || ""} host=${obj.host}: ${obj.message.substring(0, 200)}`,
    hostname: obj.host,
    action: /CRITICAL|DOWN/i.test(obj.state) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nagios-json",
  };
}

// AWS Security Hub finding JSON
//   { "SchemaVersion": "2018-10-08", "Id": "...", "Severity": { "Label": "CRITICAL|HIGH|...", "Normalized": N },
//     "Title": "...", "ProductArn": "...", "Resources": [...] }
function parseAWSSecurityHubFinding(obj: any): NormalizedLog | null {
  if (!obj?.SchemaVersion || !obj?.Id || !obj?.Severity) return null;
  if (!/2018-10-08/i.test(obj.SchemaVersion)) return null;
  const sev = obj.Severity?.Label || "";
  const resource = (obj.Resources || [])[0];
  return {
    timestamp: obj.CreatedAt ? new Date(obj.CreatedAt) : new Date(),
    source: "aws-security-hub",
    level: /CRITICAL|HIGH/.test(sev) ? "error" : /MEDIUM/.test(sev) ? "warn" : "info",
    category: "cloud-security",
    message: `[SecurityHub] ${obj.Title || obj.Id} sev=${sev} product=${(obj.ProductArn || "").split("/").pop()} resource=${resource?.Id || ""}`,
    action: /CRITICAL|HIGH/.test(sev) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-security-hub-finding",
  };
}

// Azure Defender for Cloud alert JSON (Security Center)
//   { "AlertType": "...", "AlertName": "...", "Severity": "High|Medium|Low|Informational",
//     "CompromisedEntity": "...", "StartTimeUtc": "...", "Status": "Active|Resolved" }
function parseAzureDefenderCloud(obj: any): NormalizedLog | null {
  if (!obj?.AlertType || !obj?.AlertName || !obj?.CompromisedEntity) return null;
  if (!obj?.Severity || !/High|Medium|Low|Informational/i.test(obj.Severity)) return null;
  const sev = String(obj.Severity).toLowerCase();
  return {
    timestamp: obj.StartTimeUtc ? new Date(obj.StartTimeUtc) : new Date(),
    source: "azure-defender",
    level: /high|critical/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "cloud-security",
    message: `[AzureDefender] ${obj.AlertName} sev=${obj.Severity} entity=${obj.CompromisedEntity} status=${obj.Status || ""}`,
    action: /high|critical/.test(sev) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-defender-cloud",
  };
}

// Google Cloud Security Command Center (SCC) finding JSON
//   { "name": "...", "category": "...", "severity": "CRITICAL|HIGH|MEDIUM|LOW",
//     "resourceName": "...", "createTime": "...", "state": "ACTIVE|INACTIVE" }
function parseGCPSCCFinding(obj: any): NormalizedLog | null {
  if (!obj?.category || !obj?.severity || !obj?.resourceName) return null;
  if (!/CRITICAL|HIGH|MEDIUM|LOW/i.test(obj.severity)) return null;
  if (!obj?.createTime && !obj?.updateTime) return null;
  if (obj?.name && !String(obj.name).includes("findings/")) return null;
  return {
    timestamp: obj.createTime ? new Date(obj.createTime) : new Date(),
    source: "gcp-scc",
    level: /CRITICAL|HIGH/.test(obj.severity) ? "error" : /MEDIUM/.test(obj.severity) ? "warn" : "info",
    category: "cloud-security",
    message: `[GCP SCC] ${obj.category} sev=${obj.severity} resource=${obj.resourceName} state=${obj.state || ""}`,
    action: /CRITICAL|HIGH/.test(obj.severity) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gcp-scc-finding",
  };
}

// DigitalOcean audit log JSON
//   { "type": "action", "action": { "type": "power_off|destroy|...", "started_at": "...",
//     "resource_type": "droplet", "region": {...} }, "actor": { "name": "..." } }
function parseDigitalOcean(obj: any): NormalizedLog | null {
  if (!obj?.actor?.name && !obj?.actor?.email) return null;
  if (!obj?.action?.type || !obj?.action?.started_at) return null;
  if (!obj?.action?.resource_type) return null;
  const isDangerous = /destroy|delete|disable|revoke|power_off/i.test(obj.action.type);
  return {
    timestamp: new Date(obj.action.started_at),
    source: "digitalocean",
    level: isDangerous ? "warn" : "info",
    category: "cloud-audit",
    message: `[DigitalOcean] ${obj.action.type} ${obj.action.resource_type}=${obj.action.resource_id || ""} actor=${obj.actor.name || obj.actor.email}`,
    user: obj.actor.name || obj.actor.email,
    action: isDangerous ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "digitalocean",
  };
}

// Linode / Akamai Cloud audit event JSON
//   { "action": "linodeCreate|linodeDelete|...", "created": "...", "username": "...",
//     "entity": { "type": "linode|domain|...", "label": "...", "id": N } }
function parseLinode(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.created || !obj?.username) return null;
  if (!obj?.entity?.type && !obj?.entity?.label) return null;
  const isDangerous = /delete|destroy|revoke|disable|reboot/i.test(obj.action);
  return {
    timestamp: new Date(obj.created),
    source: "linode",
    level: isDangerous ? "warn" : "info",
    category: "cloud-audit",
    message: `[Linode] ${obj.action} ${obj.entity?.type || "resource"}=${obj.entity?.label || obj.entity?.id || ""} user=${obj.username}`,
    user: obj.username,
    action: isDangerous ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "linode",
  };
}

// Sumo Logic Infrastructure Monitoring alert JSON (Metrics)
//   { "alertType": "Critical|Warning|...", "name": "...", "triggerType": "...",
//     "monitorType": "Metrics|Logs", "queryUrl": "..." }
function parseSumoInfra(obj: any): NormalizedLog | null {
  if (!obj?.alertType || !obj?.name || !obj?.monitorType) return null;
  if (!/Metrics|Logs|Slo/i.test(obj.monitorType)) return null;
  if (obj?.signalId || obj?.ruleId) return null;
  const isCritical = /Critical|High/i.test(obj.alertType);
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "sumo-logic",
    level: isCritical ? "error" : /Warning/i.test(obj.alertType) ? "warn" : "info",
    category: "monitoring",
    message: `[SumoInfra] ${obj.alertType} monitor="${obj.name}" type=${obj.monitorType} trigger=${obj.triggerType || ""}`,
    action: isCritical ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sumo-infra",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 18 JSON parsers ─────────────────────────────────────────────────────

// SentinelOne EDR threat alert JSON
//   { "threatInfo": { "threatName": "...", "classification": "...", "mitigationStatus": "..." },
//     "agentRealtimeInfo": { "agentComputerName": "...", "agentOsType": "..." } }
function parseSentinelOneJson(obj: any): NormalizedLog | null {
  if (!obj?.threatInfo?.threatName || !obj?.agentRealtimeInfo) return null;
  const info = obj.threatInfo;
  const agent = obj.agentRealtimeInfo;
  const isBlock = /blocked|quarantined|killed/i.test(info.mitigationStatus || "");
  return {
    timestamp: info.createdAt ? new Date(info.createdAt) : new Date(),
    source: "sentinelone",
    level: /malware|ransomware|exploit/i.test(info.classification || "") ? "error" : "warn",
    category: "edr",
    message: `[S1] ${info.threatName} class=${info.classification || ""} status=${info.mitigationStatus || ""} host=${agent.agentComputerName || ""}`,
    hostname: agent.agentComputerName,
    user: obj.userInfo?.userName || info.initiatedBy,
    action: isBlock ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sentinelone-json",
  };
}

// Qualys VMDR vulnerability JSON (Cloud Agent / API)
//   { "QID": N, "SEVERITY": N, "CVE_LIST": [...], "IP": "...", "TITLE": "...", "FIRST_FOUND_DATETIME": "..." }
function parseQualysJson(obj: any): NormalizedLog | null {
  if (!obj?.QID || !obj?.SEVERITY || !obj?.IP) return null;
  if (typeof obj.SEVERITY !== "number" && isNaN(parseInt(obj.SEVERITY))) return null;
  const sev = typeof obj.SEVERITY === "number" ? obj.SEVERITY : parseInt(obj.SEVERITY);
  const cves = Array.isArray(obj.CVE_LIST) ? obj.CVE_LIST.join(",") : obj.CVE_LIST || "";
  return {
    timestamp: obj.FIRST_FOUND_DATETIME ? new Date(obj.FIRST_FOUND_DATETIME) : new Date(),
    source: "qualys",
    level: sev >= 4 ? "error" : sev >= 3 ? "warn" : "info",
    category: "vulnerability",
    message: `[Qualys] QID=${obj.QID} sev=${sev} ${cves} host=${obj.IP} "${(obj.TITLE || "").substring(0, 100)}"`,
    sourceIp: obj.IP,
    hostname: obj.DNS || obj.NETBIOS,
    action: "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "qualys-json",
  };
}

// Cisco Talos / Threat Intelligence Indicator JSON
//   { "indicator": "...", "type": "domain|ip|url|file_hash", "confidence": N,
//     "threat_type": "Malware|Spam|...", "tags": [...] }
function parseCiscoTalos(obj: any): NormalizedLog | null {
  if (!obj?.indicator || !obj?.type || !obj?.threat_type) return null;
  if (!/domain|ip|url|file_hash|sha256|md5/i.test(obj.type)) return null;
  const conf = typeof obj.confidence === "number" ? obj.confidence : 0;
  return {
    timestamp: obj.last_updated ? new Date(obj.last_updated) : new Date(),
    source: "cisco-talos",
    level: conf >= 80 ? "error" : conf >= 50 ? "warn" : "info",
    category: "threat-intel",
    message: `[Talos TI] ${obj.type}=${obj.indicator} threat=${obj.threat_type} conf=${conf}`,
    sourceIp: obj.type === "ip" ? obj.indicator : undefined,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-talos",
  };
}

// OpenCTI threat intelligence JSON
//   { "type": "indicator|malware|threat-actor|attack-pattern", "name": "...",
//     "confidence": N, "x_opencti_score": N, "created": "..." }
function parseOpenCTI(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.name || !obj?.created) return null;
  if (!/indicator|malware|threat-actor|attack-pattern|tool|campaign|intrusion-set/i.test(obj.type)) return null;
  const score = typeof obj.x_opencti_score === "number" ? obj.x_opencti_score : 50;
  return {
    timestamp: new Date(obj.created),
    source: "opencti",
    level: score >= 75 ? "error" : score >= 50 ? "warn" : "info",
    category: "threat-intel",
    message: `[OpenCTI] ${obj.type}: ${obj.name} score=${score} tlp=${obj.object_marking_refs?.[0]?.split("--")[0] || ""}`,
    action: score >= 75 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "opencti",
  };
}

// PhishTank / URLhaus malicious URL JSON
//   { "url": "...", "target": "...", "phish_detail_url": "...", "submission_time": "...", "verified": "yes|no" }
function parsePhishTank(obj: any): NormalizedLog | null {
  if (!obj?.url || !obj?.submission_time) return null;
  if (!obj?.phish_detail_url && !obj?.urlhaus_reference && !obj?.verified) return null;
  const isVerified = obj.verified === "yes" || obj.urlStatus === "online";
  return {
    timestamp: new Date(obj.submission_time || obj.date_added || Date.now()),
    source: obj.phish_detail_url ? "phishtank" : "urlhaus",
    level: isVerified ? "error" : "warn",
    category: "threat-intel",
    message: `[PhishTank] url=${obj.url} target=${obj.target || obj.tags || ""} verified=${obj.verified || obj.urlStatus || ""}`,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "phishtank",
  };
}

// Recorded Future threat intelligence JSON
//   { "entity": { "type": "ip|url|hash|domain", "name": "..." }, "risk": { "score": N, "rules": [...] } }
function parseRecordedFuture(obj: any): NormalizedLog | null {
  if (!obj?.entity?.type || !obj?.risk?.score || !obj?.entity?.name) return null;
  if (!/ip|url|hash|domain|malware|vulnerability/i.test(obj.entity.type)) return null;
  const score = obj.risk.score;
  const topRule = (obj.risk.rules || [])[0];
  return {
    timestamp: obj.timestamp || obj.evidence_summary?.lastMentioned ? new Date(obj.timestamp || obj.evidence_summary.lastMentioned) : new Date(),
    source: "recorded-future",
    level: score >= 75 ? "error" : score >= 50 ? "warn" : "info",
    category: "threat-intel",
    message: `[RF] ${obj.entity.type}=${obj.entity.name} risk=${score} rule=${topRule?.rule || ""}`,
    sourceIp: obj.entity.type === "ip" ? obj.entity.name : undefined,
    action: score >= 50 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "recorded-future",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 17 JSON parsers ─────────────────────────────────────────────────────

// Cisco Meraki MX dashboard event JSON
//   { "occurredAt": "...", "network": { "name": "..." }, "type": "security_event|vpn_connectivity_change",
//     "eventData": { "decision": "block|allow", "srcIp": "...", "dstIp": "..." } }
function parseCiscoMerakiJson(obj: any): NormalizedLog | null {
  if (!obj?.occurredAt || !obj?.network?.name || !obj?.type) return null;
  if (!/security_event|vpn_connectivity|client_vpn|ids_alerted|flows/i.test(obj.type)) return null;
  const data = obj.eventData || obj.alertData || {};
  const isDeny = /block|drop|deny/i.test(data.decision || "");
  return {
    timestamp: new Date(obj.occurredAt),
    source: "cisco-meraki",
    level: /security_event|ids_alerted/i.test(obj.type) ? "warn" : "info",
    category: /security_event/i.test(obj.type) ? "threat" : "network",
    message: `[Meraki] ${obj.type} net=${obj.network.name} src=${data.srcIp || ""} dst=${data.dstIp || ""} decision=${data.decision || ""}`,
    sourceIp: data.srcIp,
    destinationIp: data.dstIp,
    action: isDeny ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-meraki-json",
  };
}

// Azure Active Directory / Entra ID sign-in log JSON
//   { "userPrincipalName": "...", "status": { "errorCode": N }, "ipAddress": "...",
//     "appDisplayName": "...", "createdDateTime": "..." }
function parseAzureADJson(obj: any): NormalizedLog | null {
  if (!obj?.userPrincipalName || !obj?.ipAddress || !obj?.createdDateTime) return null;
  if (!obj?.status && !obj?.riskDetail && !obj?.conditionalAccessStatus) return null;
  const errorCode = obj.status?.errorCode || 0;
  const isFailure = errorCode !== 0;
  return {
    timestamp: new Date(obj.createdDateTime),
    source: "azure-ad",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `[AzureAD] signin user=${obj.userPrincipalName} app=${obj.appDisplayName || ""} status=${isFailure ? `fail(${errorCode})` : "success"} ip=${obj.ipAddress}`,
    sourceIp: obj.ipAddress,
    user: obj.userPrincipalName,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-ad-json",
  };
}

// Zscaler Internet Access (ZIA) JSON
//   { "time": "...", "user": "...", "url": "...", "action": "Allowed|Blocked|Quarantine",
//     "urlcategory": "...", "clientip": "..." }
function parseZscalerZIA(obj: any): NormalizedLog | null {
  if (!obj?.url || !obj?.action || !obj?.time) return null;
  if (!/Allowed|Blocked|Quarantine|Cautioned/i.test(obj.action)) return null;
  if (!obj?.user && !obj?.clientip && !obj?.deviceName) return null;
  if (obj?.SessionStatus !== undefined) return null;
  const isBlock = /Blocked|Quarantine/i.test(obj.action);
  return {
    timestamp: new Date(obj.time),
    source: "zscaler-zia",
    level: isBlock ? "warn" : "info",
    category: "web-security",
    message: `[ZIA] action=${obj.action} user=${obj.user || ""} url=${(obj.url || "").substring(0, 100)} cat=${obj.urlcategory || ""}`,
    sourceIp: obj.clientip,
    user: obj.user,
    action: isBlock ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "zscaler-zia",
  };
}

// Abnormal Security + Proofpoint combined email threat (newer format)
//   NOTE: distinct guard from existing parsers
//   { "threatId": "...", "attackType": "...", "overallStatus": "...", "messages": [...] }
function parseEmailThreat(obj: any): NormalizedLog | null {
  if (!obj?.threatId || !obj?.attackType || !obj?.messages) return null;
  if (!Array.isArray(obj.messages) || obj.messages.length === 0) return null;
  if (obj.severity || obj.recipientAddress) return null;
  const msg = obj.messages[0];
  const sev = /ransomware|credential|bec/i.test(obj.attackType) ? "error" : "warn";
  return {
    timestamp: obj.firstSeen ? new Date(obj.firstSeen) : new Date(),
    source: "email-threat",
    level: sev,
    category: "email-security",
    message: `[EmailThreat] type=${obj.attackType} from=${msg.fromAddress || ""} to=${msg.toAddresses?.[0] || ""} status=${obj.overallStatus || ""}`,
    user: msg.toAddresses?.[0],
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "email-threat",
  };
}

// Stamus Networks NDR / Scirius Security JSON
//   { "event_type": "alert", "src_ip": "...", "dest_ip": "...", "alert": { "signature": "...", "severity": N } }
function parseStamusNetworks(obj: any): NormalizedLog | null {
  if (!obj?.event_type || !obj?.alert?.signature || !obj?.src_ip) return null;
  if (obj?.alert?.severity === undefined) return null;
  const sev = obj.alert.severity;
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "stamus",
    level: sev === 1 ? "error" : sev === 2 ? "warn" : "info",
    category: "ndr",
    message: `[Stamus] ${obj.alert.signature} src=${obj.src_ip} dst=${obj.dest_ip || ""} sev=${sev}`,
    sourceIp: obj.src_ip,
    destinationIp: obj.dest_ip,
    protocol: obj.proto,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "stamus",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 16 JSON parsers ─────────────────────────────────────────────────────

// AWS GuardDuty finding JSON
//   { "type": "UnauthorizedAccess:IAMUser/...", "severity": 8.0, "accountId": "...",
//     "region": "...", "resource": { "resourceType": "..." }, "service": {...} }
function parseGuardDutyJson(obj: any): NormalizedLog | null {
  if (!obj?.type || obj?.severity === undefined || !obj?.accountId) return null;
  if (!/^[A-Za-z]+:[A-Za-z]+\//.test(obj.type) && !obj.service?.action) return null;
  const sev = typeof obj.severity === "number" ? obj.severity : parseFloat(obj.severity);
  const ip = obj.service?.action?.networkConnectionAction?.remoteIpDetails?.ipAddressV4 ||
             obj.service?.action?.awsApiCallAction?.remoteIpDetails?.ipAddressV4;
  return {
    timestamp: obj.updatedAt || obj.createdAt ? new Date(obj.updatedAt || obj.createdAt) : new Date(),
    source: "guardduty",
    level: sev >= 7 ? "error" : sev >= 4 ? "warn" : "info",
    category: "cloud-security",
    message: `[GuardDuty] ${obj.type} sev=${sev} account=${obj.accountId} region=${obj.region || ""}`,
    sourceIp: ip,
    action: sev >= 4 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "guardduty",
  };
}

// AWS Config compliance change JSON
//   { "configRuleName": "...", "complianceType": "COMPLIANT|NON_COMPLIANT",
//     "configurationItem": { "resourceType": "...", "resourceId": "...", "awsRegion": "..." } }
function parseAWSConfigJson(obj: any): NormalizedLog | null {
  if (!obj?.configRuleName || !obj?.complianceType) return null;
  if (!/COMPLIANT|NON_COMPLIANT|NOT_APPLICABLE/i.test(obj.complianceType)) return null;
  const ci = obj.configurationItem || {};
  const isNonCompliant = /NON_COMPLIANT/i.test(obj.complianceType);
  return {
    timestamp: ci.configurationItemCaptureTime ? new Date(ci.configurationItemCaptureTime) : new Date(),
    source: "aws-config",
    level: isNonCompliant ? "warn" : "info",
    category: "compliance",
    message: `[AWS Config] rule=${obj.configRuleName} ${obj.complianceType} resource=${ci.resourceType || ""}/${ci.resourceId || ""}`,
    action: isNonCompliant ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-config",
  };
}

// GCP Cloud Audit Log JSON (Cloud Logging)
//   { "logName": "projects/.../logs/cloudaudit.googleapis.com%2Factivity",
//     "protoPayload": { "methodName": "...", "authenticationInfo": { "principalEmail": "..." } } }
function parseGCPAuditJson(obj: any): NormalizedLog | null {
  const pp = obj?.protoPayload;
  if (!pp?.methodName || !pp?.authenticationInfo) return null;
  if (!obj?.logName || !/cloudaudit|data_access|system_event/i.test(obj.logName)) return null;
  const email = pp.authenticationInfo.principalEmail;
  const ip = pp.requestMetadata?.callerIp;
  const isWrite = /create|delete|update|insert|patch|set|disable|enable/i.test(pp.methodName);
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "gcp-audit",
    level: /delete|iam\.setIamPolicy|disable/i.test(pp.methodName) ? "warn" : "info",
    category: "cloud-audit",
    message: `[GCP Audit] ${pp.methodName} principal=${email || ""} status=${pp.status?.code || "OK"}`,
    sourceIp: ip,
    user: email,
    action: isWrite ? "allow" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gcp-audit",
  };
}

// Cloudflare Logpush / Logs JSON
//   { "Action": "block|allow|challenge", "ClientIP": "...", "RuleID": "...",
//     "RayID": "...", "ClientRequestURI": "...", "EdgeColoCode": "..." }
function parseCloudflareLogpush(obj: any): NormalizedLog | null {
  if (!obj?.RayID && !obj?.ClientRayID) return null;
  if (!obj?.Action && !obj?.Outcome) return null;
  if (!obj?.ClientIP) return null;
  const action = obj.Action || obj.Outcome;
  const isBlock = /block|challenge|jschallenge/i.test(action);
  return {
    timestamp: obj.EdgeStartTimestamp ? new Date(Number(obj.EdgeStartTimestamp) / 1000000) : new Date(),
    source: "cloudflare",
    level: isBlock ? "warn" : "info",
    category: /RuleID|WAF/i.test(String(obj.RuleID || "")) ? "waf" : "cdn",
    message: `[Cloudflare] action=${action} rule=${obj.RuleID || ""} src=${obj.ClientIP} uri=${obj.ClientRequestURI || ""}`,
    sourceIp: obj.ClientIP,
    action: isBlock ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cloudflare",
  };
}

// HackerOne / Bugcrowd bug bounty report JSON
//   { "type": "report", "id": N, "severity": { "rating": "critical|high|..." }, "title": "...", "state": "..." }
function parseBugBounty(obj: any): NormalizedLog | null {
  if (!obj?.title || !obj?.severity?.rating) return null;
  if (obj?.type !== "report" && !obj?.vulnerability_information) return null;
  const rating = String(obj.severity.rating).toLowerCase();
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : new Date(),
    source: obj.program?.name ? `bugbounty-${obj.program.name}` : "bug-bounty",
    level: /critical|high/.test(rating) ? "error" : /medium/.test(rating) ? "warn" : "info",
    category: "vulnerability",
    message: `[BugBounty] ${obj.title} sev=${rating} state=${obj.state || ""}`,
    action: "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "bug-bounty",
  };
}

// Semgrep SAST / SCA findings JSON
//   { "check_id": "...", "path": "...", "start": { "line": N }, "extra": { "severity": "ERROR|WARNING|INFO" } }
function parseSemgrep(obj: any): NormalizedLog | null {
  if (!obj?.check_id || !obj?.path || !obj?.extra) return null;
  if (!obj.extra?.severity && !obj.extra?.message) return null;
  const sev = String(obj.extra?.severity || "").toUpperCase();
  return {
    timestamp: new Date(),
    source: "semgrep",
    level: sev === "ERROR" ? "error" : sev === "WARNING" ? "warn" : "info",
    category: "sast",
    message: `[Semgrep] ${obj.check_id} in ${obj.path}:${obj.start?.line || "?"} — ${(obj.extra?.message || "").substring(0, 200)}`,
    action: "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "semgrep",
  };
}

// Anchore / Grype container image scan JSON
//   { "vulnerability": { "id": "CVE-...", "severity": "Critical|High|...", "fix": {...} },
//     "artifact": { "name": "...", "version": "...", "type": "rpm|deb|..." } }
function parseContainerScan(obj: any): NormalizedLog | null {
  if (!obj?.vulnerability?.id || !obj?.artifact?.name) return null;
  if (!/^CVE-|^GHSA-|^ALAS/i.test(obj.vulnerability.id)) return null;
  const sev = String(obj.vulnerability.severity || "").toLowerCase();
  const hasFix = obj.vulnerability.fix?.versions?.length > 0;
  return {
    timestamp: new Date(),
    source: "container-scan",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "vulnerability",
    message: `[ContainerScan] ${obj.vulnerability.id} sev=${obj.vulnerability.severity} pkg=${obj.artifact.name}@${obj.artifact.version || "?"} fix=${hasFix ? "available" : "none"}`,
    action: "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "container-scan",
  };
}

// KICS / Checkov IaC security scan JSON
//   { "check_id": "CKV_AWS_...", "check_result": { "result": "failed|passed" },
//     "resource": "...", "file_path": "..." }
function parseIaCScan(obj: any): NormalizedLog | null {
  if (!obj?.check_id || !obj?.check_result || !obj?.file_path) return null;
  if (!/^CKV_|^KICS_|^W\d{4}$/i.test(obj.check_id) && !obj?.guideline) return null;
  const result = obj.check_result?.result || obj.check_result;
  const isFail = /failed|FAILED/i.test(String(result));
  return {
    timestamp: new Date(),
    source: "iac-scan",
    level: isFail ? "warn" : "info",
    category: "compliance",
    message: `[IaCScan] ${obj.check_id} ${result} resource=${obj.resource || ""} file=${obj.file_path}:${obj.file_line_range?.[0] || "?"}`,
    action: isFail ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "iac-scan",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 15 JSON parsers ─────────────────────────────────────────────────────

// Trend Micro Vision One / XDR alert JSON
//   { "id": "...", "severity": "critical|high|medium|low", "alertProvider": "...", "model": "...", "indicators": [...] }
function parseTrendMicroXDR(obj: any): NormalizedLog | null {
  if (!obj?.alertProvider || !obj?.severity || !obj?.model) return null;
  if (!/trend|trendmicro|visionone/i.test(String(obj.alertProvider || ""))) return null;
  const sev = String(obj.severity).toLowerCase();
  return {
    timestamp: obj.createdDateTime ? new Date(obj.createdDateTime) : new Date(),
    source: "trendmicro-xdr",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "edr",
    message: `[${obj.alertProvider}] ${obj.model || obj.description || ""} sev=${obj.severity}`,
    sourceIp: (obj.indicators || []).find((i: any) => i.type === "ip")?.value,
    user: (obj.indicators || []).find((i: any) => i.type === "user")?.value,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "trendmicro-xdr",
  };
}

// Microsoft Defender XDR / 365 Defender alert JSON
//   { "id": "...", "alertType": "...", "title": "...", "severity": "High|Medium|Low|Informational",
//     "serviceSource": "microsoftDefenderForEndpoint|...", "category": "..." }
function parseMSDefenderXDR(obj: any): NormalizedLog | null {
  if (!obj?.alertType || !obj?.serviceSource || !obj?.title) return null;
  if (!/microsoft|Defender|Endpoint|Office365|CloudAppSecurity/i.test(obj.serviceSource)) return null;
  if (obj.severity === undefined && !obj.status) return null;
  const sev = String(obj.severity || "").toLowerCase();
  return {
    timestamp: obj.createdDateTime ? new Date(obj.createdDateTime) : new Date(),
    source: "ms-defender-xdr",
    level: /high|critical/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: obj.category || "threat-detection",
    message: `[${obj.serviceSource}] ${obj.title} sev=${obj.severity || "?"}`,
    sourceIp: obj.evidence?.find((e: any) => e["@odata.type"]?.includes("ip"))?.ipAddress,
    user: obj.evidence?.find((e: any) => e["@odata.type"]?.includes("user"))?.userPrincipalName,
    action: /high|critical/.test(sev) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "ms-defender-xdr",
  };
}

// Deep Instinct prevention platform JSON
//   { "type": "STATIC_ANALYSIS|BEHAVIORAL", "threat_severity": "VERY_HIGH|HIGH|...",
//     "file_name": "...", "device_name": "...", "status": "PREVENTED|DETECTED" }
function parseDeepInstinct(obj: any): NormalizedLog | null {
  if (!obj?.threat_severity || !obj?.file_name || !obj?.device_name) return null;
  if (!/STATIC_ANALYSIS|BEHAVIORAL|RANSOMWARE|EXPLOIT/i.test(obj.type || obj.threat_type || "")) return null;
  const sev = String(obj.threat_severity).toUpperCase();
  const isPrevented = /PREVENTED|BLOCKED/i.test(obj.status || "");
  return {
    timestamp: obj.timestamp || obj.insertion_timestamp ? new Date(obj.timestamp || obj.insertion_timestamp) : new Date(),
    source: "deep-instinct",
    level: /VERY_HIGH|HIGH/.test(sev) ? "error" : /MEDIUM/.test(sev) ? "warn" : "info",
    category: "endpoint-security",
    message: `[DeepInstinct] ${obj.type || obj.threat_type || ""} file=${obj.file_name} device=${obj.device_name} status=${obj.status || "?"}`,
    hostname: obj.device_name,
    user: obj.user_name,
    action: isPrevented ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "deep-instinct",
  };
}

// IBM QRadar SIEM REST API offense JSON
//   { "id": N, "description": "...", "offense_type": N, "severity": N, "magnitude": N,
//     "source_address_ids": [...], "status": "OPEN|CLOSED" }
function parseQRadarJson(obj: any): NormalizedLog | null {
  if (!obj?.offense_type || obj?.severity === undefined || !obj?.description) return null;
  if (typeof obj.offense_type !== "number" || typeof obj.severity !== "number") return null;
  const sev = obj.severity || 0;
  return {
    timestamp: obj.start_time ? new Date(obj.start_time) : new Date(),
    source: "qradar",
    level: sev >= 8 ? "error" : sev >= 5 ? "warn" : "info",
    category: "siem",
    message: `[QRadar] offense#${obj.id || "?"} sev=${sev} mag=${obj.magnitude || "?"}: ${obj.description.substring(0, 200)}`,
    action: sev >= 7 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "qradar-json",
  };
}

// Nessus / Tenable.sc vulnerability scan JSON
//   { "plugin_id": N, "severity": N(0-4), "plugin_name": "...", "host": { "hostname": "...", "ip": "..." } }
function parseNessusScan(obj: any): NormalizedLog | null {
  if (!obj?.plugin_id || typeof obj?.severity !== "number" || !obj?.plugin_name) return null;
  if (!obj?.host?.ip && !obj?.host?.hostname) return null;
  const sevMap: Record<number, "error"|"warn"|"info"> = { 4: "error", 3: "error", 2: "warn", 1: "info", 0: "info" };
  return {
    timestamp: obj.first_found || obj.last_found ? new Date(obj.first_found || obj.last_found) : new Date(),
    source: "nessus",
    level: sevMap[obj.severity] || "info",
    category: "vulnerability",
    message: `[Nessus] plugin=${obj.plugin_id} "${obj.plugin_name}" sev=${obj.severity} host=${obj.host.ip || obj.host.hostname}`,
    sourceIp: obj.host?.ip,
    hostname: obj.host?.hostname,
    action: "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nessus",
  };
}

// WithSecure (F-Secure) Elements JSON
//   { "engine": "epProtection|epDetection|epResponse", "severity": "critical|high|...",
//     "device": { "name": "...", "id": "..." }, "details": { "reason": "...", "filePath": "..." } }
function parseWithSecure(obj: any): NormalizedLog | null {
  if (!obj?.engine || !obj?.severity || !obj?.device) return null;
  if (!/epProtection|epDetection|epResponse|SecurityEvent|EPP|EDR/i.test(obj.engine)) return null;
  const sev = String(obj.severity).toLowerCase();
  return {
    timestamp: obj.timestamp || obj.created ? new Date(obj.timestamp || obj.created) : new Date(),
    source: "withsecure",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "endpoint-security",
    message: `[WithSecure] ${obj.engine} sev=${obj.severity} device=${obj.device?.name || ""} ${obj.details?.reason || ""}`,
    hostname: obj.device?.name,
    user: obj.user?.name,
    action: /block|prevented/i.test(obj.action || obj.details?.action || "") ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "withsecure",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 14 JSON parsers ─────────────────────────────────────────────────────

// Sophos XG / SFOS JSON (UTM events via Sophos Central API)
//   { "type": "Event::Firewall::Allowed", "source_ip": "...", "destination_ip": "...", "date": "..." }
function parseSophosXGJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.date) return null;
  if (!/^Event::(?:Firewall|Network|Web|Application|Email|ATP|IPS|VPN|Policy|System)/i.test(obj.type)) return null;
  const isDeny = /Blocked|Denied|Rejected|Dropped/i.test(obj.type);
  return {
    timestamp: new Date(obj.date),
    source: "sophos-xg",
    level: /ATP|IPS|Malware/i.test(obj.type) ? "error" : isDeny ? "warn" : "info",
    category: /ATP|IPS/i.test(obj.type) ? "threat" : "firewall",
    message: `[${obj.type}] src=${obj.source_ip || ""} dst=${obj.destination_ip || ""} user=${obj.user || ""}`,
    sourceIp: obj.source_ip,
    destinationIp: obj.destination_ip,
    user: obj.user,
    action: isDeny ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sophos-xg-json",
  };
}

// ExtraHop Reveal(x) / ECTD JSON alert
//   { "id": "...", "risk_score": 85, "categories": [...], "participants": [...], "title": "..." }
function parseExtraHopJson(obj: any): NormalizedLog | null {
  if (!obj?.risk_score || !obj?.participants || !obj?.categories) return null;
  if (!Array.isArray(obj.participants) || !Array.isArray(obj.categories)) return null;
  const srcPart = obj.participants.find((p: any) => p.role === "offender" || p.role === "client");
  const src = srcPart?.object_value || srcPart?.ipaddr || "";
  return {
    timestamp: obj.update_time ? new Date(obj.update_time) : new Date(),
    source: "extrahop",
    level: obj.risk_score >= 80 ? "error" : obj.risk_score >= 50 ? "warn" : "info",
    category: "ndr",
    message: `${obj.title || obj.detection_type || "detection"} risk=${obj.risk_score} cats=${obj.categories.join(",")}`,
    sourceIp: src,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "extrahop-json",
  };
}

// Vectra AI JSON detection
//   { "type": "host", "threat": 85, "certainty": 72, "src_ip": "...", "category": "..." }
function parseVectraJson(obj: any): NormalizedLog | null {
  if (obj?.threat === undefined || obj?.certainty === undefined) return null;
  if (!obj?.src_ip && !obj?.account_name && !obj?.host_name) return null;
  if (typeof obj.threat !== "number") return null;
  return {
    timestamp: obj.last_detection_timestamp ? new Date(obj.last_detection_timestamp) : new Date(),
    source: "vectra",
    level: obj.threat >= 80 ? "error" : obj.threat >= 50 ? "warn" : "info",
    category: "ndr",
    message: `[${obj.type || "detection"}] ${obj.name || obj.detection_type || ""} threat=${obj.threat} certainty=${obj.certainty} src=${obj.src_ip || obj.account_name || ""}`,
    sourceIp: obj.src_ip,
    user: obj.account_name,
    hostname: obj.host_name,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "vectra-json",
  };
}

// ThreatLocker application control JSON
//   { "type": "ApplicationBlocked|FileBlocked|NetworkBlocked", "computer": "...", "user": "...", "application": "..." }
function parseThreatLocker(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.computer || !obj?.application) return null;
  if (!/Blocked|Allowed|Denied|Ringfenced/i.test(obj.type)) return null;
  const isBlock = /Blocked|Denied/i.test(obj.type);
  return {
    timestamp: obj.timestamp || obj.date ? new Date(obj.timestamp || obj.date) : new Date(),
    source: "threatlocker",
    level: isBlock ? "warn" : "info",
    category: "application-control",
    message: `[${obj.type}] app=${obj.application} computer=${obj.computer} user=${obj.user || ""}`,
    user: obj.user,
    hostname: obj.computer,
    action: isBlock ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "threatlocker",
  };
}

// Cyberark PAS / Vault JSON (audit)
//   { "Type": "CyberArk", "Reason": "...", "Username": "...", "SourceType": "...", "Address": "..." }
function parseCyberArkJson(obj: any): NormalizedLog | null {
  if (obj?.Type !== "CyberArk" && !obj?.PAMActionID) return null;
  if (!obj?.Username && !obj?.User) return null;
  const user = obj.Username || obj.User;
  const reason = obj.Reason || obj.ActionType || obj.FailureReason || "";
  const isFailure = /fail|error|reject/i.test(reason);
  return {
    timestamp: obj.Timestamp || obj.RequestorAddress ? new Date(obj.Timestamp || Date.now()) : new Date(),
    source: "cyberark",
    level: isFailure ? "warn" : "info",
    category: "pam",
    message: `[CyberArk] ${reason} user=${user} src=${obj.Address || obj.ClientAddress || ""}`,
    sourceIp: obj.Address || obj.ClientAddress,
    user,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cyberark-json",
  };
}

// Deception technology — Attivo Networks / Smokescreen JSON
//   { "alert_type": "...", "attacker_ip": "...", "victim_ip": "...", "severity": "critical|high|..." }
function parseDeception(obj: any): NormalizedLog | null {
  if (!obj?.attacker_ip || !obj?.alert_type) return null;
  if (!obj?.severity && !obj?.confidence) return null;
  const sev = String(obj.severity || "").toLowerCase();
  return {
    timestamp: obj.timestamp || obj.event_time ? new Date(obj.timestamp || obj.event_time) : new Date(),
    source: obj.product || "deception",
    level: /critical|high/i.test(sev) ? "error" : /medium/i.test(sev) ? "warn" : "info",
    category: "deception",
    message: `[${obj.alert_type}] attacker=${obj.attacker_ip} victim=${obj.victim_ip || ""} sev=${obj.severity || "?"}`,
    sourceIp: obj.attacker_ip,
    destinationIp: obj.victim_ip,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "deception",
  };
}

// Sumo Logic CSE (Cloud SIEM Enterprise) signal / insight JSON
//   { "signalId": "...", "ruleId": "...", "severity": 5, "timestamp": "...", "entities": [...] }
function parseSumoCSE(obj: any): NormalizedLog | null {
  if (!obj?.signalId || !obj?.ruleId || obj?.severity === undefined) return null;
  if (typeof obj.severity !== "number") return null;
  const entity = (obj.entities || [])[0];
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "sumo-cse",
    level: obj.severity >= 4 ? "error" : obj.severity >= 2 ? "warn" : "info",
    category: "siem",
    message: `[${obj.ruleId}] ${obj.name || obj.signalId} sev=${obj.severity} entity=${entity?.value || ""}`,
    sourceIp: entity?.type === "ip" ? entity.value : undefined,
    user: entity?.type === "username" ? entity.value : undefined,
    action: obj.severity >= 3 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sumo-cse",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 13 JSON parsers ─────────────────────────────────────────────────────

// AWS CloudWatch Logs Insights / CWL API JSON
//   { "@logGroup": "...", "@logStream": "...", "@message": "...", "@timestamp": "..." }
//   or  { "logGroup": "...", "logStream": "...", "message": "...", "timestamp": "..." }
function parseCloudWatchJson(obj: any): NormalizedLog | null {
  const lg = obj?.["@logGroup"] || obj?.logGroup;
  const msg = obj?.["@message"] || obj?.message;
  if (!lg || typeof msg !== "string") return null;
  if (!/^\//.test(lg) && !/aws|lambda|ecs|eks|vpc|rds|cloudtrail/i.test(lg)) return null;
  const ts = obj["@timestamp"] || obj.timestamp || obj.time;
  return {
    timestamp: ts ? new Date(ts) : new Date(),
    source: "aws-cloudwatch",
    level: normalizeLevel(obj.level || obj.severity || (msg.toLowerCase().includes("error") ? "error" : "info")),
    category: /security|guardduty|cloudtrail|waf/i.test(lg) ? "security" : "application",
    message: msg.substring(0, 500),
    sourceIp: obj.sourceIPAddress || obj.srcIp || obj.client_ip,
    user: obj.userIdentity?.userName || obj.user,
    hostname: obj.hostname || obj.host,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-cloudwatch-json",
  };
}

// GitHub Actions workflow / CI audit JSON
//   { "action": "workflow_run.requested", "repository": "...", "actor": "...", "created_at": "..." }
function parseGitHubActions(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.repository || !obj?.created_at) return null;
  if (!/workflow_run|workflow_job|check_run|deployment|pull_request|push|release/i.test(obj.action)) return null;
  const repo = typeof obj.repository === "string" ? obj.repository : obj.repository?.full_name || "";
  const actor = typeof obj.actor === "string" ? obj.actor : obj.actor?.login || "";
  const conclusion = obj.workflow_run?.conclusion || obj.workflow_job?.conclusion || "";
  return {
    timestamp: new Date(obj.created_at),
    source: "github-actions",
    level: /failure|cancelled/i.test(conclusion) ? "warn" : "info",
    category: "devops",
    message: `${obj.action} repo=${repo} actor=${actor} conclusion=${conclusion}`,
    user: actor,
    action: /failure|cancelled/i.test(conclusion) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "github-actions",
  };
}

// ArgoCD GitOps audit JSON
//   { "level": "info", "msg": "...", "project": "...", "user": "...", "action": "sync", "time": "..." }
//   or  { "type": "ApplicationSynced|ApplicationDeployed", "user": "...", "app": "...", "time": "..." }
function parseArgoCD(obj: any): NormalizedLog | null {
  const project = obj?.project || obj?.dest_namespace;
  const app = obj?.app || obj?.application;
  const argomsg = obj?.msg || obj?.message;
  if ((!project && !app) || !argomsg) return null;
  if (!/argo|argocd/i.test(argomsg) && !obj?.argoProject && !/ApplicationSync|AppDeployed/i.test(obj?.type || "")) return null;
  const action = obj.action || obj.type || "event";
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "argocd",
    level: normalizeLevel(obj.level || (obj.err ? "error" : "info")),
    category: "devops",
    message: `[${action}] app=${app || project} user=${obj.user || ""} ${argomsg.substring(0, 200)}`,
    user: obj.user || obj.actor,
    action: /sync|deploy/i.test(action) ? "allow" : (/fail|error/i.test(action) ? "deny" : "allow"),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "argocd",
  };
}

// Sysdig Secure / Falco cloud JSON (policy event)
//   { "output": "...", "priority": "WARNING|ERROR|CRITICAL", "rule": "...",
//     "hostname": "...", "time": "...", "source": "syscall|k8s_audit" }
function parseSysdigSecure(obj: any): NormalizedLog | null {
  if (!obj?.rule || !obj?.priority || !obj?.output) return null;
  if (typeof obj.source !== "string" || !/syscall|k8s_audit|cloudtrail|okta/i.test(obj.source)) {
    if (!obj.hostname && !obj.container) return null;
  }
  const fields = obj.output_fields || obj.fields || {};
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "sysdig-secure",
    level: /CRITICAL|EMERGENCY/i.test(obj.priority) ? "error" : /WARNING|ERROR/i.test(obj.priority) ? "warn" : "info",
    category: "container-security",
    message: `[${obj.rule}] ${obj.output.substring(0, 300)}`,
    sourceIp: fields["fd.sip"] || fields["ka.source_ip"],
    user: fields["user.name"] || fields["ka.user.name"],
    hostname: obj.hostname || fields["container.name"],
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sysdig-secure",
  };
}

// Panther SIEM (cloud-native detection) JSON
//   { "p_log_type": "...", "p_rule_id": "...", "p_severity": "HIGH|MEDIUM|LOW",
//     "p_alert_id": "...", "p_event_time": "..." }
function parsePantherSIEM(obj: any): NormalizedLog | null {
  if (!obj?.p_log_type || !obj?.p_severity || !obj?.p_rule_id) return null;
  const sevMap: Record<string, "error"|"warn"|"info"> = { CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFO: "info" };
  return {
    timestamp: obj.p_event_time ? new Date(obj.p_event_time) : new Date(),
    source: "panther-siem",
    level: sevMap[(obj.p_severity || "").toUpperCase()] || "info",
    category: "siem",
    message: `[${obj.p_rule_id}] ${obj.p_log_type} sev=${obj.p_severity}`,
    sourceIp: obj.sourceIPAddress || obj.p_any_ip_addresses?.[0] || obj.src_ip,
    user: obj.p_any_usernames?.[0] || obj.actor || obj.user,
    action: obj.p_severity === "CRITICAL" || obj.p_severity === "HIGH" ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "panther-siem",
  };
}

// ── Batch 19 text parsers ─────────────────────────────────────────────────────

// OpenVAS / GVM vulnerability scan (text export)
//   openvas: host=... port=... nvt_name=... cvss=... severity=...
function parseOpenVASSyslog(line: string): NormalizedLog | null {
  if (!/openvas|OpenVAS|GVM\b|Greenbone/i.test(line)) return null;
  if (!/nvt|host=|cvss/i.test(line)) return null;
  const host = line.match(/\bhost=([^\s,]+)/i)?.[1];
  const nvt = line.match(/\bnvt(?:_name)?=([^\s,]+)/i)?.[1];
  const cvss = line.match(/\bcvss(?:_base)?=([0-9.]+)/i)?.[1];
  const sev = line.match(/\bseverity=([^\s,]+)/i)?.[1] || line.match(/\bthreat=([^\s,]+)/i)?.[1];
  const cvssNum = parseFloat(cvss || "0");
  return {
    timestamp: new Date(),
    source: "openvas",
    level: cvssNum >= 7 || /high|critical/i.test(sev || "") ? "error" : cvssNum >= 4 ? "warn" : "info",
    category: "vulnerability",
    message: `[OpenVAS] ${nvt || "finding"} cvss=${cvss || "?"} sev=${sev || "?"} host=${host || ""}`,
    sourceIp: host,
    action: "allow",
    rawLine: line,
    parserUsed: "openvas-syslog",
  };
}

// Prometheus alerting (text format from Alertmanager)
//   alertmanager: alert=... state=firing|resolved labels=... annotations=...
function parsePrometheusAlert(line: string): NormalizedLog | null {
  if (!/prometheus|alertmanager|Alertmanager/i.test(line)) return null;
  if (!/alert=|alertname=|state=/i.test(line)) return null;
  const alertName = line.match(/\balert(?:name)?="?([^"\s,]+)"?/i)?.[1];
  const state = line.match(/\bstate="?(\S+)"?/i)?.[1];
  const sev = line.match(/\bseverity="?(\S+)"?/i)?.[1];
  const inst = line.match(/\binstance="?([^"\s,]+)"?/i)?.[1];
  const isFiring = /firing/i.test(state || "");
  return {
    timestamp: new Date(),
    source: "prometheus",
    level: /critical/i.test(sev || "") && isFiring ? "error" : /warning/i.test(sev || "") || isFiring ? "warn" : "info",
    category: "monitoring",
    message: `[Prometheus] ${alertName || "alert"} state=${state || ""} sev=${sev || ""} instance=${inst || ""}`,
    hostname: inst,
    action: isFiring ? "deny" : "allow",
    rawLine: line,
    parserUsed: "prometheus-alert",
  };
}

// Tripwire Enterprise FIM syslog
//   tripwire: ObjectName=... RuleAction=... Severity=... ElementType=...
function parseTripwireSyslog(line: string): NormalizedLog | null {
  if (!/tripwire|Tripwire Enterprise/i.test(line)) return null;
  const obj = line.match(/\bObjectName="?([^"\s,]+)"?/i)?.[1] || line.match(/\bobject=([^\s,]+)/i)?.[1];
  const action = line.match(/\bRuleAction=(\S+)/i)?.[1] || line.match(/\baction=(\S+)/i)?.[1];
  const sev = line.match(/\bSeverity=(\S+)/i)?.[1];
  const elem = line.match(/\bElementType=(\S+)/i)?.[1];
  const isChange = /modified|changed|deleted/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "tripwire",
    level: isChange ? "warn" : "info",
    category: "fim",
    message: `[Tripwire] ${action || "event"} object=${obj || ""} elem=${elem || ""} sev=${sev || ""}`,
    action: isChange ? "deny" : "allow",
    rawLine: line,
    parserUsed: "tripwire-syslog",
  };
}

// Carbon Black Response (EDR) syslog (legacy on-prem)
//   cb_response: type=ingress|sensor_events watchlist_hit=... process_name=... md5=...
function parseCarbonBlackResponse(line: string): NormalizedLog | null {
  if (!/carbon.?black|carbonblack|cb.response|CB Response/i.test(line)) return null;
  if (/CEF:|CloudSOC/i.test(line)) return null;
  const cbType = line.match(/\btype=([^\s,]+)/i)?.[1];
  const proc = line.match(/\bprocess_name=([^\s,]+)/i)?.[1];
  const md5 = line.match(/\bmd5=([0-9a-fA-F]+)/)?.[1];
  const hostname = line.match(/\bhostname=([^\s,]+)/i)?.[1];
  const alert = line.match(/\bwatchlist_hit=([^\s,]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "carbon-black",
    level: alert ? "warn" : "info",
    category: "edr",
    message: `[CB Response] ${cbType || "event"} proc=${proc || ""} md5=${md5 || ""} host=${hostname || ""} watchlist=${alert || ""}`,
    hostname,
    action: alert ? "deny" : "allow",
    rawLine: line,
    parserUsed: "carbon-black-response",
  };
}

// Elastic Endpoint (formerly Endgame) EDR syslog
//   elastic_endpoint: type=alert rule=... host=... severity=...
function parseElasticEndpoint(line: string): NormalizedLog | null {
  if (!/elastic.endpoint|Elastic Endpoint|endgame|Endgame/i.test(line)) return null;
  const rule = line.match(/\brule="?([^"\s,]+)"?/i)?.[1] || line.match(/\brule_name="?([^"\s,]+)"?/i)?.[1];
  const host = line.match(/\bhost(?:\.name)?=([^\s,]+)/i)?.[1];
  const sev = line.match(/\bseverity=(\d+)/i)?.[1];
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const sevNum = parseInt(sev || "0");
  return {
    timestamp: new Date(),
    source: "elastic-endpoint",
    level: sevNum >= 70 ? "error" : sevNum >= 47 ? "warn" : "info",
    category: "edr",
    message: `[ElasticEDR] rule=${rule || "alert"} host=${host || ""} sev=${sev || ""} action=${action || ""}`,
    hostname: host,
    action: /block|prevent/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "elastic-endpoint",
  };
}

// Trellix ePolicy Orchestrator (ePO) / McAfee ePO syslog
//   TrellixEPO: ProductID=... ComputerName=... EventID=... ThreatName=...
function parseTrellixEPO(line: string): NormalizedLog | null {
  if (!/McAfee.*ePolicy|Trellix.*ePO|TrellixEPO|McAfeeEPO/i.test(line)) return null;
  const eventId = line.match(/\bEventID=(\d+)/i)?.[1];
  const threat = line.match(/\bThreatName=([^\s,]+)/i)?.[1];
  const computer = line.match(/\bComputerName=([^\s,]+)/i)?.[1];
  const action = line.match(/\bAction=([^\s,]+)/i)?.[1];
  const isBlock = /quarantine|delete|clean|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "trellix-epo",
    level: threat ? "error" : isBlock ? "warn" : "info",
    category: "endpoint-security",
    message: `[ePO] EventID=${eventId || "?"} threat=${threat || "none"} action=${action || ""} host=${computer || ""}`,
    hostname: computer,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "trellix-epo",
  };
}

// ── Batch 18 text parsers ─────────────────────────────────────────────────────

// SentinelOne endpoint syslog (non-JSON SIEM integration)
//   sentinelone: EventType=... ThreatName=... Classification=... ComputerName=...
function parseSentinelOneSyslog(line: string): NormalizedLog | null {
  if (!/sentinelone|SentinelOne|s1agent|SentinelAgent/i.test(line)) return null;
  const eventType = line.match(/\bEventType=([^\s,]+)/i)?.[1] || line.match(/\beventType=([^\s,]+)/i)?.[1];
  const threat = line.match(/\bThreatName=([^\s,]+)/i)?.[1];
  const computer = line.match(/\bComputerName=([^\s,]+)/i)?.[1] || line.match(/\bhostname=([^\s,]+)/i)?.[1];
  const classification = line.match(/\bClassification=([^\s,]+)/i)?.[1];
  const isBlock = /block|quarantine|kill|mitigated/i.test(line);
  return {
    timestamp: new Date(),
    source: "sentinelone",
    level: threat ? "error" : isBlock ? "warn" : "info",
    category: "edr",
    message: `[S1] ${eventType || "event"} threat=${threat || "none"} class=${classification || ""} host=${computer || ""}`,
    hostname: computer,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "sentinelone-syslog",
  };
}

// BlackBerry CylancePROTECT / Optics syslog (text)
//   cylance: ThreatName=... SHA256=... Status=Allowed|Quarantined|Removed DeviceName=...
function parseCylanceSyslog(line: string): NormalizedLog | null {
  if (!/cylance|Cylance|BlackBerry Protect|CylancePROTECT/i.test(line)) return null;
  const threat = line.match(/\bThreatName=([^\s,]+)/i)?.[1];
  const status = line.match(/\bStatus=([^\s,]+)/i)?.[1];
  const device = line.match(/\bDeviceName=([^\s,]+)/i)?.[1] || line.match(/\bdevice=([^\s,]+)/i)?.[1];
  const isBlock = /quarantine|remove|kill|block/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "cylance",
    level: threat ? "error" : isBlock ? "warn" : "info",
    category: "endpoint-security",
    message: `[Cylance] threat=${threat || "none"} status=${status || ""} device=${device || ""}`,
    hostname: device,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cylance",
  };
}

// Qualys VMDR vulnerability text export (syslog)
//   qualys: IP=... QID=... CVE=... Severity=... Title=...
function parseQualysSyslog(line: string): NormalizedLog | null {
  if (!/qualys|Qualys|VMDR|qualysvulnerability/i.test(line)) return null;
  const qid = line.match(/\bQID=(\d+)/i)?.[1];
  const ip = line.match(/\bIP=([0-9.]+)/)?.[1];
  const cve = line.match(/\bCVE=(CVE-[^\s,]+)/i)?.[1];
  const sev = line.match(/\bSeverity=(\d)/i)?.[1];
  const title = line.match(/\bTitle="?([^"\n]+)"?/i)?.[1];
  const sevNum = parseInt(sev || "0");
  return {
    timestamp: new Date(),
    source: "qualys",
    level: sevNum >= 4 ? "error" : sevNum >= 3 ? "warn" : "info",
    category: "vulnerability",
    message: `[Qualys] QID=${qid || "?"} ${cve || ""} sev=${sev || "?"} host=${ip || ""} ${title || ""}`.substring(0, 300),
    sourceIp: ip,
    action: "allow",
    rawLine: line,
    parserUsed: "qualys",
  };
}

// Rapid7 AppSpider / InsightAppSec web app scan syslog
//   appsec: vulnerability=... severity=... url=... parameter=...
function parseInsightAppSec(line: string): NormalizedLog | null {
  if (!/appsider|AppSpider|insightappsec|InsightAppSec/i.test(line)) return null;
  const vuln = line.match(/\bvulnerability=([^\s,]+)/i)?.[1] || line.match(/\bvuln=([^\s,]+)/i)?.[1];
  const sev = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const url = line.match(/\burl=([^\s,]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "insightappsec",
    level: /critical|high/i.test(sev || "") ? "error" : /medium/i.test(sev || "") ? "warn" : "info",
    category: "dast",
    message: `[AppSec] ${vuln || "finding"} sev=${sev || "?"} url=${url || ""}`,
    action: "allow",
    rawLine: line,
    parserUsed: "insightappsec",
  };
}

// Burp Suite enterprise web app scan syslog
//   burpsuite: issue_type=... severity=... confidence=... url=...
function parseBurpSuite(line: string): NormalizedLog | null {
  if (!/burpsuite|BurpSuite|Burp Suite|burp\.enterprise/i.test(line)) return null;
  const issue = line.match(/\bissue_type=([^\s,]+)/i)?.[1] || line.match(/\bissue=([^\s,]+)/i)?.[1];
  const sev = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const url = line.match(/\burl=([^\s,]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "burpsuite",
    level: /high|critical/i.test(sev || "") ? "error" : /medium/i.test(sev || "") ? "warn" : "info",
    category: "dast",
    message: `[Burp] ${issue || "finding"} sev=${sev || "?"} url=${url || ""}`,
    action: "allow",
    rawLine: line,
    parserUsed: "burpsuite",
  };
}

// Cisco ISE (Identity Services Engine) syslog — already covered by existing parser;
// this is the TACACS accounting / device admin variant
//   CISE_TACACS_Accounting: user=... device=... cmd=... priv-lvl=...
function parseCiscoISETACACS(line: string): NormalizedLog | null {
  if (!/CISE_TACACS|ISE.*TACACS|cisco.*tacacs/i.test(line)) return null;
  const user = line.match(/\bUserName=([^\s,]+)/i)?.[1] || line.match(/\buser=([^\s,]+)/i)?.[1];
  const device = line.match(/\bDeviceIP=([0-9.]+)/i)?.[1] || line.match(/\bNAS-IP-Address=([0-9.]+)/i)?.[1];
  const cmd = line.match(/\bCommand=([^\s,]+)/i)?.[1] || line.match(/\bcmd=([^\s,]+)/i)?.[1];
  const priv = line.match(/\bPrivilege-Level=(\d+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cisco-ise-tacacs",
    level: "info",
    category: "privileged-access",
    message: `[ISE TACACS] user=${user || ""} device=${device || ""} cmd=${cmd || ""} priv=${priv || "?"}`,
    sourceIp: device,
    user,
    action: "allow",
    rawLine: line,
    parserUsed: "cisco-ise-tacacs",
  };
}

// NetBox IPAM / DCIM audit syslog
//   netbox: action=created|updated|deleted object_type=... object=... user=...
function parseNetBox(line: string): NormalizedLog | null {
  if (!/netbox|NetBox/i.test(line)) return null;
  if (!/action=|object_type=|object=/i.test(line)) return null;
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const objType = line.match(/\bobject_type=([^\s,]+)/i)?.[1];
  const obj = line.match(/\bobject=([^\s,]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const isDel = /delete|destroy/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "netbox",
    level: isDel ? "warn" : "info",
    category: "cmdb",
    message: `[NetBox] ${action || "event"} type=${objType || ""} object=${obj || ""} user=${user || ""}`,
    user,
    action: isDel ? "deny" : "allow",
    rawLine: line,
    parserUsed: "netbox",
  };
}

// Rapid7 Metasploit / AttackerKB syslog (pentest)
//   metasploit: module=... target=... result=success|failure port=...
function parseMetasploit(line: string): NormalizedLog | null {
  if (!/metasploit|Metasploit|msf/i.test(line)) return null;
  const module = line.match(/\bmodule=([^\s,]+)/i)?.[1] || line.match(/\buse\s+(\S+)/)?.[1];
  const target = line.match(/\btarget=([^\s,]+)/i)?.[1] || line.match(/\bRHOSTS=([^\s,]+)/i)?.[1];
  const result = line.match(/\bresult=(\S+)/i)?.[1];
  const isSuccess = /success|exploit/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "metasploit",
    level: isSuccess ? "warn" : "info",
    category: "pentest",
    message: `[Metasploit] ${module || "module"} target=${target || ""} result=${result || ""}`,
    sourceIp: target,
    action: isSuccess ? "deny" : "allow",
    rawLine: line,
    parserUsed: "metasploit",
  };
}

// ── Batch 17 text parsers ─────────────────────────────────────────────────────

// Cisco Meraki syslog (non-CEF, MX/MR/MS/MV events)
//   <PRI>1 ts fw_src flows src=... dst=... proto=... decision=allow|drop
function parseCiscoMeraki(line: string): NormalizedLog | null {
  if (!/meraki|Meraki/i.test(line)) return null;
  if (!/ flows | security_event | vpn_connectivity_change /i.test(line)) return null;
  const src = line.match(/\bsrc=([0-9a-fA-F.:]+)/)?.[1];
  const dst = line.match(/\bdst=([0-9a-fA-F.:]+)/)?.[1];
  const proto = line.match(/\bproto=(\S+)/)?.[1];
  const decision = line.match(/\bdecision=(\S+)/)?.[1] || line.match(/\btype=(\S+)/)?.[1];
  const isDeny = /deny|drop|block/i.test(decision || "");
  return {
    timestamp: new Date(),
    source: "cisco-meraki",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[Meraki] ${decision || "flow"} src=${src || ""} dst=${dst || ""} proto=${proto || ""}`,
    sourceIp: src,
    destinationIp: dst,
    protocol: proto,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cisco-meraki",
  };
}

// Ubiquiti UniFi controller syslog (text/iptables)
//   kernel: IN=... OUT=... SRC=... DST=... PROTO=... [ACCEPT|DROP]
function parseUniFiSyslog(line: string): NormalizedLog | null {
  if (!/ubiquiti|UniFi|unifi|ubnt/i.test(line) &&
      !(/\bkernel:.*\bIN=.*\bSRC=/i.test(line) && /ubnt/i.test(line))) return null;
  const src = line.match(/\bSRC=([0-9a-fA-F.:]+)/)?.[1];
  const dst = line.match(/\bDST=([0-9a-fA-F.:]+)/)?.[1];
  const proto = line.match(/\bPROTO=(\S+)/)?.[1];
  const inIf = line.match(/\bIN=(\S*)/)?.[1];
  const isDrop = /\bDROP\b|\bREJECT\b/i.test(line);
  return {
    timestamp: new Date(),
    source: "unifi",
    level: isDrop ? "warn" : "info",
    category: "firewall",
    message: `[UniFi] ${isDrop ? "DROP" : "ACCEPT"} IN=${inIf || ""} src=${src || ""} dst=${dst || ""} proto=${proto || ""}`,
    sourceIp: src,
    destinationIp: dst,
    protocol: proto,
    action: isDrop ? "deny" : "allow",
    rawLine: line,
    parserUsed: "unifi",
  };
}

// Azure Active Directory / Entra ID sign-in syslog
//   AzureAD: UPN=user@domain Operation=Sign-in Status=Success|Failure IP=... AppName=...
function parseAzureADSyslog(line: string): NormalizedLog | null {
  if (!/AzureAD|Azure AD|Entra ID|AAD\b/i.test(line)) return null;
  if (!/Sign-in|signin|UserLoggedIn|PasswordReset|RoleAssigned/i.test(line)) return null;
  const upn = line.match(/\bUPN=([^\s,]+)/)?.[1] || line.match(/\buser(?:PrincipalName)?=([^\s,]+)/i)?.[1];
  const ip = line.match(/\bIP=([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bclientIp=([0-9a-fA-F.:]+)/i)?.[1];
  const status = line.match(/\bStatus=(\S+)/)?.[1] || line.match(/\bresult=(\S+)/i)?.[1];
  const app = line.match(/\bAppName=([^\s,]+)/)?.[1] || line.match(/\bapp=([^\s,]+)/i)?.[1];
  const isFailure = /fail|error|blocked/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "azure-ad",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `[AzureAD] signin user=${upn || ""} app=${app || ""} status=${status || ""} ip=${ip || ""}`,
    sourceIp: ip,
    user: upn,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "azure-ad-syslog",
  };
}

// Keeper Security PAM syslog
//   keeper: type=audit action=login|share|delete user=... ip=...
function parseKeeperSecurity(line: string): NormalizedLog | null {
  if (!/keeper|Keeper Security|KeeperPAM/i.test(line)) return null;
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1] || line.match(/\busername=([^\s,]+)/i)?.[1];
  const ip = line.match(/\bip=([0-9a-fA-F.:]+)/)?.[1];
  const recordType = line.match(/\brecord_type=([^\s,]+)/i)?.[1];
  const isDeny = /deny|fail|block|delete|remove/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "keeper-security",
    level: isDeny ? "warn" : "info",
    category: "pam",
    message: `[Keeper] ${action || "event"} user=${user || ""} record_type=${recordType || ""} ip=${ip || ""}`,
    sourceIp: ip,
    user,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "keeper-security",
  };
}

// ManageEngine ADAudit Plus / ADManager syslog
//   ADAudit: EventID=... Domain=... Username=... Status=Success|Failure From=... On=...
function parseManageEngineAD(line: string): NormalizedLog | null {
  if (!/ADAudit|ADManager|ManageEngine.*AD|ADAP/i.test(line)) return null;
  const eventId = line.match(/\bEventID=(\d+)/i)?.[1];
  const domain = line.match(/\bDomain=([^\s,]+)/i)?.[1];
  const user = line.match(/\bUsername=([^\s,]+)/i)?.[1] || line.match(/\buser=([^\s,]+)/i)?.[1];
  const status = line.match(/\bStatus=(\S+)/i)?.[1];
  const from = line.match(/\bFrom=([0-9a-fA-F.:]+)/i)?.[1];
  const isFailure = /fail|error|denied/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "manageengine-ad",
    level: isFailure ? "warn" : "info",
    category: "iam",
    message: `[ADAudit] EventID=${eventId || "?"} domain=${domain || ""} user=${user || ""} status=${status || ""}`,
    sourceIp: from,
    user,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "manageengine-ad",
  };
}

// BigFix / HCL BigFix endpoint management syslog
//   BigFix: action=... site=... computer=... message=...
function parseBigFix(line: string): NormalizedLog | null {
  if (!/bigfix|BigFix|HCL BigFix|BESAPI/i.test(line)) return null;
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const computer = line.match(/\bcomputer=([^\s,]+)/i)?.[1] || line.match(/\bdevice=([^\s,]+)/i)?.[1];
  const msg = line.match(/\bmessage="?([^"\n]+)"?/i)?.[1];
  const isErr = /fail|error|warning/i.test(line);
  return {
    timestamp: new Date(),
    source: "bigfix",
    level: isErr ? "warn" : "info",
    category: "endpoint-management",
    message: `[BigFix] ${action || "event"} host=${computer || ""} ${msg || ""}`.substring(0, 300),
    hostname: computer,
    action: "allow",
    rawLine: line,
    parserUsed: "bigfix",
  };
}

// Telos Automated Information Systems (AISAP) / XACTA syslog
//   telos: control=... status=compliant|non-compliant system=... date=...
function parseTelos(line: string): NormalizedLog | null {
  if (!/telos|Telos|xacta|XACTA/i.test(line)) return null;
  const control = line.match(/\bcontrol=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const system = line.match(/\bsystem=([^\s,]+)/i)?.[1];
  const isNonCompliant = /non-compliant|noncompliant|fail/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "telos",
    level: isNonCompliant ? "warn" : "info",
    category: "compliance",
    message: `[Telos] control=${control || ""} status=${status || ""} system=${system || ""}`,
    action: isNonCompliant ? "deny" : "allow",
    rawLine: line,
    parserUsed: "telos",
  };
}

// IronNet IronDefense NDR syslog
//   ironnet: alert_name=... severity=... src_ip=... dst_ip=... confidence=...
function parseIronNet(line: string): NormalizedLog | null {
  if (!/ironnet|IronNet|IronDefense/i.test(line)) return null;
  const alertName = line.match(/\balert_name=([^\s,]+)/i)?.[1] || line.match(/\balert="?([^"\n]+)"?/i)?.[1];
  const sev = line.match(/\bseverity=(\S+)/i)?.[1];
  const src = line.match(/\bsrc_ip=([0-9a-fA-F.:]+)/)?.[1];
  const dst = line.match(/\bdst_ip=([0-9a-fA-F.:]+)/)?.[1];
  return {
    timestamp: new Date(),
    source: "ironnet",
    level: /critical|high/i.test(sev || "") ? "error" : /medium/i.test(sev || "") ? "warn" : "info",
    category: "ndr",
    message: `[IronNet] ${alertName || "alert"} sev=${sev || "?"} src=${src || ""} dst=${dst || ""}`,
    sourceIp: src,
    destinationIp: dst,
    action: "deny",
    rawLine: line,
    parserUsed: "ironnet",
  };
}

// ── Batch 16 text parsers ─────────────────────────────────────────────────────

// Cloudflare Access / Zero Trust syslog
//   Cloudflare Access: timestamp=... user_email=... app_domain=... action=allow|deny ...
function parseCloudflareAccess(line: string): NormalizedLog | null {
  if (!/cloudflare.access|Cloudflare Access|cf-access|cf_access/i.test(line)) return null;
  const user = line.match(/\buser_email=([^\s,]+)/i)?.[1] || line.match(/\bemail=([^\s,]+)/i)?.[1];
  const app = line.match(/\bapp_domain=([^\s,]+)/i)?.[1] || line.match(/\bapp=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const ip = line.match(/\bip=([0-9a-fA-F.:]+)/)?.[1];
  const isDeny = /deny|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "cloudflare-access",
    level: isDeny ? "warn" : "info",
    category: "zero-trust",
    message: `[CF Access] user=${user || ""} app=${app || ""} action=${action || ""}`,
    sourceIp: ip,
    user,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cloudflare-access",
  };
}

// Cloudflare WAF / Firewall Events syslog
//   cloudflare: RayID=... rule=... action=block|challenge src=... uri=...
function parseCloudflareWAF(line: string): NormalizedLog | null {
  if (!/cloudflare|Cloudflare/i.test(line)) return null;
  if (!/rule=|RayID=|cf-ray|waf/i.test(line)) return null;
  if (/cloudflare.access|cf-access/i.test(line)) return null;
  const ray = line.match(/RayID=([^\s,]+)/)?.[1] || line.match(/\bcf.ray[=:]\s*([^\s,]+)/i)?.[1];
  const rule = line.match(/\brule(?:ID)?=([^\s,]+)/i)?.[1];
  const src = line.match(/\bsrc=([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bip=([0-9a-fA-F.:]+)/)?.[1];
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const uri = line.match(/\buri=([^\s,]+)/)?.[1];
  const isBlock = /block|challenge|jschallenge/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "cloudflare-waf",
    level: isBlock ? "warn" : "info",
    category: "waf",
    message: `[CF WAF] ray=${ray || ""} rule=${rule || ""} action=${action || ""} src=${src || ""} uri=${uri || ""}`,
    sourceIp: src,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cloudflare-waf",
  };
}

// HashiCorp Boundary (zero trust network access) syslog
//   boundary: event_type=auth.token.lookup|session.connect addr=... user_id=... target_id=...
function parseBoundary(line: string): NormalizedLog | null {
  if (!/\bboundary\b|hashicorp.boundary/i.test(line)) return null;
  if (!/event_type=|session|target/i.test(line)) return null;
  const eventType = line.match(/\bevent_type=(\S+)/i)?.[1];
  const user = line.match(/\buser_id=([^\s,]+)/i)?.[1] || line.match(/\buser[=:]\s*([^\s,]+)/i)?.[1];
  const target = line.match(/\btarget_id=([^\s,]+)/i)?.[1];
  const addr = line.match(/\baddr=([0-9a-fA-F.:]+)/)?.[1];
  const isErr = /error|fail|denied/i.test(eventType || line);
  return {
    timestamp: new Date(),
    source: "boundary",
    level: isErr ? "warn" : "info",
    category: "zero-trust",
    message: `[Boundary] ${eventType || "event"} user=${user || ""} target=${target || ""} addr=${addr || ""}`,
    sourceIp: addr,
    user,
    action: isErr ? "deny" : "allow",
    rawLine: line,
    parserUsed: "boundary",
  };
}

// AWS GuardDuty syslog-style alert (text export)
//   guardduty: Finding: type=... severity=... accountId=... region=... resource=...
function parseGuardDutySyslog(line: string): NormalizedLog | null {
  if (!/guardduty|GuardDuty|guard.duty/i.test(line)) return null;
  const type = line.match(/\btype=([^\s,]+)/i)?.[1] || line.match(/Finding.*type:\s*([^\s,]+)/i)?.[1];
  const sev = line.match(/\bseverity=([0-9.]+)/i)?.[1];
  const account = line.match(/\baccountId=([^\s,]+)/i)?.[1] || line.match(/\baccount[=:]\s*([^\s,]+)/i)?.[1];
  const region = line.match(/\bregion=([^\s,]+)/i)?.[1];
  const sevNum = parseFloat(sev || "0");
  return {
    timestamp: new Date(),
    source: "guardduty",
    level: sevNum >= 7 ? "error" : sevNum >= 4 ? "warn" : "info",
    category: "cloud-security",
    message: `[GuardDuty] ${type || "finding"} sev=${sev || "?"} account=${account || ""} region=${region || ""}`,
    action: "deny",
    rawLine: line,
    parserUsed: "guardduty-syslog",
  };
}

// AWS Config compliance syslog
//   aws-config: configurationItem rule=... complianceType=COMPLIANT|NON_COMPLIANT resource=...
function parseAWSConfig(line: string): NormalizedLog | null {
  if (!/aws.config|AWS Config|configurationItem/i.test(line)) return null;
  const rule = line.match(/\brule=([^\s,]+)/i)?.[1];
  const compliance = line.match(/\bcomplianceType=([^\s,]+)/i)?.[1] || line.match(/\bcompliance[=:]\s*([^\s,]+)/i)?.[1];
  const resource = line.match(/\bresource(?:Id)?=([^\s,]+)/i)?.[1];
  const isNonCompliant = /NON_COMPLIANT|noncompliant/i.test(compliance || "");
  return {
    timestamp: new Date(),
    source: "aws-config",
    level: isNonCompliant ? "warn" : "info",
    category: "compliance",
    message: `[AWS Config] rule=${rule || ""} compliance=${compliance || ""} resource=${resource || ""}`,
    action: isNonCompliant ? "deny" : "allow",
    rawLine: line,
    parserUsed: "aws-config",
  };
}

// GCP Cloud Audit Logs syslog/structured text
//   protoPayload: methodName=... principalEmail=... resourceName=...
function parseGCPAuditSyslog(line: string): NormalizedLog | null {
  if (!/protoPayload|GCP|google.cloud|cloudaudit/i.test(line)) return null;
  if (!/methodName=|principalEmail=|resourceName=/i.test(line)) return null;
  const method = line.match(/methodName=([^\s,]+)/)?.[1];
  const email = line.match(/principalEmail=([^\s,]+)/)?.[1];
  const resource = line.match(/resourceName=([^\s,]+)/)?.[1];
  const ip = line.match(/callerIp=([0-9a-fA-F.:]+)/)?.[1];
  const isWrite = /create|delete|update|insert|patch/i.test(method || "");
  return {
    timestamp: new Date(),
    source: "gcp-audit",
    level: /delete|destroy|iam\.(grant|revoke)/i.test(method || "") ? "warn" : "info",
    category: "cloud-audit",
    message: `[GCP Audit] ${method || "event"} principal=${email || ""} resource=${resource || ""}`,
    sourceIp: ip,
    user: email,
    action: isWrite ? "deny" : "allow",
    rawLine: line,
    parserUsed: "gcp-audit-syslog",
  };
}

// Elastic Stack (Logstash / Beats) pipeline syslog
//   logstash: [INFO] ... | elastic-agent: ... | filebeat: ...
function parseElasticStack(line: string): NormalizedLog | null {
  if (!/logstash|Logstash|filebeat|Filebeat|metricbeat|elastic.agent|elasticagent/i.test(line)) return null;
  if (!/\[(INFO|WARN|ERROR|DEBUG|FATAL)\]|level=|msg=/i.test(line)) return null;
  const levelStr = line.match(/\[(INFO|WARN|ERROR|DEBUG|FATAL)\]/i)?.[1] || line.match(/\blevel=(\w+)/i)?.[1];
  const msg = line.match(/\bmsg="([^"]+)"/)?.[1] || line.replace(/^\S+\s+\S+\s+/, "").substring(0, 200);
  const component = /logstash/i.test(line) ? "logstash" : /filebeat/i.test(line) ? "filebeat" : /metricbeat/i.test(line) ? "metricbeat" : "elastic-agent";
  return {
    timestamp: new Date(),
    source: component,
    level: normalizeLevel(levelStr || "info"),
    category: "log-pipeline",
    message: msg.substring(0, 300),
    rawLine: line,
    parserUsed: "elastic-stack",
  };
}

// Graylog (GELF source identifier — text export)
//   graylog: source=... message=... level=... facility=...
function parseGraylogSyslog(line: string): NormalizedLog | null {
  if (!/\bgraylog\b|Graylog/i.test(line)) return null;
  if (!/message=|facility=|full_message=/i.test(line)) return null;
  const msg = line.match(/\bmessage="([^"]+)"/)?.[1] || line.match(/\bfull_message="([^"]+)"/)?.[1];
  const src = line.match(/\bsource=([^\s,]+)/)?.[1];
  const lvl = line.match(/\blevel=(\d+)/)?.[1];
  const lvlNum = parseInt(lvl || "6");
  const levelMap: Record<number, "error"|"warn"|"info"|"debug"> = { 0:"error",1:"error",2:"error",3:"error",4:"warn",5:"warn",6:"info",7:"debug" };
  return {
    timestamp: new Date(),
    source: src || "graylog",
    level: levelMap[lvlNum] || "info",
    category: "siem",
    message: (msg || line).substring(0, 300),
    rawLine: line,
    parserUsed: "graylog-syslog",
  };
}

// ── Batch 15 text parsers ─────────────────────────────────────────────────────

// Mimecast email security syslog (non-JSON)
//   MTA accept/reject log: Mon DD HH:MM:SS mta1 mimecast[PID]: ... from=<...> to=<...> status=...
function parseMimecastSyslog(line: string): NormalizedLog | null {
  if (!/mimecast|MIMECAST|MC_LOG/i.test(line)) return null;
  const from = line.match(/\bfrom=<([^>]+)>/)?.[1] || line.match(/\bsender=([^\s,]+)/i)?.[1];
  const to = line.match(/\bto=<([^>]+)>/)?.[1] || line.match(/\brecipient=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=(\S+)/)?.[1];
  const act = line.match(/\baction=(\S+)/i)?.[1];
  const isBlock = /reject|block|quarantine|hold|spam|virus/i.test(status || act || "");
  return {
    timestamp: new Date(),
    source: "mimecast",
    level: isBlock ? "warn" : "info",
    category: "email-security",
    message: `[mimecast] from=${from || ""} to=${to || ""} status=${status || act || ""}`,
    user: from,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "mimecast-syslog",
  };
}

// Forcepoint Web / DLP syslog
//   forcepoint: user=... category=... action=permitted|denied url=...
function parseForcepointWeb(line: string): NormalizedLog | null {
  if (!/forcepoint|Forcepoint|websense|WEBSENSE/i.test(line)) return null;
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const url = line.match(/\burl=([^\s,]+)/i)?.[1] || line.match(/\bURI=([^\s,]+)/)?.[1];
  const cat = line.match(/\bcategory="?([^"\s,]+)"?/i)?.[1];
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const isDeny = /denied|blocked|quarantine/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "forcepoint",
    level: isDeny ? "warn" : "info",
    category: "web-security",
    message: `[forcepoint] user=${user || ""} url=${url || ""} cat=${cat || ""} action=${action || ""}`,
    user,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "forcepoint",
  };
}

// Symantec Endpoint Protection (SEP) syslog
//   Symantec Endpoint: Site: ... Server: ... Risk name: ... File: ...
function parseSymantecSEP(line: string): NormalizedLog | null {
  if (!/symantec.endpoint|Symantec Endpoint|SEP\b|norton.*endpoint/i.test(line)) return null;
  const risk = line.match(/Risk name:\s*([^,\n]+)/)?.[1]?.trim();
  const file = line.match(/File:\s*([^,\n]+)/)?.[1]?.trim();
  const computer = line.match(/Computer:\s*([^\s,\n]+)/)?.[1];
  const action = line.match(/\bAction:\s*(\S+)/)?.[1] || line.match(/\baction=(\S+)/i)?.[1];
  const isBlock = /block|quarantine|delete/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "symantec-sep",
    level: risk ? "error" : isBlock ? "warn" : "info",
    category: "endpoint-security",
    message: `[SEP] risk=${risk || "none"} file=${file || ""} action=${action || ""} host=${computer || ""}`,
    hostname: computer,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "symantec-sep",
  };
}

// Trend Micro Deep Security / Apex One syslog (text/non-CEF)
//   Plain syslog with TM_OPP, DS_ event codes
function parseTrendMicroSyslog(line: string): NormalizedLog | null {
  if (!/trend.?micro|TrendMicro|Deep Security|Apex One|DS_/i.test(line)) return null;
  if (/CEF:/i.test(line)) return null;
  const eventCode = line.match(/\bDS_[A-Z_]+\b/)?.[0] || line.match(/\bTM_[A-Z_]+\b/)?.[0];
  const host = line.match(/\bhost(?:name)?=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const threat = line.match(/\bthreat(?:_name)?=([^\s,]+)/i)?.[1];
  const isBlock = /block|quarantine|clean|deny/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "trendmicro",
    level: threat ? "error" : isBlock ? "warn" : "info",
    category: "endpoint-security",
    message: `[TrendMicro] ${eventCode || "event"} threat=${threat || "none"} action=${action || ""} host=${host || ""}`,
    hostname: host,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "trendmicro",
  };
}

// ESET endpoint security syslog (text)
//   ESET: Threat detected: ... / User: ... / Object: ...
function parseESETSyslog(line: string): NormalizedLog | null {
  if (!/\beset\b|ESET\b|nod32|ESET Endpoint/i.test(line)) return null;
  const threat = line.match(/Threat detected:\s*([^,\n]+)/)?.[1]?.trim() || line.match(/\bthreat[=:]\s*([^\s,]+)/i)?.[1];
  const object = line.match(/Object:\s*([^,\n]+)/)?.[1]?.trim() || line.match(/\bfile[=:]\s*([^\s,]+)/i)?.[1];
  const user = line.match(/User:\s*([^\s,\n]+)/)?.[1] || line.match(/\buser[=:]\s*([^\s,]+)/i)?.[1];
  const action = line.match(/Action:\s*(\S+)/)?.[1] || line.match(/\baction[=:]\s*(\S+)/i)?.[1];
  const isBlock = /block|quarantine|delete|clean/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "eset",
    level: threat ? "error" : "info",
    category: "endpoint-security",
    message: `[ESET] threat=${threat || "none"} object=${object || ""} action=${action || ""}`,
    user,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "eset",
  };
}

// IBM QRadar SIEM syslog (native, non-LEEF events)
//   QRadar: qid=... category=... sourceIP=... destinationIP=... username=...
function parseQRadarSyslog(line: string): NormalizedLog | null {
  if (!/qradar|QRadar|IBM QRadar/i.test(line) && !/\bqid=\d+/i.test(line)) return null;
  if (/LEEF:/i.test(line)) return null;
  const qid = line.match(/\bqid=(\d+)/i)?.[1];
  const src = line.match(/\bsourceIP=([0-9a-fA-F.:]+)/i)?.[1];
  const dst = line.match(/\bdestinationIP=([0-9a-fA-F.:]+)/i)?.[1];
  const cat = line.match(/\bcategory=([^\s,]+)/i)?.[1];
  const user = line.match(/\busername=([^\s,]+)/i)?.[1];
  const sev = line.match(/\bseverity=(\d+)/i)?.[1];
  const sevNum = parseInt(sev || "0");
  return {
    timestamp: new Date(),
    source: "qradar",
    level: sevNum >= 8 ? "error" : sevNum >= 5 ? "warn" : "info",
    category: "siem",
    message: `[QRadar] qid=${qid || "?"} cat=${cat || ""} src=${src || ""} dst=${dst || ""}`,
    sourceIp: src,
    destinationIp: dst,
    user,
    rawLine: line,
    parserUsed: "qradar-syslog",
  };
}

// Claroty / Dragos ICS/OT text syslog (newer format)
//   claroty: asset=... protocol=... alert_type=... severity=...
function parseClarotyDragosSyslog(line: string): NormalizedLog | null {
  if (!/claroty|Claroty|dragos|Dragos/i.test(line)) return null;
  if (!/alert|threat|anomaly|policy/i.test(line)) return null;
  const asset = line.match(/\basset[=:]\s*([^\s,]+)/i)?.[1] || line.match(/\bdevice[=:]\s*([^\s,]+)/i)?.[1];
  const proto = line.match(/\bprotocol[=:]\s*([^\s,]+)/i)?.[1];
  const alertType = line.match(/\balert.?type[=:]\s*"?([^"\s,]+)"?/i)?.[1];
  const sev = line.match(/\bseverity[=:]\s*"?(\w+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "ot-security",
    level: /critical|high/i.test(sev || "") ? "error" : /medium/i.test(sev || "") ? "warn" : "info",
    category: "ot-security",
    message: `[OT] ${alertType || "alert"} asset=${asset || ""} protocol=${proto || ""} sev=${sev || "?"}`,
    action: "deny",
    rawLine: line,
    parserUsed: "ot-security-syslog",
  };
}

// Rapid7 InsightVM / Nexpose vulnerability syslog
//   r7-insight|nexpose: scan_start|scan_end|vulnerability_found asset=... vuln=...
function parseInsightVMSyslog(line: string): NormalizedLog | null {
  if (!/insightvm|InsightVM|nexpose|Nexpose|rapid7.*scan/i.test(line)) return null;
  const asset = line.match(/\basset[=:]\s*([^\s,]+)/i)?.[1] || line.match(/\bhost[=:]\s*([^\s,]+)/i)?.[1];
  const vuln = line.match(/\bvuln(?:erability)?[=:]\s*"?([^"\s,]+)"?/i)?.[1];
  const sev = line.match(/\bseverity[=:]\s*"?(\w+)"?/i)?.[1] || line.match(/\briskscore[=:]\s*(\d+)/i)?.[1];
  const sevNum = parseFloat(sev || "0");
  return {
    timestamp: new Date(),
    source: "insightvm",
    level: sevNum >= 7 || /critical|high/i.test(sev || "") ? "error" : sevNum >= 4 || /medium/i.test(sev || "") ? "warn" : "info",
    category: "vulnerability",
    message: `[InsightVM] vuln=${vuln || "scan event"} asset=${asset || ""} sev=${sev || "?"}`,
    hostname: asset,
    action: "allow",
    rawLine: line,
    parserUsed: "insightvm",
  };
}

// ── Batch 14 text parsers ─────────────────────────────────────────────────────

// Sophos XG / SFOS firewall syslog
//   device="SFW" date=... log_type="Firewall" log_component="Firewall Rule" ...
function parseSophosXG(line: string): NormalizedLog | null {
  if (!/device="SFW"|sophos.*xg|SFOS|SophosFirewall/i.test(line)) return null;
  const ts = line.match(/date=(\d{4}-\d{2}-\d{2})\s+time=(\d{2}:\d{2}:\d{2})/);
  const logType = line.match(/log_type="([^"]+)"/)?.[1];
  const action = line.match(/\baction="?(\w+)"?/i)?.[1] || line.match(/\bstatus="?(\w+)"?/i)?.[1];
  const src = line.match(/\bsrc_ip=([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bsrcip=([0-9a-fA-F.:]+)/)?.[1];
  const dst = line.match(/\bdst_ip=([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bdstip=([0-9a-fA-F.:]+)/)?.[1];
  const user = line.match(/\buser(?:name)?="?([^"\s]+)"?/i)?.[1];
  const msg = line.match(/\bmessage="([^"]+)"/)?.[1] || `${logType || "event"} ${action || ""}`;
  const isDeny = /deny|drop|block/i.test(action || "");
  return {
    timestamp: ts ? new Date(`${ts[1]}T${ts[2]}`) : new Date(),
    source: "sophos-xg",
    level: isDeny ? "warn" : "info",
    category: /threat|malware|intrusion|ips/i.test(logType || "") ? "threat" : "firewall",
    message: msg.substring(0, 300),
    sourceIp: src,
    destinationIp: dst,
    user,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "sophos-xg",
  };
}

// Check Point syslog (native, non-CEF)
//   action="Accept" src: 10.0.0.1 dst: 192.168.1.1 proto: TCP ...
function parseCheckPointSyslog(line: string): NormalizedLog | null {
  if (!/check.?point|CheckPoint|SmartCenter|fw_mgmt/i.test(line) &&
      !/\baction="(?:Accept|Drop|Reject|Block)"/i.test(line)) return null;
  if (/CEF:|LEEF:/i.test(line)) return null;
  const action = line.match(/\baction="?(\w+)"?/i)?.[1];
  const src = line.match(/\bsrc:\s*([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bsrc=([0-9a-fA-F.:]+)/)?.[1];
  const dst = line.match(/\bdst:\s*([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bdst=([0-9a-fA-F.:]+)/)?.[1];
  const rule = line.match(/\brule(?:name|_name|num)?[=:]\s*"?([^"\s,]+)"?/i)?.[1];
  const product = line.match(/\bproduct[=:]\s*"?([^"\s,]+)"?/i)?.[1] || "CheckPoint";
  const isDeny = /drop|reject|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "checkpoint",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `${product} action=${action || "unknown"} src=${src || ""} dst=${dst || ""} rule=${rule || ""}`,
    sourceIp: src,
    destinationIp: dst,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "checkpoint-syslog",
  };
}

// Fortinet FortiProxy / FortiManager syslog
//   devname="FortiProxy" type=traffic subtype=forward action=accept srcip=...
function parseFortiProxy(line: string): NormalizedLog | null {
  if (!/FortiProxy|fortiproxy|FortiManager|fortimanager|FortiAnalyzer/i.test(line)) return null;
  const ts = line.match(/date=(\d{4}-\d{2}-\d{2})\s+time=(\d{2}:\d{2}:\d{2})/);
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const src = line.match(/\bsrcip=([0-9a-fA-F.:]+)/)?.[1];
  const dst = line.match(/\bdstip=([0-9a-fA-F.:]+)/)?.[1];
  const user = line.match(/\buser="?([^"\s]+)"?/i)?.[1];
  const dtype = line.match(/\btype=(\S+)/i)?.[1];
  const isDeny = /deny|block|drop/i.test(action || "");
  return {
    timestamp: ts ? new Date(`${ts[1]}T${ts[2]}`) : new Date(),
    source: "fortiproxy",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[${dtype || "event"}] action=${action || ""} src=${src || ""} dst=${dst || ""} user=${user || ""}`,
    sourceIp: src,
    destinationIp: dst,
    user,
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortiproxy",
  };
}

// F5 BIG-IP ASM / WAF syslog
//   unit_hostname=... management_ip_address=... policy_name=... violations=...
function parseF5ASM(line: string): NormalizedLog | null {
  if (!/unit_hostname=.*policy_name=|ASM:|f5.*asm|bigip.*asm/i.test(line)) return null;
  const host = line.match(/\bunit_hostname=([^\s,]+)/)?.[1];
  const policy = line.match(/\bpolicy_name="?([^",\s]+)"?/i)?.[1];
  const src = line.match(/\bclient_ip=([0-9a-fA-F.:]+)/)?.[1];
  const violations = line.match(/\bviolations="?([^",]+)"?/i)?.[1];
  const requestStatus = line.match(/\brequest_status="?([^",\s]+)"?/i)?.[1];
  const isBlock = /blocked|reject/i.test(requestStatus || "");
  return {
    timestamp: new Date(),
    source: "f5-asm",
    level: violations ? "warn" : "info",
    category: "waf",
    message: `[ASM] policy=${policy || ""} violations=${violations || "none"} status=${requestStatus || ""} src=${src || ""}`,
    sourceIp: src,
    hostname: host,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "f5-asm",
  };
}

// ExtraHop Reveal(x) network detection (syslog/text)
//   ExtraHop: alert_id=... type=... title=... src_addr=...
function parseExtraHopSyslog(line: string): NormalizedLog | null {
  if (!/extrahop|ExtraHop|reveal.?x/i.test(line)) return null;
  const title = line.match(/\btitle="?([^"\n]+)"?/i)?.[1] || line.match(/\bdetection="?([^"\n]+)"?/i)?.[1];
  const src = line.match(/\bsrc_addr=([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bsrc[=:]([0-9a-fA-F.:]+)/)?.[1];
  const risk = line.match(/\brisk_score=(\d+)/i)?.[1];
  const sevStr = line.match(/\bseverity="?(\w+)"?/i)?.[1];
  const riskNum = parseInt(risk || "0");
  return {
    timestamp: new Date(),
    source: "extrahop",
    level: riskNum >= 80 || /critical|high/i.test(sevStr || "") ? "error" : riskNum >= 50 || /medium/i.test(sevStr || "") ? "warn" : "info",
    category: "ndr",
    message: `${title || "detection"} risk=${risk || "?"} src=${src || ""}`,
    sourceIp: src,
    action: "deny",
    rawLine: line,
    parserUsed: "extrahop",
  };
}

// Vectra AI network threat detection (syslog/text)
//   vectra: threat=... certainty=... src_ip=... account=... category=...
function parseVectraSyslog(line: string): NormalizedLog | null {
  if (!/vectra|Vectra|cognito.*detect/i.test(line)) return null;
  const threat = line.match(/\bthreat=(\d+)/i)?.[1];
  const certainty = line.match(/\bcertainty=(\d+)/i)?.[1];
  const src = line.match(/\bsrc_ip=([0-9a-fA-F.:]+)/)?.[1];
  const cat = line.match(/\bcategory="?([^"\s,]+)"?/i)?.[1];
  const name = line.match(/\bname="?([^"\n]+)"?/i)?.[1] || line.match(/\bdetection_type="?([^"\n]+)"?/i)?.[1];
  const tScore = parseInt(threat || "0");
  return {
    timestamp: new Date(),
    source: "vectra",
    level: tScore >= 80 ? "error" : tScore >= 50 ? "warn" : "info",
    category: "ndr",
    message: `${name || "detection"} threat=${threat || "?"} certainty=${certainty || "?"} cat=${cat || ""} src=${src || ""}`,
    sourceIp: src,
    action: "deny",
    rawLine: line,
    parserUsed: "vectra",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// GELF — Graylog Extended Log Format
//    { "version": "1.1", "host": "...", "short_message": "...", "level": 1-7 }
// ══════════════════════════════════════════════════════════════════════════════
function parseGELF(obj: any): NormalizedLog | null {
  if (!obj?.version || !obj?.short_message || !obj?.host) return null;
  return {
    timestamp: typeof obj.timestamp === "number" ? new Date(obj.timestamp * 1000) : new Date(),
    source: obj.host,
    level: normalizeLevel(String(obj.level ?? 6)),
    category: obj._category || obj._facility || "application",
    message: (obj.full_message || obj.short_message).substring(0, 500),
    sourceIp: obj._src_ip || obj._source_ip || extractIPs(obj.short_message)[0],
    user: obj._user || obj._username,
    hostname: obj.host,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gelf",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Umbrella DNS Security — JSON from Reporting API
//    { "timestamp": "...", "action": "BLOCKED", "domain": "...", "internalIp": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoUmbrella(obj: any): NormalizedLog | null {
  if ((!obj?.domain && !obj?.identities) || obj?.action === undefined) return null;
  if (!["BLOCKED", "ALLOWED", "PROXIED"].includes(String(obj.action).toUpperCase())) return null;
  const isBlocked = /block/i.test(obj.action);
  const identities = Array.isArray(obj.identities) ? obj.identities.map((i: any) => i.label).join(", ") : "";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "cisco-umbrella",
    level: isBlocked ? "warn" : "info",
    category: "dns",
    message: `${obj.action} ${obj.domain} categories=${(obj.categories || []).join(",")} ${identities}`,
    sourceIp: obj.internalIp || obj.externalIp,
    action: isBlocked ? "blocked" : "allowed",
    user: identities || undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-umbrella",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Secure Endpoint / AMP for Endpoints
//    { "date": "...", "event_type": "Threat Detected", "computer": {}, "file": {} }
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoAMP(obj: any): NormalizedLog | null {
  if (!obj?.event_type || !obj?.computer?.hostname || !obj?.computer?.ip_addresses) return null;
  if (!obj?.file && !obj?.threat_name && !obj?.event_type) return null;
  const isAlert = /threat|malware|quarantine|blocked|exploit|trojan|ransomware/i.test(obj.event_type);
  return {
    timestamp: obj.date ? new Date(obj.date) : new Date(),
    source: "cisco-amp",
    level: isAlert ? "error" : "info",
    category: "malware",
    message: `${obj.event_type}: ${obj.file?.file_name || obj.threat_name || ""} on ${obj.computer.hostname}`,
    sourceIp: obj.computer.ip_addresses?.[0],
    action: isAlert ? "blocked" : "allowed",
    hostname: obj.computer.hostname,
    user: obj.user?.username,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-amp",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Cortex XDR
//    { "event_type": "PROCESS", "endpoint_name": "...", "actor_process_image_name": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseCortexXDR(obj: any): NormalizedLog | null {
  if (!obj?.endpoint_id || !obj?.event_type || !obj?.actor_process_image_name) return null;
  return {
    timestamp: obj.event_timestamp ? new Date(obj.event_timestamp) : new Date(),
    source: "cortex-xdr",
    level: /alert|malware|exploit|ransomware|critical/i.test(obj.alert_category || obj.event_type) ? "error" : "warn",
    category: "edr",
    message: `[${obj.event_type}] ${obj.actor_process_image_name} ${obj.actor_process_command_line || ""}`.substring(0, 400),
    sourceIp: obj.action_remote_ip || obj.actor_primary_username,
    hostname: obj.endpoint_name,
    user: obj.actor_effective_username || obj.user_name,
    action: /alert|block/i.test(obj.alert_category || "") ? "blocked" : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cortex-xdr",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cylance / BlackBerry Protect
//    { "Message": "threat_classification_result", "DeviceName": "...", "Classification": "Malware" }
// ══════════════════════════════════════════════════════════════════════════════
function parseCylance(obj: any): NormalizedLog | null {
  if (!obj?.DeviceName || (!obj?.Classification && !obj?.EventType && !obj?.Message)) return null;
  if (!obj?.SHA256 && !obj?.FilePath && !obj?.Status) return null;
  const isMalware = /malware|threat|quarantine|block/i.test(obj.Classification || obj.Status || obj.EventType || "");
  return {
    timestamp: obj.Created || obj.DateTime ? new Date(obj.Created || obj.DateTime) : new Date(),
    source: "cylance",
    level: isMalware ? "error" : "info",
    category: "malware",
    message: `${obj.Classification || obj.EventType || obj.Message} file=${obj.FileName || obj.FilePath || ""} device=${obj.DeviceName}`,
    hostname: obj.DeviceName,
    user: obj.UserName,
    action: /quarantine|block|deny/i.test(obj.Status || obj.Classification || "") ? "blocked" : "detected",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cylance",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cybereason EDR
//    { "malopId": "...", "suspicion": "malware", "rootCauseElements": [...] }
// ══════════════════════════════════════════════════════════════════════════════
function parseCybereason(obj: any): NormalizedLog | null {
  if (!obj?.malopId && !obj?.investigationId) return null;
  if (!obj?.suspicion && !obj?.rootCauseElements) return null;
  const suspect = obj.suspicion || "unknown";
  const procs = (obj.rootCauseElements || []).map((e: any) => e.name).join(", ");
  const users = (obj.affectedUsers || []).map((u: any) => u.username).join(", ");
  return {
    timestamp: obj.creationTime ? new Date(obj.creationTime) : new Date(),
    source: "cybereason",
    level: "error",
    category: "edr",
    message: `Malop ${obj.malopId}: ${suspect} — processes: ${procs}`,
    user: users || undefined,
    action: "detected",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cybereason",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Malwarebytes
//    { "actionType": "malware_detected", "threatName": "...", "computerName": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseMalwarebytes(obj: any): NormalizedLog | null {
  if (!obj?.computerName || (!obj?.threatName && !obj?.actionType)) return null;
  if (!obj?.detectionType && !obj?.quarantineStatus && !obj?.actionType) return null;
  const isQuarantined = /success|quarantine/i.test(obj.quarantineStatus || "");
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "malwarebytes",
    level: "error",
    category: "malware",
    message: `${obj.actionType || "detection"}: ${obj.threatName || ""} on ${obj.computerName}`,
    hostname: obj.computerName,
    user: obj.userName,
    action: isQuarantined ? "blocked" : "detected",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "malwarebytes",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Tenable / Nessus Vulnerability Scanner
//    { "pluginID": "...", "pluginName": "...", "severity": {}, "ip": "...", "port": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseTenable(obj: any): NormalizedLog | null {
  if (!obj?.pluginID && !obj?.pluginId) return null;
  if (!obj?.ip && !obj?.asset?.ipv4) return null;
  const sevId = typeof obj.severity === "object" ? obj.severity?.id : parseInt(obj.severity || "0");
  const ip = obj.ip || obj.asset?.ipv4;
  return {
    timestamp: obj.lastDetected || obj.firstFound ? new Date(obj.lastDetected || obj.firstFound) : new Date(),
    source: "tenable",
    level: sevId >= 4 ? "error" : sevId >= 3 ? "warn" : "info",
    category: "vulnerability",
    message: `[${obj.severity?.name || `Sev-${sevId}`}] ${obj.pluginName || obj.name} — ${ip}:${obj.port || ""}`,
    sourceIp: ip,
    port: obj.port ? parseInt(obj.port) : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "tenable",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Qualys VMDR
//    { "QID": 12345, "Title": "...", "Severity": 5, "IP": "...", "Port": "...", "CVE": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseQualys(obj: any): NormalizedLog | null {
  if (!obj?.QID || !obj?.Title || !obj?.IP) return null;
  const sev = parseInt(obj.Severity || 0);
  return {
    timestamp: obj.LastDetected ? new Date(obj.LastDetected) : new Date(),
    source: "qualys",
    level: sev >= 4 ? "error" : sev >= 3 ? "warn" : "info",
    category: "vulnerability",
    message: `[Sev-${sev}] QID-${obj.QID}: ${obj.Title} — ${obj.IP}:${obj.Port || ""}${obj.CVE ? ` (${obj.CVE})` : ""}`,
    sourceIp: obj.IP,
    port: obj.Port ? parseInt(obj.Port) : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "qualys",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Rapid7 InsightVM / Nexpose
//    { "assetId": "...", "ipAddress": "...", "vulnerabilityId": "...", "riskScore": 9.8 }
// ══════════════════════════════════════════════════════════════════════════════
function parseRapid7(obj: any): NormalizedLog | null {
  if (!obj?.vulnerabilityId || !obj?.ipAddress) return null;
  const risk = parseFloat(obj.riskScore || 0);
  return {
    timestamp: obj.lastFound || obj.since ? new Date(obj.lastFound || obj.since) : new Date(),
    source: "rapid7-insightvm",
    level: risk >= 8 ? "error" : risk >= 5 ? "warn" : "info",
    category: "vulnerability",
    message: `[Risk-${risk}] ${obj.title || obj.vulnerabilityId} on ${obj.assetName || obj.ipAddress}${obj.cves?.length ? ` (${obj.cves.slice(0,3).join(",")})` : ""}`,
    sourceIp: obj.ipAddress,
    hostname: obj.assetName,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "rapid7",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ExtraHop RevealX NDR
//    { "type": "DETECTION", "title": "...", "risk_score": 85, "participants": [...] }
// ══════════════════════════════════════════════════════════════════════════════
function parseExtraHop(obj: any): NormalizedLog | null {
  if (!obj?.risk_score || !obj?.categories || !obj?.title) return null;
  const offender = (obj.participants || []).find((p: any) => p.role === "offender") || {};
  return {
    timestamp: obj.start_time ? new Date(obj.start_time * 1000) : new Date(),
    source: "extrahop",
    level: obj.risk_score >= 70 ? "error" : obj.risk_score >= 40 ? "warn" : "info",
    category: "ndr",
    message: `[Risk ${obj.risk_score}] ${obj.title} — ${obj.categories.join(", ")}`,
    sourceIp: offender.ip_addr,
    hostname: offender.hostname,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "extrahop",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Darktrace AI Security
//    { "pbid": 123, "score": 0.85, "device": {}, "threat": { "name": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
function parseDarktrace(obj: any): NormalizedLog | null {
  if (!obj?.pbid || obj?.score === undefined || !obj?.device) return null;
  const score = parseFloat(obj.score);
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "darktrace",
    level: score >= 0.8 ? "error" : score >= 0.5 ? "warn" : "info",
    category: "ndr",
    message: `[Score ${score}] ${obj.threat?.name || obj.model_name || "anomaly"} — device ${obj.device?.hostname || obj.device?.ip || ""}`,
    sourceIp: obj.device?.ip,
    hostname: obj.device?.hostname,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "darktrace",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Netskope CASB / SSE
//    { "timestamp": epoch, "type": "application", "app": "...", "action": "blocked", "user": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseNetskope(obj: any): NormalizedLog | null {
  if (!obj?.app || obj?.risk_level_id === undefined) return null;
  if (!obj?.type || !["application", "alert", "page", "audit", "network"].includes(obj.type)) return null;
  const isBlocked = /block/i.test(obj.action || "");
  return {
    timestamp: typeof obj.timestamp === "number" ? new Date(obj.timestamp * 1000) : new Date(),
    source: "netskope",
    level: isBlocked || obj.risk_level_id >= 3 ? "warn" : "info",
    category: "casb",
    message: `${obj.action || "access"} ${obj.app} by ${obj.user || ""} via ${obj.url || ""} policy=${obj.policy || ""}`,
    sourceIp: obj.srcip,
    destinationIp: obj.dstip,
    user: obj.user,
    action: obj.action,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "netskope",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// GitLab Audit Log
//    { "severity": "INFO", "time": "...", "author_name": "...", "action": "...", "ip_address": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseGitLabAudit(obj: any): NormalizedLog | null {
  if (!obj?.author_name || !obj?.entity_type || !obj?.action) return null;
  if (!obj?.ip_address && !obj?.author_id) return null;
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "gitlab",
    level: /fail|error|deny|blocked/i.test(obj.action) ? "warn" : "info",
    category: "devops",
    message: `${obj.action} ${obj.entity_type}=${obj.target_id || obj.entity_id} by ${obj.author_name}`,
    sourceIp: obj.ip_address,
    user: obj.author_name,
    action: obj.action,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gitlab",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// PingFederate / Ping Identity
//    { "subject": "...", "ip": "...", "status": "success|failure", "event_type": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parsePingFederate(obj: any): NormalizedLog | null {
  if (!obj?.event_type || !obj?.subject) return null;
  if (!["AUTHN_REQUEST", "AUTHN_ATTEMPT", "AUTHN_SESSION_CREATED", "SAML_RESPONSE", "OAUTH_TOKEN", "LOGOUT", "AUTHN_FAILURE", "PASSWORD_CHANGE"].includes(obj.event_type)) return null;
  const isFailure = /fail|error|reject/i.test(obj.status || obj.result || "");
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "pingfederate",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${obj.event_type} subject=${obj.subject} status=${obj.status || obj.result || ""}`,
    sourceIp: obj.ip || obj.ip_address || obj.client_ip,
    action: isFailure ? "deny" : "allow",
    user: obj.subject,
    protocol: obj.protocol || obj.authn_protocol,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "pingfederate",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// JumpCloud Cloud Directory
//    { "service": "directory", "event_type": "admin_login_attempt", "username": "...", "ip": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseJumpCloud(obj: any): NormalizedLog | null {
  if (!obj?.service || !obj?.event_type || !(obj?.username || obj?.initiated_by?.username)) return null;
  if (!["directory", "sso", "radius", "ldap", "systems", "mdm"].includes(obj.service)) return null;
  const isFailure = obj.success === false || /fail|deny/i.test(obj.event_type);
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "jumpcloud",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${obj.event_type} user=${obj.username || obj.initiated_by?.username || ""} service=${obj.service}`,
    sourceIp: obj.ip || obj.source_ip,
    action: isFailure ? "deny" : "allow",
    user: obj.username || obj.initiated_by?.username,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "jumpcloud",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// AWS Security Hub (ASFF — Amazon Security Finding Format)
//    { "SchemaVersion": "2018-10-08", "Title": "...", "Severity": { "Label": "HIGH" } }
// ══════════════════════════════════════════════════════════════════════════════
function parseAWSSecurityHub(obj: any): NormalizedLog | null {
  if (obj?.SchemaVersion !== "2018-10-08" || !obj?.Title) return null;
  const sev = obj.Severity?.Label || obj.Severity?.Normalized || "INFORMATIONAL";
  const resource = (obj.Resources || [])[0] || {};
  return {
    timestamp: obj.CreatedAt ? new Date(obj.CreatedAt) : new Date(),
    source: "aws-security-hub",
    level: /CRITICAL|HIGH/i.test(String(sev)) ? "error" : /MEDIUM/i.test(String(sev)) ? "warn" : "info",
    category: "cloud_security",
    message: `[${sev}] ${obj.Title}: ${(obj.Description || "").substring(0, 200)}`,
    sourceIp: resource.Id?.match(/\d+\.\d+\.\d+\.\d+/)?.[0],
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-security-hub",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Azure Firewall (Azure Diagnostic Logs)
//    { "category": "AzureFirewallNetworkRule", "properties": { "SourceIP": "...", "Action": "Deny" } }
// ══════════════════════════════════════════════════════════════════════════════
function parseAzureFirewall(obj: any): NormalizedLog | null {
  if (!obj?.category || !["AzureFirewallNetworkRule", "AzureFirewallApplicationRule", "AzureFirewallDnsProxy"].includes(obj.category)) return null;
  const p = obj.properties || {};
  const isBlocked = /deny|block/i.test(p.Action || p.action || "");
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "azure-firewall",
    level: isBlocked ? "warn" : "info",
    category: "firewall",
    message: `${p.Action || "access"} ${p.Protocol || ""} ${p.SourceIP}:${p.SourcePort} -> ${p.DestinationIP || p.TargetFqdn || ""}:${p.DestinationPort || ""}`,
    sourceIp: p.SourceIP,
    destinationIp: p.DestinationIP,
    port: p.DestinationPort ? parseInt(p.DestinationPort) : undefined,
    protocol: p.Protocol,
    action: (p.Action || p.action || "").toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-firewall",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// GCP Security Command Center
//    { "name": "organizations/.../findings/...", "category": "MALWARE", "severity": "HIGH" }
// ══════════════════════════════════════════════════════════════════════════════
function parseGCPSCC(obj: any): NormalizedLog | null {
  if (!obj?.category || !obj?.state || !obj?.name?.includes("findings")) return null;
  const sev = obj.severity || "LOW";
  return {
    timestamp: obj.createTime ? new Date(obj.createTime) : new Date(),
    source: "gcp-scc",
    level: /CRITICAL|HIGH/i.test(sev) ? "error" : /MEDIUM/i.test(sev) ? "warn" : "info",
    category: "cloud_security",
    message: `[${sev}] ${obj.category} state=${obj.state} resource=${obj.resourceName || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gcp-scc",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Prisma Cloud (CSPM/CWPP)
//    { "id": "...", "name": "...", "severity": "high", "status": "open", "accountId": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parsePrismaCloud(obj: any): NormalizedLog | null {
  if (!obj?.alertRuleId && !obj?.resourceType) return null;
  if (!obj?.severity || !obj?.status || !obj?.accountId) return null;
  return {
    timestamp: obj.firstSeen ? new Date(obj.firstSeen) : new Date(),
    source: "prisma-cloud",
    level: /critical|high/i.test(obj.severity) ? "error" : /medium/i.test(obj.severity) ? "warn" : "info",
    category: "cloud_security",
    message: `[${obj.severity}] ${obj.name || obj.policyName || obj.alertRuleId} — ${obj.resourceType || ""} in ${obj.accountId}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "prisma-cloud",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Dragos Platform (OT/ICS Security)
//    { "asset": { "ip": "...", "name": "..." }, "alert": { "type": "...", "severity": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
function parseDragos(obj: any): NormalizedLog | null {
  if (!obj?.asset?.ip || !obj?.alert?.type) return null;
  const sev = obj.alert.severity || obj.severity || "medium";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "dragos",
    level: /critical|high/i.test(sev) ? "error" : /medium/i.test(sev) ? "warn" : "info",
    category: "ot_security",
    message: `[${sev}] ${obj.alert.type} asset=${obj.asset.name || obj.asset.ip} protocol=${obj.alert.protocol || ""}`,
    sourceIp: obj.src?.ip || obj.asset?.ip,
    destinationIp: obj.dst?.ip,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "dragos",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Claroty OT/ICS Security Platform
//    { "severity": "High", "type": "Alert", "description": "...", "src_ip": "...", "dst_ip": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseClaroty(obj: any): NormalizedLog | null {
  if (!obj?.description || !obj?.type || !(obj?.src_ip || obj?.dst_ip)) return null;
  if (!["Alert", "Event", "Vulnerability", "Baseline Deviation"].includes(obj.type)) return null;
  const sev = obj.severity || "medium";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "claroty",
    level: /high|critical/i.test(sev) ? "error" : /medium/i.test(sev) ? "warn" : "info",
    category: "ot_security",
    message: `[${sev}] ${obj.description.substring(0, 200)}`,
    sourceIp: obj.src_ip,
    destinationIp: obj.dst_ip,
    protocol: obj.protocol,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "claroty",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Nozomi Networks (OT/ICS NDR)
//    { "name": "Network Anomaly", "severity": "high", "src": { "ip": "..." }, "dst": { "ip": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
function parseNozomi(obj: any): NormalizedLog | null {
  if (!obj?.name || !(obj?.src?.ip || obj?.dst?.ip)) return null;
  if (!obj?.severity && !obj?.protocol) return null;
  const sev = obj.severity || "medium";
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "nozomi",
    level: /high|critical/i.test(sev) ? "error" : /medium/i.test(sev) ? "warn" : "info",
    category: "ot_security",
    message: `[${sev}] ${obj.name} src=${obj.src?.ip || ""} dst=${obj.dst?.ip || ""} proto=${obj.protocol || ""}`,
    sourceIp: obj.src?.ip,
    destinationIp: obj.dst?.ip,
    protocol: obj.protocol,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nozomi",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// GitHub Enterprise Audit Log
//    { "@timestamp": "...", "action": "repo.push", "actor": "...", "actor_ip": "...", "repo": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseGitHubAudit(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.actor || !(obj?.actor_ip || obj?.["@timestamp"])) return null;
  if (!obj?.repo && !obj?.org && !obj?.business) return null;
  return {
    timestamp: obj["@timestamp"] ? new Date(obj["@timestamp"]) : new Date(),
    source: "github-enterprise",
    level: /fail|error|deny|block|suspended|remove|delete/i.test(obj.action) ? "warn" : "info",
    category: "devops",
    message: `${obj.action} by ${obj.actor} on ${obj.repo || obj.org || ""}`,
    sourceIp: obj.actor_ip || obj.user_agent,
    user: obj.actor,
    action: obj.action,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "github-enterprise",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Azure DevOps Audit Log
//    { "actorDisplayName": "...", "ipAddress": "...", "category": "git", "operationType": "read" }
// ══════════════════════════════════════════════════════════════════════════════
function parseAzureDevOps(obj: any): NormalizedLog | null {
  if (!obj?.actorDisplayName || !obj?.category || !obj?.operationType) return null;
  if (!obj?.ipAddress && !obj?.actorUPN) return null;
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "azure-devops",
    level: /delete|destroy|remove|fail|error/i.test(obj.operationType + obj.eventDisplayName) ? "warn" : "info",
    category: "devops",
    message: `${obj.eventDisplayName || obj.operationType} by ${obj.actorDisplayName} [${obj.category}]`,
    sourceIp: obj.ipAddress,
    user: obj.actorUPN || obj.actorDisplayName,
    action: obj.operationType,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-devops",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft Intune (MDM / Endpoint Management)
//    { "auditEventType": "...", "actorUserPrincipalName": "...", "activityResult": "Success" }
// ══════════════════════════════════════════════════════════════════════════════
function parseMicrosoftIntune(obj: any): NormalizedLog | null {
  if (!obj?.auditEventType || !obj?.activityResult) return null;
  if (!obj?.actorUserPrincipalName && !obj?.actorUserId) return null;
  const isFailure = /fail|error/i.test(obj.activityResult);
  const resource = (obj.resources || [])[0] || {};
  return {
    timestamp: obj.activityDateTime ? new Date(obj.activityDateTime) : new Date(),
    source: "microsoft-intune",
    level: isFailure ? "warn" : "info",
    category: "mdm",
    message: `${obj.auditEventType}: ${obj.activityType || ""} result=${obj.activityResult} device=${resource.displayName || ""}`,
    user: obj.actorUserPrincipalName,
    action: (obj.activityType || "").toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "microsoft-intune",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Jamf Pro (macOS MDM)
//    { "component": "JAMF_MDM", "action": "PolicyCompleted", "computer": {}, "user": {} }
// ══════════════════════════════════════════════════════════════════════════════
function parseJamf(obj: any): NormalizedLog | null {
  if (!obj?.component || !obj?.action) return null;
  if (!obj?.computer && !obj?.device && !obj?.username) return null;
  if (!/jamf|JAMF|MDM/i.test(obj.component)) return null;
  const device = obj.computer || obj.device || {};
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "jamf-pro",
    level: /fail|error|remove|wipe/i.test(obj.action) ? "warn" : "info",
    category: "mdm",
    message: `${obj.action} device=${device.name || device.serialNumber || ""} user=${obj.user?.username || obj.username || ""}`,
    user: obj.user?.username || obj.username,
    action: (obj.action || "").toLowerCase(),
    hostname: device.name,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "jamf",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Kong API Gateway (JSON access log)
//    { "client_ip": "...", "request": { "method": "...", "url": "..." }, "response": { "status": 200 } }
// ══════════════════════════════════════════════════════════════════════════════
function parseKongGateway(obj: any): NormalizedLog | null {
  if (!obj?.request?.url || !obj?.response?.status || !obj?.service?.name) return null;
  const status = parseInt(obj.response.status);
  return {
    timestamp: obj.started_at ? new Date(obj.started_at) : new Date(),
    source: "kong",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "webserver",
    message: `${obj.request.method || "GET"} ${obj.request.url} → ${status} service=${obj.service.name}`,
    sourceIp: obj.client_ip,
    protocol: "HTTP",
    action: status >= 400 ? "deny" : "allow",
    user: obj.authenticated_entity?.id,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "kong",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Bitdefender GravityZone (endpoint protection)
//    { "module": "antimalware|atc|firewall", "computer_name": "...", "threat_name": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseBitdefender(obj: any): NormalizedLog | null {
  if (!obj?.computer_name || !obj?.module) return null;
  if (!/antimalware|atc|firewall|anti-exploit|patch|encryption|control/i.test(obj.module)) return null;
  const threat = obj.threat_name || obj.malware_name || obj.file_path || "";
  const action = obj.final_status || obj.action || obj.status || "detected";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "bitdefender",
    level: /blocked|quarantined|deleted/i.test(action) ? "warn" : "error",
    category: "malware",
    message: `[${obj.module}] ${threat} on ${obj.computer_name} action=${action}`,
    user: obj.user_name,
    hostname: obj.computer_name,
    action: action.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "bitdefender",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Vectra AI NDR
//    { "type": "detection|threat_intelligence|audit", "src_ip": "...", "threat": N, "certainty": N }
// ══════════════════════════════════════════════════════════════════════════════
function parseVectra(obj: any): NormalizedLog | null {
  if (!obj?.threat || obj?.certainty === undefined) return null;
  if (!obj?.src_ip && !obj?.host_ip && !obj?.dst_ip) return null;
  if (!obj?.detection_type && !obj?.type) return null;
  const threat = parseInt(obj.threat) || 0;
  const certainty = parseInt(obj.certainty) || 0;
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "vectra-ai",
    level: threat >= 70 || certainty >= 70 ? "error" : threat >= 40 ? "warn" : "info",
    category: "network_detection",
    message: `[T:${threat}/C:${certainty}] ${obj.detection_type || obj.type} src=${obj.src_ip || obj.host_ip || ""} dst=${obj.dst_ip || ""}`,
    sourceIp: obj.src_ip || obj.host_ip,
    destinationIp: obj.dst_ip,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "vectra",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Lacework CSPM / Cloud Security
//    { "ALERT_ID": "...", "SEVERITY": N, "ALERT_TYPE": "...", "SOURCE": "CloudTrailCns" }
// ══════════════════════════════════════════════════════════════════════════════
function parseLacework(obj: any): NormalizedLog | null {
  if (!obj?.ALERT_ID || !obj?.ALERT_TYPE || obj?.SEVERITY === undefined) return null;
  const sev = parseInt(obj.SEVERITY) || 0;
  return {
    timestamp: obj.START_TIME ? new Date(obj.START_TIME) : new Date(),
    source: "lacework",
    level: sev >= 9 ? "error" : sev >= 7 ? "warn" : "info",
    category: "cloud_security",
    message: `[sev:${sev}] ${obj.ALERT_TYPE}: ${obj.ALERT_NAME || ""} account=${obj.ACCOUNT || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "lacework",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Aqua Security / Trivy (container/image scanning)
//    { "image": "...", "vulnerability_id": "...", "severity": "CRITICAL|HIGH|..." }
//    OR Aqua runtime: { "type": "alert", "category": "drift", "container_id": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseAqua(obj: any): NormalizedLog | null {
  if (obj?.vulnerability_id && obj?.severity && (obj?.image || obj?.artifact)) {
    const sev = String(obj.severity).toUpperCase();
    return {
      timestamp: obj.first_found ? new Date(obj.first_found) : new Date(),
      source: "aqua-security",
      level: /CRITICAL|HIGH/.test(sev) ? "error" : /MEDIUM/.test(sev) ? "warn" : "info",
      category: "vulnerability",
      message: `[${sev}] ${obj.vulnerability_id} in ${obj.image || obj.artifact}: ${obj.title || obj.description || ""}`,
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "aqua",
    };
  }
  if (obj?.type === "alert" && obj?.category && obj?.container_id) {
    return {
      timestamp: obj.time ? new Date(obj.time) : new Date(),
      source: "aqua-security",
      level: /block|denied|critical/i.test(obj.action || "") ? "error" : "warn",
      category: "container_security",
      message: `[${obj.category}] ${obj.message || ""} container=${obj.container_id} image=${obj.image || ""}`,
      sourceIp: obj.host_ip,
      hostname: obj.host,
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "aqua",
    };
  }
  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// Snyk (code/dependency/container vulnerability scanning)
//    { "type": "vulnerability", "id": "SNYK-...", "severity": "critical|high|...", "packageName": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseSnyk(obj: any): NormalizedLog | null {
  if (!obj?.id || !String(obj.id).startsWith("SNYK-")) return null;
  if (!obj?.severity || !obj?.packageName) return null;
  const sev = String(obj.severity).toLowerCase();
  return {
    timestamp: obj.disclosureTime ? new Date(obj.disclosureTime) : new Date(),
    source: "snyk",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "vulnerability",
    message: `[${sev}] ${obj.id} in ${obj.packageName}@${obj.version || ""}: ${obj.title || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "snyk",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Tanium (endpoint management / Threat Response)
//    { "event_type": "...", "computer_name": "...", "user_name": "...", "intel_type": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseTanium(obj: any): NormalizedLog | null {
  if (!obj?.computer_name || !obj?.event_type) return null;
  if (!obj?.intel_type && !obj?.finding_type && !obj?.event_category) return null;
  const category = obj.intel_type || obj.finding_type || obj.event_category || "endpoint";
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "tanium",
    level: /high|critical|malware|threat/i.test(obj.severity || obj.event_type) ? "error" : "warn",
    category: "endpoint",
    message: `[${obj.event_type}] ${category} host=${obj.computer_name} user=${obj.user_name || ""}`,
    user: obj.user_name,
    hostname: obj.computer_name,
    sourceIp: obj.src_address,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "tanium",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Illumio Adaptive Security Platform (microsegmentation)
//    { "pce_fqdn": "...", "event_type": "...", "severity": "...", "src": { "ip": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
function parseIllumio(obj: any): NormalizedLog | null {
  if (!obj?.pce_fqdn || !obj?.event_type) return null;
  const isBlocked = /blocked|violation|deny/i.test(obj.event_type + (obj.action || ""));
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "illumio",
    level: isBlocked ? "warn" : "info",
    category: "microsegmentation",
    message: `${obj.event_type} src=${obj.src?.ip || ""} dst=${obj.dst?.ip || ""} proto=${obj.network_traffic?.proto || ""}`,
    sourceIp: obj.src?.ip,
    destinationIp: obj.dst?.ip,
    protocol: obj.network_traffic?.proto,
    action: obj.action || (isBlocked ? "deny" : "allow"),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "illumio",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// SailPoint IdentityNow / IIQ
//    { "type": "audit", "action": "...", "target": { "name": "..." }, "created": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseSailPoint(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.created) return null;
  if (!obj?.target?.name && !obj?.actor?.name) return null;
  if (!obj?.source && !/sailpoint|identitynow|iiq/i.test(JSON.stringify(obj).substring(0, 200))) return null;
  return {
    timestamp: new Date(obj.created),
    source: "sailpoint",
    level: /failed|denied|error|violation/i.test(obj.action) ? "warn" : "info",
    category: "iam",
    message: `${obj.action}: ${obj.target?.name || ""} by ${obj.actor?.name || "system"}`,
    user: obj.actor?.name,
    action: obj.action.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sailpoint",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Corelight Sensor (Zeek-derived JSON, network traffic)
//    { "_path": "conn|dns|http|ssl|files|notice", "_system_name": "...", "uid": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseCorelight(obj: any): NormalizedLog | null {
  if (!obj?._path || !obj?.uid || !obj?._system_name) return null;
  const path = obj._path;
  const srcIp = obj.id?.orig_h || obj["id.orig_h"] || obj.src_ip;
  const dstIp = obj.id?.resp_h || obj["id.resp_h"] || obj.dst_ip;
  const isAlert = path === "notice" || /conn_closed|failed/i.test(obj.conn_state || "");
  return {
    timestamp: obj.ts ? new Date(parseFloat(obj.ts) * 1000) : new Date(),
    source: "corelight",
    level: isAlert ? "warn" : "info",
    category: "network_detection",
    message: `[${path}] ${srcIp || ""} -> ${dstIp || ""} proto=${obj.proto || ""} ${obj.service || ""}`,
    sourceIp: srcIp,
    destinationIp: dstIp,
    port: obj.id?.resp_p || obj["id.resp_p"],
    protocol: obj.proto,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "corelight",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Secureworks Taegis XDR
//    { "alert_type": "...", "severity": "...", "sensor_types": [...], "entities": [...] }
// ══════════════════════════════════════════════════════════════════════════════
function parseSecureworks(obj: any): NormalizedLog | null {
  if (!obj?.alert_type || !obj?.sensor_types) return null;
  if (!Array.isArray(obj.sensor_types)) return null;
  const sev = String(obj.severity || "medium").toLowerCase();
  const srcIp = (obj.entities || []).find((e: any) => e.type === "ip_address")?.value;
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "secureworks",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "threat_detection",
    message: `[${sev}] ${obj.alert_type}: ${obj.title || obj.description || ""}`,
    sourceIp: srcIp,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "secureworks",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Exabeam SIEM / Analytics
//    { "eventType": "...", "user": "...", "riskScore": N, "sessionId": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseExabeam(obj: any): NormalizedLog | null {
  if (!obj?.eventType || obj?.riskScore === undefined) return null;
  if (!obj?.sessionId && !obj?.user) return null;
  const risk = parseInt(obj.riskScore) || 0;
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "exabeam",
    level: risk >= 70 ? "error" : risk >= 40 ? "warn" : "info",
    category: "ueba",
    message: `[risk:${risk}] ${obj.eventType} user=${obj.user || ""} session=${obj.sessionId || ""}`,
    sourceIp: obj.sourceIp || obj.src_ip,
    user: obj.user,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "exabeam",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Stamus Networks Security Suite (IDS/NDR)
//    { "alert": { "signature": "...", "severity": N, "category": "..." }, "src_ip": "...", "proto": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseStamus(obj: any): NormalizedLog | null {
  if (!obj?.alert?.signature || !obj?.src_ip || !obj?.event_type) return null;
  if (!obj?.dest_ip && !obj?.proto) return null;
  if (obj.event_type !== "alert") return null;
  const sev = parseInt(obj.alert.severity) || 3;
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "stamus-networks",
    level: sev <= 1 ? "error" : sev <= 2 ? "warn" : "info",
    category: "network_detection",
    message: `[sev:${sev}] ${obj.alert.signature} (${obj.alert.category}) ${obj.src_ip}:${obj.src_port || ""} -> ${obj.dest_ip || ""}:${obj.dest_port || ""}`,
    sourceIp: obj.src_ip,
    destinationIp: obj.dest_ip,
    port: obj.dest_port,
    protocol: obj.proto,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "stamus",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Falco (JSON format — commonly used with Falcosidekick or k8s output)
//    { "rule": "...", "priority": "Critical|Error|Warning|...", "output": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseFalcoJson(obj: any): NormalizedLog | null {
  if (!obj?.rule || !obj?.priority || !obj?.output) return null;
  if (!obj?.output_fields && !obj?.time) return null;
  const fields = obj.output_fields || {};
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "falco",
    level: normalizeLevel(obj.priority),
    category: "container_security",
    message: `[${obj.rule}] ${(obj.output || "").substring(0, 250)}`,
    sourceIp: fields["fd.cip"] || fields["fd.rip"],
    user: fields["user.name"] || fields["proc.loginname"],
    hostname: fields["k8s.node.name"] || fields["container.name"],
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "falco",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Sysdig Secure (container security / cloud detection)
//    { "type": "policy_event", "policyName": "...", "severity": N, "containerId": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseSysdig(obj: any): NormalizedLog | null {
  if (!obj?.policyName || obj?.severity === undefined) return null;
  if (!obj?.containerId && !obj?.hostName) return null;
  const sev = parseInt(obj.severity) || 5;
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "sysdig",
    level: sev <= 2 ? "error" : sev <= 4 ? "warn" : "info",
    category: "container_security",
    message: `[${obj.policyName}] ${obj.output || obj.ruleName || ""} container=${obj.containerId || ""} host=${obj.hostName || ""}`,
    hostname: obj.hostName,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sysdig",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Twistlock / Prisma Cloud Compute (container workload protection)
//    { "type": "incident", "category": "runtime", "severity": "...", "attackTechniques": [...] }
// ══════════════════════════════════════════════════════════════════════════════
function parseTwistlock(obj: any): NormalizedLog | null {
  if (!obj?.category || !obj?.attackTechniques) return null;
  if (!Array.isArray(obj.attackTechniques)) return null;
  const sev = String(obj.severity || "medium").toLowerCase();
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "twistlock",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "container_security",
    message: `[${sev}] ${obj.category}: ${obj.type || ""} ${obj.msg || ""} techniques=${obj.attackTechniques.join(",")}`,
    hostname: obj.hostname,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "twistlock",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// OPA / Gatekeeper policy violations
//    { "decision_id": "...", "input": {...}, "result": {...}, "msg": "..." }
//    Gatekeeper audit: { "apiVersion": "...", "violatingResource": { "kind": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
function parseOPAGatekeeper(obj: any): NormalizedLog | null {
  if (obj?.decision_id && obj?.input && obj?.result !== undefined) {
    const allowed = obj.result === true || obj.result?.allow === true;
    return {
      timestamp: new Date(),
      source: "opa",
      level: allowed ? "info" : "warn",
      category: "policy",
      message: `OPA decision=${allowed ? "allow" : "deny"} id=${obj.decision_id}`,
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "opa",
    };
  }
  if (obj?.violatingResource?.kind && obj?.constraint) {
    return {
      timestamp: new Date(),
      source: "gatekeeper",
      level: "warn",
      category: "policy",
      message: `Gatekeeper violation: ${obj.constraint} resource=${obj.violatingResource.kind}/${obj.violatingResource.name || ""}`,
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "opa",
    };
  }
  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// Salesforce Event Monitoring
//    { "EVENT_TYPE": "Login|ApiUsage|Report|...", "USER_ID": "...", "CLIENT_IP": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseSalesforce(obj: any): NormalizedLog | null {
  if (!obj?.EVENT_TYPE || !obj?.USER_ID) return null;
  if (!obj?.CLIENT_IP && !obj?.SESSION_KEY) return null;
  const isFailure = /fail|error|denied/i.test(obj.LOGIN_STATUS || obj.STATUS || "");
  return {
    timestamp: obj.TIMESTAMP_DERIVED ? new Date(obj.TIMESTAMP_DERIVED) : new Date(),
    source: "salesforce",
    level: isFailure ? "warn" : "info",
    category: "application",
    message: `${obj.EVENT_TYPE} user=${obj.USER_NAME || obj.USER_ID} status=${obj.LOGIN_STATUS || obj.STATUS || "ok"}`,
    sourceIp: obj.CLIENT_IP,
    user: obj.USER_NAME || obj.USER_ID,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "salesforce",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// IBM QRadar SIEM offense / event (JSON export)
//    { "offense_id": N, "description": "...", "severity": N, "magnitude": N }
// ══════════════════════════════════════════════════════════════════════════════
function parseQRadar(obj: any): NormalizedLog | null {
  if (obj?.offense_id === undefined || !obj?.description) return null;
  if (obj?.magnitude === undefined && obj?.severity === undefined) return null;
  const sev = parseInt(obj.severity || obj.magnitude) || 0;
  return {
    timestamp: obj.start_time ? new Date(parseInt(obj.start_time)) : new Date(),
    source: "qradar",
    level: sev >= 8 ? "error" : sev >= 5 ? "warn" : "info",
    category: "threat_detection",
    message: `[sev:${sev}] Offense #${obj.offense_id}: ${(obj.description || "").substring(0, 200)}`,
    sourceIp: obj.source_address_ids?.[0] || obj.remote_destination_ip,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "qradar",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Securonix UEBA / SIEM
//    { "policyname": "...", "resourceusername": "...", "ipaddress": "...", "riskscore": N }
// ══════════════════════════════════════════════════════════════════════════════
function parseSecuronix(obj: any): NormalizedLog | null {
  if (!obj?.policyname || obj?.riskscore === undefined) return null;
  if (!obj?.resourceusername && !obj?.userid) return null;
  const risk = parseFloat(String(obj.riskscore)) || 0;
  return {
    timestamp: obj.datetime ? new Date(obj.datetime) : new Date(),
    source: "securonix",
    level: risk >= 70 ? "error" : risk >= 40 ? "warn" : "info",
    category: "ueba",
    message: `[risk:${risk}] ${obj.policyname} user=${obj.resourceusername || obj.userid || ""}`,
    sourceIp: obj.ipaddress,
    user: obj.resourceusername || obj.userid,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "securonix",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Snowflake Security (access_history / login_history / query_history)
//    { "USER_NAME": "...", "EVENT_TYPE": "LOGIN|QUERY|...", "IS_SUCCESS": "YES|NO" }
// ══════════════════════════════════════════════════════════════════════════════
function parseSnowflake(obj: any): NormalizedLog | null {
  if (!obj?.USER_NAME || !obj?.EVENT_TYPE) return null;
  if (!obj?.IS_SUCCESS && !obj?.DIRECT_OBJECTS_ACCESSED) return null;
  const isFailure = obj.IS_SUCCESS === "NO" || obj.IS_SUCCESS === false;
  return {
    timestamp: obj.QUERY_START_TIME ? new Date(obj.QUERY_START_TIME) : obj.LOGIN_TIME ? new Date(obj.LOGIN_TIME) : new Date(),
    source: "snowflake",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: `${obj.EVENT_TYPE} user=${obj.USER_NAME} success=${obj.IS_SUCCESS || "YES"} role=${obj.ROLE_NAME || ""}`,
    sourceIp: obj.CLIENT_IP,
    user: obj.USER_NAME,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "snowflake",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// MISP (Malware Information Sharing Platform) — threat intelligence events
//    { "Event": { "id": "...", "info": "...", "threat_level_id": "1|2|3|4" } }
// ══════════════════════════════════════════════════════════════════════════════
function parseMISP(obj: any): NormalizedLog | null {
  const ev = obj?.Event;
  if (!ev?.id || !ev?.info || !ev?.threat_level_id) return null;
  const threatLevelMap: Record<string, string> = { "1": "error", "2": "warn", "3": "info", "4": "info" };
  const sev = threatLevelMap[String(ev.threat_level_id)] || "info";
  return {
    timestamp: ev.date ? new Date(ev.date) : new Date(),
    source: "misp",
    level: sev,
    category: "threat_intelligence",
    message: `[threat_level:${ev.threat_level_id}] Event #${ev.id}: ${ev.info}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "misp",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Teleport (JSON audit log format from Teleport server)
//    { "event": "session.start|auth|exec|...", "user": "...", "addr.remote": "...", "namespace": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseTeleportJson(obj: any): NormalizedLog | null {
  if (!obj?.event || !obj?.user) return null;
  if (!obj?.["addr.remote"] && !obj?.server_id && !obj?.namespace) return null;
  const isFailure = /error|fail|denied|disconnect/i.test(obj.event + (obj.error || ""));
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "teleport",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${obj.event} user=${obj.user} login=${obj.login || ""} remote=${obj["addr.remote"] || ""}`,
    sourceIp: (obj["addr.remote"] || "").split(":")[0] || undefined,
    user: obj.user,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "teleport",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Osquery result / differential log (JSON)
//    { "name": "query_name", "action": "added|removed", "hostIdentifier": "...", "columns": {...} }
// ══════════════════════════════════════════════════════════════════════════════
function parseOsqueryJson(obj: any): NormalizedLog | null {
  if (!obj?.name || !obj?.action || !obj?.hostIdentifier) return null;
  if (obj.action !== "added" && obj.action !== "removed") return null;
  const cols = obj.columns || {};
  const user = cols.username || cols.user || cols.uid;
  const pid = cols.pid;
  const path = cols.path || cols.cmdline;
  return {
    timestamp: obj.unixTime ? new Date(parseInt(obj.unixTime) * 1000) : new Date(),
    source: "osquery",
    level: obj.action === "removed" ? "info" : "warn",
    category: "endpoint",
    message: `[${obj.name}] ${obj.action} on ${obj.hostIdentifier} user=${user || ""} pid=${pid || ""} ${path ? `path=${path}` : ""}`,
    user: user,
    hostname: obj.hostIdentifier,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "osquery",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Carbon Black Cloud / Carbon Black Enterprise EDR (JSON)
//    { "type": "WATCHLIST_HIT|ALERT_CREATED|...", "device_name": "...", "threat_id": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseCarbonBlackCloud(obj: any): NormalizedLog | null {
  if (!obj?.device_name || !obj?.type) return null;
  if (!obj?.threat_id && !obj?.alert_id && !obj?.policy_name) return null;
  const sev = String(obj.severity || obj.reason_code || "medium").toLowerCase();
  return {
    timestamp: obj.backend_timestamp ? new Date(obj.backend_timestamp) : new Date(),
    source: "carbonblack-cloud",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "endpoint",
    message: `[${obj.type}] ${obj.threat_name || obj.reason || ""} device=${obj.device_name} user=${obj.device_username || ""}`,
    user: obj.device_username,
    hostname: obj.device_name,
    sourceIp: obj.device_internal_ip,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "carbonblack-cloud",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Rapid7 InsightIDR (SIEM alerts)
//    { "id": "...", "title": "...", "priority": "CRITICAL|HIGH|...", "investigation": {...} }
// ══════════════════════════════════════════════════════════════════════════════
function parseInsightIDR(obj: any): NormalizedLog | null {
  if (!obj?.title || !obj?.priority) return null;
  if (!obj?.investigation && !obj?.alert_sources) return null;
  const sev = String(obj.priority).toLowerCase();
  return {
    timestamp: obj.created_time ? new Date(obj.created_time) : new Date(),
    source: "insightidr",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "threat_detection",
    message: `[${sev}] ${obj.title}: ${(obj.description || "").substring(0, 200)}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "insightidr",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// StrongDM (infrastructure access platform)
//    { "type": "query|command|session|auth", "datasource_name": "...", "actor": {...} }
// ══════════════════════════════════════════════════════════════════════════════
function parseStrongDM(obj: any): NormalizedLog | null {
  if (!obj?.datasource_name || !obj?.actor?.email) return null;
  if (!obj?.type && !obj?.query_category) return null;
  const isFailure = /fail|denied|error/i.test(obj.result || obj.status || "");
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "strongdm",
    level: isFailure ? "warn" : "info",
    category: "privileged_access",
    message: `${obj.type || "access"} user=${obj.actor?.email || ""} resource=${obj.datasource_name}`,
    sourceIp: obj.actor?.ip_address || obj.client_ip,
    user: obj.actor?.email,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "strongdm",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Terraform Cloud / Enterprise (audit trail)
//    { "type": "audit_trail_event", "attributes": { "action": { "type": "..." }, "actor": {...} } }
// ══════════════════════════════════════════════════════════════════════════════
function parseTerraformCloud(obj: any): NormalizedLog | null {
  if (obj?.type !== "audit_trail_event" && !obj?.attributes?.action?.type) return null;
  if (!obj?.attributes?.actor) return null;
  const attrs = obj.attributes || {};
  const action = attrs.action?.type || "event";
  const actor = attrs.actor?.email || attrs.actor?.name || "";
  const ip = attrs.actor?.ip_address;
  return {
    timestamp: attrs.timestamp ? new Date(attrs.timestamp) : new Date(),
    source: "terraform-cloud",
    level: /destroy|delete|error|fail/i.test(action) ? "warn" : "info",
    category: "devops",
    message: `${action} by ${actor} org=${attrs.organization?.name || ""}`,
    sourceIp: ip,
    user: actor,
    action: action.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "terraform-cloud",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Sumo Logic (SaaS log platform — scheduled search alert results)
//    { "ResultCount": N, "AggregateResultCount": N, "GroupBy": {...}, "AlertName": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseSumoLogic(obj: any): NormalizedLog | null {
  if (!obj?.AlertName || obj?.ResultCount === undefined) return null;
  if (!obj?.AlertCondition && !obj?.MonitorType) return null;
  return {
    timestamp: obj.TriggerTime ? new Date(obj.TriggerTime) : new Date(),
    source: "sumologic",
    level: /critical|high/i.test(obj.AlertCondition || "") ? "error" : /warning/i.test(obj.AlertCondition || "") ? "warn" : "info",
    category: "monitoring",
    message: `${obj.AlertName}: results=${obj.ResultCount} condition=${obj.AlertCondition || "triggered"}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sumologic",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Huntress (managed EDR / MDR)
//    { "type": "incident|report", "headline": "...", "account_name": "...", "severity": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseHuntress(obj: any): NormalizedLog | null {
  if (!obj?.headline || !obj?.account_name) return null;
  if (!obj?.severity && !obj?.status && !obj?.organization_name) return null;
  const sev = String(obj.severity || "medium").toLowerCase();
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "huntress",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "endpoint",
    message: `[${sev}] ${obj.headline} account=${obj.account_name}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "huntress",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Wiz Security (cloud CSPM / vulnerability management)
//    { "id": "...", "severity": "CRITICAL|HIGH|...", "type": "...", "status": "OPEN|RESOLVED", "resource": {...} }
// ══════════════════════════════════════════════════════════════════════════════
function parseWiz(obj: any): NormalizedLog | null {
  if (!obj?.severity || !obj?.status || !obj?.resource) return null;
  if (!obj?.type && !obj?.control?.name) return null;
  if (obj?.status !== "OPEN" && obj?.status !== "RESOLVED" && obj?.status !== "IN_PROGRESS") return null;
  const sev = String(obj.severity).toLowerCase();
  const resource = obj.resource?.name || obj.resource?.cloudPlatform || "";
  return {
    timestamp: obj.createdAt ? new Date(obj.createdAt) : new Date(),
    source: "wiz",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "cloud_security",
    message: `[${sev}] ${obj.type || obj.control?.name || "finding"} resource=${resource} status=${obj.status}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "wiz",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Orca Security (cloud attack surface / CSPM)
//    { "state": { "alert_severity": "critical|high|...", "alert_labels": [...] }, "asset": {...} }
// ══════════════════════════════════════════════════════════════════════════════
function parseOrca(obj: any): NormalizedLog | null {
  if (!obj?.state?.alert_severity || !obj?.asset) return null;
  if (!obj?.subject && !obj?.title && !obj?.model) return null;
  const sev = String(obj.state.alert_severity).toLowerCase();
  return {
    timestamp: obj.state?.created_at ? new Date(obj.state.created_at) : new Date(),
    source: "orca",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "cloud_security",
    message: `[${sev}] ${obj.title || obj.subject || obj.model}: asset=${obj.asset?.name || ""} account=${obj.asset?.cloud_account || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "orca",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Slack Enterprise Audit (Enterprise Grid)
//    { "id": "...", "action": "...", "actor": { "type": "user", "user": {...} }, "entity": {...} }
// ══════════════════════════════════════════════════════════════════════════════
function parseSlackAudit(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.actor?.type) return null;
  if (!obj?.entity?.type && !obj?.context?.ip_address) return null;
  if (!obj?.actor?.user?.email && !obj?.actor?.admin) return null;
  const isRisky = /member_left|channel_deleted|admin|role_change|app_install|bulk_export|email_change|password_change/i.test(obj.action);
  return {
    timestamp: obj.date_create ? new Date(parseInt(obj.date_create) * 1000) : new Date(),
    source: "slack-enterprise",
    level: isRisky ? "warn" : "info",
    category: "application",
    message: `${obj.action}: entity=${obj.entity?.type || ""} user=${obj.actor?.user?.email || obj.actor?.user?.name || ""}`,
    sourceIp: obj.context?.ip_address,
    user: obj.actor?.user?.email || obj.actor?.user?.name,
    action: obj.action,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "slack-enterprise",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Box Events (cloud storage audit)
//    { "type": "event", "event_type": "LOGIN|UPLOAD|DOWNLOAD|...", "created_by": {...}, "ip_address": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseBoxEvents(obj: any): NormalizedLog | null {
  if (obj?.type !== "event" || !obj?.event_type) return null;
  if (!obj?.created_by?.login && !obj?.ip_address) return null;
  const isRisky = /FAILED|SHIELD_ALERT|ABNORMAL|malware|UPLOAD_MALWARE|policy_violation|LOGIN_FAILURE/i.test(obj.event_type);
  return {
    timestamp: obj.created_at ? new Date(obj.created_at) : new Date(),
    source: "box",
    level: isRisky ? "warn" : "info",
    category: "application",
    message: `${obj.event_type}: ${obj.source?.name || ""} user=${obj.created_by?.login || ""}`,
    sourceIp: obj.ip_address,
    user: obj.created_by?.login,
    action: isRisky ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "box",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Kubernetes Audit Log (k8s API server audit)
//    { "kind": "Event", "apiVersion": "audit.k8s.io/v1", "verb": "...", "user": {...} }
// ══════════════════════════════════════════════════════════════════════════════
function parseK8sAudit(obj: any): NormalizedLog | null {
  if (obj?.kind !== "Event") return null;
  if (!obj?.apiVersion?.includes("audit.k8s.io")) return null;
  if (!obj?.verb || !obj?.user?.username) return null;
  const isFailure = obj.responseStatus?.code >= 400;
  const resource = obj.objectRef?.resource || "";
  return {
    timestamp: obj.requestReceivedTimestamp ? new Date(obj.requestReceivedTimestamp) : new Date(),
    source: "k8s-audit",
    level: isFailure ? "warn" : "info",
    category: "kubernetes",
    message: `${obj.verb} ${resource}/${obj.objectRef?.name || ""} by ${obj.user?.username} code=${obj.responseStatus?.code || ""}`,
    sourceIp: obj.sourceIPs?.[0],
    user: obj.user?.username,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "k8s-audit",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft Defender for Identity (MDI / ATA)
//    { "Category": "SuspiciousActivity", "Severity": "High|Medium|Low", "ExternalId": N }
// ══════════════════════════════════════════════════════════════════════════════
function parseDefenderIdentity(obj: any): NormalizedLog | null {
  if (!obj?.Category || !obj?.ExternalId || !obj?.Severity) return null;
  if (!obj?.Entities && !obj?.DetectionTime) return null;
  const sev = String(obj.Severity).toLowerCase();
  const src = (obj.Entities || []).find((e: any) => e.Type === "Ip")?.Address;
  const user = (obj.Entities || []).find((e: any) => e.Type === "User")?.Name;
  return {
    timestamp: obj.DetectionTime ? new Date(obj.DetectionTime) : new Date(),
    source: "defender-identity",
    level: /high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "identity_threat",
    message: `[${sev}] ${obj.Title || obj.Category}: ${(obj.Description || "").substring(0, 200)}`,
    sourceIp: src,
    user: user,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "defender-identity",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Azure Sentinel (Microsoft Sentinel) incident
//    { "id": "...", "properties": { "severity": "High|Medium|Low", "title": "...", "status": "New|Active|Closed" } }
// ══════════════════════════════════════════════════════════════════════════════
function parseAzureSentinel(obj: any): NormalizedLog | null {
  const p = obj?.properties;
  if (!p?.severity || !p?.title || !p?.status) return null;
  if (!p?.incidentNumber && !p?.alertIds) return null;
  const sev = String(p.severity).toLowerCase();
  return {
    timestamp: p.createdTimeUtc ? new Date(p.createdTimeUtc) : new Date(),
    source: "azure-sentinel",
    level: /high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "threat_detection",
    message: `[${sev}] Incident #${p.incidentNumber}: ${p.title} status=${p.status}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-sentinel",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Zscaler Private Access (ZPA) — different from Zscaler Internet Access
//    { "SessionStatus": "ZPN_STATUS_...", "User": "...", "ClientPublicIp": "...", "AppName": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseZscalerZPA(obj: any): NormalizedLog | null {
  if (!obj?.SessionStatus || !obj?.User || !obj?.AppName) return null;
  if (!obj?.ClientPublicIp && !obj?.ZENCountry) return null;
  const isFailure = /CLOSED|FAILED|TIMEOUT/i.test(obj.SessionStatus);
  return {
    timestamp: obj.LogTimestamp ? new Date(parseInt(obj.LogTimestamp) * 1000) : new Date(),
    source: "zscaler-zpa",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `${obj.SessionStatus} user=${obj.User} app=${obj.AppName} ip=${obj.ClientPublicIp || ""}`,
    sourceIp: obj.ClientPublicIp,
    user: obj.User,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "zscaler-zpa",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cortex XSOAR / Demisto (SOAR platform audit log — JSON)
//    { "Type": "playbook|task|incident", "ID": "...", "Status": "...", "Labels": [...] }
// ══════════════════════════════════════════════════════════════════════════════
function parseXSOARJson(obj: any): NormalizedLog | null {
  if (!obj?.Type || !obj?.Status) return null;
  if (!["playbook", "task", "incident", "task_result"].includes((obj.Type || "").toLowerCase())) return null;
  if (!obj?.Labels && !obj?.ID) return null;
  const isError = /error|failed|FAILED/i.test(obj.Status);
  return {
    timestamp: obj.Created ? new Date(obj.Created) : new Date(),
    source: "xsoar",
    level: isError ? "error" : "info",
    category: "soar",
    message: `[${obj.Type}] ${obj.Name || obj.ID || ""} status=${obj.Status}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "xsoar",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// PingOne (Ping Identity cloud) — JSON format
//    { "id": "...", "type": "SIGN_ON_COMPLETE|...", "actors": { "client": {...} } }
// ══════════════════════════════════════════════════════════════════════════════
function parsePingOneJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.actors) return null;
  if (!obj?.id || !obj?.createdAt) return null;
  if (!obj?.actors?.user && !obj?.actors?.client) return null;
  const user = obj.actors?.user?.name || obj.actors?.user?.id;
  const ip = obj.client?.ipAddress || obj.context?.remoteIp;
  const isFailure = /fail|error|denied/i.test(obj.result?.status || obj.type);
  return {
    timestamp: new Date(obj.createdAt),
    source: "pingone",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${obj.type}: ${obj.result?.description || ""} user=${user || ""}`,
    sourceIp: ip,
    user: user,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "pingone",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Rubrik Backup / CDM (Cloud Data Management)
//    { "eventId": "...", "objectType": "VirtualMachine|...", "status": "Success|Failure", "eventType": "Backup|..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseRubrik(obj: any): NormalizedLog | null {
  if (!obj?.objectType || !obj?.eventType || !obj?.status) return null;
  if (!obj?.eventId && !obj?.jobId && !obj?.objectName) return null;
  const isFailure = /failure|failed|error/i.test(obj.status);
  return {
    timestamp: obj.time ? new Date(obj.time) : new Date(),
    source: "rubrik",
    level: isFailure ? "error" : "info",
    category: "backup",
    message: `${obj.eventType} ${obj.objectType}=${obj.objectName || ""} status=${obj.status}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "rubrik",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Netflow v9 / IPFIX enriched JSON (from collectors like Elastiflow, Akvorado)
//    { "type": "flow", "src_addr": "...", "dst_addr": "...", "proto": N, "bytes": N }
// ══════════════════════════════════════════════════════════════════════════════
function parseNetflowJson(obj: any): NormalizedLog | null {
  if (!obj?.src_addr || !obj?.dst_addr || !obj?.proto) return null;
  if (!obj?.bytes && !obj?.in_bytes && !obj?.packets) return null;
  if (!obj?.src_port && !obj?.dst_port && !obj?.direction) return null;
  const protoNum = parseInt(obj.proto) || 0;
  const protoName = protoNum === 6 ? "TCP" : protoNum === 17 ? "UDP" : protoNum === 1 ? "ICMP" : String(protoNum);
  const bytes = parseInt(obj.bytes || obj.in_bytes || 0);
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "netflow",
    level: "info",
    category: "network",
    message: `FLOW ${obj.src_addr}:${obj.src_port || ""} -> ${obj.dst_addr}:${obj.dst_port || ""} proto=${protoName} bytes=${bytes}`,
    sourceIp: obj.src_addr,
    destinationIp: obj.dst_addr,
    port: parseInt(obj.dst_port || 0),
    protocol: protoName,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "netflow-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco ThousandEyes (network monitoring / synthetic testing)
//    { "type": "alert", "alertName": "...", "severity": "CRITICAL|WARN|...", "permalink": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseThousandEyes(obj: any): NormalizedLog | null {
  if (!obj?.alertName || !obj?.severity || !obj?.type) return null;
  if (!obj?.permalink && !obj?.agents && !obj?.testId) return null;
  const sev = String(obj.severity).toLowerCase();
  return {
    timestamp: obj.dateStart ? new Date(obj.dateStart) : new Date(),
    source: "thousandeyes",
    level: /critical/.test(sev) ? "error" : /warn|major/i.test(sev) ? "warn" : "info",
    category: "monitoring",
    message: `[${sev}] ${obj.alertName} test=${obj.testName || obj.testId || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "thousandeyes",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// AppDynamics (APM / application performance monitoring)
//    { "eventType": "ERROR|POLICY_VIOLATION|...", "application": "...", "tier": "...", "severity": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseAppDynamics(obj: any): NormalizedLog | null {
  if (!obj?.eventType || !obj?.application || !obj?.severity) return null;
  if (!obj?.tier && !obj?.node && !obj?.accountName) return null;
  const sev = String(obj.severity).toLowerCase();
  return {
    timestamp: obj.eventTime ? new Date(obj.eventTime) : new Date(),
    source: "appdynamics",
    level: /critical|high/.test(sev) ? "error" : /warn|medium/i.test(sev) ? "warn" : "info",
    category: "application",
    message: `[${sev}] ${obj.eventType}: ${obj.summary || ""} app=${obj.application} tier=${obj.tier || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "appdynamics",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// New Relic (APM / observability)
//    { "eventType": "ApmApplicationExit|...", "appName": "...", "severity": "...", "message": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseNewRelic(obj: any): NormalizedLog | null {
  if (!obj?.appName || !obj?.eventType) return null;
  if (!obj?.accountId && !obj?.appId) return null;
  if (!/NewRelic|Apm|Synthetics|Infrastructure|Alert|Violation/i.test(obj.eventType)) return null;
  const sev = String(obj.severity || obj.priority || "info").toLowerCase();
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "newrelic",
    level: /critical/.test(sev) ? "error" : /warn|high/i.test(sev) ? "warn" : "info",
    category: "monitoring",
    message: `[${obj.eventType}] ${obj.message || obj.conditionName || ""} app=${obj.appName}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "newrelic",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Datadog (security signals / log management)
//    { "type": "signal", "attributes": { "title": "...", "severity": "...", "rule": {...} } }
// ══════════════════════════════════════════════════════════════════════════════
function parseDatadog(obj: any): NormalizedLog | null {
  const attrs = obj?.attributes;
  if (!attrs?.title || !attrs?.severity || !attrs?.rule) return null;
  if (!obj?.type || !["signal", "finding", "incident"].includes(obj.type)) return null;
  const sev = String(attrs.severity).toLowerCase();
  const srcIp = (attrs.tags || []).find((t: string) => t.startsWith("network.client.ip:"))?.split(":")[1];
  return {
    timestamp: attrs.timestamp ? new Date(attrs.timestamp) : new Date(),
    source: "datadog",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "security",
    message: `[${sev}] ${attrs.title}: ${(attrs.message || "").substring(0, 200)}`,
    sourceIp: srcIp,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "datadog",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Splunk Cloud / HEC (HTTP Event Collector) forwarded JSON
//    { "sourcetype": "...", "source": "...", "host": "...", "event": {...} }
// ══════════════════════════════════════════════════════════════════════════════
function parseSplunkHEC(obj: any): NormalizedLog | null {
  if (!obj?.sourcetype || !obj?.host || !obj?.event) return null;
  if (typeof obj.event !== "object" && typeof obj.event !== "string") return null;
  const ev = typeof obj.event === "object" ? obj.event : {};
  const msg = typeof obj.event === "string" ? obj.event : ev.message || ev.msg || JSON.stringify(ev).substring(0, 200);
  return {
    timestamp: obj.time ? new Date(parseFloat(obj.time) * 1000) : new Date(),
    source: obj.source || "splunk",
    level: normalizeLevel(ev.level || ev.severity || "info"),
    category: obj.sourcetype?.replace(/^(?:splunk:|sourcetype:)?/, "").replace(/:/g, "_") || "application",
    message: `[${obj.sourcetype}] ${msg}`,
    hostname: obj.host,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "splunk-hec",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// PagerDuty alert webhooks
//    { "event": "incident.trigger|acknowledge|resolve", "incident": { "id": "...", "urgency": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
function parsePagerDuty(obj: any): NormalizedLog | null {
  const incident = obj?.incident || (obj?.messages || [])[0]?.incident;
  if (!incident?.id || !incident?.urgency) return null;
  if (!obj?.event && !incident?.status) return null;
  const urgency = String(incident.urgency).toLowerCase();
  return {
    timestamp: incident.created_at ? new Date(incident.created_at) : new Date(),
    source: "pagerduty",
    level: /high/.test(urgency) ? "error" : /low/.test(urgency) ? "warn" : "info",
    category: "monitoring",
    message: `${obj.event || incident.status}: #${incident.incident_number || incident.id} ${incident.title || incident.summary || ""} urgency=${urgency}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "pagerduty",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Atlassian Jira / Confluence audit logs
//    { "type": "...", "affectedObject": { "name": "...", "id": "..." }, "author": {...} }
// ══════════════════════════════════════════════════════════════════════════════
function parseAtlassian(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.affectedObject || !obj?.author) return null;
  if (!obj?.changedValues && !obj?.associatedItems) return null;
  const isRisky = /delete|admin|permission|global_role|password|token|api_key/i.test(obj.type);
  return {
    timestamp: obj.created ? new Date(obj.created) : new Date(),
    source: "atlassian",
    level: isRisky ? "warn" : "info",
    category: "application",
    message: `${obj.type}: ${obj.affectedObject?.name || ""} by ${obj.author?.displayName || ""}`,
    user: obj.author?.id,
    action: obj.type.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "atlassian",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Workday (HCM / ERP security events)
//    { "type": "SignOn", "signon": { "sysAccount": "...", "networkAddress": "...", "successful": true } }
// ══════════════════════════════════════════════════════════════════════════════
function parseWorkday(obj: any): NormalizedLog | null {
  const signon = obj?.signon || obj?.SignOn;
  if (!signon?.sysAccount && !signon?.subject) return null;
  if (!signon?.networkAddress && !signon?.ipAddress) return null;
  const isFailure = signon.successful === false || /fail|failed/i.test(signon.sessionStatus || "");
  return {
    timestamp: signon.signedOn ? new Date(signon.signedOn) : new Date(),
    source: "workday",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${isFailure ? "login_failure" : "login"} user=${signon.sysAccount || signon.subject || ""} ip=${signon.networkAddress || signon.ipAddress || ""}`,
    sourceIp: signon.networkAddress || signon.ipAddress,
    user: signon.sysAccount || signon.subject,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "workday",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ServiceNow Security Operations / CMDB events
//    { "number": "INC...", "category": "...", "severity": "1|2|3|...", "state": "New|..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseServiceNow(obj: any): NormalizedLog | null {
  if (!obj?.number || !obj?.category || !obj?.severity) return null;
  if (!/^(?:INC|CHG|PRB|SEC)\d+/.test(obj.number)) return null;
  const sev = parseInt(obj.severity) || 3;
  return {
    timestamp: obj.sys_created_on ? new Date(obj.sys_created_on) : new Date(),
    source: "servicenow",
    level: sev <= 1 ? "error" : sev <= 2 ? "warn" : "info",
    category: "itsm",
    message: `${obj.number} [sev:${sev}] ${obj.short_description || obj.category} state=${obj.state || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "servicenow",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco SecureX / XDR (threat response correlation)
//    { "type": "judgement|verdict|indicator", "disposition": N, "observable": { "type": "ip|domain", "value": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoSecureX(obj: any): NormalizedLog | null {
  if (!obj?.observable || !obj?.disposition) return null;
  if (!obj?.type || !["judgement", "verdict", "indicator", "sighting"].includes(obj.type)) return null;
  const disp = parseInt(obj.disposition) || 5;
  const dispLabels: Record<number, string> = { 1: "clean", 2: "malicious", 3: "suspicious", 4: "common", 5: "unknown" };
  return {
    timestamp: obj.start_time ? new Date(obj.start_time) : new Date(),
    source: "cisco-securex",
    level: disp === 2 ? "error" : disp === 3 ? "warn" : "info",
    category: "threat_intelligence",
    message: `${obj.type} ${obj.observable?.type}=${obj.observable?.value} disposition=${dispLabels[disp] || disp}`,
    sourceIp: obj.observable?.type === "ip" ? obj.observable?.value : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-securex",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cato Networks SASE (JSON events from Cato API)
//    { "event_type": "...", "src_ip": "...", "dst_ip": "...", "action": "...", "account_id": N }
// ══════════════════════════════════════════════════════════════════════════════
function parseCatoJson(obj: any): NormalizedLog | null {
  if (!obj?.event_type || !obj?.account_id) return null;
  if (!obj?.src_ip && !obj?.dst_ip && !obj?.user_name) return null;
  const isBlocked = /block|deny/i.test(obj.action || "");
  return {
    timestamp: obj.event_timestamp ? new Date(parseInt(obj.event_timestamp)) : new Date(),
    source: "cato-networks",
    level: isBlocked ? "warn" : "info",
    category: "sase",
    message: `${obj.event_type} ${obj.src_ip || ""} -> ${obj.dst_ip || ""} user=${obj.user_name || ""} action=${obj.action || ""}`,
    sourceIp: obj.src_ip,
    destinationIp: obj.dst_ip,
    user: obj.user_name,
    action: obj.action?.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cato-networks",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Nutanix Prism (HCI) JSON events
//    { "operationType": "CREATE|UPDATE|DELETE", "entityType": "vm|storage|...", "clusterUuid": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseNutanixJson(obj: any): NormalizedLog | null {
  if (!obj?.operationType || !obj?.entityType || !obj?.clusterUuid) return null;
  if (!obj?.entityList && !obj?.status) return null;
  const isFailure = /fail|error/i.test(obj.status || "");
  return {
    timestamp: obj.startTime ? new Date(obj.startTime) : new Date(),
    source: "nutanix",
    level: isFailure ? "error" : "info",
    category: "infrastructure",
    message: `${obj.operationType} ${obj.entityType} status=${obj.status || ""} cluster=${obj.clusterUuid?.substring(0, 8)}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nutanix",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Google Chronicle (SIEM detection alert)
//    { "id": "...", "type": "RULE_DETECTION|IOC_MATCHES|...", "detection": { "ruleName": "...", "severity": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
function parseChronicle(obj: any): NormalizedLog | null {
  if (!obj?.detection?.ruleName || !obj?.type) return null;
  if (!["RULE_DETECTION", "IOC_MATCHES", "GCTI_FINDING"].includes(obj.type)) return null;
  const sev = String(obj.detection.severity || "medium").toLowerCase();
  const srcIp = obj.collectionElements?.find((e: any) => e.label === "src")?.references?.[0]?.event?.principal?.ip;
  return {
    timestamp: obj.detectionTimestamp ? new Date(obj.detectionTimestamp) : new Date(),
    source: "google-chronicle",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "threat_detection",
    message: `[${sev}] ${obj.detection.ruleName}: ${(obj.detection.alertState || "").toLowerCase()} type=${obj.type}`,
    sourceIp: srcIp,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "google-chronicle",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Tenable.io / Tenable Security Center (vulnerability JSON — cloud API format)
//    { "id": "...", "severity": 0-4, "plugin": { "id": N, "name": "..." }, "asset": { "ipv4": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
function parseTenableCloud(obj: any): NormalizedLog | null {
  if (!obj?.plugin?.name || obj?.severity === undefined) return null;
  if (!obj?.asset?.ipv4 && !obj?.asset?.hostname) return null;
  if (!obj?.plugin?.id) return null;
  const sev = parseInt(obj.severity) || 0;
  const sevLabels = ["info", "low", "medium", "high", "critical"];
  return {
    timestamp: obj.last_found ? new Date(obj.last_found) : new Date(),
    source: "tenable-cloud",
    level: sev >= 4 ? "error" : sev >= 3 ? "error" : sev >= 2 ? "warn" : "info",
    category: "vulnerability",
    message: `[${sevLabels[sev] || "unknown"}] Plugin ${obj.plugin.id}: ${obj.plugin.name} on ${obj.asset?.ipv4 || obj.asset?.hostname}`,
    sourceIp: obj.asset?.ipv4,
    hostname: obj.asset?.hostname,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "tenable-cloud",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cribl (log pipeline / data plane) internal events
//    { "channel": "cribl", "level": "...", "message": "...", "worker": "...", "sourcetype": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseCribl(obj: any): NormalizedLog | null {
  if (obj?.channel !== "cribl" && !obj?.cribl_host) return null;
  if (!obj?.message && !obj?.msg) return null;
  return {
    timestamp: obj.time ? new Date(parseFloat(obj.time) * 1000) : new Date(),
    source: "cribl",
    level: normalizeLevel(obj.level || obj.severity || "info"),
    category: "log_pipeline",
    message: obj.message || obj.msg || "",
    hostname: obj.worker || obj.cribl_host,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cribl",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Elastic Security (detection engine alerts)
//    { "kibana.alert.rule.name": "...", "kibana.alert.severity": "...", "kibana.alert.status": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseElasticSecurity(obj: any): NormalizedLog | null {
  const ruleName = obj?.["kibana.alert.rule.name"] || obj?.["signal.rule.name"];
  const sev = obj?.["kibana.alert.severity"] || obj?.["signal.rule.severity"];
  if (!ruleName || !sev) return null;
  if (!obj?.["kibana.alert.status"] && !obj?.["signal.status"]) return null;
  const srcIp = obj?.["source.ip"] || obj?.["client.ip"];
  return {
    timestamp: obj?.["@timestamp"] ? new Date(obj["@timestamp"]) : new Date(),
    source: "elastic-security",
    level: /critical|high/.test(String(sev).toLowerCase()) ? "error" : /medium/.test(String(sev).toLowerCase()) ? "warn" : "info",
    category: "threat_detection",
    message: `[${sev}] ${ruleName}: ${obj?.["kibana.alert.reason"] || obj?.["signal.rule.description"] || ""}`.substring(0, 300),
    sourceIp: srcIp,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "elastic-security",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Abnormal Security (cloud email / business email compromise)
//    { "threatId": "...", "attackType": "...", "severity": "...", "recipientAddress": "...", "senderAddress": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseAbnormalSecurity(obj: any): NormalizedLog | null {
  if (!obj?.threatId || !obj?.attackType || !obj?.severity) return null;
  if (!obj?.recipientAddress && !obj?.senderAddress) return null;
  const sev = String(obj.severity).toLowerCase();
  return {
    timestamp: obj.firstObserved ? new Date(obj.firstObserved) : new Date(),
    source: "abnormal-security",
    level: /extreme|high/.test(sev) ? "error" : /medium/i.test(sev) ? "warn" : "info",
    category: "email_security",
    message: `[${sev}] ${obj.attackType}: from=${obj.senderAddress || ""} to=${obj.recipientAddress || ""}`,
    user: obj.recipientAddress,
    action: obj.remediationStatus || "detected",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "abnormal-security",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Area 1 / Cloudflare Email Security
//    { "alert": { "type": "BEC|PHISHING|MALWARE", "score": N, "sender": "...", "recipient": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
function parseArea1(obj: any): NormalizedLog | null {
  const alert = obj?.alert || obj;
  if (!alert?.type || !alert?.score || !alert?.sender) return null;
  if (!["BEC", "PHISHING", "MALWARE", "SPAM", "BULK"].includes(alert.type)) return null;
  const score = parseFloat(alert.score) || 0;
  return {
    timestamp: alert.ts ? new Date(alert.ts) : new Date(),
    source: "cloudflare-email",
    level: score >= 0.9 ? "error" : score >= 0.7 ? "warn" : "info",
    category: "email_security",
    message: `[${alert.type}] score=${score} from=${alert.sender} to=${alert.recipient || ""}`,
    action: alert.disposition || "detected",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "area1-email",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft Teams (compliance / security audit — E5 license)
//    { "Workload": "MicrosoftTeams", "Operation": "...", "UserId": "...", "ClientIP": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseMSTeams(obj: any): NormalizedLog | null {
  if (obj?.Workload !== "MicrosoftTeams") return null;
  if (!obj?.Operation || !obj?.UserId) return null;
  const isRisky = /delete|remove|bypass|leak|exfil|external/i.test(obj.Operation);
  return {
    timestamp: obj.CreationTime ? new Date(obj.CreationTime) : new Date(),
    source: "ms-teams",
    level: isRisky ? "warn" : "info",
    category: "application",
    message: `${obj.Operation}: user=${obj.UserId} ip=${obj.ClientIP || ""}`,
    sourceIp: obj.ClientIP,
    user: obj.UserId,
    action: obj.Operation.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "ms-teams",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Google Drive / Google Workspace Drive events (separate from general Workspace)
//    { "kind": "admin#reports#activity", "actor": {...}, "events": [{ "name": "download|share|..." }] }
// ══════════════════════════════════════════════════════════════════════════════
function parseGoogleDrive(obj: any): NormalizedLog | null {
  if (obj?.kind !== "admin#reports#activity") return null;
  if (!obj?.actor?.email || !obj?.events) return null;
  if (!obj?.id?.applicationName?.includes("drive")) return null;
  const ev = (obj.events || [])[0] || {};
  const isRisky = /share|download|delete|move|external/i.test(ev.name || "");
  return {
    timestamp: obj.id?.time ? new Date(obj.id.time) : new Date(),
    source: "google-drive",
    level: isRisky ? "warn" : "info",
    category: "application",
    message: `${ev.name || "event"}: user=${obj.actor?.email || ""} ip=${obj.ipAddress || ""}`,
    sourceIp: obj.ipAddress,
    user: obj.actor?.email,
    action: (ev.name || "").toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "google-drive",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Dropbox Business (enterprise file sharing audit)
//    { "events": [{ "event_type": { "description": "..." }, "actor": { "user": {...} } }] }
// ══════════════════════════════════════════════════════════════════════════════
function parseDropbox(obj: any): NormalizedLog | null {
  const events = obj?.events;
  if (!Array.isArray(events) || events.length === 0) return null;
  const ev = events[0];
  if (!ev?.event_type?.description || !ev?.actor) return null;
  const isRisky = /delete|share|external|download|password|admin/i.test(ev.event_type.description);
  const ip = ev.origin?.geo_location?.ip_address;
  const user = ev.actor?.user?.email;
  return {
    timestamp: ev.timestamp ? new Date(ev.timestamp) : new Date(),
    source: "dropbox",
    level: isRisky ? "warn" : "info",
    category: "application",
    message: `${ev.event_type.description}: user=${user || ""}`,
    sourceIp: ip,
    user: user,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "dropbox",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Webex JSON (Webex Control Hub compliance audit)
//    { "actorId": "...", "actorEmail": "...", "eventType": "...", "targetType": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseCiscoWebexJson(obj: any): NormalizedLog | null {
  if (!obj?.actorEmail || !obj?.eventType) return null;
  if (!obj?.actorId && !obj?.targetType) return null;
  if (!obj?.orgId) return null;
  const isRisky = /delete|remove|ban|blocked|exfil|data_loss/i.test(obj.eventType);
  return {
    timestamp: obj.created ? new Date(obj.created) : new Date(),
    source: "cisco-webex",
    level: isRisky ? "warn" : "info",
    category: "application",
    message: `${obj.eventType}: user=${obj.actorEmail} target=${obj.targetType || ""}`,
    user: obj.actorEmail,
    action: obj.eventType.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-webex",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Okta System Log (newer format — separate from existing Okta parser)
//    { "eventType": "...", "actor": { "alternateId": "...", "type": "User" }, "client": { "ipAddress": "..." } }
// This supplements the existing parseOkta with broader event coverage.
// ══════════════════════════════════════════════════════════════════════════════
function parseOktaV2(obj: any): NormalizedLog | null {
  if (!obj?.eventType || !obj?.actor?.alternateId || !obj?.client?.ipAddress) return null;
  if (!obj?.uuid || !obj?.published) return null;
  const isFailure = /fail|FAIL|denied|suspended|locked/i.test(obj.outcome?.result || obj.eventType);
  const isRisky = /admin|privilege|mfa|factor|bypass|policy/i.test(obj.eventType);
  return {
    timestamp: new Date(obj.published),
    source: "okta",
    level: isFailure ? "warn" : isRisky ? "warn" : "info",
    category: "authentication",
    message: `${obj.eventType}: ${obj.outcome?.reason || ""} user=${obj.actor?.alternateId} ip=${obj.client?.ipAddress}`,
    sourceIp: obj.client?.ipAddress,
    user: obj.actor?.alternateId,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "okta",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Proofpoint TAP (Targeted Attack Protection) — webhooks/SIEM JSON
//    { "GUID": "...", "classification": "malware|phish|...", "severity": "critical|high|...", "recipients": [...] }
// ══════════════════════════════════════════════════════════════════════════════
function parseProofpointTAP(obj: any): NormalizedLog | null {
  if (!obj?.GUID || !obj?.classification || !obj?.recipients) return null;
  if (!obj?.severity && !obj?.scoreThreshold) return null;
  const sev = String(obj.severity || "medium").toLowerCase();
  const recipient = (obj.recipients || [])[0] || "";
  return {
    timestamp: obj.messageTime ? new Date(obj.messageTime) : new Date(),
    source: "proofpoint-tap",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "email_security",
    message: `[${sev}] ${obj.classification}: ${obj.subject || ""} to=${recipient}`,
    user: recipient,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "proofpoint-tap",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Mimecast SIEM Integration (JSON API export — complements existing Mimecast parser)
//    { "type": "MTA|PROCESS|JRNL|AV|SPAM|...", "senderAddress": "...", "recipientAddress": "...", "action": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseMimecastJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.senderAddress || !obj?.recipientAddress) return null;
  if (!["MTA", "PROCESS", "JRNL", "AV", "SPAM", "IMPERSONATION", "URL", "ATTACHMENT"].includes(obj.type)) return null;
  const isBlocked = /block|reject|quarantine/i.test(obj.action || "");
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "mimecast",
    level: /AV|SPAM|IMPERSONATION/.test(obj.type) ? "warn" : "info",
    category: "email_security",
    message: `[${obj.type}] ${obj.action || ""}: from=${obj.senderAddress} to=${obj.recipientAddress}`,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "mimecast",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Juniper Mist Cloud (AI-driven WiFi / SD-WAN) — JSON API events
//    { "type": "CLIENT_DHCP_FAILED|ASSOCIATE|DISASSOCIATE|...", "site_name": "...", "mac": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseJuniperMistJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.site_name || !obj?.mac) return null;
  if (!obj?.ap && !obj?.site_id && !obj?.timestamp) return null;
  const isFailure = /fail|error|disconnect|deauth/i.test(obj.type);
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp * 1000) : new Date(),
    source: "juniper-mist",
    level: isFailure ? "warn" : "info",
    category: "network",
    message: `${obj.type} site=${obj.site_name} ap=${obj.ap || ""} client=${obj.mac}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "juniper-mist",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Forescout CounterACT (JSON API export)
//    { "ip": "...", "host_name": "...", "action": "...", "policy_name": "...", "status": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseForescoutJson(obj: any): NormalizedLog | null {
  if (!obj?.ip || !obj?.policy_name || !obj?.action) return null;
  if (!obj?.host_name && !obj?.mac_address) return null;
  const isBlocked = /block|isolate|quarantine|deny/i.test(obj.action);
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "forescout",
    level: isBlocked ? "warn" : "info",
    category: "nac",
    message: `${obj.action} host=${obj.host_name || ""} ip=${obj.ip} policy=${obj.policy_name}`,
    sourceIp: obj.ip,
    hostname: obj.host_name,
    action: obj.action.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "forescout",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Tines SOAR (no-code security automation)
//    { "type": "story_run|agent_run|...", "story_name": "...", "status": "success|error", "timestamp": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseTines(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.status) return null;
  if (!obj?.story_name && !obj?.agent_name && !obj?.team_name) return null;
  if (!["story_run", "agent_run", "story_error", "audit"].includes(obj.type) && !/tines/i.test(JSON.stringify(obj).substring(0, 100))) return null;
  const isFailure = /error|fail/i.test(obj.status);
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "tines",
    level: isFailure ? "error" : "info",
    category: "soar",
    message: `${obj.type} story=${obj.story_name || ""} status=${obj.status}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "tines",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Swimlane SOAR (security orchestration)
//    { "type": "case|record|action", "applicationId": "...", "status": "In Progress|...", "assignedTo": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseSwimlaneSoar(obj: any): NormalizedLog | null {
  if (!obj?.applicationId || !obj?.status) return null;
  if (!obj?.type || !["case", "record", "action", "workflow"].includes(obj.type)) return null;
  if (!obj?.createdByUser && !obj?.modifiedByUser) return null;
  const isFailure = /error|fail/i.test(obj.status);
  return {
    timestamp: obj.createdDate ? new Date(obj.createdDate) : new Date(),
    source: "swimlane",
    level: isFailure ? "error" : "info",
    category: "soar",
    message: `${obj.type}=${obj.name || obj.id || ""} status=${obj.status} app=${obj.applicationId}`,
    user: obj.createdByUser?.displayName || obj.assignedTo,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "swimlane",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Global Protect (JSON format from PAN-OS)
//    { "type": "globalprotect", "stage": "...", "user": "...", "srcip": "...", "reason": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseGlobalProtectJson(obj: any): NormalizedLog | null {
  if (obj?.type !== "globalprotect" && obj?.logtype !== "globalprotect") return null;
  if (!obj?.user || !obj?.srcip) return null;
  if (!obj?.stage && !obj?.description) return null;
  const isFailure = /fail|error|denied|disconnect/i.test(obj.stage || obj.description || "");
  return {
    timestamp: obj.time_generated ? new Date(obj.time_generated) : new Date(),
    source: "globalprotect",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `${obj.stage || "vpn"} user=${obj.user} src=${obj.srcip} reason=${obj.reason || ""}`,
    sourceIp: obj.srcip,
    user: obj.user,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "globalprotect",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// CrowdStrike Humio / LogScale (cloud log management)
//    { "@type": "Alert|Detection", "@timestamp": "...", "rule": "...", "severity": "..." }
// ══════════════════════════════════════════════════════════════════════════════
function parseHumio(obj: any): NormalizedLog | null {
  if (!obj?.["@type"] || !obj?.["@timestamp"]) return null;
  if (!["Alert", "Detection", "Event"].includes(obj["@type"])) return null;
  if (!obj?.rule && !obj?.name && !obj?.query) return null;
  const sev = String(obj.severity || "medium").toLowerCase();
  return {
    timestamp: new Date(obj["@timestamp"]),
    source: "humio",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "siem",
    message: `[${sev}] ${obj.rule || obj.name || "detection"}: ${(obj.description || "").substring(0, 200)}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "humio",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Obsidian Security (SaaS security / SSPM)
//    { "type": "threat|policy|anomaly", "app": "...", "user": {"email": "..."}, "risk_score": N }
// ══════════════════════════════════════════════════════════════════════════════
function parseObsidian(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.app || !obj?.user?.email) return null;
  if (!["threat", "policy", "anomaly", "alert"].includes(obj.type)) return null;
  const risk = parseFloat(obj.risk_score || obj.riskScore || 0);
  return {
    timestamp: obj.timestamp ? new Date(obj.timestamp) : new Date(),
    source: "obsidian",
    level: risk >= 70 ? "error" : risk >= 40 ? "warn" : "info",
    category: "sspm",
    message: `[risk:${risk}] ${obj.type}: ${obj.title || ""} app=${obj.app} user=${obj.user.email}`,
    user: obj.user.email,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "obsidian",
  };
}

function parseJSON(line: string): NormalizedLog | null {
  try {
    const obj = JSON.parse(line);

    // Try specialized JSON parsers first
    // ORDER MATTERS: more-specific parsers must come before less-specific ones
    // to avoid false-positive matches on shared field names.

    const cloudtrail = parseCloudTrail(obj);
    if (cloudtrail) return cloudtrail;

    const azure = parseAzureLog(obj);
    if (azure) return azure;

    const gcp = parseGCPAuditLog(obj);
    if (gcp) return gcp;

    const cloudflare = parseCloudflare(obj);
    if (cloudflare) return cloudflare;

    const edr = parseEDRJson(obj);
    if (edr) return edr;

    const sentinelone = parseSentinelOne(obj);
    if (sentinelone) return sentinelone;

    const carbonblack = parseCarbonBlack(obj);
    if (carbonblack) return carbonblack;

    const okta = parseOkta(obj);
    if (okta) return okta;

    const duo = parseDuo(obj);
    if (duo) return duo;

    // Elasticsearch before Zscaler: Elasticsearch has an 'event' object; Zscaler needs ClientIP
    const esAudit = parseElasticsearchAudit(obj);
    if (esAudit) return esAudit;

    const zscaler = parseZscaler(obj);
    if (zscaler) return zscaler;

    // Mimecast before MessageTrace: Mimecast uses lowercase camelCase sender/recipient + route field
    const mimecast = parseMimecast(obj);
    if (mimecast) return mimecast;

    const msgTrace = parseMessageTrace(obj);
    if (msgTrace) return msgTrace;

    const o365 = parseOffice365(obj);
    if (o365) return o365;

    const proofpoint = parseProofpoint(obj);
    if (proofpoint) return proofpoint;

    const mongodb = parseMongoDB(obj);
    if (mongodb) return mongodb;

    const azureAD = parseAzureADSignIn(obj);
    if (azureAD) return azureAD;

    const guardduty = parseGuardDuty(obj);
    if (guardduty) return guardduty;

    const awsWaf = parseAWSWAF(obj);
    if (awsWaf) return awsWaf;

    const gworkspace = parseGoogleWorkspace(obj);
    if (gworkspace) return gworkspace;

    const unifi = parseUniFi(obj);
    if (unifi) return unifi;

    const imperva = parseImperva(obj);
    if (imperva) return imperva;

    const akamai = parseAkamai(obj);
    if (akamai) return akamai;


    const trendmicro = parseTrendMicro(obj);
    if (trendmicro) return trendmicro;

    const eset = parseESET(obj);
    if (eset) return eset;

    const sophosCentral = parseSophosCentral(obj);
    if (sophosCentral) return sophosCentral;

    // OneLogin must be after Suricata's stricter checks — Suricata now requires src_ip/dest_ip/alert/proto
    const onelogin = parseOneLogin(obj);
    if (onelogin) return onelogin;

    // Suricata comes after OneLogin — needs event_type + network context (src_ip/dest_ip)
    const suricata = parseSuricataEVE(obj);
    if (suricata) return suricata;

    const mcafeeJson = parseMcAfeeJSON(obj);
    if (mcafeeJson) return mcafeeJson;

    const container = parseContainerLog(obj);
    if (container) return container;

    const wazuh = parseWazuh(obj);
    if (wazuh) return wazuh;

    const vault = parseVaultAudit(obj);
    if (vault) return vault;

    // Cisco Umbrella before generic — needs action + domain + identities
    const umbrella = parseCiscoUmbrella(obj);
    if (umbrella) return umbrella;

    // Cisco AMP — needs event_type + computer.hostname + computer.ip_addresses
    const amp = parseCiscoAMP(obj);
    if (amp) return amp;

    // Cortex XDR — needs endpoint_id + event_type + actor_process_image_name
    const cortex = parseCortexXDR(obj);
    if (cortex) return cortex;

    // Cylance — needs DeviceName + (SHA256 or FilePath)
    const cylance = parseCylance(obj);
    if (cylance) return cylance;

    // Cybereason — needs malopId + suspicion
    const cybereason = parseCybereason(obj);
    if (cybereason) return cybereason;

    // Malwarebytes — needs computerName + threatName/actionType
    const malwarebytes = parseMalwarebytes(obj);
    if (malwarebytes) return malwarebytes;

    // Tenable / Nessus — needs pluginID + ip
    const tenable = parseTenable(obj);
    if (tenable) return tenable;

    // Qualys VMDR — needs QID + Title + IP
    const qualys = parseQualys(obj);
    if (qualys) return qualys;

    // Rapid7 InsightVM — needs vulnerabilityId + ipAddress
    const rapid7 = parseRapid7(obj);
    if (rapid7) return rapid7;

    // ExtraHop — needs risk_score + categories + title
    const extrahop = parseExtraHop(obj);
    if (extrahop) return extrahop;

    // Darktrace — needs pbid + score + device
    const darktrace = parseDarktrace(obj);
    if (darktrace) return darktrace;

    // Netskope CASB — needs app + risk_level_id + type
    const netskope = parseNetskope(obj);
    if (netskope) return netskope;

    // GitLab Audit — needs author_name + entity_type + action
    const gitlab = parseGitLabAudit(obj);
    if (gitlab) return gitlab;

    // PingFederate — needs @product + @version + tracking.id
    const pingfed = parsePingFederate(obj);
    if (pingfed) return pingfed;

    // JumpCloud — needs id + organization + event_type
    const jumpcloud = parseJumpCloud(obj);
    if (jumpcloud) return jumpcloud;

    // Azure Firewall — needs category + operationName + properties.destinationIp
    const azfw = parseAzureFirewall(obj);
    if (azfw) return azfw;

    // Prisma Cloud — needs id + policy.policyType + alert.status
    const prisma = parsePrismaCloud(obj);
    if (prisma) return prisma;

    // Dragos OT — needs id + artifact.type + activity.type
    const dragos = parseDragos(obj);
    if (dragos) return dragos;

    // Claroty OT — needs id + protocol + site_id
    const claroty = parseClaroty(obj);
    if (claroty) return claroty;

    // Nozomi Networks — needs id + risk_score + network_name
    const nozomi = parseNozomi(obj);
    if (nozomi) return nozomi;

    // GitHub Enterprise Audit Log — needs action + actor + (repo or org)
    const ghEnterprise = parseGitHubAudit(obj);
    if (ghEnterprise) return ghEnterprise;

    // Azure DevOps — needs actorDisplayName + category + operationType
    const azDevOps = parseAzureDevOps(obj);
    if (azDevOps) return azDevOps;

    // Microsoft Intune MDM — needs auditEventType + activityResult
    const intune = parseMicrosoftIntune(obj);
    if (intune) return intune;

    // Jamf Pro — needs component + action + (computer or device)
    const jamf = parseJamf(obj);
    if (jamf) return jamf;

    // Kong Gateway — needs request.url + response.status + service.name
    const kong = parseKongGateway(obj);
    if (kong) return kong;

    // AWS Security Hub — needs SchemaVersion=2018-10-08 + Title
    const awsSecHub = parseAWSSecurityHub(obj);
    if (awsSecHub) return awsSecHub;

    // GCP Security Command Center — needs category + state + name with "findings"
    const gcpScc = parseGCPSCC(obj);
    if (gcpScc) return gcpScc;

    // Bitdefender GravityZone — needs computer_name + module (AV/EDR)
    const bitdefender = parseBitdefender(obj);
    if (bitdefender) return bitdefender;

    // Vectra AI NDR — needs threat + certainty + (src_ip or host_ip)
    const vectra = parseVectra(obj);
    if (vectra) return vectra;

    // Lacework CSPM — needs ALERT_ID + ALERT_TYPE + SEVERITY
    const lacework = parseLacework(obj);
    if (lacework) return lacework;

    // Aqua Security — needs vulnerability_id+severity+image OR type=alert+container_id
    const aqua = parseAqua(obj);
    if (aqua) return aqua;

    // Snyk — needs id starting with SNYK- + severity + packageName
    const snyk = parseSnyk(obj);
    if (snyk) return snyk;

    // Tanium — needs computer_name + event_type + (intel_type or finding_type)
    const tanium = parseTanium(obj);
    if (tanium) return tanium;

    // Illumio microsegmentation — needs pce_fqdn + event_type
    const illumio = parseIllumio(obj);
    if (illumio) return illumio;

    // SailPoint IdentityNow — needs action + created + target.name or actor.name
    const sailpoint = parseSailPoint(obj);
    if (sailpoint) return sailpoint;

    // Corelight NDR — needs _path + uid + _system_name (Zeek-derived)
    const corelight = parseCorelight(obj);
    if (corelight) return corelight;

    // Secureworks Taegis XDR — needs alert_type + sensor_types[]
    const secureworks = parseSecureworks(obj);
    if (secureworks) return secureworks;

    // Exabeam UEBA — needs eventType + riskScore + (sessionId or user)
    const exabeam = parseExabeam(obj);
    if (exabeam) return exabeam;

    // Stamus Networks IDS — needs alert.signature + event_type=alert + src_ip
    const stamus = parseStamus(obj);
    if (stamus) return stamus;

    // Falco JSON — needs rule + priority + output + (output_fields or time)
    const falcoJson = parseFalcoJson(obj);
    if (falcoJson) return falcoJson;

    // Sysdig Secure — needs policyName + severity + (containerId or hostName)
    const sysdig = parseSysdig(obj);
    if (sysdig) return sysdig;

    // Twistlock / Prisma Cloud Compute — needs category + attackTechniques[]
    const twistlock = parseTwistlock(obj);
    if (twistlock) return twistlock;

    // OPA / Gatekeeper policy — needs decision_id+input+result OR violatingResource+constraint
    const opa = parseOPAGatekeeper(obj);
    if (opa) return opa;

    // Salesforce Event Monitoring — needs EVENT_TYPE + USER_ID + CLIENT_IP
    const salesforce = parseSalesforce(obj);
    if (salesforce) return salesforce;

    // IBM QRadar offense — needs offense_id + description + severity
    const qradar = parseQRadar(obj);
    if (qradar) return qradar;

    // Securonix UEBA — needs policyname + riskscore + resourceusername
    const securonix = parseSecuronix(obj);
    if (securonix) return securonix;

    // Snowflake security logs — needs USER_NAME + EVENT_TYPE + IS_SUCCESS
    const snowflake = parseSnowflake(obj);
    if (snowflake) return snowflake;

    // MISP threat intel — needs Event.id + Event.info + Event.threat_level_id
    const misp = parseMISP(obj);
    if (misp) return misp;

    // Teleport JSON — needs event + user + (addr.remote or server_id or namespace)
    const teleportJson = parseTeleportJson(obj);
    if (teleportJson) return teleportJson;

    // Osquery JSON diff — needs name + action=added|removed + hostIdentifier
    const osqueryJson = parseOsqueryJson(obj);
    if (osqueryJson) return osqueryJson;

    // Carbon Black Cloud — needs device_name + type + (threat_id or alert_id)
    const cbCloud = parseCarbonBlackCloud(obj);
    if (cbCloud) return cbCloud;

    // Rapid7 InsightIDR alerts — needs title + priority + investigation
    const insightIDR = parseInsightIDR(obj);
    if (insightIDR) return insightIDR;

    // StrongDM — needs datasource_name + actor.email
    const strongdm = parseStrongDM(obj);
    if (strongdm) return strongdm;

    // Terraform Cloud audit — needs type=audit_trail_event + attributes.actor
    const terraform = parseTerraformCloud(obj);
    if (terraform) return terraform;

    // Sumo Logic alert — needs AlertName + ResultCount + AlertCondition
    const sumo = parseSumoLogic(obj);
    if (sumo) return sumo;

    // Huntress MDR — needs headline + account_name + severity
    const huntress = parseHuntress(obj);
    if (huntress) return huntress;

    // Wiz CSPM — needs severity + status=OPEN|RESOLVED + resource + (type or control.name)
    const wiz = parseWiz(obj);
    if (wiz) return wiz;

    // Orca Security — needs state.alert_severity + asset + (subject or title)
    const orca = parseOrca(obj);
    if (orca) return orca;

    // Slack Enterprise Audit — needs action + actor.user.email + entity.type
    const slack = parseSlackAudit(obj);
    if (slack) return slack;

    // Box Events — needs type=event + event_type + created_by.login
    const box = parseBoxEvents(obj);
    if (box) return box;

    // Kubernetes Audit Log — needs kind=Event + apiVersion=audit.k8s.io + verb + user
    const k8sAudit = parseK8sAudit(obj);
    if (k8sAudit) return k8sAudit;

    // Microsoft Defender for Identity — needs Category + ExternalId + Severity + Entities
    const mdi = parseDefenderIdentity(obj);
    if (mdi) return mdi;

    // Azure Sentinel incidents — needs properties.severity + properties.title + properties.incidentNumber
    const sentinel = parseAzureSentinel(obj);
    if (sentinel) return sentinel;

    // Zscaler Private Access (ZPA) — needs SessionStatus + User + AppName + ClientPublicIp
    const zpa = parseZscalerZPA(obj);
    if (zpa) return zpa;

    // Cortex XSOAR / Demisto JSON — needs Type=playbook|task|incident + Status
    const xsoarJson = parseXSOARJson(obj);
    if (xsoarJson) return xsoarJson;

    // PingOne JSON — needs type + actors + id + createdAt
    const pingOneJson = parsePingOneJson(obj);
    if (pingOneJson) return pingOneJson;

    // Rubrik CDM — needs objectType + eventType + status + (eventId or objectName)
    const rubrik = parseRubrik(obj);
    if (rubrik) return rubrik;

    // Netflow enriched JSON — needs src_addr + dst_addr + proto + (bytes or packets)
    const netflowJson = parseNetflowJson(obj);
    if (netflowJson) return netflowJson;

    // Cisco ThousandEyes — needs alertName + severity + type + (permalink or testId)
    const thousandEyes = parseThousandEyes(obj);
    if (thousandEyes) return thousandEyes;

    // AppDynamics APM — needs eventType + application + severity + (tier or node)
    const appDynamics = parseAppDynamics(obj);
    if (appDynamics) return appDynamics;

    // New Relic APM/observability — needs appName + eventType + accountId
    const newRelic = parseNewRelic(obj);
    if (newRelic) return newRelic;

    // Datadog security signals — needs attributes.title + attributes.severity + attributes.rule
    const datadog = parseDatadog(obj);
    if (datadog) return datadog;

    // Splunk HEC JSON — needs sourcetype + host + event (object or string)
    const splunkHEC = parseSplunkHEC(obj);
    if (splunkHEC) return splunkHEC;

    // PagerDuty webhook — needs incident.id + incident.urgency + event
    const pagerduty = parsePagerDuty(obj);
    if (pagerduty) return pagerduty;

    // Atlassian Jira/Confluence audit — needs type + affectedObject + author
    const atlassian = parseAtlassian(obj);
    if (atlassian) return atlassian;

    // Workday HCM — needs signon.sysAccount + signon.networkAddress
    const workday = parseWorkday(obj);
    if (workday) return workday;

    // ServiceNow — needs number=INC*/CHG*/PRB* + category + severity
    const servicenow = parseServiceNow(obj);
    if (servicenow) return servicenow;

    // Cisco SecureX / XDR — needs observable + disposition + type=judgement|verdict
    const securex = parseCiscoSecureX(obj);
    if (securex) return securex;

    // Cato Networks SASE JSON — needs event_type + account_id + (src_ip or dst_ip)
    const catoJson = parseCatoJson(obj);
    if (catoJson) return catoJson;

    // Nutanix Prism JSON — needs operationType + entityType + clusterUuid
    const nutanixJson = parseNutanixJson(obj);
    if (nutanixJson) return nutanixJson;

    // Google Chronicle detection — needs detection.ruleName + type=RULE_DETECTION
    const chronicle = parseChronicle(obj);
    if (chronicle) return chronicle;

    // Tenable.io cloud API — needs plugin.name + severity + asset.ipv4
    const tenableCloud = parseTenableCloud(obj);
    if (tenableCloud) return tenableCloud;

    // Cribl log pipeline — needs channel=cribl or cribl_host + message
    const cribl = parseCribl(obj);
    if (cribl) return cribl;

    // Elastic Security alerts — needs kibana.alert.rule.name + kibana.alert.severity
    const elasticSecurity = parseElasticSecurity(obj);
    if (elasticSecurity) return elasticSecurity;

    // Abnormal Security BEC/email — needs threatId + attackType + severity
    const abnormal = parseAbnormalSecurity(obj);
    if (abnormal) return abnormal;

    // Area 1 / Cloudflare Email Security — needs alert.type=BEC|PHISHING + score + sender
    const area1 = parseArea1(obj);
    if (area1) return area1;

    // Microsoft Teams compliance — needs Workload=MicrosoftTeams + Operation + UserId
    const msTeams = parseMSTeams(obj);
    if (msTeams) return msTeams;

    // Google Drive audit — needs kind=admin#reports#activity + actor.email + drive in applicationName
    const googleDrive = parseGoogleDrive(obj);
    if (googleDrive) return googleDrive;

    // Dropbox Business — needs events[].event_type.description + events[].actor
    const dropbox = parseDropbox(obj);
    if (dropbox) return dropbox;

    // Cisco Webex JSON — needs actorEmail + eventType + orgId
    const webexJson = parseCiscoWebexJson(obj);
    if (webexJson) return webexJson;

    // Okta v2 system log — needs eventType + actor.alternateId + client.ipAddress + uuid + published
    const oktaV2 = parseOktaV2(obj);
    if (oktaV2) return oktaV2;

    // Proofpoint TAP — needs GUID + classification + recipients[] + severity
    const proofpointTAP = parseProofpointTAP(obj);
    if (proofpointTAP) return proofpointTAP;

    // Mimecast JSON SIEM — needs type=MTA|AV|SPAM + senderAddress + recipientAddress
    const mimecastJson = parseMimecastJson(obj);
    if (mimecastJson) return mimecastJson;

    // Juniper Mist JSON — needs type + site_name + mac + (ap or site_id)
    const juniperMistJson = parseJuniperMistJson(obj);
    if (juniperMistJson) return juniperMistJson;

    // Forescout JSON — needs ip + policy_name + action + (host_name or mac_address)
    const forescoutJson = parseForescoutJson(obj);
    if (forescoutJson) return forescoutJson;

    // Tines SOAR — needs type=story_run + status + story_name
    const tines = parseTines(obj);
    if (tines) return tines;

    // Swimlane SOAR — needs applicationId + status + type=case|record|action
    const swimlane = parseSwimlaneSoar(obj);
    if (swimlane) return swimlane;

    // Global Protect JSON — needs type=globalprotect + user + srcip
    const gpJson = parseGlobalProtectJson(obj);
    if (gpJson) return gpJson;

    // CrowdStrike Humio / LogScale — needs @type=Alert|Detection + @timestamp + rule
    const humio = parseHumio(obj);
    if (humio) return humio;

    // Obsidian Security SSPM — needs type=threat|policy|anomaly + app + user.email
    const obsidian = parseObsidian(obj);
    if (obsidian) return obsidian;

    // ── Batch 34 JSON parsers — SAST/DAST, DevSecOps, Observability ─────────────

    // Checkmarx SAST JSON — needs query.name + severity + status
    const checkmarx = parseCheckmarxJson(obj);
    if (checkmarx) return checkmarx;

    // Veracode JSON — needs issue_summary + severity (numeric)
    const veracode = parseVeracode(obj);
    if (veracode) return veracode;

    // SonarQube JSON — needs rule + severity + type + component
    const sonarqube = parseSonarQube(obj);
    if (sonarqube) return sonarqube;

    // Fortify SSC JSON — needs kingdom + issueType + friority + analyzer
    const fortify = parseFortifySSC(obj);
    if (fortify) return fortify;

    // Contrast Security JSON — needs rule_name + severity + application.name
    const contrast = parseContrastSecurity(obj);
    if (contrast) return contrast;

    // GitHub Advanced Security JSON — needs alert.rule.id + alert.state + repository
    const ghas = parseGitHubAdvancedSecurity(obj);
    if (ghas) return ghas;

    // GitGuardian JSON — needs detector_name + type + repository
    const gitguardian = parseGitGuardian(obj);
    if (gitguardian) return gitguardian;

    // Trivy scan JSON — needs Results[].Vulnerabilities[]
    const trivy = parseTrivyJson(obj);
    if (trivy) return trivy;

    // Dynatrace JSON — needs problemId + severity + title + status
    const dynatrace = parseDynatrace(obj);
    if (dynatrace) return dynatrace;

    // Jira webhook JSON — needs issue.key + issue.fields.summary
    const jira = parseJiraWebhook(obj);
    if (jira) return jira;

    // Mend/WhiteSource SCA JSON — needs vulnerability.name + product.name + library
    const mend = parseMend(obj);
    if (mend) return mend;

    // ── Batch 33 JSON parsers — Email Security, PAM, Identity, Cloud Security ──

    // Proofpoint TAP JSON — needs threatType/classification + sender or messagesDelivered
    const ppTap = parseProofpointTAPJson(obj);
    if (ppTap) return ppTap;

    // BeyondTrust PM JSON — needs policy_name + session_id/status
    const beyondtrust = parseBeyondTrustJson(obj);
    if (beyondtrust) return beyondtrust;

    // GCP Security Command Center JSON — needs finding.category + finding.severity
    const gcpSccB33 = parseGCPSecurityCommandCenter(obj);
    if (gcpSccB33) return gcpSccB33;

    // Ping Identity JSON — needs event.type + event.result + event.subject
    const pingId = parsePingIdentityJson(obj);
    if (pingId) return pingId;

    // OneLogin detailed JSON — needs event_type_id + user_name
    const oneloginJson = parseOneLoginJson(obj);
    if (oneloginJson) return oneloginJson;

    // ── Batch 32 JSON parsers — SOAR, Threat Intelligence, Dark Web ────────

    // Siemplify / Chronicle SOAR JSON — needs caseId + severity + status + ruleName
    const siemplifyJson = parseSiemplifyJson(obj);
    if (siemplifyJson) return siemplifyJson;

    // Torq workflow JSON — needs workflow_id/workflow_name + trigger + status
    const torqJson = parseTorqJson(obj);
    if (torqJson) return torqJson;

    // IBM Resilient SOAR JSON — needs id(number) + name + severity_code/severity + status
    const ibmResilientJson = parseIBMResilientJson(obj);
    if (ibmResilientJson) return ibmResilientJson;

    // Flashpoint threat intel JSON — needs alert_type + sources + severity + created_at
    const flashpointJson = parseFlashpointJson(obj);
    if (flashpointJson) return flashpointJson;

    // Cybersixgill dark web JSON — needs alert_name + threat_type + site + severity
    const cybersixgillJson = parseCybersixgillJson(obj);
    if (cybersixgillJson) return cybersixgillJson;

    // Anomali ThreatStream JSON — needs itype + value + confidence(number)
    const anomaliJson = parseAnomaliJson(obj);
    if (anomaliJson) return anomaliJson;

    // ThreatQ JSON — needs type + value + score(number) + sources/attributes
    const threatQJson = parseThreatQJson(obj);
    if (threatQJson) return threatQJson;

    // ZeroFox social media threat JSON — needs alert_id(number) + entity_name + network
    const zeroFoxJson = parseZeroFoxJson(obj);
    if (zeroFoxJson) return zeroFoxJson;

    // ── Batch 31 JSON parsers — IoT/OT Security, NAC, Breach Simulation ────

    // Armis API alert JSON — needs title + severity + device.name/ipAddress + category
    const armisJson = parseArmisJson(obj);
    if (armisJson) return armisJson;

    // Asimily medical IoT JSON — needs alert_type + device + severity/risk_score
    const asimilyJson = parseAsimilyJson(obj);
    if (asimilyJson) return asimilyJson;

    // FortiNAC JSON — needs event_type/nac_event + mac/host_name + action/policy
    const fortinacJson = parseFortinacJson(obj);
    if (fortinacJson) return fortinacJson;

    // Trellix NX JSON — needs alert_type + severity + src_ip + malware/signature
    const trellixNXJson = parseTrellixNXJson(obj);
    if (trellixNXJson) return trellixNXJson;

    // Orca Security JSON — needs type_string + state.severity + asset_id/cloud_provider
    const orcaSecurityJson = parseOrcaSecurityJson(obj);
    if (orcaSecurityJson) return orcaSecurityJson;

    // AttackIQ BAS JSON — needs scenario_name/test_name + result + technique_id
    const attackIQJson = parseAttackIQJson(obj);
    if (attackIQJson) return attackIQJson;

    // SafeBreach JSON — needs test_name + result + tactic/technique/attack_surface
    const safeBreachJson = parseSafeBreachJson(obj);
    if (safeBreachJson) return safeBreachJson;

    // Mandiant JSON — needs indicator/alert_type + confidence/threat_rating + id
    const mandiantJson = parseMandiantJson(obj);
    if (mandiantJson) return mandiantJson;

    // ── Batch 30 JSON parsers — Data Governance, IGA, Asset Management ────

    // Varonis DatAlert JSON — needs alert_name/rule_name + user_name/by_user + severity
    const varonisJson = parseVaronisJson(obj);
    if (varonisJson) return varonisJson;

    // Netwrix Auditor JSON — needs ObjectType + Action + Who + Where
    const netwrixJson = parseNetwrixJson(obj);
    if (netwrixJson) return netwrixJson;

    // IBM Guardium JSON — needs policyName/categoryName + dbUser + serverHostname
    const ibmGuardiumJson = parseIBMGuardiumJson(obj);
    if (ibmGuardiumJson) return ibmGuardiumJson;

    // Silverfort JSON — needs resource + risk_level + user/user_upn + action
    const silverfortJson = parseSilverfortJson(obj);
    if (silverfortJson) return silverfortJson;

    // Saviynt IGA JSON — needs task_type + username + endpoint
    const saviyntJson = parseSaviyntJson(obj);
    if (saviyntJson) return saviyntJson;

    // Bitsight security rating JSON — needs rating/finding_type + company + severity
    const bitsightJson = parseBitsightJson(obj);
    if (bitsightJson) return bitsightJson;

    // Axonius asset management JSON — needs compliance_status/policy_name + asset_type
    const axoniusJson = parseAxoniusJson(obj);
    if (axoniusJson) return axoniusJson;

    // RunZero network discovery JSON — needs change_type + asset.addresses/name
    const runZeroJson = parseRunZeroJson(obj);
    if (runZeroJson) return runZeroJson;

    // ── Batch 29 JSON parsers — Microsoft Cloud Security Products ──────────

    // MCAS alert JSON — needs activityId/alertId + severity + user.userName/policyId
    const mcasAlert = parseMCASAlert(obj);
    if (mcasAlert) return mcasAlert;

    // M365 Defender incident JSON — needs incidentId(number) + displayName + severity
    const m365DefenderIncident = parseM365DefenderIncident(obj);
    if (m365DefenderIncident) return m365DefenderIncident;

    // Microsoft Purview DLP JSON — needs Operation=DlpRuleMatch + PolicyName
    const purviewDLP = parseMicrosoftPurview(obj);
    if (purviewDLP) return purviewDLP;

    // Entra ID Protection risk detection JSON — needs riskEventType + riskLevel + userPrincipalName
    const entraIDProtection = parseEntraIDProtection(obj);
    if (entraIDProtection) return entraIDProtection;

    // SharePoint Online audit JSON — needs Workload=SharePoint/OneDrive + Operation + ObjectId
    const sharePointAudit = parseSharePointAudit(obj);
    if (sharePointAudit) return sharePointAudit;

    // Exchange Online Protection alert JSON — needs MessageId/NetworkMessageId + SenderAddress + ThreatName
    const eopAlert = parseEOPAlert(obj);
    if (eopAlert) return eopAlert;

    // Azure Logic Apps audit JSON — needs resourceId with WORKFLOWS + operationName
    const azureLogicApps = parseAzureLogicApps(obj);
    if (azureLogicApps) return azureLogicApps;

    // Power Platform audit JSON — needs Workload=MicrosoftFlow/PowerApps + Operation + UserId
    const powerPlatformAudit = parsePowerPlatformAudit(obj);
    if (powerPlatformAudit) return powerPlatformAudit;

    // ── Batch 28 JSON parsers — Windows Security Event formats ──────────────

    // NXLog Windows Event JSON — needs EventID(number) + Channel/SourceName + EventData
    const nxlogWinEvent = parseNXLogWindowsEvent(obj);
    if (nxlogWinEvent) return nxlogWinEvent;

    // Elastic Agent / Winlogbeat ECS Windows event — needs event.code + winlog.channel + winlog.event_data
    const elasticAgentWin = parseElasticAgentWindowsEvent(obj);
    if (elasticAgentWin) return elasticAgentWin;

    // Microsoft Sentinel SecurityEvent — needs EventID(number) + Computer + Activity + Account
    const sentinelSecEvent = parseMicrosoftSentinelSecurityEvent(obj);
    if (sentinelSecEvent) return sentinelSecEvent;

    // Windows Defender JSON — needs ThreatName/ThreatID + ComputerName + SeverityName/ActionName
    const winDefenderJson = parseWindowsDefenderJson(obj);
    if (winDefenderJson) return winDefenderJson;

    // Windows RDP event JSON — needs EventID in RDP set + IpAddress/ClientAddress/SessionID
    const winRDPEvent = parseWindowsRDPEvent(obj);
    if (winRDPEvent) return winRDPEvent;

    // Windows Service event JSON — needs EventID in {4697,7045,7040} + ServiceName
    const winServiceEvent = parseWindowsServiceEvent(obj);
    if (winServiceEvent) return winServiceEvent;

    // Windows Scheduled Task event JSON — needs EventID in {4698-4702} + TaskName
    const winSchedTaskEvent = parseWindowsScheduledTaskEvent(obj);
    if (winSchedTaskEvent) return winSchedTaskEvent;

    // Windows GPO event JSON — needs EventID in {4819,6144,6145} + Computer
    const winGPOEvent = parseWindowsGPOEvent(obj);
    if (winGPOEvent) return winGPOEvent;

    // ── Batch 27 JSON parsers — More Endpoint & Email Security ──────────────

    // Harfanglab EDR JSON — needs agent_id + rule.name + rule.score/process.name
    const harfanglabJson = parseHarfanglabJson(obj);
    if (harfanglabJson) return harfanglabJson;

    // Cynet 360 JSON — needs alert_type + endpoint_name + threat_name/cynet_id
    const cynet360Json = parseCynet360Json(obj);
    if (cynet360Json) return cynet360Json;

    // Blackpoint Cyber MDR JSON — needs incident_id + threat_type + endpoint/hostname
    const blackpointCyberJson = parseBlackpointCyberJson(obj);
    if (blackpointCyberJson) return blackpointCyberJson;

    // Check Point Harmony Endpoint JSON — needs blade=Anti-Bot|Anti-Virus|Threat Emulation + protection_name
    const checkPointHarmonyJson = parseCheckPointHarmonyJson(obj);
    if (checkPointHarmonyJson) return checkPointHarmonyJson;

    // Sublime Security JSON — needs rule.name + action + message.from.email/sender
    const sublimeSecurityJson = parseSublimeSecurityJson(obj);
    if (sublimeSecurityJson) return sublimeSecurityJson;

    // Cofense Triage JSON — needs report_id + threat_type + reporter/reporter_email
    const cofenseJson = parseCofenseJson(obj);
    if (cofenseJson) return cofenseJson;

    // Ironscales JSON — needs incident_id + threat_type + mailbox/recipient
    const ironscalesJson = parseIronscalesJson(obj);
    if (ironscalesJson) return ironscalesJson;

    // Sekoia.io XDR JSON — needs rule.uuid + rule.name + severity/status
    const sekoiaIOJson = parseSekoiaIOJson(obj);
    if (sekoiaIOJson) return sekoiaIOJson;

    // ── Batch 26 JSON parsers — Endpoint Security ────────────────────────────

    // CrowdStrike Falcon Streaming API JSON — needs metadata.eventType + event.ComputerName
    const crowdStrikeFalconJson = parseCrowdStrikeFalconJson(obj);
    if (crowdStrikeFalconJson) return crowdStrikeFalconJson;

    // CrowdStrike Spotlight JSON — needs cve.id starting with CVE- + host_info.hostname + status
    const crowdStrikeSpotlightJson = parseCrowdStrikeSpotlightJson(obj);
    if (crowdStrikeSpotlightJson) return crowdStrikeSpotlightJson;

    // CrowdStrike Identity Protection JSON — needs alertType + identity.primaryDisplayName + riskScore
    const crowdStrikeIdentityJson = parseCrowdStrikeIdentityJson(obj);
    if (crowdStrikeIdentityJson) return crowdStrikeIdentityJson;

    // Cortex XDR alert JSON — needs alert_id + name + severity + endpoint_name/host_ip
    const cortexXDRJson = parseCortexXDRJson(obj);
    if (cortexXDRJson) return cortexXDRJson;

    // Trellix EDR JSON — needs ruleName + deviceName + deviceIp + severity=s1-s5
    const trellixEDRJson = parseTrellixEDR(obj);
    if (trellixEDRJson) return trellixEDRJson;

    // Trellix Helix / XDR JSON — needs rule_name + event_type + severity + status
    const trellixHelixJson = parseTrellixHelixJson(obj);
    if (trellixHelixJson) return trellixHelixJson;

    // Morphisec MTD JSON — needs alert_type + host + status=blocked|detected
    const morphisecJson = parseMorphisecJson(obj);
    if (morphisecJson) return morphisecJson;

    // Velociraptor DFIR JSON — needs client_id starting with C. + flow_id + artifact
    const velociraptorJson = parseVelociraptorJson(obj);
    if (velociraptorJson) return velociraptorJson;

    // ── Batch 25 JSON parsers ────────────────────────────────────────────────

    // GCP Cloud Armor JSON — needs jsonPayload.securityPolicy + outcomeReason
    const gcpCloudArmorJson = parseGCPCloudArmorJson(obj);
    if (gcpCloudArmorJson) return gcpCloudArmorJson;

    // MongoDB Atlas audit JSON — needs atype + param.user + param.db + ts.$date
    const mongoAtlasJson = parseMongoDBAtlasJson(obj);
    if (mongoAtlasJson) return mongoAtlasJson;

    // MySQL Enterprise Audit JSON — needs class=connection|query + event + account.user
    const mysqlAuditJson = parseMySQLAuditJson(obj);
    if (mysqlAuditJson) return mysqlAuditJson;

    // PostgreSQL pgAudit JSON — needs type=SESSION|OBJECT + subtype + role
    const pgAuditJson = parsePostgreSQLAuditJson(obj);
    if (pgAuditJson) return pgAuditJson;

    // GCP Cloud Run request JSON — needs resource.type=cloud_run_revision + httpRequest.status
    const gcpCloudRunJson = parseGCPCloudRun(obj);
    if (gcpCloudRunJson) return gcpCloudRunJson;

    // MSSQL Extended Events JSON — needs name=sql_statement|login_failed + server_principal_name
    const mssqlExtEventsJson = parseMSSQLExtEventsJson(obj);
    if (mssqlExtEventsJson) return mssqlExtEventsJson;

    // Grafana Loki push batch JSON — needs streams[].stream.job + streams[].values[]
    const lokiJson = parseGrafanaLokiJson(obj);
    if (lokiJson) return lokiJson;

    // OpenTelemetry span JSON (OTLP) — needs resourceSpans[].scopeSpans[].spans[]
    const otelJson = parseOpenTelemetryJson(obj);
    if (otelJson) return otelJson;

    // ── Batch 24 JSON parsers ────────────────────────────────────────────────

    // Kaspersky KSC/KES event JSON — needs computer + event + detectionResult
    const kasperskyJson = parseKasperskyJson(obj);
    if (kasperskyJson) return kasperskyJson;

    // AWS Macie finding JSON — needs type starting with SensitiveData: + severity.description
    const awsMacieJson = parseAWSMacieJson(obj);
    if (awsMacieJson) return awsMacieJson;

    // AWS Inspector v2 finding JSON — needs findingArn + type=PACKAGE_VULNERABILITY + severity
    const awsInspectorJson = parseAWSInspectorJson(obj);
    if (awsInspectorJson) return awsInspectorJson;

    // AWS Network Firewall alert JSON — needs firewall_name + event.alert.action
    const awsNFWJson = parseAWSNetworkFirewallJson(obj);
    if (awsNFWJson) return awsNFWJson;

    // Azure Key Vault diagnostic JSON — needs operationName=SecretGet|KeyCreate + resultType
    const azureKVJson = parseAzureKeyVaultJson(obj);
    if (azureKVJson) return azureKVJson;

    // Azure Front Door WAF JSON — needs properties.clientIp + properties.action=Block|Log
    const azureFDJson = parseAzureFrontDoorJson(obj);
    if (azureFDJson) return azureFDJson;

    // Cisco FMC event JSON — needs eventType=Intrusion|Connection|Malware + srcIp
    const ciscoFMCJson = parseCiscoFMCJson(obj);
    if (ciscoFMCJson) return ciscoFMCJson;

    // CloudFront real-time log JSON — needs c-ip + cs-method + cs-host + sc-status
    const cloudFrontJson = parseCloudFrontJson(obj);
    if (cloudFrontJson) return cloudFrontJson;

    // ── Batch 23 JSON parsers ────────────────────────────────────────────────

    // AlgoSec firewall change analysis — needs changeRequestId + deviceName + riskLevel
    const algoSec = parseAlgoSec(obj);
    if (algoSec) return algoSec;

    // FireMon Security Intelligence rule analysis — needs ruleId + device + risk/violations
    const fireMon = parseFireMon(obj);
    if (fireMon) return fireMon;

    // Rapid7 InsightVM / Nexpose scan result — needs type=site-scan + vulnerabilities.critical
    const insightVM = parseInsightVM(obj);
    if (insightVM) return insightVM;

    // OpenStack Keystone CADF audit — needs typeURI containing cloud/audit + action + outcome
    const osKeystoneJson = parseOpenStackKeystoneJson(obj);
    if (osKeystoneJson) return osKeystoneJson;

    // Proxmox VE task JSON — needs upid starting with UPID: + type + status
    const proxmoxJson = parseProxmoxJson(obj);
    if (proxmoxJson) return proxmoxJson;

    // VMware vCenter event JSON — needs event_type ending in Event + userName + vm.name
    const vCenterJson = parseVMwarevCenter(obj);
    if (vCenterJson) return vCenterJson;

    // Cohesity DataProtect alert JSON — needs alertType + severity=kCritical|kWarning + alertState
    const cohesityJson = parseCohesityJson(obj);
    if (cohesityJson) return cohesityJson;

    // Nessus / Tenable.io scan summary JSON — needs scan_id + hosts[] + critical/high vuln counts
    const nessusScanJson = parseNessusScanJson(obj);
    if (nessusScanJson) return nessusScanJson;

    // ── Batch 22 JSON parsers ────────────────────────────────────────────────

    // Check Point CloudGuard/Harmony alert — needs blade + verdict=Malicious|Suspicious
    const cpCloudGuard = parseCheckPointCloudGuard(obj);
    if (cpCloudGuard) return cpCloudGuard;

    // Sophos Intercept X / EDR alert — needs endpoint_id + type starting with Event::Endpoint
    const sophosInterceptX = parseSophosInterceptX(obj);
    if (sophosInterceptX) return sophosInterceptX;

    // Winlogbeat / ECS Windows event — needs winlog.event_id + winlog.channel
    const winlogbeat = parseWinlogbeat(obj);
    if (winlogbeat) return winlogbeat;

    // Shodan host data — needs ip_str + ports[] (Array)
    const shodanHost = parseShodanHost(obj);
    if (shodanHost) return shodanHost;

    // Censys host data — needs ip + services[].port + services[].service_name
    const censysHost = parseCensysHost(obj);
    if (censysHost) return censysHost;

    // Pulsedive threat intel — needs indicator + type=ip|domain|url + risk level
    const pulsedive = parsePulsedive(obj);
    if (pulsedive) return pulsedive;

    // FortiSIEM incident JSON — needs incidentId + ruleName + status=active|cleared
    const fortiSIEMJson = parseFortiSIEMJson(obj);
    if (fortiSIEMJson) return fortiSIEMJson;

    // Microsoft Defender for Endpoint alert — needs machineId + computerDnsName + severity
    const msDefenderEP = parseMSDefenderEndpoint(obj);
    if (msDefenderEP) return msDefenderEP;

    // ── Batch 21 JSON parsers ────────────────────────────────────────────────

    // AbuseIPDB IP check — needs data.ipAddress + data.abuseConfidenceScore
    const abuseIPDB = parseAbuseIPDB(obj);
    if (abuseIPDB) return abuseIPDB;

    // GreyNoise IP context — needs ip + noise + classification
    const greyNoise = parseGreyNoise(obj);
    if (greyNoise) return greyNoise;

    // VirusTotal file/URL report — needs data.attributes.last_analysis_stats + data.type
    const virusTotal = parseVirusTotal(obj);
    if (virusTotal) return virusTotal;

    // AlienVault OTX pulse indicator — needs indicator + type + pulse_info.count
    const alienVaultOTX = parseAlienVaultOTX(obj);
    if (alienVaultOTX) return alienVaultOTX;

    // Oracle Cloud OCI audit event JSON — needs eventType starting with com.oraclecloud
    const ociAuditJson = parseOCIAuditJson(obj);
    if (ociAuditJson) return ociAuditJson;

    // Tencent Cloud CloudAudit event JSON — needs EventName + SourceIPAddress + ActionType
    const tencentCloudJson = parseTencentCloudJson(obj);
    if (tencentCloudJson) return tencentCloudJson;

    // IBM Cloud Activity Tracker event JSON — needs action + outcome + initiator.id + target.id
    const ibmCloudJson = parseIBMCloudJson(obj);
    if (ibmCloudJson) return ibmCloudJson;

    // Lookout Mobile Security alert JSON — needs deviceId + threat.name + platform=iOS|Android
    const lookout = parseLookout(obj);
    if (lookout) return lookout;

    // ── Batch 20 JSON parsers ────────────────────────────────────────────────

    // JFrog Xray vulnerability JSON — needs issues[].severity + artifacts[]
    const jfrogXrayJson = parseJFrogXrayJson(obj);
    if (jfrogXrayJson) return jfrogXrayJson;

    // Sonatype Nexus IQ policy violation JSON — needs applicationId + policyName + threatLevel(number)
    const sonatypeNexusJson = parseSonatypeNexusJson(obj);
    if (sonatypeNexusJson) return sonatypeNexusJson;

    // ── Batch 19 JSON parsers ────────────────────────────────────────────────

    // Zabbix alert — needs triggerName + hostName + severity
    const zabbixJson = parseZabbixJson(obj);
    if (zabbixJson) return zabbixJson;

    // Nagios/Icinga monitoring — needs state + host + message + type=SERVICE|HOST
    const nagiosJson = parseNagiosJson(obj);
    if (nagiosJson) return nagiosJson;

    // AWS Security Hub finding — needs SchemaVersion=2018-10-08 + Id + Severity
    const awsShFinding = parseAWSSecurityHubFinding(obj);
    if (awsShFinding) return awsShFinding;

    // Azure Defender for Cloud alert — needs AlertType + AlertName + CompromisedEntity
    const azureDefCloud = parseAzureDefenderCloud(obj);
    if (azureDefCloud) return azureDefCloud;

    // GCP Security Command Center finding — needs category + severity + resourceName + findings/ in name
    const gcpSccFinding = parseGCPSCCFinding(obj);
    if (gcpSccFinding) return gcpSccFinding;

    // DigitalOcean audit event — needs actor.name + action.type + action.resource_type
    const digitalOcean = parseDigitalOcean(obj);
    if (digitalOcean) return digitalOcean;

    // Linode/Akamai Cloud audit event — needs action + created + username + entity.type
    const linode = parseLinode(obj);
    if (linode) return linode;

    // Sumo Logic infrastructure alert — needs alertType + monitorType (excludes signalId/ruleId)
    const sumoInfra = parseSumoInfra(obj);
    if (sumoInfra) return sumoInfra;

    // ── Batch 18 JSON parsers ────────────────────────────────────────────────

    // SentinelOne EDR alert JSON — needs threatInfo.threatName + agentRealtimeInfo
    const s1Json = parseSentinelOneJson(obj);
    if (s1Json) return s1Json;

    // Qualys VMDR JSON — needs QID + SEVERITY(number) + IP
    const qualysJson = parseQualysJson(obj);
    if (qualysJson) return qualysJson;

    // Cisco Talos TI — needs indicator + type=domain|ip|url + threat_type
    const talos = parseCiscoTalos(obj);
    if (talos) return talos;

    // OpenCTI STIX — needs type=indicator|malware + name + created + x_opencti_score
    const opencti = parseOpenCTI(obj);
    if (opencti) return opencti;

    // PhishTank / URLhaus — needs url + submission_time + phish_detail_url|verified
    const phishtank = parsePhishTank(obj);
    if (phishtank) return phishtank;

    // Recorded Future TI — needs entity.type + risk.score + entity.name
    const recordedFuture = parseRecordedFuture(obj);
    if (recordedFuture) return recordedFuture;

    // ── Batch 17 JSON parsers ────────────────────────────────────────────────

    // Cisco Meraki MX dashboard event — needs occurredAt + network.name + type=security_event
    const merakiJson = parseCiscoMerakiJson(obj);
    if (merakiJson) return merakiJson;

    // Azure AD / Entra ID signin — needs userPrincipalName + ipAddress + createdDateTime
    const azureADJson = parseAzureADJson(obj);
    if (azureADJson) return azureADJson;

    // Zscaler ZIA — needs url + action=Allowed|Blocked + time (distinct from ZPA)
    const ziaJson = parseZscalerZIA(obj);
    if (ziaJson) return ziaJson;

    // Email threat (combined format) — needs threatId + attackType + messages[]
    const emailThreat = parseEmailThreat(obj);
    if (emailThreat) return emailThreat;

    // Stamus Networks (extended) — needs event_type=alert + alert.signature + alert.severity(number)
    const stamusNetworks = parseStamusNetworks(obj);
    if (stamusNetworks) return stamusNetworks;

    // ── Batch 16 JSON parsers ────────────────────────────────────────────────

    // AWS GuardDuty JSON — needs type=Category:Service/Sub + severity(number) + accountId
    const guardDutyJson = parseGuardDutyJson(obj);
    if (guardDutyJson) return guardDutyJson;

    // AWS Config compliance JSON — needs configRuleName + complianceType
    const awsConfigJson = parseAWSConfigJson(obj);
    if (awsConfigJson) return awsConfigJson;

    // GCP Cloud Audit Log JSON — needs protoPayload.methodName + logName=cloudaudit
    const gcpAuditJson = parseGCPAuditJson(obj);
    if (gcpAuditJson) return gcpAuditJson;

    // Cloudflare Logpush JSON — needs RayID + Action + ClientIP
    const cfLogpush = parseCloudflareLogpush(obj);
    if (cfLogpush) return cfLogpush;

    // Bug Bounty (HackerOne/Bugcrowd) — needs type=report + severity.rating + title
    const bugBounty = parseBugBounty(obj);
    if (bugBounty) return bugBounty;

    // Semgrep SAST — needs check_id + path + extra.severity
    const semgrep = parseSemgrep(obj);
    if (semgrep) return semgrep;

    // Container Scan (Anchore/Grype) — needs vulnerability.id=CVE-* + artifact.name
    const containerScan = parseContainerScan(obj);
    if (containerScan) return containerScan;

    // IaC Scan (KICS/Checkov) — needs check_id=CKV_* + check_result + file_path
    const iacScan = parseIaCScan(obj);
    if (iacScan) return iacScan;

    // ── Batch 15 JSON parsers ────────────────────────────────────────────────

    // Trend Micro Vision One / XDR — needs alertProvider + severity + model
    const tmXDR = parseTrendMicroXDR(obj);
    if (tmXDR) return tmXDR;

    // Microsoft Defender XDR — needs alertType + serviceSource + title
    const msDefXDR = parseMSDefenderXDR(obj);
    if (msDefXDR) return msDefXDR;

    // Deep Instinct — needs threat_severity + file_name + device_name + STATIC_ANALYSIS|BEHAVIORAL
    const deepInstinct = parseDeepInstinct(obj);
    if (deepInstinct) return deepInstinct;

    // IBM QRadar offense — needs offense_type(number) + severity(number) + description
    const qradarJson = parseQRadarJson(obj);
    if (qradarJson) return qradarJson;

    // Nessus / Tenable.sc — needs plugin_id + severity(number) + plugin_name + host.ip
    const nessus = parseNessusScan(obj);
    if (nessus) return nessus;

    // WithSecure / F-Secure Elements — needs engine=epProtection|epDetection + severity + device
    const withSecure = parseWithSecure(obj);
    if (withSecure) return withSecure;

    // ── Batch 14 JSON parsers ────────────────────────────────────────────────

    // Sophos XG JSON — needs type=Event::Firewall|ATP|IPS + date
    const sophosXGJson = parseSophosXGJson(obj);
    if (sophosXGJson) return sophosXGJson;

    // ExtraHop Reveal(x) JSON — needs risk_score + participants[] + categories[]
    const extraHopJson = parseExtraHopJson(obj);
    if (extraHopJson) return extraHopJson;

    // Vectra AI JSON — needs threat(number) + certainty(number) + src_ip|account_name
    const vectraJson = parseVectraJson(obj);
    if (vectraJson) return vectraJson;

    // ThreatLocker — needs type=*Blocked|Allowed + computer + application
    const threatlocker = parseThreatLocker(obj);
    if (threatlocker) return threatlocker;

    // CyberArk PAS — needs Type=CyberArk or PAMActionID + Username
    const cyberarkJson = parseCyberArkJson(obj);
    if (cyberarkJson) return cyberarkJson;

    // Deception (Attivo/Smokescreen) — needs attacker_ip + alert_type + severity
    const deception = parseDeception(obj);
    if (deception) return deception;

    // Sumo Logic CSE — needs signalId + ruleId + severity(number)
    const sumoCSE = parseSumoCSE(obj);
    if (sumoCSE) return sumoCSE;

    // ── Batch 13 JSON parsers ────────────────────────────────────────────────

    // AWS CloudWatch Logs JSON — needs @logGroup or logGroup + @message/message
    const cwJson = parseCloudWatchJson(obj);
    if (cwJson) return cwJson;

    // GitHub Actions CI audit — needs action=workflow_run.* + repository + created_at
    const ghActions = parseGitHubActions(obj);
    if (ghActions) return ghActions;

    // ArgoCD GitOps audit — needs project/app + argo in msg + time
    const argocd = parseArgoCD(obj);
    if (argocd) return argocd;

    // Sysdig Secure (Falco cloud — distinct from parseSysdig) — needs rule + priority + source=syscall|k8s_audit
    const sysdigSecure = parseSysdigSecure(obj);
    if (sysdigSecure) return sysdigSecure;

    // Panther SIEM — needs p_log_type + p_severity + p_rule_id
    const panther = parsePantherSIEM(obj);
    if (panther) return panther;

    // GELF before Traefik — GELF requires version + host + short_message
    const gelf = parseGELF(obj);
    if (gelf) return gelf;

    const traefik = parseTraefik(obj);
    if (traefik) return traefik;

    // Generic JSON fallback
    return {
      timestamp: obj.timestamp || obj.time || obj["@timestamp"] ? new Date(obj.timestamp || obj.time || obj["@timestamp"]) : new Date(),
      source: obj.source || obj.hostname || obj.host || obj.service || "json",
      level: normalizeLevel(obj.level || obj.severity || obj.log_level || "info"),
      category: obj.category || obj.type || obj.facility || "application",
      message: obj.message || obj.msg || obj.log || JSON.stringify(obj).substring(0, 500),
      sourceIp: obj.source_ip || obj.src_ip || obj.client_ip || obj.remote_addr || obj.ClientIP,
      destinationIp: obj.dest_ip || obj.dst_ip || obj.destination_ip,
      port: obj.port || obj.dst_port || obj.dest_port,
      protocol: obj.protocol || obj.proto,
      action: obj.action || obj.event_action,
      user: obj.user || obj.username || obj.user_name || obj.UserName,
      hostname: obj.hostname || obj.host || obj.computer || obj.MachineName,
      rawLine: line,
      parserUsed: "json",
    };
  } catch {
    return null;
  }
}

// ══════════════════════════════════════════════════════════════════════════════
// MASTER PARSER — tries all formats in priority order
// Custom parsers (user-defined) are tried FIRST, then built-in parsers.
// ══════════════════════════════════════════════════════════════════════════════

// Custom parser hook — set by customParserEngine.ts at startup
let _customParserHook: ((line: string, tenantId?: string) => NormalizedLog | null) | null = null;
let _builtInOverrideCheck: ((name: string) => boolean) | null = null;

export function setCustomParserHook(
  hook: (line: string, tenantId?: string) => NormalizedLog | null,
  overrideCheck: (name: string) => boolean,
): void {
  _customParserHook = hook;
  _builtInOverrideCheck = overrideCheck;
}

export function parseLogLine(line: string, tenantId?: string): NormalizedLog {
  const trimmed = line.trim();
  if (!trimmed) {
    return { timestamp: new Date(), source: "unknown", level: "info", category: "unknown", message: "", rawLine: line };
  }

  // 0. Custom parsers FIRST (user-defined, highest priority)
  if (_customParserHook) {
    const custom = _customParserHook(trimmed, tenantId);
    if (custom) return custom;
  }

  // 1. JSON first (most common in modern infra)
  if (trimmed.startsWith("{")) {
    const parsed = parseJSON(trimmed);
    if (parsed) return parsed;
  }

  // 2. CEF
  if (trimmed.includes("CEF:")) {
    const parsed = parseCEF(trimmed);
    if (parsed) return parsed;
  }

  // 3. LEEF
  if (trimmed.includes("LEEF:")) {
    const parsed = parseLEEF(trimmed);
    if (parsed) return parsed;
  }

  // 4. Syslog RFC 5424 (starts with <PRI>VERSION)
  if (/^<\d{1,3}>\d\s/.test(trimmed)) {
    const parsed = parseSyslog5424(trimmed);
    if (parsed) return parsed;
  }

  // 5. Syslog RFC 3164 (starts with <PRI>Mon)
  if (/^<\d{1,3}>\w{3}\s/.test(trimmed)) {
    const parsed = parseSyslog3164(trimmed);
    if (parsed) return parsed;
  }

  // 6a. Windows Sysmon XML — must be checked before generic Windows Event Log
  //     because Sysmon logs ARE Windows XML but require a specialized parser
  if (/Sysmon|Microsoft-Windows-Sysmon/i.test(trimmed)) {
    const sysmonParsed = parseSysmon(trimmed);
    if (sysmonParsed) return sysmonParsed;
  }

  // 6b. Windows Event Log (text or XML)
  if (/EventID|<Event |Security-Auditing/i.test(trimmed)) {
    const parsed = parseWindowsEventLog(trimmed);
    if (parsed) return parsed;
  }

  // 7. Palo Alto PAN-OS CSV
  if (/,TRAFFIC,|,THREAT,|,SYSTEM,/.test(trimmed)) {
    const parsed = parsePaloAlto(trimmed);
    if (parsed) return parsed;
  }

  // 8. Cisco syslog
  if (/%\w+-\d-\d+:/.test(trimmed)) {
    const parsed = parseCiscoSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 9. Fortinet (all products — FortiGate, FortiWeb, FortiMail, FortiEDR, etc.)
  if (/logid=|devname=.*type=|devid=F/.test(trimmed)) {
    const parsed = parseFortinet(trimmed);
    if (parsed) return parsed;
  }

  // 9b. McAfee / Trellix (ePO, ENS, EDR, DLP, NSM — XML/text syslog)
  if (/McAfee|Trellix|EPOEvent|ePO|ENS\s|VirusScan|MVISION|ThreatEvent/i.test(trimmed)) {
    const parsed = parseMcAfeeTrellix(trimmed);
    if (parsed) return parsed;
  }

  // 10. Linux auditd
  if (/^type=\w+\s+msg=audit/.test(trimmed)) {
    const parsed = parseAuditd(trimmed);
    if (parsed) return parsed;
  }

  // 11. AWS VPC Flow Logs
  if (/^\d+\s+\d{12}\s+eni-/.test(trimmed)) {
    const parsed = parseVPCFlowLog(trimmed);
    if (parsed) return parsed;
  }

  // 12. iptables/UFW/nftables
  if (/(iptables|nftables|UFW|IN=\w|OUT=\w)/.test(trimmed)) {
    const parsed = parseIptables(trimmed);
    if (parsed) return parsed;
  }

  // 13. Zeek/Bro TSV
  if (/^\d+\.\d+\t/.test(trimmed)) {
    const parsed = parseZeek(trimmed);
    if (parsed) return parsed;
  }

  // 14. macOS Unified Log
  if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+[+-]\d{4}/.test(trimmed)) {
  }

  // 15. Web access log (Apache/Nginx Combined)
  if (/^\d+\.\d+\.\d+\.\d+\s+\S+\s+\S+\s+\[/.test(trimmed)) {
    const parsed = parseWebAccessLog(trimmed);
    if (parsed) return parsed;
  }

  // 16. DNS server logs
  if (/query:|IN\s+(A|AAAA|MX|TXT|CNAME|NS)\b/.test(trimmed)) {
    const parsed = parseDNSLog(trimmed);
    if (parsed) return parsed;
  }

  // 17. DHCP logs
  if (/DHCP(ACK|OFFER|REQUEST|DISCOVER|RELEASE|NAK)/i.test(trimmed)) {
    const parsed = parseDHCPLog(trimmed);
    if (parsed) return parsed;
  }

  // 18. Database logs (PostgreSQL/MySQL)
  if (/^\d{4}-\d{2}-\d{2}.*\b(LOG|ERROR|WARNING|FATAL|PANIC):/.test(trimmed) || trimmed.startsWith("# Time:")) {
    const parsed = parseDatabaseLog(trimmed);
    if (parsed) return parsed;
  }

  // 19. Juniper SRX/JUNOS
  if (/RT_FLOW|RT_IDS|RT_UTM|CHASSISD/.test(trimmed)) {
    const parsed = parseJuniper(trimmed);
    if (parsed) return parsed;
  }

  // 20. SonicWall
  if (/\bid=firewall\b|\bid=sslvpn\b|\bsn=\b/.test(trimmed) && /\bsrc=|\bdst=/.test(trimmed)) {
    const parsed = parseSonicWall(trimmed);
    if (parsed) return parsed;
  }

  // 21. pfSense/OPNsense filterlog
  if (/filterlog/.test(trimmed)) {
    const parsed = parsePfSense(trimmed);
    if (parsed) return parsed;
  }

  // 22. Sophos UTM/XG
  if (/\bdevice=.*\bsrcip=|\blog_type=.*\bsrcip=/.test(trimmed)) {
    const parsed = parseSophos(trimmed);
    if (parsed) return parsed;
  }

  // 23. WatchGuard Firebox
  if (/\bmsg_id=|\bFirebox\b/.test(trimmed) && /\bsrc_ip=|\bdst_ip=/.test(trimmed)) {
    const parsed = parseWatchGuard(trimmed);
    if (parsed) return parsed;
  }

  // 24. F5 BIG-IP
  if (/\b(ASM|AFM|tmm|ltm|apmd)\b/.test(trimmed) && !trimmed.includes("CEF:")) {
    const parsed = parseF5BigIP(trimmed);
    if (parsed) return parsed;
  }

  // 25. Snort alert
  if (/\[\*\*\]\s+\[\d+:\d+:\d+\]/.test(trimmed)) {
    const parsed = parseSnort(trimmed);
    if (parsed) return parsed;
  }

  // 26. Squid proxy
  if (/^\d+\.\d+\s+\d+\s+\S+\s+TCP_/.test(trimmed)) {
    const parsed = parseSquidLog(trimmed);
    if (parsed) return parsed;
  }

  // 27. Oracle audit
  if (/ACTION\s*:\s*\[|SESSIONID/.test(trimmed)) {
    const parsed = parseOracleAudit(trimmed);
    if (parsed) return parsed;
  }

  // 28. MSSQL audit
  if (/Login failed|AUDIT_|action_id/.test(trimmed)) {
    const parsed = parseMSSQLAudit(trimmed);
    if (parsed) return parsed;
  }

  // 29. NetFlow text export
  if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}.*\s+(TCP|UDP|ICMP|GRE)\s+\S+->\S+/.test(trimmed)) {
    const parsed = parseNetFlow(trimmed);
    if (parsed) return parsed;
  }

  // 29b. MessageTrace CSV export (Exchange Online)
  if (trimmed.includes("@") && trimmed.split(",").length >= 6 && /Deliver|Fail|Quarantin|Filter|Pending|Expand|Resolve/i.test(trimmed)) {
    const parsed = parseMessageTraceCSV(trimmed);
    if (parsed) return parsed;
  }

  // (Sysmon already handled at step 6a, before Windows Event Log)

  // 31. AWS S3 Access Logs
  if (/^\S+\s+\S+\s+\[\d{2}\/\w{3}\/\d{4}/.test(trimmed) && trimmed.includes("REST.")) {
    const parsed = parseS3AccessLog(trimmed);
    if (parsed) return parsed;
  }

  // 32. Cisco Meraki
  if (/\bflows\b|\burls\b|\bids-alerts\b|\bsecurity_event\b|type=\w+.*src=/.test(trimmed) && /Meraki/i.test(trimmed)) {
    const parsed = parseMeraki(trimmed);
    if (parsed) return parsed;
  }

  // 33. Citrix NetScaler/ADC
  if (/NetScaler|Citrix.*ADC|ns\d/i.test(trimmed) && /APPFW|SSLVPN|AAATM|TCP|HTTP/.test(trimmed)) {
    const parsed = parseCitrixADC(trimmed);
    if (parsed) return parsed;
  }

  // 34. RADIUS / FreeRADIUS / NPS
  if (/Access-Accept|Access-Reject|NAS-IP|Calling-Station|Auth-Type/i.test(trimmed)) {
    const parsed = parseRADIUS(trimmed);
    if (parsed) return parsed;
  }

  // 35. OpenVPN
  if (/openvpn|ovpn-/i.test(trimmed)) {
    const parsed = parseOpenVPN(trimmed);
    if (parsed) return parsed;
  }

  // 36. WireGuard
  if (/wireguard|wg\d/i.test(trimmed)) {
    const parsed = parseWireGuard(trimmed);
    if (parsed) return parsed;
  }

  // 37. ModSecurity WAF
  if (/ModSecurity|modsec|\[id "?\d+"\]/i.test(trimmed)) {
    const parsed = parseModSecurity(trimmed);
    if (parsed) return parsed;
  }

  // 38. VMware vSphere/ESXi
  if (/vmware|vpxd|hostd|vmkernel|vobd|fdm|esxi|vcenter/i.test(trimmed)) {
    const parsed = parseVMware(trimmed);
    if (parsed) return parsed;
  }

  // 39. Nginx error log
  if (/^\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2}\s+\[/.test(trimmed)) {
    const parsed = parseNginxError(trimmed);
    if (parsed) return parsed;
  }

  // 40. Redis log
  if (/^\d+:\w\s+\d+\s+\w+\s+\d+\s+\d+:\d+:\d+/.test(trimmed)) {
  }

  // 41. Symantec Endpoint Protection
  if (/Symantec|SEPM|SymantecServer|Risk\s+name|Virus Found/i.test(trimmed)) {
    const parsed = parseSymantecEP(trimmed);
    if (parsed) return parsed;
  }

  // 42. CyberArk PAM
  if (/CyberArk|PrivateArk|PVWA|PSM|CPM/i.test(trimmed)) {
    const parsed = parseCyberArk(trimmed);
    if (parsed) return parsed;
  }

  // 43. Barracuda Email
  if (/barracuda|bsf/i.test(trimmed) && trimmed.includes("@")) {
    const parsed = parseBarracuda(trimmed);
    if (parsed) return parsed;
  }

  // 44. Linux auth.log (BSD syslog without PRI)
  if (/^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+/.test(trimmed)) {
    const parsed = parseAuthLog(trimmed);
    if (parsed) return parsed;
  }

  // 45. Check Point SmartLog / OPSEC LEA
  if (/product=|cp_mgmt|FW-\d+/i.test(trimmed) && /src=|dst=|orig=/i.test(trimmed)) {
    const parsed = parseCheckPoint(trimmed);
    if (parsed) return parsed;
  }

  // 46. Fail2ban
  if (/fail2ban/i.test(trimmed)) {
    const parsed = parseFail2ban(trimmed);
    if (parsed) return parsed;
  }

  // 47. Postfix mail server
  if (/postfix\/(smtpd|smtp|cleanup|qmgr|bounce|local|pipe|virtual|lmtp)\[/i.test(trimmed)) {
    const parsed = parsePostfix(trimmed);
    if (parsed) return parsed;
  }

  // 48. Pulse Secure / Ivanti VPN
  if (/PulseSecure|ivanti|pulse_secure|primaryUsername=|AUT\d{8}/i.test(trimmed)) {
    const parsed = parsePulseSecure(trimmed);
    if (parsed) return parsed;
  }

  // 49. Cisco FTD (Firepower Threat Defense)
  if (/%FTD-/i.test(trimmed)) {
    const parsed = parseCiscoFTD(trimmed);
    if (parsed) return parsed;
  }

  // 50. Cisco ISE
  if (/CISE_|Cisco\s+ISE|cise-/i.test(trimmed)) {
    const parsed = parseCiscoISE(trimmed);
    if (parsed) return parsed;
  }

  // 51. Barracuda NG Firewall
  if (/Type=(TRAFFIC|ALERT|VPN|IPS|URL)/i.test(trimmed) && /Src-IP=|SrcIP=/i.test(trimmed)) {
    const parsed = parseBarracudaNGFW(trimmed);
    if (parsed) return parsed;
  }

  // 52. Huawei USG
  if (/%%\d+\w+\/\d+\/|HUSRG|USG\d{4}/i.test(trimmed)) {
    const parsed = parseHuaweiUSG(trimmed);
    if (parsed) return parsed;
  }

  // 53. Forcepoint NGFW
  if (/forcepoint|stonesoft|action=(DROP|ALLOW|DISCARD|REFUSE)/i.test(trimmed) && /src_ip=/i.test(trimmed)) {
    const parsed = parseForcepoint(trimmed);
    if (parsed) return parsed;
  }

  // 54. Hillstone Networks
  if (/hillstone|iSG\d|StoneOS/i.test(trimmed) && /src=\S+.*dst=/i.test(trimmed)) {
    const parsed = parseHillstone(trimmed);
    if (parsed) return parsed;
  }

  // 55. Aruba ClearPass
  if (/aruba|clearpass|ArubaOS|HPE.*NAC/i.test(trimmed)) {
    const parsed = parseArubaClearPass(trimmed);
    if (parsed) return parsed;
  }

  // 56. Microsoft IIS (W3C Extended Log Format)
  if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s/i.test(trimmed)) {
    const parsed = parseIIS(trimmed);
    if (parsed) return parsed;
  }

  // 57. Apache Tomcat
  if (/^\d{2}-\w{3}-\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+\s+(SEVERE|WARNING|INFO)\s+\[/i.test(trimmed)) {
    const parsed = parseTomcat(trimmed);
    if (parsed) return parsed;
  }

  // 58. RSA SecurID / Authentication Manager
  if (/RSA.{0,20}(SecurID|ACE|Authentication\s+Manager)|SECURID/i.test(trimmed)) {
    const parsed = parseRSASecurID(trimmed);
    if (parsed) return parsed;
  }

  // 59. BeyondTrust PAM
  if (/BeyondTrust|beyondtrust|PasswordSafe|Privilege\s+Management/i.test(trimmed)) {
    const parsed = parseBeyondTrust(trimmed);
    if (parsed) return parsed;
  }

  // 60. Delinea / Thycotic Secret Server
  if (/SecretServer|Delinea|Thycotic|Action="SECRET/i.test(trimmed)) {
    const parsed = parseDelinea(trimmed);
    if (parsed) return parsed;
  }

  // 61. Jenkins
  if (/hudson\.|jenkins\./i.test(trimmed)) {
    const parsed = parseJenkins(trimmed);
    if (parsed) return parsed;
  }

  // 62. Cisco IronPort / ESA
  if (/\bMID\s+\d+\b|\bICID\s+\d+\b|ironport/i.test(trimmed)) {
    const parsed = parseCiscoESA(trimmed);
    if (parsed) return parsed;
  }

  // 63. Microsoft Exchange SMTP transport log
  if (/^[0-9]{4}-[0-9]{2}-[0-9]{2},[0-9]{2}:[0-9]{2}:[0-9]{2}/.test(trimmed) && /^[0-9A-F]{16}/i.test((trimmed.split(",")[2] || ""))) {
    const parsed = parseExchange(trimmed);
    if (parsed) return parsed;
  }

  // 64. Exim MTA
  if (/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+(<=|=>|==|\*\*|@@)\s/i.test(trimmed)) {
    const parsed = parseExim(trimmed);
    if (parsed) return parsed;
  }

  // 65. Dovecot
  if (/dovecot:/i.test(trimmed)) {
    const parsed = parseDovecot(trimmed);
    if (parsed) return parsed;
  }

  // 66. Microsoft ADFS
  if (/ADFS|AD\s*FS|federation/i.test(trimmed)) {
    const parsed = parseADFS(trimmed);
    if (parsed) return parsed;
  }

  // 67. Cisco NX-OS (Nexus)
  if (/%(?:VSHD|VDC|FEX|ETHPORT|NXOS|AUTHPRIV|PLATFORM|VPC)-\d-/i.test(trimmed)) {
    const parsed = parseCiscoNXOS(trimmed);
    if (parsed) return parsed;
  }

  // 68. Arista EOS
  if (/\bArista\b|EOS|%SEC-\d|%BGP-\d|%MLAG-\d/i.test(trimmed)) {
    const parsed = parseAristaEOS(trimmed);
    if (parsed) return parsed;
  }

  // 69. A10 Networks
  if (/A10|aXAPI|Thunder|TPS/i.test(trimmed) && /attack_type=|vip=/i.test(trimmed)) {
    const parsed = parseA10Networks(trimmed);
    if (parsed) return parsed;
  }

  // 70. Nagios / Icinga
  if (/^\[\d{10}\]\s+(SERVICE|HOST)\s+ALERT:/i.test(trimmed)) {
    const parsed = parseNagios(trimmed);
    if (parsed) return parsed;
  }

  // 71. Zabbix
  if (/zabbix|Zabbix/i.test(trimmed) || /^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(Problem|Recovery|Resolved|Trigger)/i.test(trimmed)) {
    const parsed = parseZabbix(trimmed);
    if (parsed) return parsed;
  }

  // 72. Redis
  if (/^\d+:[MCSX]\s+\d{2}\s+\w+\s+\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+\s+[.*#\-]/.test(trimmed)) {
    const parsed = parseRedis(trimmed);
    if (parsed) return parsed;
  }

  // 73. Apache Cassandra
  if (/^(ERROR|WARN|INFO|DEBUG)\s+\[\S+\]\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+\s+\S+\.java/.test(trimmed)) {
    const parsed = parseCassandra(trimmed);
    if (parsed) return parsed;
  }

  // 74. IBM Db2 (db2diag.log)
  if (/^\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}/.test(trimmed) && /DB2|SQLCODE|db2diag/i.test(trimmed)) {
    const parsed = parseDB2(trimmed);
    if (parsed) return parsed;
  }

  // 75. JFrog Artifactory
  if (/ACCEPTED\s+(DOWNLOAD|UPLOAD|DEPLOY)|REQUEST\s+DENIED|artifactory/i.test(trimmed)) {
    const parsed = parseArtifactory(trimmed);
    if (parsed) return parsed;
  }

  // 76. Apache Kafka
  if (/^\[\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+\]\s+(ERROR|WARN|INFO|DEBUG)\s+[\w.$]+\s+\(kafka\./.test(trimmed)) {
    const parsed = parseKafka(trimmed);
    if (parsed) return parsed;
  }

  // 77. RabbitMQ
  if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+[+\-\d:Z]*\s+\[(warn|info|error|crit)\]\s+<\d/i.test(trimmed)) {
    const parsed = parseRabbitMQ(trimmed);
    if (parsed) return parsed;
  }

  // 78. Envoy / Istio
  if (/^\[\d{4}-\d{2}-\d{2}T[\d:.]+Z\]\s+"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/i.test(trimmed)) {
    const parsed = parseEnvoy(trimmed);
    if (parsed) return parsed;
  }

  // 79. Keycloak / Red Hat SSO
  if (/keycloak|rhsso|org\.keycloak/i.test(trimmed)) {
    const parsed = parseKeycloak(trimmed);
    if (parsed) return parsed;
  }

  // 80. JBoss / WildFly
  if (/jboss|wildfly|undertow|EAP/i.test(trimmed)) {
    const parsed = parseJBoss(trimmed);
    if (parsed) return parsed;
  }

  // 81. Oracle WebLogic
  if (trimmed.startsWith("####") && /weblogic|WebLogic|WL-/i.test(trimmed)) {
    const parsed = parseWebLogic(trimmed);
    if (parsed) return parsed;
  }

  // 82. IBM WebSphere
  if (/websphere|WebSphere|com\.ibm\.ws/i.test(trimmed)) {
    const parsed = parseWebSphere(trimmed);
    if (parsed) return parsed;
  }

  // 83. Tripwire / AIDE FIM
  if (/tripwire|aide|AIDE/i.test(trimmed) && /integrity|modified|added|removed|violation/i.test(trimmed)) {
    const parsed = parseTripwire(trimmed);
    if (parsed) return parsed;
  }

  // 84. OpenVAS / Greenbone
  if (/openvas|greenbone|gvmd|gvm-/i.test(trimmed)) {
    const parsed = parseOpenVAS(trimmed);
    if (parsed) return parsed;
  }

  // 85. Extreme Networks ExtremeXOS
  if (/extreme|ExtremeXOS|EXOS|Summit|BlackDiamond/i.test(trimmed)) {
    const parsed = parseExtremeXOS(trimmed);
    if (parsed) return parsed;
  }

  // 86. Ruckus / Brocade
  if (/ruckus|brocade|Brocade|FastIron|TurboIron/i.test(trimmed)) {
    const parsed = parseRuckusBrocade(trimmed);
    if (parsed) return parsed;
  }

  // 87. PRTG Network Monitor
  if (/\bPRTG\b/i.test(trimmed)) {
    const parsed = parsePRTG(trimmed);
    if (parsed) return parsed;
  }

  // 88. ManageEngine
  if (/manageengine|ManageEngine|ADAudit|PAM360|OpManager/i.test(trimmed)) {
    const parsed = parseManageEngine(trimmed);
    if (parsed) return parsed;
  }

  // 89. ForgeRock / Red Hat SSO
  if (/forgerock|ForgeRock|openam|openidm|am\.audit|idm\.audit/i.test(trimmed)) {
    const parsed = parseForgeRock(trimmed);
    if (parsed) return parsed;
  }

  // 90. Shibboleth IdP
  if (/shibboleth|edu\.internet2\.middleware|Shibboleth/i.test(trimmed)) {
    const parsed = parseShibboleth(trimmed);
    if (parsed) return parsed;
  }

  // 91. MikroTik RouterOS
  if (/mikrotik|RouterOS/i.test(trimmed) || (/\b(forward|input|output):.*in:\S+.*out:\S+/i.test(trimmed) && /\b(firewall|ipsec|pppoe|dhcp|hotspot)\b/i.test(trimmed))) {
    const parsed = parseMikrotik(trimmed);
    if (parsed) return parsed;
  }

  // 92. HPE Aruba OS switches / wireless (not ClearPass)
  if (/aruba|ArubaOS|ProCurve|AOS-CX/i.test(trimmed) && !/clearpass/i.test(trimmed)) {
    const parsed = parseArubaOS(trimmed);
    if (parsed) return parsed;
  }

  // 93. Falco text (container runtime security)
  if (/proc\.name=|container\.name=|k8s\.pod\.name=/i.test(trimmed)) {
    const parsed = parseFalcoText(trimmed);
    if (parsed) return parsed;
  }

  // 94. LibreNMS / Observium
  if (/librenms|observium|LibreNMS/i.test(trimmed)) {
    const parsed = parseLibreNMS(trimmed);
    if (parsed) return parsed;
  }

  // 95. SAP security audit
  if (/\bSAP\b|R\/3|ABAP|BASIS/i.test(trimmed) && /\b(AU[A-Z]|Logon|Logoff|tcode|SU01)\b/i.test(trimmed)) {
    const parsed = parseSAP(trimmed);
    if (parsed) return parsed;
  }

  // 96. Zyxel USG / ATP firewall
  if (/zyxel|ZyWALL|USG|ATP\d+|zyxel_fw/i.test(trimmed)) {
    const parsed = parseZyxel(trimmed);
    if (parsed) return parsed;
  }

  // 97. Teleport PAM (text format)
  if (/teleport|gravitational/i.test(trimmed)) {
    const parsed = parseTeleport(trimmed);
    if (parsed) return parsed;
  }

  // 98. Osquery (text log lines)
  if (/osquery|osqueryd|osqueryi/i.test(trimmed)) {
    const parsed = parseOsqueryText(trimmed);
    if (parsed) return parsed;
  }

  // 99. AlienVault OSSIM / USM
  if (/alienvault|AlienVault|OSSIM|USM\s*Anywhere/i.test(trimmed)) {
    const parsed = parseAlienVault(trimmed);
    if (parsed) return parsed;
  }

  // 100. Apache ActiveMQ
  if (/activemq|ActiveMQ|org\.apache\.activemq/i.test(trimmed)) {
    const parsed = parseActiveMQ(trimmed);
    if (parsed) return parsed;
  }

  // 101. Ansible Tower / AWX
  if (/ansible.?tower|awx|AnsibleTower/i.test(trimmed)) {
    const parsed = parseAnsibleTower(trimmed);
    if (parsed) return parsed;
  }

  // 102. Nginx Ingress Controller (Kubernetes)
  if (/nginx.ingress|ingress.nginx/i.test(trimmed)) {
    const parsed = parseNginxIngress(trimmed);
    if (parsed) return parsed;
  }

  // 103. Palo Alto Panorama
  if (/PANORAMA|Panorama/i.test(trimmed) && (trimmed.includes(",TRAFFIC,") || trimmed.includes(",THREAT,") || trimmed.includes(",CONFIG,"))) {
    const parsed = parsePanorama(trimmed);
    if (parsed) return parsed;
  }

  // 104. VMware NSX-T (network virtualization)
  if (/nsx|NSX-T|NSX\s*Manager|nsxmgr|nsx-edge/i.test(trimmed)) {
    const parsed = parseNSXT(trimmed);
    if (parsed) return parsed;
  }

  // 105. Cisco SD-WAN (vManage)
  if (/vManage|vmanage|SD.WAN|SDWAN|vedge|vbond|vsmart/i.test(trimmed)) {
    const parsed = parseCiscoSDWAN(trimmed);
    if (parsed) return parsed;
  }

  // 106. HashiCorp Consul
  if (/\bconsul\b|Consul/i.test(trimmed)) {
    const parsed = parseConsul(trimmed);
    if (parsed) return parsed;
  }

  // 107. Veeam Backup & Replication
  if (/veeam|Veeam|VeeamAgent/i.test(trimmed) && /job|backup|restore|task|session/i.test(trimmed)) {
    const parsed = parseVeeam(trimmed);
    if (parsed) return parsed;
  }

  // 108. OpenLDAP / 389-DS
  if (/slapd|openldap|389-ds|dirsrv/i.test(trimmed)) {
    const parsed = parseOpenLDAP(trimmed);
    if (parsed) return parsed;
  }

  // 109. FTP servers (vsftpd / ProFTPD)
  if (/vsftpd|proftpd|pure-ftpd|ftpd/i.test(trimmed)) {
    const parsed = parseFTP(trimmed);
    if (parsed) return parsed;
  }

  // 110. Samba / CIFS
  if (/\bsmbd\b|\bsamba\b|\bnmbd\b|winbindd/i.test(trimmed)) {
    const parsed = parseSamba(trimmed);
    if (parsed) return parsed;
  }

  // 111. Cortex XSOAR / Demisto (text format)
  if (/xsoar|XSOAR|demisto|Demisto|cortex.soar/i.test(trimmed)) {
    const parsed = parseXSOAR(trimmed);
    if (parsed) return parsed;
  }

  // 112. LogRhythm SIEM
  if (/logrhythm|LogRhythm|LR-|LRPM|LrAIE/i.test(trimmed)) {
    const parsed = parseLogRhythm(trimmed);
    if (parsed) return parsed;
  }

  // 113. Cisco FMC / FireSIGHT
  if (/FireSIGHT|FMC|AC_BLOCKED|firepower\s*management/i.test(trimmed)) {
    const parsed = parseFMC(trimmed);
    if (parsed) return parsed;
  }

  // 114. Ivanti Neurons EPM (not Pulse/VPN)
  if (/ivanti|landesk|LANDesk/i.test(trimmed) && !/pulse|connect\s*secure/i.test(trimmed)) {
    const parsed = parseIvanti(trimmed);
    if (parsed) return parsed;
  }

  // 115. PingOne (text format)
  if (/pingone|PingOne|ping\s*one/i.test(trimmed)) {
    const parsed = parsePingOne(trimmed);
    if (parsed) return parsed;
  }

  // 116. Barracuda WAF (distinct from NG Firewall and email)
  if (/barracuda|Barracuda/i.test(trimmed) && /log_type=(?:WF|AT|SG|AC)/i.test(trimmed)) {
    const parsed = parseBarracudaWAF(trimmed);
    if (parsed) return parsed;
  }

  // 117. Cisco Catalyst switches (L2/L3 events — separate from generic IOS/ASA)
  if (/%(SW_MATM|PORT_SECURITY|DOT1X|AUTHMGR|MAB|STORM_CONTROL)/i.test(trimmed)) {
    const parsed = parseCiscoCatalyst(trimmed);
    if (parsed) return parsed;
  }

  // 118. Splunk (internal / forwarded events)
  if (/splunk|splunkd|SplunkD|SplunkForwarder/i.test(trimmed)) {
    const parsed = parseSplunk(trimmed);
    if (parsed) return parsed;
  }

  // 119. Grafana alerting
  if (/\bgrafana\b|grafana-server|GF_/i.test(trimmed)) {
    const parsed = parseGrafana(trimmed);
    if (parsed) return parsed;
  }

  // 120. Prometheus Alertmanager
  if (/alertmanager|AlertManager/i.test(trimmed)) {
    const parsed = parseAlertmanager(trimmed);
    if (parsed) return parsed;
  }

  // 121. GitLab CI/CD runner
  if (/gitlab.?runner|gitlab-runner/i.test(trimmed)) {
    const parsed = parseGitlabRunner(trimmed);
    if (parsed) return parsed;
  }

  // 122. SolarWinds SIEM / LEM / Orion
  if (/solarwinds|SolarWinds|SWSIEM|LEM\b|SWEvent/i.test(trimmed)) {
    const parsed = parseSolarWinds(trimmed);
    if (parsed) return parsed;
  }

  // 123. Palo Alto WildFire
  if (trimmed.includes(",WILDFIRE,") || trimmed.includes(",WILDFIRE-VIRUS,")) {
    const parsed = parseWildFire(trimmed);
    if (parsed) return parsed;
  }

  // 124. Cato Networks SASE (text/syslog)
  if (/\bcato\b|CatoNetworks|vendor=Cato\b/i.test(trimmed)) {
    const parsed = parseCatoNetworks(trimmed);
    if (parsed) return parsed;
  }

  // 125. Versa Networks SD-WAN / SASE
  if (/versa|VOS\b|Versa\s*Networks/i.test(trimmed)) {
    const parsed = parseVersa(trimmed);
    if (parsed) return parsed;
  }

  // 126. Dell EMC iDRAC (server management)
  if (/idrac|IDRAC|iDRAC|poweredge/i.test(trimmed)) {
    const parsed = parseiDRAC(trimmed);
    if (parsed) return parsed;
  }

  // 127. HPE iLO
  if (/\bilo\b|iLO|HP\s*iLO|hpe.ilo/i.test(trimmed)) {
    const parsed = parseHPEiLO(trimmed);
    if (parsed) return parsed;
  }

  // 128. Nutanix HCI (text/syslog)
  if (/nutanix|Nutanix|NTNX|AOS\b/i.test(trimmed)) {
    const parsed = parseNutanix(trimmed);
    if (parsed) return parsed;
  }

  // 129. Palo Alto Cortex Analytics / XSIAM
  if (/cortex.?analytics|XSIAM|XDR.?analytics/i.test(trimmed)) {
    const parsed = parseCortexAnalytics(trimmed);
    if (parsed) return parsed;
  }

  // 130. Cisco DNA Center
  if (/dnac|DNAC|DNA\s*Center/i.test(trimmed)) {
    const parsed = parseCiscoDNAC(trimmed);
    if (parsed) return parsed;
  }

  // 131. Azure Application Gateway / WAF
  if (/ApplicationGateway|appGW|app-gateway/i.test(trimmed) && /Firewall|WAF|Access/i.test(trimmed)) {
    const parsed = parseAzureAppGW(trimmed);
    if (parsed) return parsed;
  }

  // 132. Cisco ACI (SDN)
  if (/\bACI\b|\bAPIC\b|fltCode/i.test(trimmed)) {
    const parsed = parseCiscoACI(trimmed);
    if (parsed) return parsed;
  }

  // 133. Commvault backup
  if (/commvault|CommServe|CommCell/i.test(trimmed)) {
    const parsed = parseCommvault(trimmed);
    if (parsed) return parsed;
  }

  // 134. Veritas NetBackup
  if (/netbackup|NetBackup|nbpem|nbu\b/i.test(trimmed)) {
    const parsed = parseNetBackup(trimmed);
    if (parsed) return parsed;
  }

  // 135. Cisco Webex (text format)
  if (/\bwebex\b|Webex|cisco.webex/i.test(trimmed) && /event_type=|actor=|target=/i.test(trimmed)) {
    const parsed = parseCiscoWebex(trimmed);
    if (parsed) return parsed;
  }

  // 136. Zoom (security audit text)
  if (/\bzoom\b|Zoom/i.test(trimmed) && /account_id=|user_id=|meeting_id=/i.test(trimmed)) {
    const parsed = parseZoom(trimmed);
    if (parsed) return parsed;
  }

  // 137. HashiCorp Nomad
  if (/\bnomad\b|Nomad|hashicorp.nomad/i.test(trimmed) && /EventType=|Namespace=|JobID=/i.test(trimmed)) {
    const parsed = parseNomad(trimmed);
    if (parsed) return parsed;
  }

  // 138. Cisco Stealthwatch / SNA
  if (/stealthwatch|Stealthwatch|Cisco\s*SNA/i.test(trimmed)) {
    const parsed = parseCiscoSNA(trimmed);
    if (parsed) return parsed;
  }

  // 139. BeyondTrust Remote Support (Bomgar)
  if (/bomgar|Bomgar|BeyondTrust.*Remote\s*Support/i.test(trimmed)) {
    const parsed = parseBomgar(trimmed);
    if (parsed) return parsed;
  }

  // 140. Trellix Network Security Platform (NSP/IPS)
  if (/trellix.nsp|McAfee\s*IPS|McAfee\s*NSP|NetworkSecurityPlatform/i.test(trimmed)) {
    const parsed = parseTrellixNSP(trimmed);
    if (parsed) return parsed;
  }

  // 141. Zimperium mobile threat defense
  if (/zimperium|zIPS|MTDS|mobile\s*threat/i.test(trimmed)) {
    const parsed = parseZimperium(trimmed);
    if (parsed) return parsed;
  }

  // 142. Duo (text syslog — complements JSON Duo parser)
  if (/\bduo\b|\bDuo\b/i.test(trimmed) && /result=(?:ALLOW|DENY|FRAUD)|factor=/i.test(trimmed)) {
    const parsed = parseDuoText(trimmed);
    if (parsed) return parsed;
  }

  // 143. Palo Alto Auth / USERID
  if (trimmed.includes(",AUTH,") || trimmed.includes(",USERID,")) {
    const parsed = parsePaloAltoAuth(trimmed);
    if (parsed) return parsed;
  }

  // 144. Juniper Mist (text syslog)
  if (/\bmist\b|MistSystems|juniper.mist/i.test(trimmed) && /site_name=|ap_mac=/i.test(trimmed)) {
    const parsed = parseJuniperMist(trimmed);
    if (parsed) return parsed;
  }

  // 145. Rapid7 InsightConnect SOAR
  if (/insightconnect|InsightConnect|rapid7.*soar/i.test(trimmed)) {
    const parsed = parseInsightConnect(trimmed);
    if (parsed) return parsed;
  }

  // 146. Forescout NAC (text syslog)
  if (/forescout|Forescout|CounterACT|counteract/i.test(trimmed)) {
    const parsed = parseForescout(trimmed);
    if (parsed) return parsed;
  }

  // 147. Palo Alto Global Protect VPN (text)
  if (/GlobalProtect|global.protect|GLOBALPROTECT/i.test(trimmed)) {
    const parsed = parseGlobalProtect(trimmed);
    if (parsed) return parsed;
  }

  // 148. Ivanti VPN Connect Secure (distinct from Pulse Secure)
  if (/ivanti.*(?:vpn|connect)|Ivanti\s*Connect/i.test(trimmed) && !/pulse\s*secure|PulseSecure/i.test(trimmed)) {
    const parsed = parseIvantiVPN(trimmed);
    if (parsed) return parsed;
  }

  // 149. Broadcom / CA PAM
  if (/broadcom.*pam|CA\s*PAM|CA\s*Privileged|CAPAM/i.test(trimmed)) {
    const parsed = parseBroadcomPAM(trimmed);
    if (parsed) return parsed;
  }

  // 150. Centrify / Delinea Server Suite
  if (/centrify|Centrify|dzdo|dzsh|delinea.*server/i.test(trimmed)) {
    const parsed = parseCentrify(trimmed);
    if (parsed) return parsed;
  }

  // 151. Cisco IOS XE / IOS XR (non-ASA/NXOS)
  if (/%(?:IPSEC|CRYPTO|BGP|OSPF|EIGRP|MPLS|QOS|PLATFORM|CPPOSLIB|RP_SPA)-/i.test(trimmed) &&
      !/%(?:CISCO|ASA|FTD|NXOS)/i.test(trimmed)) {
    const parsed = parseCiscoIosXE(trimmed);
    if (parsed) return parsed;
  }

  // 152. Juniper SRX / Junos RT_FLOW
  if (/RT_FLOW_SESSION|JUNOS_RT|SRX\d+/i.test(trimmed)) {
    const parsed = parseJuniperSRX(trimmed);
    if (parsed) return parsed;
  }

  // 153. AWS ELB / ALB access logs
  if (/^(?:http|https|h2|ws|wss|grpcs)\s+\d{4}-\d{2}-\d{2}T/i.test(trimmed)) {
    const parsed = parseAWSELB(trimmed);
    if (parsed) return parsed;
  }

  // 154. AWS CloudWatch structured text
  if (/CloudWatch|cloudwatch|logGroup|LogGroup/i.test(trimmed)) {
    const parsed = parseCloudWatchText(trimmed);
    if (parsed) return parsed;
  }

  // 155. HashiCorp Packer image builds
  if (/\bpacker\b|Packer|hashicorp\.packer/i.test(trimmed) &&
      /Build|build|artifact|image/i.test(trimmed)) {
    const parsed = parsePacker(trimmed);
    if (parsed) return parsed;
  }

  // 156. Datadog Agent internal logs
  if (/datadog.agent|datadog-agent|ddagent|dd\.agent/i.test(trimmed)) {
    const parsed = parseDatadogAgent(trimmed);
    if (parsed) return parsed;
  }

  // 157. Apache Hadoop (HDFS / YARN)
  if (/org\.apache\.hadoop/i.test(trimmed) || /\b(?:HDFS|YARN)\b/.test(trimmed)) {
    const parsed = parseHadoop(trimmed);
    if (parsed) return parsed;
  }

  // 158. Apache Spark
  if (/SparkContext|SparkSession|org\.apache\.spark/i.test(trimmed)) {
    const parsed = parseSpark(trimmed);
    if (parsed) return parsed;
  }

  // 159. Sophos XG / SFOS firewall
  if (/device="SFW"|SFOS|SophosFirewall/i.test(trimmed)) {
    const parsed = parseSophosXG(trimmed);
    if (parsed) return parsed;
  }

  // 160. Check Point syslog (native, non-CEF)
  if (/action="(?:Accept|Drop|Reject|Block)"|SmartCenter|fw_mgmt/i.test(trimmed) &&
      !(/CEF:|LEEF:/i.test(trimmed))) {
    const parsed = parseCheckPointSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 161. Fortinet FortiProxy / FortiManager / FortiAnalyzer
  if (/FortiProxy|fortiproxy|FortiManager|FortiAnalyzer/i.test(trimmed)) {
    const parsed = parseFortiProxy(trimmed);
    if (parsed) return parsed;
  }

  // 162. Citrix ADC / NetScaler
  if (/NetScaler|Citrix ADC|NSSYSLOG|SSLVPN\s*:\s*User\s/i.test(trimmed)) {
    const parsed = parseCitrixADC(trimmed);
    if (parsed) return parsed;
  }

  // 163. Pulse Connect Secure (legacy Ivanti Pulse)
  if (/PulseSecure|Pulse Secure|pulse.*secure|ivanti.*pulse/i.test(trimmed)) {
    const parsed = parsePulseSecure(trimmed);
    if (parsed) return parsed;
  }

  // 164. F5 BIG-IP ASM / WAF
  if (/unit_hostname=.*policy_name=|ASM:/i.test(trimmed)) {
    const parsed = parseF5ASM(trimmed);
    if (parsed) return parsed;
  }

  // 165. ExtraHop Reveal(x) syslog/text
  if (/extrahop|ExtraHop|reveal.?x/i.test(trimmed)) {
    const parsed = parseExtraHopSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 166. Vectra AI syslog/text
  if (/vectra|Vectra|cognito.*detect/i.test(trimmed)) {
    const parsed = parseVectraSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 167. Mimecast email security syslog
  if (/mimecast|MIMECAST|MC_LOG/i.test(trimmed)) {
    const parsed = parseMimecastSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 168. Forcepoint Web / DLP
  if (/forcepoint|Forcepoint|websense|WEBSENSE/i.test(trimmed)) {
    const parsed = parseForcepointWeb(trimmed);
    if (parsed) return parsed;
  }

  // 169. Symantec Endpoint Protection (SEP)
  if (/symantec.endpoint|Symantec Endpoint|SEP\b|norton.*endpoint/i.test(trimmed)) {
    const parsed = parseSymantecSEP(trimmed);
    if (parsed) return parsed;
  }

  // 170. Trend Micro Deep Security / Apex One syslog (non-CEF)
  if (/trend.?micro|TrendMicro|Deep Security|Apex One|DS_/i.test(trimmed) && !(/CEF:/i.test(trimmed))) {
    const parsed = parseTrendMicroSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 171. ESET Endpoint Security syslog
  if (/\beset\b|ESET\b|nod32/i.test(trimmed)) {
    const parsed = parseESETSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 172. IBM QRadar syslog (non-LEEF)
  if ((/qradar|QRadar|IBM QRadar/i.test(trimmed) || /\bqid=\d+/i.test(trimmed)) && !(/LEEF:/i.test(trimmed))) {
    const parsed = parseQRadarSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 173. Claroty / Dragos ICS/OT syslog
  if (/claroty|Claroty|dragos|Dragos/i.test(trimmed) && /alert|threat|anomaly|policy/i.test(trimmed)) {
    const parsed = parseClarotyDragosSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 174. Rapid7 InsightVM / Nexpose (syslog)
  if (/insightvm|InsightVM|nexpose|Nexpose|rapid7.*scan/i.test(trimmed)) {
    const parsed = parseInsightVMSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 175. Cloudflare Access (Zero Trust)
  if (/cloudflare.access|Cloudflare Access|cf-access|cf_access/i.test(trimmed)) {
    const parsed = parseCloudflareAccess(trimmed);
    if (parsed) return parsed;
  }

  // 176. Cloudflare WAF / Firewall Events
  if (/cloudflare|Cloudflare/i.test(trimmed) && /rule=|RayID=|waf/i.test(trimmed) &&
      !(/cloudflare.access|cf-access/i.test(trimmed))) {
    const parsed = parseCloudflareWAF(trimmed);
    if (parsed) return parsed;
  }

  // 177. HashiCorp Boundary
  if (/\bboundary\b|hashicorp\.boundary/i.test(trimmed) && /event_type=|session|target/i.test(trimmed)) {
    const parsed = parseBoundary(trimmed);
    if (parsed) return parsed;
  }

  // 178. AWS GuardDuty (text export)
  if (/guardduty|GuardDuty|guard\.duty/i.test(trimmed)) {
    const parsed = parseGuardDutySyslog(trimmed);
    if (parsed) return parsed;
  }

  // 179. AWS Config compliance
  if (/aws.config|AWS Config|configurationItem/i.test(trimmed)) {
    const parsed = parseAWSConfig(trimmed);
    if (parsed) return parsed;
  }

  // 180. GCP Cloud Audit Logs (text/structured)
  if (/protoPayload|cloudaudit/i.test(trimmed) && /methodName=|principalEmail=/i.test(trimmed)) {
    const parsed = parseGCPAuditSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 181. Elastic Stack (Logstash / Beats / Elastic Agent)
  if (/logstash|filebeat|metricbeat|elastic.agent|elasticagent/i.test(trimmed)) {
    const parsed = parseElasticStack(trimmed);
    if (parsed) return parsed;
  }

  // 182. Graylog syslog text export
  if (/\bgraylog\b|Graylog/i.test(trimmed) && /message=|facility=/i.test(trimmed)) {
    const parsed = parseGraylogSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 183. Cisco Meraki MX/MR/MS syslog
  if (/meraki|Meraki/i.test(trimmed) && / flows | security_event | vpn_connectivity_change /i.test(trimmed)) {
    const parsed = parseCiscoMeraki(trimmed);
    if (parsed) return parsed;
  }

  // 184. Ubiquiti UniFi controller
  if (/ubiquiti|UniFi|unifi|ubnt/i.test(trimmed)) {
    const parsed = parseUniFiSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 185. Azure AD / Entra ID syslog
  if (/AzureAD|Azure AD|Entra ID|AAD\b/i.test(trimmed) && /Sign-in|signin|UserLoggedIn|PasswordReset|RoleAssigned/i.test(trimmed)) {
    const parsed = parseAzureADSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 186. Keeper Security PAM
  if (/keeper|Keeper Security|KeeperPAM/i.test(trimmed)) {
    const parsed = parseKeeperSecurity(trimmed);
    if (parsed) return parsed;
  }

  // 187. ManageEngine ADAudit Plus / ADManager
  if (/ADAudit|ADManager|ManageEngine.*AD/i.test(trimmed)) {
    const parsed = parseManageEngineAD(trimmed);
    if (parsed) return parsed;
  }

  // 188. HCL BigFix / IBM BigFix
  if (/bigfix|BigFix|BESAPI/i.test(trimmed)) {
    const parsed = parseBigFix(trimmed);
    if (parsed) return parsed;
  }

  // 189. Telos / XACTA GRC
  if (/telos|Telos|xacta|XACTA/i.test(trimmed)) {
    const parsed = parseTelos(trimmed);
    if (parsed) return parsed;
  }

  // 190. IronNet IronDefense NDR
  if (/ironnet|IronNet|IronDefense/i.test(trimmed)) {
    const parsed = parseIronNet(trimmed);
    if (parsed) return parsed;
  }

  // 191. SentinelOne syslog (non-JSON)
  if (/sentinelone|SentinelOne|s1agent|SentinelAgent/i.test(trimmed)) {
    const parsed = parseSentinelOneSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 192. BlackBerry CylancePROTECT syslog
  if (/cylance|Cylance|BlackBerry Protect|CylancePROTECT/i.test(trimmed)) {
    const parsed = parseCylanceSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 193. Qualys VMDR syslog
  if (/qualys|Qualys|VMDR/i.test(trimmed)) {
    const parsed = parseQualysSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 194. Rapid7 InsightAppSec / AppSpider
  if (/appsider|AppSpider|insightappsec|InsightAppSec/i.test(trimmed)) {
    const parsed = parseInsightAppSec(trimmed);
    if (parsed) return parsed;
  }

  // 195. Burp Suite Enterprise edition
  if (/burpsuite|BurpSuite|Burp Suite|burp\.enterprise/i.test(trimmed)) {
    const parsed = parseBurpSuite(trimmed);
    if (parsed) return parsed;
  }

  // 196. Cisco ISE TACACS device administration
  if (/CISE_TACACS|ISE.*TACACS|cisco.*tacacs/i.test(trimmed)) {
    const parsed = parseCiscoISETACACS(trimmed);
    if (parsed) return parsed;
  }

  // 197. NetBox IPAM / DCIM
  if (/netbox|NetBox/i.test(trimmed) && /action=|object_type=/i.test(trimmed)) {
    const parsed = parseNetBox(trimmed);
    if (parsed) return parsed;
  }

  // 198. Metasploit framework logs
  if (/metasploit|Metasploit|\bmsf\b/i.test(trimmed)) {
    const parsed = parseMetasploit(trimmed);
    if (parsed) return parsed;
  }

  // 199. OpenVAS / GVM vulnerability scan syslog
  if (/openvas|OpenVAS|GVM\b|Greenbone/i.test(trimmed) && /nvt|cvss/i.test(trimmed)) {
    const parsed = parseOpenVASSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 200. Zabbix monitoring alert
  if (/zabbix|Zabbix/i.test(trimmed)) {
    const parsed = parseZabbix(trimmed);
    if (parsed) return parsed;
  }

  // 201. Nagios / Icinga monitoring
  if (/nagios|Nagios|icinga|Icinga/i.test(trimmed) && / ALERT:|NOTIFICATION:/i.test(trimmed)) {
    const parsed = parseNagios(trimmed);
    if (parsed) return parsed;
  }

  // 202. Prometheus Alertmanager alerts (text)
  if (/alertmanager|Alertmanager/i.test(trimmed) && /alertname=|state=/i.test(trimmed)) {
    const parsed = parsePrometheusAlert(trimmed);
    if (parsed) return parsed;
  }

  // 203. Tripwire Enterprise FIM syslog
  if (/tripwire|Tripwire Enterprise/i.test(trimmed)) {
    const parsed = parseTripwireSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 204. Carbon Black Response (legacy on-prem EDR)
  if (/carbon.?black|carbonblack|cb.response|CB Response/i.test(trimmed) && !(/CEF:|CloudSOC/i.test(trimmed))) {
    const parsed = parseCarbonBlackResponse(trimmed);
    if (parsed) return parsed;
  }

  // 205. Elastic Endpoint (Endgame) EDR syslog
  if (/elastic.endpoint|Elastic Endpoint|endgame|Endgame/i.test(trimmed)) {
    const parsed = parseElasticEndpoint(trimmed);
    if (parsed) return parsed;
  }

  // 206. Trellix ePO / McAfee ePolicy Orchestrator
  if (/McAfee.*ePolicy|Trellix.*ePO|TrellixEPO|McAfeeEPO/i.test(trimmed)) {
    const parsed = parseTrellixEPO(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 20 text parsers ────────────────────────────────────────────────

  // 207. Infoblox NIOS DNS/DHCP syslog
  if (/infoblox|NIOS|named\[|dhcpd\[/i.test(trimmed) && /client\s+\S+#\d+|DHCPACK|DHCPREQUEST|query:|RPZ|SERVFAIL|NXDOMAIN/i.test(trimmed)) {
    const parsed = parseInfobloxNIOS(trimmed);
    if (parsed) return parsed;
  }

  // 208. PowerDNS Authoritative / Recursor syslog
  if (/pdns_server|pdns_recursor|PowerDNS/i.test(trimmed)) {
    const parsed = parsePowerDNS(trimmed);
    if (parsed) return parsed;
  }

  // 209. ISC BIND named DNS syslog
  if (/\bnamed\[/i.test(trimmed) && /query|zone|AXFR|IXFR|SERVFAIL|NXDOMAIN|denied/i.test(trimmed)) {
    const parsed = parseBINDNamed(trimmed);
    if (parsed) return parsed;
  }

  // 210. Symantec Blue Coat ProxySG access log
  if (/bluecoat|ProxySG|PROXIED|TCP_MISS|TCP_HIT|DENIED|OBSERVED|TUNNELED/i.test(trimmed)) {
    const parsed = parseBlueCoatProxySG(trimmed);
    if (parsed) return parsed;
  }

  // 211. Acunetix web vulnerability scanner
  if (/acunetix|Acunetix|WVS/i.test(trimmed) && /vulnerabilit|severity|scan|alert|finding/i.test(trimmed)) {
    const parsed = parseAcunetix(trimmed);
    if (parsed) return parsed;
  }

  // 212. Nikto web server scanner output
  if (/nikto|OSVDB-\d+|Target IP:|Nikto/i.test(trimmed)) {
    const parsed = parseNikto(trimmed);
    if (parsed) return parsed;
  }

  // 213. JetBrains TeamCity CI/CD
  if (/teamcity|TeamCity/i.test(trimmed) && /buildId=|build status|agentName=|BUILD/i.test(trimmed)) {
    const parsed = parseTeamCity(trimmed);
    if (parsed) return parsed;
  }

  // 214. CircleCI pipeline log
  if (/circleci|circle-ci|CircleCI/i.test(trimmed) && /workflow|job|pipeline|status/i.test(trimmed)) {
    const parsed = parseCircleCI(trimmed);
    if (parsed) return parsed;
  }

  // 215. Sonatype Nexus IQ / Repository Manager syslog
  if (/nexus|Nexus|sonatype|Sonatype/i.test(trimmed) && /applicationId=|policyName=|threatLevel=|repository=|componentId=/i.test(trimmed)) {
    const parsed = parseSonatypeNexus(trimmed);
    if (parsed) return parsed;
  }

  // 216. JFrog Xray / Artifactory syslog
  if (/jfrog|JFrog|xray|Xray|artifactory/i.test(trimmed) && /cve=|severity=|impacted_artifact=|violation/i.test(trimmed)) {
    const parsed = parseJFrogXray(trimmed);
    if (parsed) return parsed;
  }

  // 217. Venafi Trust Protection Platform
  if (/venafi|Venafi|TrustAuthority|TrustProtect/i.test(trimmed) && /CertDN=|CertExpiry=|PolicyDN=|Revoke|Renew/i.test(trimmed)) {
    const parsed = parseVenafi(trimmed);
    if (parsed) return parsed;
  }

  // 218. Trustwave Managed Security / SpiderLabs WAF
  if (/trustwave|Trustwave|SpiderLabs|TWIMS/i.test(trimmed)) {
    const parsed = parseTrustwave(trimmed);
    if (parsed) return parsed;
  }

  // 219. WALLIX Bastion PAM session audit
  if (/wallix|WALLIX|Bastion/i.test(trimmed) && /session_id=|protocol=(SSH|RDP|TELNET)|action=(open|close|kill)/i.test(trimmed)) {
    const parsed = parseWALLIX(trimmed);
    if (parsed) return parsed;
  }

  // 220. Sangfor Next-Gen Firewall / SSL VPN
  if (/sangfor|SangFor|SANGFOR/i.test(trimmed)) {
    const parsed = parseSangfor(trimmed);
    if (parsed) return parsed;
  }

  // 221. Alibaba Cloud ActionTrail / SLS audit event
  if (/aliyun|alibaba|ActionTrail|AliyunLog|SLS/i.test(trimmed) && /eventName=|eventTime=|sourceIpAddress=/i.test(trimmed)) {
    const parsed = parseAlibabaCloud(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 21 text parsers ────────────────────────────────────────────────

  // 222. FortiMail email security gateway syslog
  if (/fortimail|FortiMail|FML\d+/i.test(trimmed) && /subtype=smtp|sender=|recipient=|action=.*(?:pass|block|quarantine|reject)/i.test(trimmed)) {
    const parsed = parseFortiMail(trimmed);
    if (parsed) return parsed;
  }

  // 223. FortiSandbox ATP/sandbox analysis syslog
  if (/fortisandbox|FortiSandbox|FSA\d+/i.test(trimmed) && /verdict=|checksum=|filename=|malicious|suspicious/i.test(trimmed)) {
    const parsed = parseFortiSandbox(trimmed);
    if (parsed) return parsed;
  }

  // 224. FortiEDR endpoint detection & response syslog
  if (/fortiedr|FortiEDR/i.test(trimmed) && /Classification=|RuleName=|EventType=|Action=/i.test(trimmed)) {
    const parsed = parseFortiEDR(trimmed);
    if (parsed) return parsed;
  }

  // 225. FortiAnalyzer log aggregation syslog forwarding
  if (/fortianalyzer|FortiAnalyzer|FAZ\d+/i.test(trimmed) && /devid=|devname=|type=|subtype=/i.test(trimmed)) {
    const parsed = parseFortiAnalyzer(trimmed);
    if (parsed) return parsed;
  }

  // 226. Oracle Cloud Infrastructure (OCI) audit text event
  if (/\boci\b|oraclecloud|com\.oraclecloud/i.test(trimmed) && /eventType=|compartmentName=|principalId=|resourceName=/i.test(trimmed)) {
    const parsed = parseOCIAudit(trimmed);
    if (parsed) return parsed;
  }

  // 227. Tencent Cloud CloudAudit syslog event
  if (/tencent|Tencent|qcloud|CloudAudit/i.test(trimmed) && /eventName=|secretId=|sourceIPAddress=|errorCode=/i.test(trimmed)) {
    const parsed = parseTencentCloud(trimmed);
    if (parsed) return parsed;
  }

  // 228. IBM Cloud Activity Tracker syslog event
  if (/ibm.*cloud|ibmcloud|activity.?tracker|logdna.*ibm/i.test(trimmed) && /action=|outcome=|initiator\.|requestData\./i.test(trimmed)) {
    const parsed = parseIBMCloud(trimmed);
    if (parsed) return parsed;
  }

  // 229. iboss Cloud SASE / SWG syslog
  if (/iboss|iBoss/i.test(trimmed) && /action=(Allow|Block|Bypass|Monitor)|category=|policy=/i.test(trimmed)) {
    const parsed = parseIboss(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 22 text parsers ────────────────────────────────────────────────

  // 230. SELinux AVC denial in audit.log
  if (/type=AVC/i.test(trimmed) && /avc:\s+(denied|granted)/i.test(trimmed)) {
    const parsed = parseSELinuxAVC(trimmed);
    if (parsed) return parsed;
  }

  // 231. AppArmor denial / audit record in syslog
  if (/apparmor=/i.test(trimmed) && /"(?:DENIED|AUDIT|ALLOWED)"/i.test(trimmed)) {
    const parsed = parseAppArmor(trimmed);
    if (parsed) return parsed;
  }

  // 232. Microsoft Windows DNS Server log
  if (/\bDNS\b.*\bServer\b|W-DNS|microsoft.*dns/i.test(trimmed) && /PACKET|query=|QNAME|NXDOMAIN|SERVFAIL|NOERROR/i.test(trimmed)) {
    const parsed = parseMicrosoftDNS(trimmed);
    if (parsed) return parsed;
  }

  // 233. Microsoft Windows DHCP Server log (CSV)
  if (/dhcp.*\d+,\d{2}\/\d{2}\/\d{4}|DhcpSrv|DHCP.*Assign|DHCP.*Deny/i.test(trimmed)) {
    const parsed = parseMicrosoftDHCP(trimmed);
    if (parsed) return parsed;
  }

  // 234. Kandji Apple MDM platform syslog
  if (/kandji|Kandji/i.test(trimmed) && /device_id=|blueprint=|event_type=|compliance_status=/i.test(trimmed)) {
    const parsed = parseKandji(trimmed);
    if (parsed) return parsed;
  }

  // 235. Hexnode UEM syslog
  if (/hexnode|Hexnode/i.test(trimmed) && /action=|policy=|device=|enrollment|compliance/i.test(trimmed)) {
    const parsed = parseHexnode(trimmed);
    if (parsed) return parsed;
  }

  // 236. FortiSIEM correlation alert syslog
  if (/fortisiem|FortiSIEM|FSM\d+/i.test(trimmed) && /incidentId=|ruleName=|correlation|incident/i.test(trimmed)) {
    const parsed = parseFortiSIEMAlert(trimmed);
    if (parsed) return parsed;
  }

  // 237. Cisco Umbrella DNS Security syslog
  if (/umbrella|Umbrella/i.test(trimmed) && /verdict=|categories=|domain=|identity=/i.test(trimmed)) {
    const parsed = parseCiscoUmbrellaDNS(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 23 text parsers ────────────────────────────────────────────────

  // 238. OPNsense filterlog syslog
  if (/opnsense|OPNsense|filterlog/i.test(trimmed) && /\bfilterlog\b|pass\b.*block\b|\bblock\b/i.test(trimmed)) {
    const parsed = parseOPNsense(trimmed);
    if (parsed) return parsed;
  }

  // 239. Stormshield Network Security / NETASQ syslog
  if (/stormshield|Stormshield|NETASQ|netasq/i.test(trimmed)) {
    const parsed = parseStormshield(trimmed);
    if (parsed) return parsed;
  }

  // 240. Tufin SecureTrack / SecureChange policy management syslog
  if (/tufin|Tufin|SecureTrack|SecureChange/i.test(trimmed) && /policy|rule_change=|change_request|ticket/i.test(trimmed)) {
    const parsed = parseTufin(trimmed);
    if (parsed) return parsed;
  }

  // 241. OpenStack Keystone identity service auth syslog
  if (/keystone|Keystone/i.test(trimmed) && /authenticated|Unauthorized|token|user_id|ERROR|audit/i.test(trimmed)) {
    const parsed = parseOpenStackKeystone(trimmed);
    if (parsed) return parsed;
  }

  // 242. Proxmox VE cluster syslog
  if (/proxmox|Proxmox|pveproxy|pvedaemon|pvenetcommit|pve-manager/i.test(trimmed) && /authentication|task|backup|migration|qemu|lxc/i.test(trimmed)) {
    const parsed = parseProxmoxVE(trimmed);
    if (parsed) return parsed;
  }

  // 243. VMware ESXi / vSphere hostd/vpxa syslog
  if (/vmware|ESXi|hostd\b|vpxa\b|vmkernel|vobd\b/i.test(trimmed)) {
    const parsed = parseVMwareESXi(trimmed);
    if (parsed) return parsed;
  }

  // 244. Microsoft Hyper-V virtualization event
  if (/hyper.?v|Hyper-V|VMMS|VirtualMachine/i.test(trimmed) && /VirtualMachineName=|EventID=|migration|checkpoint|snapshot/i.test(trimmed)) {
    const parsed = parseHyperV(trimmed);
    if (parsed) return parsed;
  }

  // 245. Cohesity DataProtect backup syslog
  if (/cohesity|Cohesity/i.test(trimmed) && /job_name=|policy=|backup|recovery|protection/i.test(trimmed)) {
    const parsed = parseCohesity(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 24 text parsers ────────────────────────────────────────────────

  // 246. Kaspersky Security Center / Kaspersky Endpoint Security syslog
  if (/kaspersky|Kaspersky|KES\d*|KSC\d*|KLMS|KATA/i.test(trimmed) && /event=|threat=|result=|TaskName=|Computer=|malware|detection/i.test(trimmed)) {
    const parsed = parseKaspersky(trimmed);
    if (parsed) return parsed;
  }

  // 247. AWS Macie finding syslog (CloudWatch Logs text)
  if (/macie|Macie|SensitiveData.*S3/i.test(trimmed) && /accountId=|severity=|bucket=|SensitiveData/i.test(trimmed)) {
    const parsed = parseAWSMacieSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 248. AWS Inspector v2 finding syslog
  if (/inspector|Inspector|aws.*inspector/i.test(trimmed) && /findingArn=|packageVulnerabilityDetails|cvss|severity=/i.test(trimmed)) {
    const parsed = parseAWSInspectorSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 249. AWS Network Firewall syslog
  if (/aws.*network.*firewall|AWSNetworkFirewall|Network Firewall/i.test(trimmed) && /firewall.name=|action=PASS|action=DROP/i.test(trimmed)) {
    const parsed = parseAWSNetworkFirewallSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 250. Azure Key Vault audit log syslog export
  if (/azure.*key.*vault|AzureKeyVault|vaults\/[^/]+\//i.test(trimmed) && /operationName=|resultType=|SecretGet|CertificateGet/i.test(trimmed)) {
    const parsed = parseAzureKeyVault(trimmed);
    if (parsed) return parsed;
  }

  // 251. Azure Front Door WAF syslog
  if (/azure.*front.*door|AzureFrontDoor|FrontDoor.*WAF/i.test(trimmed) && /action=(Block|Detect|Allow)|clientIP=|ruleName=/i.test(trimmed)) {
    const parsed = parseAzureFrontDoor(trimmed);
    if (parsed) return parsed;
  }

  // 252. Cisco Firepower Management Center (FMC) syslog
  if (/cisco.*fmc|FirepowerManagement|FMC\b/i.test(trimmed) && /DeviceUUID=|EventType=|Classification=|SrcIP=/i.test(trimmed)) {
    const parsed = parseCiscoFMC(trimmed);
    if (parsed) return parsed;
  }

  // 253. Amazon CloudFront access log (W3C TSV format)
  if (/^\d{4}-\d{2}-\d{2}\t\d{2}:\d{2}:\d{2}\t/.test(trimmed) && /\t[A-Z]{3,8}\t/.test(trimmed)) {
    const parsed = parseCloudFrontAccessLog(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 25 text parsers ────────────────────────────────────────────────

  // 254. GCP Cloud Armor WAF syslog
  if (/cloud.*armor|CloudArmor|securityPolicy.*DENY|securityPolicy.*ALLOW/i.test(trimmed) && /securityPolicy=|outcomeReason=|enforcedEdgeSecurityPolicy/i.test(trimmed)) {
    const parsed = parseGCPCloudArmor(trimmed);
    if (parsed) return parsed;
  }

  // 255. GCP Cloud Load Balancer access syslog
  if (/gcp.*loadbalanc|gcp.*lb|cloud.*load.*balanc|httpRequest.*statusCode/i.test(trimmed) && /statusCode=|remoteIp=|method=/i.test(trimmed)) {
    const parsed = parseGCPLoadBalancer(trimmed);
    if (parsed) return parsed;
  }

  // 256. MongoDB mongod audit syslog
  if (/mongod|MongoDB|mongos/i.test(trimmed) && /atype=|authenticate|createCollection|"db":/i.test(trimmed)) {
    const parsed = parseMongoDBSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 257. MySQL Enterprise Audit syslog
  if (/mysql|MySQL/i.test(trimmed) && /\[Audit\]|\[Note\]|audit_log|querytext=|CONNECT|QUERY|FAILED CONNECTION/i.test(trimmed)) {
    const parsed = parseMySQLAudit(trimmed);
    if (parsed) return parsed;
  }

  // 258. PostgreSQL pgAudit / postgresql.log
  if (/postgres|PostgreSQL|psql/i.test(trimmed) && /AUDIT:|LOG:|STATEMENT:|FATAL:|ERROR:/i.test(trimmed)) {
    const parsed = parsePostgreSQLAudit(trimmed);
    if (parsed) return parsed;
  }

  // 259. MSSQL Server Extended Events syslog
  if (/sqlserver|mssql|SQLServer|SQL Server/i.test(trimmed) && /event_name=|sql_statement_|audit_login|login_failed/i.test(trimmed)) {
    const parsed = parseMSSQLExtEvents(trimmed);
    if (parsed) return parsed;
  }

  // 260. Grafana Loki structured log line
  if (/^\{[^}]*job="/.test(trimmed) || /^\{[^}]*service_name="/.test(trimmed)) {
    const parsed = parseGrafanaLoki(trimmed);
    if (parsed) return parsed;
  }

  // 261. OpenTelemetry trace syslog
  if (/opentelemetry|otelcol|otlp|OTLP/i.test(trimmed) && /traceId=|trace_id|service\.name/i.test(trimmed)) {
    const parsed = parseOpenTelemetry(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 34 — Application Security, DevSecOps, SAST/DAST, Observability ─────

  // 327. Checkmarx SAST syslog
  if (/\bcheckmarx\b/i.test(trimmed) && /\b(?:project|query|severity|language|status)=/i.test(trimmed)) {
    const parsed = parseCheckmarxSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 328. Gitleaks secrets detection syslog
  if (/\bgitleaks\b/i.test(trimmed) && /\b(?:rule|file|commit|author)=/i.test(trimmed)) {
    const parsed = parseGitLeaks(trimmed);
    if (parsed) return parsed;
  }

  // 329. Fortify SSC syslog
  if (/\b(?:fortify|ssc\.microfocus)\b/i.test(trimmed) && /\b(?:kingdom|issue_type|severity|analyzer)=/i.test(trimmed)) {
    const parsed = parseFortifySyslog(trimmed);
    if (parsed) return parsed;
  }

  // 330. Dynatrace syslog problem event
  if (/\bdynatrace\b/i.test(trimmed) && /\b(?:problem_id|severity|title|status)=/i.test(trimmed)) {
    const parsed = parseDynatraceSyslog(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 33 — Email Security, PAM, Identity Providers, Cloud Security ──────

  // 318. Proofpoint TAP syslog
  if (/proofpoint.tap|proofpointTAP/i.test(trimmed) && !trimmed.trimStart().startsWith("{")) {
    const parsed = parseProofpointTAPSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 319. CyberArk PAS / EPV syslog
  if (/\bcyberark\b/i.test(trimmed) && /\b(?:Safe|Activity|Requester)=/i.test(trimmed)) {
    const parsed = parseCyberArkPAS(trimmed);
    if (parsed) return parsed;
  }

  // 320. BeyondTrust Privilege Management syslog
  if (/\bbeyondtrust\b/i.test(trimmed) && /\b(?:program|authority|policy|status)=/i.test(trimmed)) {
    const parsed = parseBeyondTrustPM(trimmed);
    if (parsed) return parsed;
  }

  // 321. Thycotic / Delinea Secret Server syslog
  if (/\b(?:thycotic|delinea|secret.server)\b/i.test(trimmed) && /\b(?:secretname|action|user)=/i.test(trimmed)) {
    const parsed = parseThycotic(trimmed);
    if (parsed) return parsed;
  }

  // 322. Ping Identity / PingFederate syslog
  if (/\b(?:pingfederate|pingidentity|ping.identity)\b/i.test(trimmed) && /\b(?:trackingId|event|status|subject)=/i.test(trimmed)) {
    const parsed = parsePingIdentity(trimmed);
    if (parsed) return parsed;
  }

  // 323. OneLogin syslog (KV variant)
  if (/\bonelogin\b/i.test(trimmed) && /\b(?:event_type|user_name|ipaddr)=/i.test(trimmed) && !trimmed.trimStart().startsWith("{")) {
    const parsed = parseOneLoginSyslog(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 32 — SOAR Platforms, Threat Intelligence, Dark Web Monitoring ────

  // 310. Siemplify / Chronicle SOAR syslog
  if (/siemplify|Siemplify|chronicle.*soar|Chronicle.*SOAR/i.test(trimmed) && /case_id=|rule_name=|siemplify_id=|alert_identifier=/i.test(trimmed)) {
    const parsed = parseSiemplifySyslog(trimmed);
    if (parsed) return parsed;
  }

  // 311. Torq security automation syslog
  if (/torq|Torq/i.test(trimmed) && /workflow=|trigger=|torq_id=|workflow_name=/i.test(trimmed)) {
    const parsed = parseTorqSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 312. IBM Resilient SOAR syslog
  if (/resilient|Resilient|ibm.*soar|qradar.*soar/i.test(trimmed) && /incident_id=|resilient_id=|incident.*type=|incident.*status=/i.test(trimmed)) {
    const parsed = parseIBMResilientSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 313. RSA Archer GRC syslog
  if (/archer|Archer|RSA.*Archer/i.test(trimmed) && /record_id=|application=|archer_id=|tracking_id=/i.test(trimmed)) {
    const parsed = parseArcherRSA(trimmed);
    if (parsed) return parsed;
  }

  // 314. Flashpoint threat intelligence syslog
  if (/flashpoint|Flashpoint/i.test(trimmed) && /alert_type=|community=|flashpoint_id=|source_site=/i.test(trimmed)) {
    const parsed = parseFlashpoint(trimmed);
    if (parsed) return parsed;
  }

  // 315. Cybersixgill dark web intelligence syslog
  if (/cybersixgill|Cybersixgill|sixgill/i.test(trimmed) && /alert_name=|actor=|sixgill_id=|site_type=/i.test(trimmed)) {
    const parsed = parseCybersixgill(trimmed);
    if (parsed) return parsed;
  }

  // 316. Anomali ThreatStream intelligence syslog
  if (/anomali|Anomali|threatstream|ThreatStream/i.test(trimmed) && /intelligence_type=|indicator=|anomali_id=|tlp=|confidence=/i.test(trimmed)) {
    const parsed = parseAnomaili(trimmed);
    if (parsed) return parsed;
  }

  // 317. ThreatQ threat intelligence syslog
  if (/threatq|ThreatQ|threat.*quotient/i.test(trimmed) && /event_type=|indicator=|threatq_id=|indicator_type=/i.test(trimmed)) {
    const parsed = parseThreatQ(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 31 — IoT/OT Security, NAC, Trellix NX/ETP, Breach Simulation ────

  // 302. Armis Asset Intelligence syslog
  if (/\barmis\b|Armis/i.test(trimmed) && /alert_title=|device_name=|armis_id=|device_type=/i.test(trimmed)) {
    const parsed = parseArmisSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 303. Asimily Medical IoT syslog
  if (/asimily|Asimily/i.test(trimmed) && /alert_type=|device_category=|asimily_id=|device_class=/i.test(trimmed)) {
    const parsed = parseAsimilySyslog(trimmed);
    if (parsed) return parsed;
  }

  // 304. FortiNAC Network Access Control syslog
  if (/fortinac|FortiNAC/i.test(trimmed) && /event_type=|mac=|host_name=|nac.*event/i.test(trimmed)) {
    const parsed = parseFortinac(trimmed);
    if (parsed) return parsed;
  }

  // 305. Trellix Network Security (NX) syslog
  if (/trellix.*nx|trellix.*network|FireEye.*NX|fireeye.*network/i.test(trimmed) && /alert_type=|malware=|cnc_host=|signature=/i.test(trimmed)) {
    const parsed = parseTrellixNX(trimmed);
    if (parsed) return parsed;
  }

  // 306. Trellix Email Threat Prevention (ETP) syslog
  if (/trellix.*etp|trellix.*email|FireEye.*ETP|fireeye.*email/i.test(trimmed) && /from=|threat=|smtp.*threat|etp.*alert/i.test(trimmed)) {
    const parsed = parseTrellixETP(trimmed);
    if (parsed) return parsed;
  }

  // 307. AttackIQ breach & attack simulation syslog
  if (/attackiq|AttackIQ|attack.*simulation|breach.*attack/i.test(trimmed) && /scenario=|technique=|test_id=|result=/i.test(trimmed)) {
    const parsed = parseAttackIQ(trimmed);
    if (parsed) return parsed;
  }

  // 308. SafeBreach security control validation syslog
  if (/safebreach|SafeBreach/i.test(trimmed) && /test_name=|attack_vector=|safebreach_id=|result=/i.test(trimmed)) {
    const parsed = parseSafeBreach(trimmed);
    if (parsed) return parsed;
  }

  // 309. Mandiant Advantage threat intelligence syslog
  if (/mandiant|Mandiant|google.*threat.*intel/i.test(trimmed) && /alert_type=|indicator=|threat_actor=|mandiant_id=/i.test(trimmed)) {
    const parsed = parseMandiantSyslog(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 30 — Data Governance, IGA, SIEM platforms, Asset Management ─────

  // 294. Varonis DatAdvantage / DatAlert syslog
  if (/varonis|Varonis|DatAlert|DatAdvantage/i.test(trimmed) && /alert_name=|alert_id=|DatAlert:/i.test(trimmed)) {
    const parsed = parseVaronisSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 295. Netwrix Auditor syslog
  if (/netwrix|Netwrix/i.test(trimmed) && /object_type=|action=|who=|object_name=|where=/i.test(trimmed)) {
    const parsed = parseNetwrixSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 296. IBM RACF mainframe security syslog
  if (/\bRACF\b|ICH70001I|ICH408I|IRR010I|RACF.*VIOLATION/i.test(trimmed) && /\bUSER=|\bRESOURCE=|\bACCESS=/i.test(trimmed)) {
    const parsed = parseIBMRACF(trimmed);
    if (parsed) return parsed;
  }

  // 297. IBM Guardium DAM syslog
  if (/guardium|Guardium/i.test(trimmed) && /PolicyViolation|policy_name=|category_name=|db_user=/i.test(trimmed)) {
    const parsed = parseIBMGuardiumSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 298. ArcSight CEF format
  if (/^(?:\w+\s+\d+\s+[\d:]+\s+\S+\s+)?CEF:\d+\|/i.test(trimmed)) {
    const parsed = parseArcSightCEF(trimmed);
    if (parsed) return parsed;
  }

  // 299. Silverfort zero trust MFA syslog
  if (/silverfort|Silverfort/i.test(trimmed) && /resource=|risk=|mfa_required=|silverfort_policy=/i.test(trimmed)) {
    const parsed = parseSilverfortSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 300. Saviynt IGA syslog
  if (/saviynt|Saviynt/i.test(trimmed) && /task_type=|endpoint=|access_name=|saviynt_id=/i.test(trimmed)) {
    const parsed = parseSaviyntSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 301. Oracle Database Unified Audit syslog
  if (/\bORACLE\b|ORA-\d{5}|oracle.*audit/i.test(trimmed) && /AUDIT_TYPE=|DB_USER=|OBJECT_NAME=|ACTION_NAME=/i.test(trimmed)) {
    const parsed = parseOracleDBAudit(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 29 — More Windows/Microsoft product text parsers ──────────────────

  // 286. Windows PowerShell Script Block Logging (EventID 4103/4104/4105/4106)
  if (/\bEventID[=:\s]+\d+/i.test(trimmed)) {
    const eid = Number(trimmed.match(/\bEventID[=:\s]+(\d+)/i)?.[1]);
    if ([4103, 4104, 4105, 4106].includes(eid)) {
      const parsed = parseWindowsPowerShell(trimmed);
      if (parsed) return parsed;
    }
    // 287. Windows AMSI events (1116-1120 with amsi/ContentName keywords)
    if ([1116, 1117, 1118, 1119, 1120].includes(eid) && /amsi|ContentName=|ScanResult=/i.test(trimmed)) {
      const parsed = parseWindowsAMSI(trimmed);
      if (parsed) return parsed;
    }
    // 288. Windows AppLocker events (8003/8004/8006/8007/8022/8025)
    if ([8003, 8004, 8006, 8007, 8022, 8025].includes(eid)) {
      const parsed = parseWindowsAppLocker(trimmed);
      if (parsed) return parsed;
    }
    // 289. Windows BitLocker events (768-793 range)
    if (eid >= 768 && eid <= 793 && /bitlocker|BitLocker|VolumeMountPoint=/i.test(trimmed)) {
      const parsed = parseWindowsBitLocker(trimmed);
      if (parsed) return parsed;
    }
    // 290. Windows WMI activity / subscription events
    if ([19, 20, 21, 5857, 5858, 5859, 5860, 5861].includes(eid) && /wmi|WMI|root.*subscription|ConsumerName=/i.test(trimmed)) {
      const parsed = parseWindowsWMI(trimmed);
      if (parsed) return parsed;
    }
  }

  // 291. SCCM / Configuration Manager log
  if (/sccm|SCCM|configmgr|ConfigMgr|CcmExec|CcmMessaging/i.test(trimmed) && /PackageID=|DeploymentID=|ContentID=|PolicyAgentID=/i.test(trimmed)) {
    const parsed = parseSCCM(trimmed);
    if (parsed) return parsed;
  }

  // 292. WSUS / Windows Update log
  if (/wsus|WSUS|SoftwareDistribution|wuauserv|Windows Update/i.test(trimmed) && /ApprovedUpdates=|UpdateID=|ClientId=|TargetGroupId=/i.test(trimmed)) {
    const parsed = parseWSUS(trimmed);
    if (parsed) return parsed;
  }

  // 293. Windows Remote Desktop Services (RDS) log
  if (/\bRDS\b|TerminalServices|Remote Desktop Services|RDP-Tcp/i.test(trimmed) && /SessionName=|ClientName=|Remote Desktop|EventID=/i.test(trimmed)) {
    const parsed = parseWindowsRDS(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 28 — Windows Security Event Log specialized text parsers ──────────

  // 278. Windows Logon/Logoff security events (4624/4625/4648/4740 etc.)
  if (/\bEventID[=:\s]+\d+/i.test(trimmed) || /<EventID>\d+<\/EventID>/.test(trimmed)) {
    const eid = Number((trimmed.match(/\bEventID[=:\s]+(\d+)/i) ?? trimmed.match(/<EventID>(\d+)<\/EventID>/))?.[1]);
    if ([4624,4625,4626,4627,4634,4647,4648,4649,4675,4778,4779,4800,4801,4802,4803,4964,5378,5632,5633].includes(eid)) {
      const parsed = parseWinSecurityLogon(trimmed);
      if (parsed) return parsed;
    }
    // 279. Windows Account Management events (4720-4799)
    if ([4720,4722,4723,4724,4725,4726,4727,4728,4729,4730,4731,4732,4733,4734,
         4735,4737,4738,4740,4754,4755,4756,4757,4758,4764,4765,4766,4767,4780,
         4781,4783,4784,4785,4786,4787,4788,4789,4790,4791,4792,4794,4797,4798,4799,4830].includes(eid)) {
      const parsed = parseWinAccountManagement(trimmed);
      if (parsed) return parsed;
    }
    // 280. Windows Kerberos / NTLM events (4768-4777, 4821-4825)
    if ([4768,4769,4770,4771,4774,4775,4776,4777,4821,4822,4823,4824,4825].includes(eid)) {
      const parsed = parseWinKerberosNTLM(trimmed);
      if (parsed) return parsed;
    }
    // 281. Windows Object Access events (4656-4663, 5140-5149)
    if ([4656,4657,4658,4659,4660,4663,4671,4691,5140,5142,5143,5144,5145,5146,5147,5148,5149,5168].includes(eid)) {
      const parsed = parseWinObjectAccess(trimmed);
      if (parsed) return parsed;
    }
    // 282. Windows Policy Change events
    if ([4670,4703,4704,4705,4706,4707,4713,4714,4715,4716,4717,4718,4719,
         4817,4819,4826,4865,4866,4867,4902,4904,4905,4906,4907,4908,4911,4912,4913,
         4944,4945,4946,4947,4948,4949,4950,4951,4952,4954,4956,4957,4958,5447,6144,6145].includes(eid)) {
      const parsed = parseWinPolicyChange(trimmed);
      if (parsed) return parsed;
    }
    // 283. Windows Privilege Use events (4672-4674)
    if ([4672, 4673, 4674].includes(eid)) {
      const parsed = parseWinPrivilegeUse(trimmed);
      if (parsed) return parsed;
    }
    // 284. Windows Firewall Audit events
    if ([4944,4945,4946,4947,4948,4949,4950,4951,4952,4954,4956,4957,4958,
         5024,5025,5027,5028,5029,5030,5032,5033,5034,5035,5037,5146,5147,5148,5149,5447].includes(eid)) {
      const parsed = parseWinFirewallAudit(trimmed);
      if (parsed) return parsed;
    }
    // 285. Windows Process Tracking events (4688, 4689, 4696)
    if ([4688, 4689, 4696].includes(eid)) {
      const parsed = parseWinProcessEvent(trimmed);
      if (parsed) return parsed;
    }
  }

  // ── Batch 27 — More Endpoint & Email Security syslog parsers ────────────────

  // 270. Harfanglab EDR syslog
  if (/harfanglab|HarfangLab|harfang/i.test(trimmed) && /agent_id=|rule_name=|threat_score=|process_name=/i.test(trimmed)) {
    const parsed = parseHarfanglab(trimmed);
    if (parsed) return parsed;
  }

  // 271. Cynet 360 endpoint syslog
  if (/cynet|Cynet/i.test(trimmed) && /alert_type=|threat_name=|cynet_id=|endpoint_name=/i.test(trimmed)) {
    const parsed = parseCynet360(trimmed);
    if (parsed) return parsed;
  }

  // 272. Blackpoint Cyber MDR syslog
  if (/blackpoint|Blackpoint/i.test(trimmed) && /incident_id=|threat_type=|endpoint=|blackpoint_id=/i.test(trimmed)) {
    const parsed = parseBlackpointCyber(trimmed);
    if (parsed) return parsed;
  }

  // 273. Check Point Harmony Endpoint syslog
  if (/harmony.*endpoint|Harmony.*Endpoint|SandBlast.*Agent|check.*point.*harmony|checkpoint.*harmony/i.test(trimmed) && /blade=|protection_name=|confidence_level=|malware_action=/i.test(trimmed)) {
    const parsed = parseCheckPointHarmony(trimmed);
    if (parsed) return parsed;
  }

  // 274. Sublime Security email platform syslog
  if (/sublime.*security|Sublime.*Security|sublimesecurity/i.test(trimmed) && /message_id=|rule=|from_address=|sublime_score=/i.test(trimmed)) {
    const parsed = parseSublimeSecurity(trimmed);
    if (parsed) return parsed;
  }

  // 275. Cofense Phishing Intelligence / Triage syslog
  if (/cofense|Cofense|PhishMe/i.test(trimmed) && /report_id=|threat_type=|reporter=|phish_score=/i.test(trimmed)) {
    const parsed = parseCofense(trimmed);
    if (parsed) return parsed;
  }

  // 276. Ironscales anti-phishing syslog
  if (/ironscales|IRONSCALES/i.test(trimmed) && /incident_id=|threat_type=|mailbox=|ironscales_id=/i.test(trimmed)) {
    const parsed = parseIronscales(trimmed);
    if (parsed) return parsed;
  }

  // 277. Sekoia.io XDR syslog
  if (/sekoia|Sekoia/i.test(trimmed) && /rule_uuid=|intake_key=|sekoiaio|sekoia\.io/i.test(trimmed)) {
    const parsed = parseSekoiaIO(trimmed);
    if (parsed) return parsed;
  }

  // ── Batch 26 — Endpoint Security syslog parsers ───────────────────────────

  // 262. CrowdStrike Falcon sensor / streaming API syslog
  if (/crowdstrike|CrowdStrike|falcon.*sensor|event_simpleName=|CustomerIdHash=/i.test(trimmed) && /event_simpleName=|ComputerName=|aid=|cid=/i.test(trimmed)) {
    const parsed = parseCrowdStrikeFalcon(trimmed);
    if (parsed) return parsed;
  }

  // 263. CrowdStrike Spotlight vulnerability syslog
  if (/crowdstrike.*spotlight|spotlight.*crowdstrike|CrowdStrike.*CVE/i.test(trimmed) && /CVE=|severity=|remediationStatus=/i.test(trimmed)) {
    const parsed = parseCrowdStrikeSpotlight(trimmed);
    if (parsed) return parsed;
  }

  // 264. CrowdStrike Identity Protection (Falcon Identity) syslog
  if (/falcon.*identity|identity.*falcon|CrowdStrike.*identity/i.test(trimmed) && /riskScore=|alertType=|identity.*attack/i.test(trimmed)) {
    const parsed = parseCrowdStrikeIdentity(trimmed);
    if (parsed) return parsed;
  }

  // 265. Palo Alto Cortex XDR syslog alert
  if (/cortex.*xdr|CortexXDR|xdr.*palo.*alto|Cortex XDR/i.test(trimmed) && /alert_id=|severity=|endpoint_name=|host_ip=|actor_process/i.test(trimmed)) {
    const parsed = parseCortexXDRSyslog(trimmed);
    if (parsed) return parsed;
  }

  // 266. Trellix ePO threat event syslog (ThreatName= / ThreatSeverity= format)
  if (/trellix|Trellix|McAfee/i.test(trimmed) && /ThreatName=|ThreatSeverity=|ThreatAction=|AnalyzerName=/i.test(trimmed)) {
    const parsed = parseTrellixePOEvent(trimmed);
    if (parsed) return parsed;
  }

  // 267. Trellix Helix / Trellix XDR syslog alert
  if (/trellix.*helix|helix.*trellix|Trellix.*XDR/i.test(trimmed) && /rule_name=|event_type=|src_ip=|severity=/i.test(trimmed)) {
    const parsed = parseTrellixHelix(trimmed);
    if (parsed) return parsed;
  }

  // 268. Morphisec MTD endpoint alert syslog
  if (/morphisec|Morphisec|MTD.*alert/i.test(trimmed) && /alert_type=|technique=|process=|status=/i.test(trimmed)) {
    const parsed = parseMorphisec(trimmed);
    if (parsed) return parsed;
  }

  // 269. Velociraptor DFIR hunt syslog
  if (/velociraptor|Velociraptor/i.test(trimmed) && /client_id=|hunt_id=|flow_id=|artifact=/i.test(trimmed)) {
    const parsed = parseVelociraptor(trimmed);
    if (parsed) return parsed;
  }

  // 31. Fallback — raw line with best-effort level detection
  return {
    timestamp: new Date(),
    source: "unknown",
    level: /error|fail|crit|emerg|alert|fatal|panic/i.test(trimmed) ? "error" :
           /warn|denied|blocked|reject|drop|unauthorized/i.test(trimmed) ? "warn" :
           /debug|trace|verbose/i.test(trimmed) ? "debug" : "info",
    category: "raw",
    message: trimmed,
    sourceIp: extractIPs(trimmed)[0],
    rawLine: line,
    parserUsed: "raw",
  };
}

// ── Bulk parser for file uploads ─────────────────────────────────────────────

export function parseLogFile(content: string, tenantId?: string): NormalizedLog[] {
  return content.split(/\r?\n/).filter(l => l.trim()).map(l => parseLogLine(l, tenantId));
}

// ── Parser registry for documentation ────────────────────────────────────────

export const PARSER_REGISTRY = [
  { name: "CEF", format: "Common Event Format", vendors: "ArcSight, McAfee, Symantec, many SIEMs", detector: "CEF: prefix" },
  { name: "LEEF", format: "Log Event Extended Format", vendors: "IBM QRadar", detector: "LEEF: prefix" },
  { name: "Syslog RFC 5424", format: "Structured syslog", vendors: "rsyslog, syslog-ng", detector: "<PRI>VERSION pattern" },
  { name: "Syslog RFC 3164", format: "BSD syslog", vendors: "Traditional Unix syslog", detector: "<PRI>Mon DD pattern" },
  { name: "Linux auth.log", format: "PAM/sshd/sudo logs", vendors: "All Linux", detector: "Mon DD HH:MM:SS hostname tag" },
  { name: "Linux auditd", format: "Audit framework", vendors: "All Linux", detector: "type=WORD msg=audit() pattern" },
  { name: "Windows Event Log", format: "Text/XML export", vendors: "Microsoft Windows", detector: "EventID: or <EventID> pattern" },
  { name: "Apache/Nginx", format: "Combined Log Format", vendors: "Apache, Nginx, others", detector: "IP - user [date] \"METHOD" },
  { name: "HAProxy", format: "HTTP log", vendors: "HAProxy", detector: "IP:port [date] backend" },
  { name: "Palo Alto PAN-OS", format: "CSV syslog", vendors: "Palo Alto Networks", detector: ",TRAFFIC,|,THREAT,|,SYSTEM," },
  { name: "Cisco IOS/ASA", format: "Cisco syslog", vendors: "Cisco", detector: "%PRODUCT-SEV-MSGID: pattern" },
  { name: "Fortinet (all products)", format: "Key-value syslog", vendors: "Fortinet — FortiGate, FortiWeb, FortiMail, FortiSandbox, FortiEDR/XDR, FortiClient, FortiAnalyzer, FortiAuthenticator, FortiNAC, FortiProxy, FortiADC, FortiDLP, FortiNDR, FortiDeceptor, FortiSwitch, FortiAP", detector: "logid=|devname=|devid= with type=/subtype= KV fields. Auto-identifies product by devid prefix and devname." },
  { name: "McAfee/Trellix ePO (syslog)", format: "XML/Text syslog", vendors: "Trellix (McAfee) — ePO, ENS, VirusScan, HIPS, Web Gateway, Application Control", detector: "McAfee|Trellix|EPOEvent|VirusScan|MVISION keywords with ThreatName/TargetHostName fields" },
  { name: "Trellix EDR / MVISION (JSON)", format: "JSON", vendors: "Trellix — EDR, MVISION, XDR", detector: "EPOEvents|Threats|traceId in JSON (via ePO REST API or cloud)" },
  { name: "Trellix DLP (JSON)", format: "JSON", vendors: "Trellix — DLP, Data Loss Prevention", detector: "IncidentId + ViolatedRuleName|PolicyName in JSON" },
  { name: "iptables/UFW", format: "Linux firewall", vendors: "Linux netfilter", detector: "SRC=|DST=|DPT=|IN=|OUT= fields" },
  { name: "Suricata EVE", format: "JSON", vendors: "Suricata IDS", detector: "event_type field in JSON" },
  { name: "Zeek/Bro", format: "TSV", vendors: "Zeek Network Monitor", detector: "Epoch.decimal TAB fields" },
  { name: "AWS CloudTrail", format: "JSON", vendors: "Amazon Web Services", detector: "eventSource + eventName in JSON" },
  { name: "AWS VPC Flow", format: "Space-separated", vendors: "Amazon Web Services", detector: "version account eni-prefix" },
  { name: "Azure Logs", format: "JSON", vendors: "Microsoft Azure", detector: "operationName + category in JSON" },
  { name: "GCP Audit", format: "JSON", vendors: "Google Cloud", detector: "protoPayload.methodName in JSON" },
  { name: "Cloudflare", format: "JSON", vendors: "Cloudflare", detector: "ClientIP + Action in JSON" },
  { name: "CrowdStrike Falcon", format: "JSON", vendors: "CrowdStrike", detector: "metadata.eventType or DetectName in JSON" },
  { name: "Microsoft Defender", format: "JSON", vendors: "Microsoft", detector: "AlertId + Severity in JSON" },
  { name: "Docker", format: "JSON", vendors: "Docker", detector: "log + stream fields in JSON" },
  { name: "Kubernetes", format: "JSON", vendors: "Kubernetes", detector: "pod + namespace fields in JSON" },
  { name: "BIND/Unbound DNS", format: "Text", vendors: "ISC BIND, NLnet Unbound", detector: "query: or IN A/AAAA/MX patterns" },
  { name: "DHCP", format: "Text", vendors: "ISC DHCPD", detector: "DHCPACK/OFFER/REQUEST patterns" },
  { name: "PostgreSQL", format: "Text", vendors: "PostgreSQL", detector: "YYYY-MM-DD [pid] user LOG:" },
  { name: "MySQL", format: "Slow query log", vendors: "MySQL/MariaDB", detector: "# Time: prefix" },
  { name: "Juniper SRX/JUNOS", format: "Syslog", vendors: "Juniper Networks", detector: "RT_FLOW/RT_IDS/RT_UTM patterns" },
  { name: "SonicWall", format: "Key-value", vendors: "SonicWall", detector: "id=firewall|sslvpn with src=/dst= fields" },
  { name: "pfSense/OPNsense", format: "CSV filterlog", vendors: "pfSense, OPNsense", detector: "filterlog: prefix with CSV fields" },
  { name: "Sophos UTM/XG", format: "Key-value", vendors: "Sophos", detector: "device= and srcip= fields" },
  { name: "WatchGuard Firebox", format: "Key-value", vendors: "WatchGuard", detector: "msg_id= or Firebox with src_ip=/dst_ip=" },
  { name: "F5 BIG-IP", format: "Syslog", vendors: "F5 Networks", detector: "ASM/AFM/tmm/ltm/apmd keywords" },
  { name: "Snort", format: "Alert log", vendors: "Snort IDS", detector: "[**] [sid:rev] signature [**] pattern" },
  { name: "SentinelOne", format: "JSON", vendors: "SentinelOne", detector: "agentDetectedAt + threatInfo in JSON" },
  { name: "Carbon Black", format: "JSON", vendors: "VMware Carbon Black", detector: "watchlist_id + device_name in JSON" },
  { name: "Okta", format: "JSON", vendors: "Okta", detector: "eventType + actor.alternateId in JSON" },
  { name: "Cisco Duo", format: "JSON", vendors: "Cisco Duo", detector: "result + factor + integration in JSON" },
  { name: "Zscaler", format: "JSON", vendors: "Zscaler", detector: "ClientIP + company in JSON" },
  { name: "Squid Proxy", format: "Text", vendors: "Squid", detector: "epoch.ms duration IP TCP_STATUS/code" },
  { name: "Office 365", format: "JSON", vendors: "Microsoft", detector: "Workload + Operation + UserId in JSON" },
  { name: "M365 Message Trace (JSON)", format: "JSON", vendors: "Microsoft Exchange Online", detector: "SenderAddress + RecipientAddress + Status in JSON (REST API, Graph API, PowerShell export)" },
  { name: "M365 Message Trace (CSV)", format: "CSV", vendors: "Microsoft Exchange Online", detector: "Email addresses + delivery status in comma-separated fields (Enhanced/Extended reports)" },
  { name: "Proofpoint", format: "JSON", vendors: "Proofpoint", detector: "spamScore + phishScore in JSON" },
  { name: "Oracle Database", format: "Text", vendors: "Oracle", detector: "ACTION: [n] 'stmt' pattern" },
  { name: "Microsoft SQL Server", format: "Text", vendors: "Microsoft", detector: "Login failed or AUDIT_ patterns" },
  { name: "MongoDB", format: "JSON", vendors: "MongoDB", detector: "atype + param + result in JSON" },
  { name: "NetFlow/IPFIX", format: "Text export", vendors: "Cisco, Juniper, many", detector: "Date Proto SrcIP:Port -> DstIP:Port" },
  { name: "Windows Sysmon", format: "XML/Text", vendors: "Microsoft Sysinternals", detector: "Microsoft-Windows-Sysmon with EventID. Maps 25+ Sysmon EventIDs to MITRE categories" },
  { name: "Azure AD / Entra ID", format: "JSON", vendors: "Microsoft", detector: "userPrincipalName + conditionalAccessStatus + ipAddress in JSON" },
  { name: "AWS GuardDuty", format: "JSON", vendors: "Amazon Web Services", detector: "severity + service.serviceName + resource in JSON" },
  { name: "AWS WAF", format: "JSON", vendors: "Amazon Web Services", detector: "httpRequest + webaclId + action in JSON" },
  { name: "AWS S3 Access Logs", format: "Text", vendors: "Amazon Web Services", detector: "bucket [date] IP requester operation key pattern" },
  { name: "Google Workspace", format: "JSON", vendors: "Google", detector: "actor.email + events + id.applicationName in JSON" },
  { name: "Cisco Meraki", format: "Syslog", vendors: "Cisco Meraki", detector: "flows/urls/ids-alerts/security_event with src=/dst= fields" },
  { name: "Ubiquiti UniFi", format: "JSON", vendors: "Ubiquiti", detector: "subsystem + key + sw/ap fields in JSON" },
  { name: "Citrix NetScaler/ADC", format: "Syslog", vendors: "Citrix", detector: "NetScaler/Citrix with APPFW/SSLVPN/AAATM/TCP module names" },
  { name: "FreeRADIUS / NPS", format: "Syslog/Text", vendors: "FreeRADIUS, Microsoft NPS", detector: "Access-Accept/Reject, NAS-IP, Auth-Type patterns" },
  { name: "OpenVPN", format: "Syslog", vendors: "OpenVPN", detector: "openvpn/ovpn- process with AUTH/TLS/VERIFY events" },
  { name: "WireGuard", format: "Syslog", vendors: "WireGuard", detector: "wireguard/wg0 process with handshake events" },
  { name: "ModSecurity WAF", format: "Text", vendors: "ModSecurity/OWASP CRS", detector: "ModSecurity with [id] [msg] [severity] tags" },
  { name: "Imperva WAF", format: "JSON", vendors: "Imperva", detector: "sip + dip + act + alert fields in JSON" },
  { name: "Akamai WAF", format: "JSON", vendors: "Akamai", detector: "attackData + httpMessage + geo fields in JSON" },
  { name: "VMware vSphere/ESXi", format: "Syslog", vendors: "VMware/Broadcom", detector: "vpxd/hostd/vmkernel/vobd/fdm process names" },
  { name: "Nginx Error Log", format: "Text", vendors: "Nginx", detector: "YYYY/MM/DD HH:MM:SS [level] pid#tid: message" },
  { name: "Elasticsearch Audit", format: "JSON", vendors: "Elastic", detector: "event.type + user.name + @timestamp in JSON" },
  { name: "Trend Micro", format: "JSON/CEF", vendors: "Trend Micro", detector: "TenantID + EventType + HostAgentVersion in JSON" },
  { name: "ESET Protect", format: "JSON/LEEF", vendors: "ESET", detector: "event_type + threat_name + scanner_id in JSON" },
  { name: "Symantec Endpoint", format: "Syslog", vendors: "Broadcom/Symantec", detector: "Symantec/SEPM with Risk name/Virus Found patterns" },
  { name: "Sophos Central", format: "JSON", vendors: "Sophos", detector: "endpoint_type + severity + endpoint_id in JSON" },
  { name: "CyberArk PAM", format: "Syslog", vendors: "CyberArk", detector: "CyberArk/PrivateArk/PVWA/PSM/CPM keywords" },
  { name: "OneLogin", format: "JSON", vendors: "OneLogin", detector: "event_type_id + actor_user_name in JSON" },
  { name: "Mimecast", format: "JSON", vendors: "Mimecast", detector: "senderAddress + recipientAddress + route in JSON" },
  { name: "Barracuda Email", format: "Syslog", vendors: "Barracuda Networks", detector: "barracuda/bsf with RECV/SCAN/SEND and email addresses" },
  { name: "Check Point", format: "Key-value syslog", vendors: "Check Point Software", detector: "product= with src=/dst=/orig= key-value fields (SmartLog / OPSEC LEA)" },
  { name: "Fail2ban", format: "Syslog", vendors: "Fail2ban", detector: "fail2ban.actions[pid] with [jail] Ban/Unban/Found <ip>" },
  { name: "Postfix", format: "Syslog", vendors: "Postfix MTA", detector: "postfix/smtpd|smtp|cleanup|qmgr[pid]: queue-id: message" },
  { name: "Pulse Secure / Ivanti VPN", format: "Syslog", vendors: "Pulse Secure, Ivanti Connect Secure", detector: "PulseSecure or primaryUsername= / AUT event codes" },
  { name: "Wazuh / OSSEC", format: "JSON", vendors: "Wazuh, OSSEC", detector: "rule.id + rule.description + agent fields in JSON" },
  { name: "HashiCorp Vault Audit", format: "JSON", vendors: "HashiCorp Vault", detector: "type=request/response + request.operation in JSON" },
  { name: "Traefik", format: "JSON", vendors: "Traefik Proxy", detector: "RouterName/entryPointName + RequestAddr + DownstreamStatus in JSON" },
  { name: "GELF (Graylog)", format: "JSON", vendors: "Graylog, any GELF sender", detector: "version + host + short_message fields in JSON" },
  // ── New parsers added in this batch ──────────────────────────────────────
  { name: "Cisco Firepower / FTD", format: "Syslog", vendors: "Cisco Firepower Threat Defense", detector: "%FTD-severity-msgid format; separate from ASA — adds intrusion, malware, file event IDs" },
  { name: "Cisco ISE", format: "Syslog", vendors: "Cisco Identity Services Engine", detector: "CISE_ prefix with RADIUS/802.1x/EAP authentication and authorization events" },
  { name: "Cisco Umbrella", format: "JSON", vendors: "Cisco Umbrella DNS Security", detector: "action=BLOCKED/ALLOWED + domain + identities + categories in JSON" },
  { name: "Cisco Secure Endpoint / AMP", format: "JSON", vendors: "Cisco Secure Endpoint (formerly AMP for Endpoints)", detector: "event_type + computer.hostname + computer.ip_addresses in JSON" },
  { name: "Barracuda NG Firewall", format: "Key-value syslog", vendors: "Barracuda Networks NG Firewall (not email)", detector: "Type=TRAFFIC|ALERT|IPS with Src-IP=/Dst-IP= fields" },
  { name: "Huawei USG", format: "Syslog", vendors: "Huawei Enterprise Firewall (USG series)", detector: "%%NNproduct/severity/MSGID or HUSRG/USG keyword" },
  { name: "Forcepoint NGFW", format: "Key-value syslog", vendors: "Forcepoint (formerly Stonesoft/McAfee Firewall Enterprise)", detector: "action=DROP|ALLOW + src_ip= + dst_ip= fields" },
  { name: "Hillstone Networks", format: "Key-value syslog", vendors: "Hillstone Networks NGFW (iSG series)", detector: "hillstone/iSG/StoneOS keyword + src=/dst= fields" },
  { name: "Aruba ClearPass", format: "Key-value syslog", vendors: "HPE Aruba ClearPass NAC", detector: "aruba/clearpass/ArubaOS keyword with username= + src_ip= + action= fields" },
  { name: "Microsoft IIS", format: "W3C Extended Log Format", vendors: "Microsoft Internet Information Services", detector: "YYYY-MM-DD HH:MM:SS server-ip HTTP-METHOD uri-stem ... status fields (space-separated)" },
  { name: "Apache Tomcat", format: "Java logging", vendors: "Apache Tomcat", detector: "DD-Mon-YYYY HH:MM:SS.ms SEVERE|WARNING|INFO [thread] logger: message" },
  { name: "RSA SecurID / Auth Manager", format: "Syslog", vendors: "RSA (now NetWitness) SecurID, Authentication Manager", detector: "RSA_ACE_SERVER or RSA Authentication Manager with user= status= node= fields" },
  { name: "BeyondTrust PAM", format: "Key-value syslog", vendors: "BeyondTrust Privileged Access Management, Password Safe", detector: "BeyondTrust/PasswordSafe keyword with action= user= target= fields" },
  { name: "Delinea / Thycotic", format: "Key-value syslog", vendors: "Delinea (Thycotic) Secret Server", detector: "SecretServer/Delinea/Thycotic keyword or Action=\"SECRET\" pattern" },
  { name: "Jenkins", format: "Java logging", vendors: "Jenkins CI/CD", detector: "hudson.* or jenkins.* logger prefix in Java log format" },
  { name: "Cortex XDR", format: "JSON", vendors: "Palo Alto Cortex XDR", detector: "endpoint_id + event_type + actor_process_image_name in JSON" },
  { name: "Cylance / BlackBerry Protect", format: "JSON", vendors: "BlackBerry Cylance", detector: "DeviceName + Classification + (SHA256 or FilePath) in JSON" },
  { name: "Cybereason EDR", format: "JSON", vendors: "Cybereason Defense Platform", detector: "malopId + suspicion + rootCauseElements in JSON" },
  { name: "Malwarebytes", format: "JSON", vendors: "Malwarebytes", detector: "computerName + threatName + quarantineStatus in JSON" },
  { name: "Tenable / Nessus", format: "JSON", vendors: "Tenable.sc, Tenable.io, Nessus", detector: "pluginID + ip + severity object in JSON" },
  { name: "Qualys VMDR", format: "JSON", vendors: "Qualys Vulnerability Management", detector: "QID + Title + Severity + IP in JSON" },
  { name: "Rapid7 InsightVM", format: "JSON", vendors: "Rapid7 InsightVM / Nexpose", detector: "vulnerabilityId + ipAddress + riskScore in JSON" },
  { name: "ExtraHop RevealX", format: "JSON", vendors: "ExtraHop RevealX NDR", detector: "risk_score + categories + title + participants in JSON" },
  { name: "Darktrace", format: "JSON", vendors: "Darktrace AI Security", detector: "pbid + score + device object in JSON" },
  { name: "Netskope CASB", format: "JSON", vendors: "Netskope CASB / Security Service Edge", detector: "app + risk_level_id + type=application|alert|network in JSON" },
  { name: "GitLab Audit", format: "JSON", vendors: "GitLab", detector: "author_name + entity_type + action + ip_address in JSON" },
  // ── Batch 3: additional coverage ─────────────────────────────────────────────
  { name: "Cisco ESA / Email Security", format: "Syslog", vendors: "Cisco Email Security Appliance", detector: "MID/ICID/DCID message-tracking keywords with from= to= verdict= fields" },
  { name: "Microsoft Exchange", format: "Syslog/Text", vendors: "Microsoft Exchange Server", detector: "MSExchangeTransport/HubTransport with SMTP/TLS/auth events" },
  { name: "Exim MTA", format: "Syslog", vendors: "Exim Mail Transfer Agent", detector: "exim with queue-id, <= / => / ** / == log lines" },
  { name: "Dovecot IMAP/POP3", format: "Syslog", vendors: "Dovecot mail server", detector: "dovecot/imap/pop3/lmtp process names with login/logout events" },
  { name: "Microsoft ADFS", format: "Syslog/Text", vendors: "Microsoft Active Directory Federation Services", detector: "ADFS/adfs with Audit token-request/issuance events and user= fields" },
  { name: "Cisco NX-OS", format: "Syslog", vendors: "Cisco Nexus Datacenter Switches", detector: "%NXOS-|%NX-OS- syslog prefix (distinct from %CISCO-IOS-)" },
  { name: "Arista EOS", format: "Syslog", vendors: "Arista Networks EOS", detector: "Arista/EOS keyword with interface/bgp/mac event messages" },
  { name: "A10 Networks Thunder / ACOS", format: "Syslog", vendors: "A10 Networks Thunder ADC / ACOS", detector: "a10/ACOS/thunder keyword with src=/dst= or l4_src_ip= fields" },
  { name: "Nagios / Icinga", format: "Text", vendors: "Nagios Core, Icinga 2, Nagios XI", detector: "[timestamp] SERVICE/HOST ALERT: host;service;state pattern" },
  { name: "Zabbix", format: "Text", vendors: "Zabbix monitoring", detector: "zabbix_server/zabbix_agentd process with problem/trigger/action messages" },
  { name: "Redis", format: "Syslog/Text", vendors: "Redis in-memory data store", detector: "redis-server with PID # role message (star/hash/dash prefix)" },
  { name: "Apache Cassandra", format: "Text", vendors: "Apache Cassandra", detector: "WARN/ERROR [thread] timestamp cassandra logger prefix" },
  { name: "IBM Db2", format: "Syslog/Text", vendors: "IBM Db2 Database", detector: "db2/DB2 process with audit/auth/instance messages" },
  { name: "JFrog Artifactory", format: "Text", vendors: "JFrog Artifactory", detector: "artifactory/jfrog/Artifactory with request.log-style or audit messages" },
  { name: "Apache Kafka (broker)", format: "Text", vendors: "Apache Kafka", detector: "kafka.controller/kafka.server class prefix in Java log format" },
  { name: "RabbitMQ", format: "Text", vendors: "RabbitMQ message broker", detector: "rabbitmq with =INFO|=WARNING|=ERROR report with connection/authentication events" },
  { name: "Envoy Proxy", format: "Text", vendors: "Envoy Proxy / Istio sidecar", detector: "[timestamp][pid][level][name] format; also detects Envoy access log lines with request_id" },
  { name: "PingFederate", format: "JSON", vendors: "Ping Identity PingFederate", detector: "@product=PingFederate + @version + tracking.id in JSON audit logs" },
  { name: "JumpCloud", format: "JSON", vendors: "JumpCloud Directory-as-a-Service", detector: "id + organization + event_type + service=directory in JSON" },
  { name: "Azure Firewall", format: "JSON", vendors: "Microsoft Azure Firewall", detector: "category=AzureFirewallNetworkRule|AzureFirewallApplicationRule + properties.SourceIP in JSON" },
  { name: "Prisma Cloud (CSPM/CWPP)", format: "JSON", vendors: "Palo Alto Prisma Cloud", detector: "alertRuleId + resourceType + severity + accountId in JSON" },
  { name: "Dragos Platform (OT)", format: "JSON", vendors: "Dragos Industrial Cybersecurity", detector: "id + artifact.type + activity.type (OT/ICS threat detection) in JSON" },
  { name: "Claroty xDome (OT)", format: "JSON", vendors: "Claroty Industrial Security", detector: "id + protocol + site_id (OT asset + anomaly) in JSON" },
  { name: "Nozomi Networks (OT)", format: "JSON", vendors: "Nozomi Networks Guardian", detector: "name + severity + src.ip + dst.ip + protocol (OT/ICS alert) in JSON" },
  { name: "GitHub Enterprise Audit", format: "JSON", vendors: "GitHub Enterprise Server / Cloud", detector: "@timestamp + action + actor + (repo or org) in JSON audit log" },
  { name: "Azure DevOps Audit", format: "JSON", vendors: "Microsoft Azure DevOps", detector: "actorDisplayName + category + operationType + ipAddress in JSON" },
  { name: "Microsoft Intune MDM", format: "JSON", vendors: "Microsoft Intune / Endpoint Manager", detector: "auditEventType + activityResult + actorUserPrincipalName in JSON" },
  { name: "Jamf Pro MDM", format: "JSON", vendors: "Jamf Pro (macOS/iOS MDM)", detector: "component=JAMF_MDM|MDM + action + computer/device in JSON" },
  { name: "Kong API Gateway", format: "JSON", vendors: "Kong Gateway (API Management)", detector: "request.url + response.status + service.name in JSON access log" },
  { name: "AWS Security Hub", format: "JSON", vendors: "Amazon Web Services Security Hub", detector: "SchemaVersion=2018-10-08 + Title + Severity.Label in JSON" },
  { name: "GCP Security Command Center", format: "JSON", vendors: "Google Cloud Security Command Center", detector: "name with findings/ path + category + state + severity in JSON" },
  // ── Batch 4: expanded coverage ───────────────────────────────────────────────
  { name: "Keycloak / Red Hat SSO", format: "Java logging", vendors: "Keycloak, Red Hat SSO (RHSSO)", detector: "keycloak/org.keycloak prefix with type=LOGIN|LOGOUT|LOGIN_ERROR and realm=/user=/ipAddress= fields" },
  { name: "JBoss / WildFly", format: "Java logging", vendors: "Red Hat JBoss EAP, WildFly, Undertow", detector: "HH:MM:SS,ms LEVEL [org.* or jboss.* logger] (thread) message" },
  { name: "Oracle WebLogic", format: "Java logging", vendors: "Oracle WebLogic Server", detector: "#### prefix with ><date><level><subsystem><machine><server> structured log records" },
  { name: "IBM WebSphere / Liberty", format: "Java logging", vendors: "IBM WebSphere Application Server, Liberty", detector: "[DD/Mon/YYYY HH:MM:SS:ms TZ] pid tid A|E|W|I com.ibm.ws message" },
  { name: "Tripwire / AIDE FIM", format: "Syslog/Text", vendors: "Tripwire Enterprise, Open Source Tripwire, AIDE", detector: "tripwire/aide keyword with integrity/modified/added/removed/violation and file= path" },
  { name: "OpenVAS / Greenbone", format: "Syslog/Text", vendors: "OpenVAS, Greenbone Community/Enterprise", detector: "openvas/greenbone/gvmd process with host= severity= vulnerability/finding messages" },
  { name: "Extreme Networks ExtremeXOS", format: "Syslog", vendors: "Extreme Networks (ExtremeXOS, Summit, BlackDiamond)", detector: "extreme/ExtremeXOS/EXOS keyword with port/link/AAA/security event messages" },
  { name: "Ruckus / Brocade / CommScope", format: "Syslog", vendors: "Ruckus Networks, Brocade/CommScope ICX switches, FastIron", detector: "ruckus/brocade/FastIron keyword in syslog messages" },
  { name: "PRTG Network Monitor", format: "Text/Syslog", vendors: "Paessler PRTG", detector: "PRTG keyword with Sensor/device and status=Down|Up|Warning|Error" },
  { name: "ManageEngine (ADAudit/PAM360)", format: "Syslog/Text", vendors: "ManageEngine ADAudit Plus, PAM360, EventLog Analyzer, OpManager, ServiceDesk Plus", detector: "manageengine/ADAudit/PAM360 keyword with user= action= event messages" },
  { name: "Bitdefender GravityZone", format: "JSON", vendors: "Bitdefender GravityZone (endpoint)", detector: "computer_name + module=antimalware|atc|firewall + threat_name/action in JSON" },
  { name: "Vectra AI NDR", format: "JSON", vendors: "Vectra AI Cognito Network Detection & Response", detector: "threat + certainty + detection_type + src_ip in JSON" },
  { name: "Lacework CSPM", format: "JSON", vendors: "Lacework Cloud Security Platform", detector: "ALERT_ID + ALERT_TYPE + SEVERITY + START_TIME in JSON" },
  { name: "Aqua Security / Trivy", format: "JSON", vendors: "Aqua Security platform, Trivy scanner", detector: "vulnerability_id+severity+image (scan) OR type=alert+container_id (runtime) in JSON" },
  { name: "Snyk", format: "JSON", vendors: "Snyk Code/Container/IaC/OSS scanner", detector: "id starting with SNYK- + severity + packageName in JSON" },
  { name: "Tanium Threat Response", format: "JSON", vendors: "Tanium Endpoint Platform", detector: "computer_name + event_type + intel_type or finding_type in JSON" },
  { name: "Illumio ASP", format: "JSON", vendors: "Illumio Adaptive Security Platform (microsegmentation)", detector: "pce_fqdn + event_type + src.ip in JSON" },
  { name: "SailPoint IdentityNow", format: "JSON", vendors: "SailPoint IdentityNow, SailPoint IIQ", detector: "action + created + target.name/actor.name in JSON (IAG audit log)" },
  { name: "Corelight Sensor", format: "JSON", vendors: "Corelight Smart PCap / Open NDR", detector: "_path + uid + _system_name (Zeek-derived network traffic/detection JSON)" },
  { name: "Secureworks Taegis XDR", format: "JSON", vendors: "Secureworks Taegis XDR", detector: "alert_type + sensor_types[] + severity + entities[] in JSON" },
  { name: "Exabeam SIEM / Analytics", format: "JSON", vendors: "Exabeam Fusion SIEM, Advanced Analytics", detector: "eventType + riskScore + (sessionId or user) in JSON" },
  { name: "Stamus Networks", format: "JSON", vendors: "Stamus Networks Security Suite (IDS/NDR)", detector: "alert.signature + event_type=alert + src_ip + dest_ip in JSON" },
  // ── Batch 5: SOAR/SIEM platforms, container security, identity, cloud DB ─────
  { name: "ForgeRock AM / IDM", format: "Java logging", vendors: "ForgeRock Access Management, Identity Management, OpenAM", detector: "forgerock/openam/openidm/am.audit prefix with userId= ipAddress= result= fields" },
  { name: "Shibboleth IdP", format: "Java logging", vendors: "Shibboleth Identity Provider (SAML/OIDC)", detector: "edu.internet2.middleware.shibboleth with principal= relyingParty= authentication events" },
  { name: "MikroTik RouterOS", format: "Syslog", vendors: "MikroTik RouterOS (CHR, hAP, CCR, RB series)", detector: "mikrotik/RouterOS keyword or forward/input/output:..in:..out: with firewall/ipsec/pppoe/dhcp topics" },
  { name: "HPE Aruba OS / ProCurve", format: "Syslog", vendors: "HPE Aruba (ArubaOS, AOS-CX), HP ProCurve switches", detector: "aruba/ArubaOS/ProCurve/AOS-CX keyword (not ClearPass) with interface/port/AAA events" },
  { name: "Falco (text)", format: "Text", vendors: "Falco runtime security (CNCF)", detector: "proc.name= or container.name= or k8s.pod.name= with Emergency|Alert|Critical|Error|Warning priority level" },
  { name: "LibreNMS / Observium", format: "Syslog/Text", vendors: "LibreNMS, Observium (open-source NMS)", detector: "librenms/observium keyword with device= rule= status=triggered/recovered" },
  { name: "SAP Security Audit Log", format: "Syslog/Text", vendors: "SAP R/3, SAP S/4HANA, SAP Basis", detector: "SAP/R3/ABAP/BASIS keyword with AU* event codes, tcode=, Logon/Logoff authentication events" },
  { name: "Falco (JSON)", format: "JSON", vendors: "Falco + Falcosidekick output", detector: "rule + priority + output + output_fields in JSON" },
  { name: "Sysdig Secure", format: "JSON", vendors: "Sysdig Secure (container/cloud detection)", detector: "policyName + severity + (containerId or hostName) in JSON" },
  { name: "Twistlock / Prisma Cloud Compute", format: "JSON", vendors: "Palo Alto Prisma Cloud Compute (CWPP), Twistlock", detector: "category + attackTechniques[] + type=incident in JSON" },
  { name: "OPA / Gatekeeper", format: "JSON", vendors: "Open Policy Agent, Kubernetes Gatekeeper", detector: "decision_id+input+result (OPA) OR violatingResource+constraint (Gatekeeper) in JSON" },
  { name: "Salesforce Event Monitoring", format: "JSON", vendors: "Salesforce Platform", detector: "EVENT_TYPE + USER_ID + CLIENT_IP + TIMESTAMP_DERIVED in JSON" },
  { name: "IBM QRadar SIEM", format: "JSON", vendors: "IBM QRadar Security Intelligence Platform", detector: "offense_id + description + severity + magnitude in JSON (QRadar REST API export)" },
  { name: "Securonix UEBA", format: "JSON", vendors: "Securonix Unified Defense SIEM", detector: "policyname + riskscore + resourceusername in JSON" },
  { name: "Snowflake Security", format: "JSON", vendors: "Snowflake Data Cloud", detector: "USER_NAME + EVENT_TYPE + IS_SUCCESS (login/access/query history) in JSON" },
  { name: "MISP Threat Intel", format: "JSON", vendors: "MISP Malware Information Sharing Platform", detector: "Event.id + Event.info + Event.threat_level_id in JSON" },
  // ── Batch 6: zero trust, MDR, CI/CD, SIEM platforms ─────────────────────────
  { name: "Zyxel USG / ATP Firewall", format: "Syslog", vendors: "Zyxel USG, ATP, ZyWALL series", detector: "zyxel/ZyWALL/USG/ATP keyword with srcIp= dstIp= action= fields" },
  { name: "Teleport (text)", format: "Syslog/Text", vendors: "Gravitational Teleport PAM", detector: "teleport/gravitational keyword with user= event= addr= login= fields" },
  { name: "Teleport (JSON)", format: "JSON", vendors: "Gravitational Teleport PAM", detector: "event + user + (addr.remote or server_id or namespace) in JSON audit log" },
  { name: "Osquery (text)", format: "Text", vendors: "Osquery endpoint telemetry (CNCF)", detector: "osquery/osqueryd/osqueryi keyword in log messages" },
  { name: "Osquery (JSON)", format: "JSON", vendors: "Osquery endpoint telemetry (CNCF)", detector: "name + action=added|removed + hostIdentifier + columns in JSON" },
  { name: "AlienVault OSSIM / USM", format: "Syslog/Text", vendors: "AT&T Cybersecurity AlienVault USM Anywhere, OSSIM", detector: "alienvault/OSSIM/USM keyword with event_type= risk= src= dst= fields" },
  { name: "Apache ActiveMQ", format: "Java logging", vendors: "Apache ActiveMQ message broker", detector: "activemq/org.apache.activemq prefix in Java pipe-separated log format" },
  { name: "Ansible Tower / AWX", format: "Text", vendors: "Red Hat Ansible Tower, AWX automation platform", detector: "ansible-tower/awx keyword with Job N, user=, FAILED/ERROR messages" },
  { name: "Nginx Ingress Controller", format: "Text", vendors: "Kubernetes Nginx Ingress Controller", detector: "nginx.ingress or ingress.nginx pattern in access log lines" },
  { name: "Palo Alto Panorama", format: "CSV syslog", vendors: "Palo Alto Networks Panorama (centralized management)", detector: "PANORAMA keyword + TRAFFIC|THREAT|SYSTEM|CONFIG CSV fields" },
  { name: "Carbon Black Cloud (CBC)", format: "JSON", vendors: "VMware Carbon Black Cloud, Carbon Black Enterprise EDR", detector: "device_name + type=WATCHLIST_HIT|ALERT_CREATED + (threat_id or alert_id) in JSON" },
  { name: "Rapid7 InsightIDR", format: "JSON", vendors: "Rapid7 InsightIDR SIEM", detector: "title + priority=CRITICAL|HIGH|MEDIUM + investigation in JSON" },
  { name: "StrongDM", format: "JSON", vendors: "StrongDM infrastructure access platform", detector: "datasource_name + actor.email + type in JSON audit trail" },
  { name: "Terraform Cloud / Enterprise", format: "JSON", vendors: "HashiCorp Terraform Cloud, Terraform Enterprise", detector: "type=audit_trail_event + attributes.action.type + attributes.actor in JSON" },
  { name: "Sumo Logic", format: "JSON", vendors: "Sumo Logic SaaS log analytics", detector: "AlertName + ResultCount + AlertCondition in JSON scheduled search alert" },
  { name: "Huntress MDR", format: "JSON", vendors: "Huntress Managed Detection & Response", detector: "headline + account_name + severity + created_at in JSON" },
  // ── Batch 7: cloud CSPM, SaaS audit, network virtualization, infrastructure ──
  { name: "VMware NSX-T", format: "Syslog", vendors: "VMware NSX-T Data Center (network virtualization / micro-seg)", detector: "nsx/NSX-T/nsxmgr/nsx-edge keyword with ALLOW|DENY and src=/dst= fields" },
  { name: "Cisco SD-WAN (vManage)", format: "Syslog/Text", vendors: "Cisco SD-WAN (vManage, vEdge, vBond, vSmart)", detector: "vManage/vmanage/SD-WAN/SDWAN keyword with user= activity= status= fields" },
  { name: "HashiCorp Consul", format: "Text", vendors: "HashiCorp Consul service mesh", detector: "YYYY/MM/DD HH:MM:SS [LEVEL] consul: message format" },
  { name: "Veeam Backup & Replication", format: "Syslog/Text", vendors: "Veeam Backup & Replication, Veeam Agent", detector: "veeam/VeeamAgent keyword with job/backup/restore events and Success|Warning|Failed status" },
  { name: "OpenLDAP / 389-DS", format: "Syslog", vendors: "OpenLDAP, Red Hat 389-DS, Apache Directory Server", detector: "slapd/openldap/389-ds/dirsrv with ACCEPT/BIND/conn/op audit events" },
  { name: "FTP Server (vsftpd/ProFTPD)", format: "Syslog", vendors: "vsftpd, ProFTPD, Pure-FTPd", detector: "vsftpd/proftpd/pure-ftpd/ftpd process name with login/failure events" },
  { name: "Samba / CIFS", format: "Syslog", vendors: "Samba (smbd, nmbd, winbindd)", detector: "smbd/samba/nmbd/winbindd keyword with user= workstation= authentication events" },
  { name: "Wiz Security", format: "JSON", vendors: "Wiz cloud security platform (CSPM/CNAPP)", detector: "severity + status=OPEN|RESOLVED + resource + (type or control.name) in JSON" },
  { name: "Orca Security", format: "JSON", vendors: "Orca Security cloud attack surface management", detector: "state.alert_severity + asset + (subject or title or model) in JSON" },
  { name: "Slack Enterprise Audit", format: "JSON", vendors: "Slack Enterprise Grid audit logs", detector: "action + actor.type + actor.user.email + entity.type in JSON" },
  { name: "Box Events", format: "JSON", vendors: "Box cloud content management", detector: "type=event + event_type + created_by.login + ip_address in JSON" },
  { name: "Kubernetes Audit Log", format: "JSON", vendors: "Kubernetes API server audit", detector: "kind=Event + apiVersion=audit.k8s.io + verb + user.username in JSON" },
  { name: "Microsoft Defender for Identity", format: "JSON", vendors: "Microsoft Defender for Identity (MDI), Azure ATP", detector: "Category + ExternalId + Severity + Entities[] in JSON" },
  { name: "Azure Sentinel / Microsoft Sentinel", format: "JSON", vendors: "Microsoft Sentinel (Azure Sentinel) SIEM", detector: "properties.severity + properties.title + properties.incidentNumber in JSON incident" },
  { name: "Zscaler Private Access (ZPA)", format: "JSON", vendors: "Zscaler Private Access (zero trust network access)", detector: "SessionStatus + User + AppName + ClientPublicIp in JSON (distinct from Zscaler Internet Access)" },
  // ── Batch 8: SOAR, APM, observability, additional network/endpoint ──────────
  { name: "Cortex XSOAR / Demisto (text)", format: "Syslog/Text", vendors: "Palo Alto Cortex XSOAR, Demisto SOAR platform", detector: "xsoar/XSOAR/demisto/Demisto keyword with incident= playbook= status= fields" },
  { name: "Cortex XSOAR / Demisto (JSON)", format: "JSON", vendors: "Palo Alto Cortex XSOAR, Demisto SOAR platform", detector: "Type=playbook|task|incident + Status + Labels in JSON" },
  { name: "LogRhythm SIEM", format: "Syslog/Text", vendors: "LogRhythm SIEM, LogRhythm NextGen SIEM Platform", detector: "logrhythm/LR-/LRPM/LrAIE keyword with alarm/alert/threat events" },
  { name: "Cisco FMC / FireSIGHT", format: "Syslog/Text", vendors: "Cisco Firepower Management Center, FireSIGHT System", detector: "FireSIGHT/FMC/AC_BLOCKED|AC_ALLOW keywords (eStreamer syslog export)" },
  { name: "Ivanti Neurons EPM", format: "Syslog/Text", vendors: "Ivanti Neurons EPM (formerly LANDesk/LANDESK)", detector: "ivanti/landesk keyword with device= user= patch= action= fields (not Pulse VPN)" },
  { name: "PingOne (text)", format: "Syslog/Text", vendors: "Ping Identity PingOne cloud (text logs)", detector: "pingone/PingOne keyword with eventType= userId= ipAddress= fields" },
  { name: "PingOne (JSON)", format: "JSON", vendors: "Ping Identity PingOne cloud (JSON audit API)", detector: "type + actors.user.email + id + createdAt in JSON" },
  { name: "Barracuda WAF", format: "Syslog/Text", vendors: "Barracuda Web Application Firewall (not NG Firewall or Email)", detector: "barracuda keyword + log_type=WF|AT|SG|AC with srcIP= dstPort= action= fields" },
  { name: "Cisco Catalyst (L2/L3)", format: "Syslog", vendors: "Cisco Catalyst switches (IOS-based L2/L3)", detector: "%SW_MATM|PORT_SECURITY|DOT1X|AUTHMGR|MAB|STORM_CONTROL syslog codes with port interface IDs" },
  { name: "Rubrik CDM", format: "JSON", vendors: "Rubrik Cloud Data Management (backup/recovery)", detector: "objectType + eventType + status + (eventId or objectName) in JSON" },
  { name: "Netflow JSON", format: "JSON", vendors: "Netflow v9/IPFIX enriched JSON (Elastiflow, Akvorado, etc.)", detector: "src_addr + dst_addr + proto + (bytes or packets) + (src_port or dst_port) in JSON" },
  { name: "Cisco ThousandEyes", format: "JSON", vendors: "Cisco ThousandEyes (network monitoring / synthetic testing)", detector: "alertName + severity + type + (permalink or testId) in JSON" },
  { name: "AppDynamics APM", format: "JSON", vendors: "Cisco AppDynamics application performance monitoring", detector: "eventType + application + severity + (tier or node) in JSON" },
  { name: "New Relic", format: "JSON", vendors: "New Relic observability platform", detector: "appName + eventType + accountId in JSON; eventType matches Apm/Synthetics/Infrastructure patterns" },
  { name: "Datadog Security", format: "JSON", vendors: "Datadog security signals / SIEM", detector: "type=signal|finding + attributes.title + attributes.severity + attributes.rule in JSON" },
  // ── Batch 9: SASE, ITSM, monitoring, SaaS platforms ─────────────────────────
  { name: "Splunk (syslog/text)", format: "Syslog/Text", vendors: "Splunk Enterprise, Splunk Cloud (internal/forwarder)", detector: "splunk/splunkd/SplunkForwarder keyword with category= and level messages" },
  { name: "Splunk HEC (JSON)", format: "JSON", vendors: "Splunk HTTP Event Collector (HEC)", detector: "sourcetype + host + event (object or string) in JSON" },
  { name: "Grafana Alerting", format: "Syslog/Text", vendors: "Grafana alerting / Grafana OnCall", detector: "grafana/grafana-server/GF_ keyword with lvl= msg= alertname= state= fields" },
  { name: "Prometheus Alertmanager", format: "Text", vendors: "Prometheus Alertmanager", detector: "alertmanager keyword with level= msg= alertname= labels= fields" },
  { name: "GitLab CI Runner", format: "Syslog/Text", vendors: "GitLab CI/CD Runner (distinct from GitLab Audit)", detector: "gitlab-runner keyword with level= msg= job= project= fields" },
  { name: "SolarWinds SIEM / Orion", format: "Syslog/Text", vendors: "SolarWinds Security Event Manager (SEM), LEM, Orion", detector: "solarwinds/SWSIEM/LEM/SWEvent keyword with EventSeverity= EventCategory= EventText= fields" },
  { name: "Palo Alto WildFire", format: "CSV syslog", vendors: "Palo Alto Networks WildFire sandbox", detector: ",WILDFIRE, or ,WILDFIRE-VIRUS, in PAN-OS CSV syslog with verdict + SHA hash" },
  { name: "Cato Networks SASE (text)", format: "Syslog/KV", vendors: "Cato Networks SASE platform", detector: "cato/CatoNetworks/vendor=Cato keyword with event_type= src_ip= dst_ip= action= fields" },
  { name: "Cato Networks SASE (JSON)", format: "JSON", vendors: "Cato Networks SASE API", detector: "event_type + account_id + (src_ip or dst_ip) in JSON" },
  { name: "Versa Networks SD-WAN", format: "Syslog/KV", vendors: "Versa Networks FlexVNF, VOS SD-WAN/SASE", detector: "versa/VOS/Versa Networks keyword with src-ip= dst-ip= action=permit|deny" },
  { name: "PagerDuty", format: "JSON", vendors: "PagerDuty incident management (webhook)", detector: "incident.id + incident.urgency + event=incident.trigger|acknowledge|resolve in JSON" },
  { name: "Atlassian Jira/Confluence", format: "JSON", vendors: "Atlassian Jira, Confluence (audit log API)", detector: "type + affectedObject + author + (changedValues or associatedItems) in JSON" },
  { name: "Workday HCM", format: "JSON", vendors: "Workday Human Capital Management (signon events)", detector: "signon.sysAccount + signon.networkAddress + signon.successful in JSON" },
  { name: "ServiceNow SecOps", format: "JSON", vendors: "ServiceNow Security Operations, ITSM", detector: "number=INC*/CHG*/PRB*/SEC* + category + severity in JSON" },
  { name: "Cisco SecureX / XDR", format: "JSON", vendors: "Cisco SecureX, Cisco XDR threat response", detector: "observable + disposition + type=judgement|verdict|indicator|sighting in JSON" },
  // ── Batch 10: infrastructure, backup, email security, specialized ────────────
  { name: "Dell EMC iDRAC", format: "Syslog", vendors: "Dell EMC PowerEdge iDRAC (BMC/IPMI)", detector: "idrac/IDRAC/iDRAC/poweredge keyword with EventCode= Severity= Message= fields" },
  { name: "HPE iLO", format: "Syslog", vendors: "HPE Integrated Lights-Out (iLO) server management", detector: "ilo/iLO/HP iLO keyword with event_class= description= severity= fields" },
  { name: "Nutanix HCI (text)", format: "Syslog/Text", vendors: "Nutanix AOS, Prism Central/Element", detector: "nutanix/NTNX/AOS keyword with operation= severity= vm_name= cluster_name= fields" },
  { name: "Nutanix HCI (JSON)", format: "JSON", vendors: "Nutanix Prism Central REST API", detector: "operationType + entityType + clusterUuid + (entityList or status) in JSON" },
  { name: "Palo Alto Cortex Analytics / XSIAM", format: "Syslog/KV", vendors: "Palo Alto Cortex Analytics, Cortex XSIAM", detector: "cortex-analytics/XSIAM keyword with threat_name= confidence= action= fields" },
  { name: "Cisco DNA Center", format: "Syslog/Text", vendors: "Cisco Digital Network Architecture Center (DNAC)", detector: "dnac/DNAC/DNA Center keyword with severity= description= type= fields" },
  { name: "Azure Application Gateway WAF", format: "Syslog/Text", vendors: "Azure Application Gateway WAF (distinct from Azure Firewall)", detector: "ApplicationGateway + Firewall|WAF keywords with ruleId= action= clientIP= requestUri= fields" },
  { name: "Cisco ACI / APIC", format: "Syslog", vendors: "Cisco Application Centric Infrastructure (ACI), APIC", detector: "ACI/APIC/fltCode keyword with fault code, severity= and dn= fields" },
  { name: "Commvault", format: "Syslog/Text", vendors: "Commvault Complete Data Protection", detector: "commvault/CommServe/CommCell keyword with jobId= status= operation= client= fields" },
  { name: "Veritas NetBackup", format: "Syslog/Text", vendors: "Veritas NetBackup enterprise backup", detector: "netbackup/NetBackup/nbpem keyword with status=N client= policy= fields" },
  { name: "Google Chronicle SIEM", format: "JSON", vendors: "Google Chronicle Security Operations (SIEM)", detector: "detection.ruleName + type=RULE_DETECTION|IOC_MATCHES|GCTI_FINDING in JSON" },
  { name: "Tenable.io Cloud API", format: "JSON", vendors: "Tenable.io cloud vulnerability management API", detector: "plugin.name + plugin.id + severity(0-4) + asset.ipv4 in JSON (cloud API format)" },
  { name: "Cribl Stream", format: "JSON", vendors: "Cribl Stream log pipeline", detector: "channel=cribl or cribl_host + message in JSON" },
  { name: "Elastic Security Alerts", format: "JSON", vendors: "Elastic Security (detection engine), Elastic SIEM", detector: "kibana.alert.rule.name + kibana.alert.severity + kibana.alert.status in JSON" },
  { name: "Abnormal Security", format: "JSON", vendors: "Abnormal Security (BEC/email security)", detector: "threatId + attackType + severity + recipientAddress/senderAddress in JSON" },
  { name: "Area 1 / Cloudflare Email Security", format: "JSON", vendors: "Area 1 Security, Cloudflare Email Security", detector: "alert.type=BEC|PHISHING|MALWARE + score + sender in JSON" },
  // ── Batch 11: SaaS collaboration, email security, mobile, additional vendors ─
  { name: "Cisco Webex (text)", format: "Syslog/Text", vendors: "Cisco Webex collaboration platform", detector: "webex/Webex keyword with event_type= actor= target= fields" },
  { name: "Cisco Webex (JSON)", format: "JSON", vendors: "Cisco Webex Control Hub compliance API", detector: "actorEmail + eventType + orgId + actorId in JSON" },
  { name: "Zoom Security Audit", format: "Syslog/Text", vendors: "Zoom Video Communications", detector: "zoom keyword with account_id= user_id= meeting_id= operation= fields" },
  { name: "HashiCorp Nomad", format: "Syslog/Text", vendors: "HashiCorp Nomad workload orchestrator", detector: "nomad keyword with EventType= Namespace= JobID= Stage= fields" },
  { name: "Cisco Stealthwatch / SNA", format: "Syslog/Text", vendors: "Cisco Secure Network Analytics (Stealthwatch)", detector: "stealthwatch/Cisco SNA keyword with AlarmName= AlarmSeverity= Subject IP Address= fields" },
  { name: "BeyondTrust Remote Support (Bomgar)", format: "Syslog/Text", vendors: "BeyondTrust Remote Support (formerly Bomgar)", detector: "bomgar/Bomgar/BeyondTrust Remote Support with event_type= rep_username= customer= fields" },
  { name: "Trellix Network Security Platform", format: "Syslog/Text", vendors: "Trellix NSP (McAfee Network Security Platform / IPS)", detector: "trellix.nsp/McAfee IPS/NSP keyword with AlertName= SrcIP= DstIP= Severity= fields" },
  { name: "Zimperium Mobile Threat Defense", format: "Syslog/Text", vendors: "Zimperium zIPS / zDEFEND mobile threat defense", detector: "zimperium/zIPS/MTDS keyword with threat_name= device_id= severity= fields" },
  { name: "Duo (text syslog)", format: "Syslog", vendors: "Cisco Duo MFA (text/syslog format, complementing JSON Duo parser)", detector: "duo keyword with result=ALLOW|DENY|FRAUD + factor= + username= fields" },
  { name: "Microsoft Teams", format: "JSON", vendors: "Microsoft Teams (E5 compliance audit)", detector: "Workload=MicrosoftTeams + Operation + UserId in JSON" },
  { name: "Google Drive Audit", format: "JSON", vendors: "Google Drive (Workspace Reports API)", detector: "kind=admin#reports#activity + actor.email + applicationName includes 'drive' in JSON" },
  { name: "Dropbox Business", format: "JSON", vendors: "Dropbox Business enterprise", detector: "events[].event_type.description + events[].actor.user.email in JSON" },
  { name: "Okta System Log (v2)", format: "JSON", vendors: "Okta identity platform (System Log API v1/v2)", detector: "eventType + actor.alternateId + client.ipAddress + uuid + published in JSON" },
  { name: "Proofpoint TAP", format: "JSON", vendors: "Proofpoint Targeted Attack Protection (SIEM API)", detector: "GUID + classification + recipients[] + severity in JSON" },
  { name: "Mimecast SIEM JSON", format: "JSON", vendors: "Mimecast (SIEM integration JSON API)", detector: "type=MTA|PROCESS|JRNL|AV|SPAM + senderAddress + recipientAddress in JSON" },
  // ── Batch 12: network access, privileged access, SOAR, cloud SSPM ───────────
  { name: "Palo Alto Auth / USERID", format: "CSV syslog", vendors: "Palo Alto PAN-OS authentication and user-ID events", detector: ",AUTH, or ,USERID, in PAN-OS CSV syslog (distinct from TRAFFIC/THREAT)" },
  { name: "Juniper Mist (text)", format: "Syslog/Text", vendors: "Juniper Mist AI-driven WiFi (text syslog)", detector: "mist/MistSystems/juniper.mist keyword with site_name= ap_mac= event_type= fields" },
  { name: "Juniper Mist (JSON)", format: "JSON", vendors: "Juniper Mist Cloud REST API events", detector: "type + site_name + mac + (ap or site_id) in JSON" },
  { name: "Rapid7 InsightConnect", format: "Syslog/Text", vendors: "Rapid7 InsightConnect SOAR platform", detector: "insightconnect keyword with workflow= step= status= fields" },
  { name: "Forescout (text)", format: "Syslog/Text", vendors: "Forescout CounterACT, Forescout eyeSight NAC", detector: "forescout/CounterACT keyword with ip= host= action= policy= fields" },
  { name: "Forescout (JSON)", format: "JSON", vendors: "Forescout CounterACT REST API", detector: "ip + policy_name + action + (host_name or mac_address) in JSON" },
  { name: "Palo Alto Global Protect (text)", format: "Syslog/Text", vendors: "Palo Alto Networks GlobalProtect VPN", detector: "GlobalProtect/global-protect keyword with user= client_ip= action= reason= fields" },
  { name: "Palo Alto Global Protect (JSON)", format: "JSON", vendors: "Palo Alto Networks GlobalProtect VPN (PAN-OS JSON)", detector: "type=globalprotect + user + srcip + stage in JSON" },
  { name: "Ivanti Connect Secure VPN", format: "Syslog/Text", vendors: "Ivanti Connect Secure VPN (distinct from Pulse Secure brand)", detector: "ivanti.*vpn/connect/Ivanti Connect keyword with event= user= client_ip= fields" },
  { name: "Broadcom / CA PAM", format: "Syslog/Text", vendors: "Broadcom (CA Technologies) Privileged Access Manager", detector: "broadcom.pam/CA PAM/CAPAM keyword with user= target= session= action= fields" },
  { name: "Centrify / Delinea Server Suite", format: "Syslog/Text", vendors: "Centrify, Delinea Server Suite (privilege elevation)", detector: "centrify/dzdo/dzsh/delinea.server keyword with user= command= host= role= fields" },
  { name: "Tines SOAR (JSON)", format: "JSON", vendors: "Tines no-code security automation platform", detector: "type=story_run|agent_run|story_error + status + story_name in JSON" },
  { name: "Swimlane SOAR (JSON)", format: "JSON", vendors: "Swimlane security orchestration platform", detector: "applicationId + status + type=case|record|action + (createdByUser or modifiedByUser) in JSON" },
  { name: "CrowdStrike Humio / LogScale", format: "JSON", vendors: "CrowdStrike Humio, Falcon LogScale (cloud log management)", detector: "@type=Alert|Detection|Event + @timestamp + (rule or name) in JSON" },
  { name: "Obsidian Security (SSPM)", format: "JSON", vendors: "Obsidian Security SaaS Security Posture Management", detector: "type=threat|policy|anomaly|alert + app + user.email + risk_score in JSON" },
  // ── Batch 13: IOS XE/XR, SRX, AWS logs, DevOps CI/CD, cloud-native security ─
  { name: "Cisco IOS XE / IOS XR", format: "Syslog", vendors: "Cisco IOS XE, IOS XR routers and switches (non-ASA, non-NXOS)", detector: "%IPSEC|%CRYPTO|%BGP|%OSPF|%EIGRP|%MPLS syslog codes without %ASA/%FTD/%NXOS" },
  { name: "Juniper SRX / Junos RT_FLOW", format: "Syslog", vendors: "Juniper Networks SRX Series firewalls, Junos OS", detector: "RT_FLOW_SESSION_CREATE|RT_FLOW_SESSION_CLOSE with src-ip= dst-ip= conn-tag= fields" },
  { name: "AWS ELB / ALB access log", format: "Text (space-delimited)", vendors: "AWS Elastic Load Balancing, Application Load Balancer", detector: "Line starts with http|https|h2|ws|wss|grpcs followed by ISO timestamp" },
  { name: "AWS CloudWatch text", format: "Syslog/Text", vendors: "AWS CloudWatch Logs (text export, Firehose, Lambda)", detector: "CloudWatch/cloudwatch/logGroup keyword in plain-text stream" },
  { name: "HashiCorp Packer", format: "Text", vendors: "HashiCorp Packer image builder", detector: "packer/Packer keyword with Build/artifact/image in log line" },
  { name: "Datadog Agent", format: "Syslog/Text", vendors: "Datadog Agent (infrastructure + APM agent)", detector: "datadog.agent|datadog-agent|ddagent keyword with level= msg= fields" },
  { name: "Apache Hadoop (HDFS/YARN)", format: "Text (Java logging)", vendors: "Apache Hadoop HDFS, YARN, MapReduce", detector: "org.apache.hadoop prefix or HDFS|YARN keywords with INFO|WARN|ERROR level" },
  { name: "Apache Spark", format: "Text (Java logging)", vendors: "Apache Spark (Spark Core, SQL, Streaming, ML)", detector: "SparkContext|SparkSession|org.apache.spark with security/auth/resource events" },
  { name: "AWS CloudWatch Logs (JSON)", format: "JSON", vendors: "AWS CloudWatch Logs Insights, Firehose JSON, Lambda JSON", detector: "@logGroup or logGroup + @message or message JSON fields (path starts with /)" },
  { name: "GitHub Actions", format: "JSON", vendors: "GitHub Actions CI/CD (webhook payload)", detector: "action=workflow_run.* + repository + created_at in JSON" },
  { name: "ArgoCD", format: "JSON", vendors: "Argo CD GitOps continuous delivery", detector: "project/app + argo keyword in msg + time + level in JSON" },
  { name: "Terraform Cloud / Enterprise", format: "JSON", vendors: "HashiCorp Terraform Cloud, Terraform Enterprise", detector: "payload.resource_type + payload.action + type=resource_change in JSON" },
  { name: "Lacework CSPM/CWPP", format: "JSON", vendors: "Lacework Cloud Security Platform (CSPM, CWPP, UEBA)", detector: "EVENT_TYPE + SEVERITY(number 1-5) + ACCOUNT + ENTITY_MAP in JSON" },
  { name: "Snyk Security", format: "JSON", vendors: "Snyk open source, code, container, IaC security", detector: "issueType=vuln|license|config + pkgName + severity in JSON" },
  { name: "Sysdig Secure / Falco Cloud", format: "JSON", vendors: "Sysdig Secure, Falco (cloud policy events)", detector: "rule + priority=WARNING|CRITICAL + output + source=syscall|k8s_audit in JSON" },
  { name: "Panther SIEM", format: "JSON", vendors: "Panther cloud-native SIEM", detector: "p_log_type + p_severity + p_rule_id + p_event_time in JSON" },
  // ── Batch 14: endpoint/network/deception security, policy enforcement ────────
  { name: "Sophos XG (text)", format: "Syslog/KV", vendors: "Sophos XG Firewall, SFOS", detector: "device=\"SFW\" or SFOS keyword with date= time= log_type= action= fields" },
  { name: "Check Point (native syslog)", format: "Syslog/Text", vendors: "Check Point NGFW, SmartCenter (non-CEF)", detector: "action=\"Accept|Drop|Reject\" with src: dst: rule= fields (no CEF/LEEF prefix)" },
  { name: "Fortinet FortiProxy / FortiManager", format: "Syslog/KV", vendors: "Fortinet FortiProxy, FortiManager, FortiAnalyzer", detector: "FortiProxy|FortiManager|FortiAnalyzer keyword with type= action= srcip= dstip= fields" },
  { name: "Citrix ADC / NetScaler", format: "Syslog/Text", vendors: "Citrix ADC (NetScaler), NetScaler Gateway", detector: "NetScaler|NSSYSLOG|SSLVPN : User  keyword with Remote_ip= Reason= fields" },
  { name: "Pulse Connect Secure", format: "Syslog/Text", vendors: "Pulse Connect Secure (legacy Ivanti Pulse Secure VPN)", detector: "PulseSecure|Pulse Secure keyword with user= ip= realm= fields" },
  { name: "F5 BIG-IP ASM / WAF", format: "Syslog/Text", vendors: "F5 BIG-IP Application Security Manager (ASM) WAF", detector: "unit_hostname= + policy_name= with violations= request_status= fields" },
  { name: "ExtraHop Reveal(x) (text)", format: "Syslog/Text", vendors: "ExtraHop Reveal(x) NDR, ExtraHop EDA", detector: "extrahop/Reveal(x) keyword with title= risk_score= src_addr= fields" },
  { name: "Vectra AI (text)", format: "Syslog/Text", vendors: "Vectra AI Cognito Detect (NDR)", detector: "vectra/Vectra/cognito keyword with threat= certainty= src_ip= category= fields" },
  { name: "Sophos XG (JSON)", format: "JSON", vendors: "Sophos XG Firewall / Sophos Central API", detector: "type=Event::Firewall|ATP|IPS|Web|Email + source_ip + date in JSON" },
  { name: "ExtraHop Reveal(x) (JSON)", format: "JSON", vendors: "ExtraHop Reveal(x) ECTD / Detections API", detector: "risk_score + participants[] + categories[] in JSON" },
  { name: "Vectra AI (JSON)", format: "JSON", vendors: "Vectra AI Cognito Detect API", detector: "threat(number) + certainty(number) + src_ip|account_name|host_name in JSON" },
  { name: "Illumio PCE", format: "JSON", vendors: "Illumio Policy Compute Engine (microsegmentation)", detector: "policy_decision + src_ip/dst_ip + proto in JSON flow events" },
  { name: "ThreatLocker", format: "JSON", vendors: "ThreatLocker application allowlisting / ringfencing", detector: "type=*Blocked|Allowed|Ringfenced + computer + application in JSON" },
  { name: "CyberArk PAS (JSON)", format: "JSON", vendors: "CyberArk Privileged Access Security (PAM Vault)", detector: "Type=CyberArk or PAMActionID + Username + Reason in JSON" },
  { name: "Deception (Attivo / Smokescreen)", format: "JSON", vendors: "Attivo Networks ThreatDefend, Smokescreen, deception platforms", detector: "attacker_ip + alert_type + severity in JSON" },
  { name: "Sumo Logic CSE", format: "JSON", vendors: "Sumo Logic Cloud SIEM Enterprise (CSE)", detector: "signalId + ruleId + severity(number) + entities[] in JSON" },
  // ── Batch 15: endpoint AV/EPP/EDR, vulnerability scanning, additional SIEM ───
  { name: "Mimecast (syslog)", format: "Syslog/Text", vendors: "Mimecast email security (MTA syslog export)", detector: "mimecast/MIMECAST keyword with from=<> to=<> status= fields" },
  { name: "Forcepoint Web / DLP", format: "Syslog/KV", vendors: "Forcepoint Web Security, DLP (Websense)", detector: "forcepoint/websense keyword with user= url= category= action= fields" },
  { name: "Symantec Endpoint Protection (SEP)", format: "Syslog/Text", vendors: "Symantec Endpoint Protection, Broadcom SEP", detector: "symantec.endpoint|SEP keyword with Risk name: File: Computer: Action: fields" },
  { name: "Trend Micro Deep Security (syslog)", format: "Syslog/Text", vendors: "Trend Micro Deep Security, Apex One (non-CEF)", detector: "trend.micro|Deep Security keyword with DS_/TM_ event codes and action= fields" },
  { name: "ESET Endpoint Security", format: "Syslog/Text", vendors: "ESET Endpoint Antivirus, ESET NOD32", detector: "eset|nod32 keyword with Threat detected: Object: Action: fields" },
  { name: "IBM QRadar (syslog)", format: "Syslog/Text", vendors: "IBM QRadar SIEM (native syslog, non-LEEF)", detector: "qradar|QRadar keyword or qid= with sourceIP= destinationIP= severity= fields" },
  { name: "Claroty / Dragos OT (syslog)", format: "Syslog/Text", vendors: "Claroty, Dragos (ICS/OT security) text syslog", detector: "claroty|dragos keyword with alert_type= asset= severity= fields" },
  { name: "Rapid7 InsightVM / Nexpose", format: "Syslog/Text", vendors: "Rapid7 InsightVM, Nexpose vulnerability scanner", detector: "insightvm|nexpose keyword with vuln= asset= severity= fields" },
  { name: "Trend Micro Vision One / XDR", format: "JSON", vendors: "Trend Micro Vision One, XDR platform", detector: "alertProvider=trendmicro + severity + model + indicators[] in JSON" },
  { name: "Rapid7 InsightIDR", format: "JSON", vendors: "Rapid7 InsightIDR cloud SIEM", detector: "rule_name + priority=CRITICAL|HIGH|MEDIUM + ingested_at + assets[] in JSON" },
  { name: "Microsoft Defender XDR", format: "JSON", vendors: "Microsoft Defender XDR (365 Defender), MDE, MDO", detector: "alertType + serviceSource=microsoftDefenderForEndpoint|... + title + severity in JSON" },
  { name: "Cybereason EDR", format: "JSON", vendors: "Cybereason endpoint detection and response", detector: "malopDetectionType + malopActivityType + creationTime + affectedMachines[] in JSON" },
  { name: "Deep Instinct", format: "JSON", vendors: "Deep Instinct prevention platform (EPP/EDR)", detector: "threat_severity + file_name + device_name + STATIC_ANALYSIS|BEHAVIORAL type in JSON" },
  { name: "IBM QRadar offense (JSON)", format: "JSON", vendors: "IBM QRadar SIEM REST API offense export", detector: "offense_type(number) + severity(number) + description + source_address_ids in JSON" },
  { name: "Nessus / Tenable.sc", format: "JSON", vendors: "Nessus, Tenable.sc, Tenable Security Center", detector: "plugin_id + severity(number 0-4) + plugin_name + host.ip in JSON" },
  { name: "WithSecure / F-Secure Elements", format: "JSON", vendors: "WithSecure Elements (F-Secure) endpoint protection", detector: "engine=epProtection|epDetection|epResponse + severity + device in JSON" },
  // ── Batch 16: cloud infrastructure, DevSecOps, zero-trust, CDN ───────────────
  { name: "Cloudflare Access (ZT)", format: "Syslog/Text", vendors: "Cloudflare Access, Cloudflare Zero Trust", detector: "cloudflare.access|Cloudflare Access keyword with user_email= app_domain= action= fields" },
  { name: "Cloudflare WAF (text)", format: "Syslog/Text", vendors: "Cloudflare WAF, Firewall Rules", detector: "cloudflare keyword with rule= RayID= waf keywords (not Access)" },
  { name: "HashiCorp Boundary", format: "Syslog/Text", vendors: "HashiCorp Boundary zero-trust network access", detector: "boundary/hashicorp.boundary keyword with event_type= session= target= fields" },
  { name: "AWS GuardDuty (text)", format: "Syslog/Text", vendors: "AWS GuardDuty cloud threat detection", detector: "guardduty keyword with type= severity= accountId= region= fields" },
  { name: "AWS Config (text)", format: "Syslog/Text", vendors: "AWS Config compliance and resource tracking", detector: "aws.config|configurationItem keyword with rule= complianceType= resource= fields" },
  { name: "GCP Cloud Audit Logs (text)", format: "Syslog/Text", vendors: "Google Cloud Platform Cloud Audit Logging", detector: "protoPayload or cloudaudit keyword with methodName= principalEmail= fields" },
  { name: "Elastic Stack (Logstash/Beats)", format: "Syslog/Text", vendors: "Elastic Stack (Logstash, Filebeat, Metricbeat, Elastic Agent)", detector: "logstash|filebeat|metricbeat|elastic.agent keyword with [INFO|WARN|ERROR] or level=/msg= fields" },
  { name: "Graylog (syslog text)", format: "Syslog/Text", vendors: "Graylog SIEM / log management (text export)", detector: "graylog keyword with message= facility= full_message= level= fields" },
  { name: "AWS GuardDuty (JSON)", format: "JSON", vendors: "AWS GuardDuty threat detection (API/SNS event)", detector: "type=Category:Service/Sub + severity(number) + accountId + region in JSON" },
  { name: "AWS Config (JSON)", format: "JSON", vendors: "AWS Config compliance change notification", detector: "configRuleName + complianceType=COMPLIANT|NON_COMPLIANT + configurationItem in JSON" },
  { name: "GCP Cloud Audit Log (JSON)", format: "JSON", vendors: "GCP Cloud Audit Logging (Cloud Logging JSON)", detector: "protoPayload.methodName + protoPayload.authenticationInfo + logName=cloudaudit in JSON" },
  { name: "Cloudflare Logpush (JSON)", format: "JSON", vendors: "Cloudflare Logpush, Cloudflare WAF / Firewall JSON", detector: "RayID + Action + ClientIP in JSON (Cloudflare Logpush format)" },
  { name: "Bug Bounty (HackerOne/Bugcrowd)", format: "JSON", vendors: "HackerOne, Bugcrowd bug bounty platform reports", detector: "type=report + severity.rating + title in JSON" },
  { name: "Semgrep SAST", format: "JSON", vendors: "Semgrep static analysis, SCA", detector: "check_id + path + extra.severity in JSON" },
  { name: "Container Scan (Anchore/Grype)", format: "JSON", vendors: "Anchore, Grype, Trivy container vulnerability scan", detector: "vulnerability.id=CVE-* + artifact.name in JSON" },
  { name: "IaC Scan (KICS/Checkov)", format: "JSON", vendors: "KICS, Checkov, Terraform compliance scanners", detector: "check_id=CKV_*/KICS_* + check_result + file_path in JSON" },
  // ── Batch 17: Meraki, Azure AD, Umbrella, CASB, NDR, additional cloud ─────────
  { name: "Cisco Meraki (text)", format: "Syslog/Text", vendors: "Cisco Meraki MX/MR/MS/MV cloud-managed network", detector: "meraki keyword with flows|security_event|vpn_connectivity_change in log line" },
  { name: "Ubiquiti UniFi", format: "Syslog/Text", vendors: "Ubiquiti UniFi Network Application, USG, Dream Machine", detector: "ubiquiti|unifi|ubnt keyword with SRC= DST= PROTO= kernel iptables format" },
  { name: "Azure AD / Entra ID (syslog)", format: "Syslog/Text", vendors: "Microsoft Azure Active Directory / Entra ID", detector: "AzureAD|Azure AD|Entra ID keyword with Sign-in|UserLoggedIn|PasswordReset fields" },
  { name: "Keeper Security PAM", format: "Syslog/Text", vendors: "Keeper Security PAM / Enterprise Password Manager", detector: "keeper|Keeper Security keyword with action= user= record_type= ip= fields" },
  { name: "ManageEngine ADAudit Plus", format: "Syslog/Text", vendors: "ManageEngine ADAudit Plus, ADManager Plus", detector: "ADAudit|ADManager|ManageEngine AD keyword with EventID= Username= Status= From= fields" },
  { name: "HCL / IBM BigFix", format: "Syslog/Text", vendors: "HCL BigFix, IBM BigFix endpoint management", detector: "bigfix|BigFix|BESAPI keyword with action= computer= message= fields" },
  { name: "Telos / XACTA GRC", format: "Syslog/Text", vendors: "Telos XACTA, Telos Automated AISAP GRC", detector: "telos|xacta keyword with control= status=compliant|non-compliant system= fields" },
  { name: "IronNet IronDefense", format: "Syslog/Text", vendors: "IronNet IronDefense NDR platform", detector: "ironnet|IronDefense keyword with alert_name= severity= src_ip= dst_ip= fields" },
  { name: "Cisco Meraki (JSON)", format: "JSON", vendors: "Cisco Meraki MX dashboard event API", detector: "occurredAt + network.name + type=security_event|vpn_connectivity in JSON" },
  { name: "Azure AD / Entra ID (JSON)", format: "JSON", vendors: "Microsoft Azure AD sign-in logs API (Graph API)", detector: "userPrincipalName + ipAddress + status.errorCode + createdDateTime in JSON" },
  { name: "Cisco Umbrella", format: "JSON", vendors: "Cisco Umbrella DNS/SWG (Investigate API / Logpush)", detector: "domain + action=allowed|blocked + internalIp + timestamp in JSON" },
  { name: "Netskope CASB/SWG", format: "JSON", vendors: "Netskope Security Cloud (CASB, SWG, DLP)", detector: "app + user + _insertion_epoch_timestamp + action in JSON" },
  { name: "Zscaler Internet Access (ZIA)", format: "JSON", vendors: "Zscaler Internet Access (distinct from ZPA)", detector: "url + action=Allowed|Blocked + time (no SessionStatus field) in JSON" },
  { name: "Email Threat (combined)", format: "JSON", vendors: "Abnormal Security, combined threat report format", detector: "threatId + attackType + messages[] (no recipientAddress top-level) in JSON" },
  { name: "Stamus Networks", format: "JSON", vendors: "Stamus Networks NDR, Scirius Security Platform", detector: "event_type=alert + alert.signature + alert.severity + src_ip in JSON" },
  { name: "Darktrace AI NDR", format: "JSON", vendors: "Darktrace AI network detection and response", detector: "score(number) + model.name + device.ip in JSON (AI Analyst/modelBreach events)" },
  // ── Batch 18: EDR (S1/Cylance/CBC), vulnerability, threat intel platforms ─────
  { name: "SentinelOne (syslog)", format: "Syslog/Text", vendors: "SentinelOne EDR platform", detector: "sentinelone|SentinelAgent keyword with EventType= ThreatName= ComputerName= fields" },
  { name: "BlackBerry CylancePROTECT", format: "Syslog/Text", vendors: "BlackBerry CylancePROTECT, Cylance Optics", detector: "cylance|CylancePROTECT keyword with ThreatName= Status= DeviceName= fields" },
  { name: "Qualys VMDR (syslog)", format: "Syslog/Text", vendors: "Qualys VMDR, Qualys Cloud Agent", detector: "qualys|VMDR keyword with QID= IP= CVE= Severity= Title= fields" },
  { name: "Rapid7 InsightAppSec / AppSpider", format: "Syslog/Text", vendors: "Rapid7 InsightAppSec, AppSpider DAST", detector: "appsider|InsightAppSec keyword with vulnerability= severity= url= fields" },
  { name: "Burp Suite Enterprise", format: "Syslog/Text", vendors: "PortSwigger Burp Suite Enterprise Edition", detector: "burpsuite|Burp Suite keyword with issue_type= severity= url= fields" },
  { name: "Cisco ISE TACACS+", format: "Syslog", vendors: "Cisco ISE TACACS+ device administration accounting", detector: "CISE_TACACS|ISE.*TACACS keyword with UserName= DeviceIP= Command= Privilege-Level= fields" },
  { name: "NetBox IPAM / DCIM", format: "Syslog/Text", vendors: "NetBox open-source IPAM and DCIM", detector: "netbox keyword with action= object_type= object= user= fields" },
  { name: "Metasploit Framework", format: "Syslog/Text", vendors: "Rapid7 Metasploit Framework (pentest)", detector: "metasploit|msf keyword with module= target= result= fields" },
  { name: "SentinelOne (JSON)", format: "JSON", vendors: "SentinelOne EDR (Management API alert export)", detector: "threatInfo.threatName + agentRealtimeInfo.agentComputerName in JSON" },
  { name: "Qualys VMDR (JSON)", format: "JSON", vendors: "Qualys VMDR Cloud API vulnerability export", detector: "QID + SEVERITY(number) + IP + TITLE in JSON" },
  { name: "Carbon Black Cloud", format: "JSON", vendors: "VMware Carbon Black Cloud (CBC) EDR", detector: "device_name + threat_name + severity(number) + type=CB_ANALYTICS|WATCHLIST in JSON" },
  { name: "Cisco Talos Threat Intel", format: "JSON", vendors: "Cisco Talos Intelligence (threat indicators)", detector: "indicator + type=domain|ip|url|file_hash + threat_type + confidence in JSON" },
  { name: "MISP", format: "JSON", vendors: "MISP Malware Information Sharing Platform", detector: "Event.id + Event.info + Event.threat_level_id in JSON" },
  { name: "OpenCTI", format: "JSON", vendors: "OpenCTI open-source threat intelligence platform", detector: "type=indicator|malware|threat-actor + name + created + x_opencti_score in JSON" },
  { name: "PhishTank / URLhaus", format: "JSON", vendors: "PhishTank, URLhaus malicious URL databases", detector: "url + submission_time + (phish_detail_url or urlStatus) in JSON" },
  { name: "Recorded Future", format: "JSON", vendors: "Recorded Future threat intelligence platform", detector: "entity.type=ip|url|hash|domain + risk.score + entity.name in JSON" },

  // ── Batch 19: monitoring systems, cloud provider events, FIM/EDR expansions ──
  { name: "OpenVAS / GVM (syslog)", format: "Syslog/Text", vendors: "OpenVAS, Greenbone Vulnerability Manager (GVM)", detector: "openvas|OpenVAS|GVM|Greenbone keyword with nvt= cvss= host= port= result= fields" },
  { name: "Zabbix Monitoring (syslog)", format: "Syslog/Text", vendors: "Zabbix Enterprise Monitoring", detector: "zabbix|TRIGGER keyword with TriggerName= HostName= Severity= fields" },
  { name: "Nagios / Icinga (syslog)", format: "Syslog/Text", vendors: "Nagios Core, Nagios XI, Icinga 2", detector: "nagios|icinga keyword with ALERT:|NOTIFICATION: SERVICE|HOST state pattern" },
  { name: "Prometheus Alertmanager (text)", format: "Syslog/Text", vendors: "Prometheus Alertmanager (CNCF)", detector: "alertmanager|prometheus keyword with alertname= severity= instance= fields" },
  { name: "Tripwire Enterprise (syslog)", format: "Syslog/Text", vendors: "Fortra Tripwire Enterprise FIM", detector: "tripwire|TripwireEnterprise keyword with rule= severity= resource= path= fields" },
  { name: "Carbon Black Response (syslog)", format: "Syslog/Text", vendors: "VMware Carbon Black Response (legacy on-prem CB)", detector: "cb_response|CarbonBlackResponse keyword with process= hostname= severity= threat_type= fields" },
  { name: "Elastic Endpoint / Endgame (syslog)", format: "Syslog/Text", vendors: "Elastic Endpoint Security, Endgame EDR", detector: "elastic-endpoint|Endgame keyword with rule_name= severity= host= action= fields" },
  { name: "Trellix ePO / McAfee ePolicy (syslog)", format: "Syslog/Text", vendors: "Trellix (McAfee) ePolicy Orchestrator, Endpoint Security", detector: "McAfee|Trellix|ePO keyword with ThreatName= ThreatSeverity= SystemName= TaskName= fields" },
  { name: "Zabbix Monitoring (JSON)", format: "JSON", vendors: "Zabbix Enterprise Monitoring (webhook/export)", detector: "triggerName + hostName + severity=Disaster|High|Average|Warning in JSON" },
  { name: "Nagios / Icinga (JSON)", format: "JSON", vendors: "Nagios Core, Nagios XI, Icinga 2 (notification JSON)", detector: "state=OK|WARNING|CRITICAL|UNKNOWN + host + message + type=SERVICE|HOST in JSON" },
  { name: "AWS Security Hub Finding", format: "JSON", vendors: "AWS Security Hub (ASFF format)", detector: "SchemaVersion=2018-10-08 + Id + Severity.Label + Findings[] in JSON" },
  { name: "Azure Defender for Cloud", format: "JSON", vendors: "Microsoft Defender for Cloud (Azure Security Center)", detector: "AlertType + AlertName + CompromisedEntity + Severity=High|Medium|Low in JSON" },
  { name: "GCP Security Command Center", format: "JSON", vendors: "Google Cloud Security Command Center (SCC)", detector: "category + severity=CRITICAL|HIGH|MEDIUM|LOW + resourceName + name containing findings/ in JSON" },
  { name: "DigitalOcean Audit Log", format: "JSON", vendors: "DigitalOcean cloud platform audit events", detector: "actor.name + action.type + action.started_at + action.resource_type in JSON" },
  { name: "Linode / Akamai Cloud Audit", format: "JSON", vendors: "Linode (Akamai Cloud) audit event log", detector: "action + created + username + entity.type + entity.label in JSON" },
  { name: "Sumo Logic Infrastructure Alert", format: "JSON", vendors: "Sumo Logic infrastructure monitors (Metrics/Logs/SLO)", detector: "alertType + name + monitorType=Metrics|Logs|Slo (no signalId/ruleId) in JSON" },

  // ── Batch 20: DNS, proxy, scanners, CI/CD, SCA, PAM, regional firewalls ──────
  { name: "Infoblox NIOS DNS/DHCP", format: "Syslog/Text", vendors: "Infoblox NIOS (DNS, DHCP, IPAM)", detector: "infoblox|NIOS|named[pid]|dhcpd[pid] keyword with client IP#port or DHCPACK/query:/RPZ fields" },
  { name: "PowerDNS", format: "Syslog/Text", vendors: "PowerDNS Authoritative Server, PowerDNS Recursor", detector: "pdns_server|pdns_recursor|PowerDNS keyword with Remote/question-for pattern" },
  { name: "ISC BIND named", format: "Syslog/Text", vendors: "ISC BIND 9 / named DNS server", detector: "named[pid]: keyword with query|zone|AXFR|IXFR|SERVFAIL|NXDOMAIN|denied fields" },
  { name: "Symantec Blue Coat ProxySG", format: "Syslog/W3C", vendors: "Symantec / Blue Coat ProxySG web proxy", detector: "bluecoat|ProxySG|PROXIED|TCP_MISS|TCP_HIT|DENIED|TUNNELED action keyword" },
  { name: "Acunetix Web Scanner", format: "Syslog/Text", vendors: "Acunetix (Invicti) web vulnerability scanner", detector: "acunetix|WVS keyword with vulnerability|severity|scan|alert|finding fields" },
  { name: "Nikto Web Scanner", format: "Text", vendors: "Nikto open-source web server scanner", detector: "nikto|OSVDB-NNN|Target IP: pattern in scanner output" },
  { name: "JetBrains TeamCity", format: "Syslog/Text", vendors: "JetBrains TeamCity CI/CD build server", detector: "teamcity|TeamCity keyword with buildId=|agentName=|status=SUCCESS|FAILURE fields" },
  { name: "CircleCI", format: "Syslog/Text", vendors: "CircleCI cloud CI/CD platform", detector: "circleci|circle-ci keyword with workflow|job|pipeline|status fields" },
  { name: "Sonatype Nexus IQ (syslog)", format: "Syslog/Text", vendors: "Sonatype Nexus IQ Server, Nexus Repository Manager", detector: "nexus|sonatype keyword with applicationId=|policyName=|threatLevel=|componentId= fields" },
  { name: "JFrog Xray (syslog)", format: "Syslog/Text", vendors: "JFrog Xray SCA / Artifactory audit", detector: "jfrog|xray|artifactory keyword with cve=|severity=|impacted_artifact=|violation fields" },
  { name: "Venafi Trust Protection Platform", format: "Syslog/Text", vendors: "Venafi (CyberArk) certificate management", detector: "venafi|TrustAuthority keyword with CertDN=|CertExpiry=|PolicyDN=|Revoke|Renew fields" },
  { name: "Trustwave SpiderLabs WAF", format: "Syslog/Text", vendors: "Trustwave Managed Security Services, SpiderLabs WAF", detector: "trustwave|Trustwave|SpiderLabs|TWIMS keyword with src=|dst=|rule=|action= fields" },
  { name: "WALLIX Bastion PAM", format: "Syslog/Text", vendors: "WALLIX Bastion Privileged Access Management", detector: "wallix|Bastion keyword with session_id=|target=|protocol=SSH|RDP|action=open|close|kill" },
  { name: "Sangfor NGFW / SSL VPN", format: "Syslog/Text", vendors: "Sangfor Next-Generation Firewall, Sangfor SSL VPN", detector: "sangfor|SANGFOR keyword with src_ip=|dst_ip=|policy_id=|action=permit|deny fields" },
  { name: "Alibaba Cloud ActionTrail", format: "Syslog/Text", vendors: "Alibaba Cloud (Aliyun) ActionTrail, SLS audit", detector: "aliyun|alibaba|ActionTrail keyword with eventName=|eventTime=|sourceIpAddress= fields" },
  { name: "JFrog Xray (JSON)", format: "JSON", vendors: "JFrog Xray SCA vulnerability/license alert webhook", detector: "issues[].severity + artifacts[] in JSON" },
  { name: "Sonatype Nexus IQ (JSON)", format: "JSON", vendors: "Sonatype Nexus IQ policy violation webhook", detector: "applicationId + policyName + threatLevel(number) + stage in JSON" },

  // ── Batch 21: Fortinet products, cloud providers (OCI/Tencent/IBM), threat intel ──
  { name: "FortiMail", format: "Syslog/KV", vendors: "Fortinet FortiMail email security gateway", detector: "fortimail|FML keyword with date=|time=|subtype=smtp|sender=|recipient= fields" },
  { name: "FortiSandbox", format: "Syslog/KV", vendors: "Fortinet FortiSandbox ATP / cloud sandbox", detector: "fortisandbox|FSA keyword with verdict=|checksum=|filename= fields" },
  { name: "FortiEDR", format: "Syslog/Text", vendors: "Fortinet FortiEDR endpoint detection & response", detector: "fortiedr|FortiEDR keyword with Classification=|RuleName=|Action= fields" },
  { name: "FortiAnalyzer", format: "Syslog/KV", vendors: "Fortinet FortiAnalyzer log aggregation platform", detector: "fortianalyzer|FAZ keyword with devid=|devname=|type=|subtype= fields" },
  { name: "Oracle Cloud (OCI) Audit (syslog)", format: "Syslog/Text", vendors: "Oracle Cloud Infrastructure (OCI) audit trail", detector: "oci|oraclecloud|com.oraclecloud keyword with eventType=|compartmentName=|principalId= fields" },
  { name: "Tencent Cloud Audit (syslog)", format: "Syslog/Text", vendors: "Tencent Cloud CloudAudit / CLS audit", detector: "tencent|qcloud|CloudAudit keyword with eventName=|secretId=|sourceIPAddress= fields" },
  { name: "IBM Cloud Activity Tracker (syslog)", format: "Syslog/Text", vendors: "IBM Cloud Activity Tracker (LogDNA)", detector: "ibmcloud|activity-tracker keyword with action=|outcome=|initiator.id= fields" },
  { name: "iboss SASE / SWG", format: "Syslog/Text", vendors: "iboss Cloud SASE, iboss Secure Web Gateway", detector: "iboss keyword with action=Allow|Block|Bypass|Monitor + category=|policy= fields" },
  { name: "AbuseIPDB", format: "JSON", vendors: "AbuseIPDB IP reputation API", detector: "data.ipAddress + data.abuseConfidenceScore + data.countryCode in JSON" },
  { name: "GreyNoise", format: "JSON", vendors: "GreyNoise internet noise analysis API", detector: "ip + noise(bool) + classification=malicious|benign|unknown + last_seen in JSON" },
  { name: "VirusTotal", format: "JSON", vendors: "VirusTotal file/URL/IP analysis API v3", detector: "data.type=file|url|domain|ip_address + data.attributes.last_analysis_stats.malicious in JSON" },
  { name: "AlienVault OTX", format: "JSON", vendors: "AlienVault Open Threat Exchange (OTX) pulse/indicator API", detector: "indicator + type=IPv4|domain|URL|FileHash + pulse_info.count in JSON" },
  { name: "Oracle Cloud (OCI) Audit (JSON)", format: "JSON", vendors: "Oracle Cloud Infrastructure audit event v2 API", detector: "eventType starting with com.oraclecloud + data.compartmentName in JSON" },
  { name: "Tencent Cloud Audit (JSON)", format: "JSON", vendors: "Tencent Cloud CloudAudit API response", detector: "EventName + SourceIPAddress + ActionType=Read|Write + EventTime in JSON" },
  { name: "IBM Cloud Activity Tracker (JSON)", format: "JSON", vendors: "IBM Cloud Activity Tracker v4 event payload", detector: "action + outcome=success|failure + initiator.id + target.id in JSON" },
  { name: "Lookout Mobile Security", format: "JSON", vendors: "Lookout mobile threat defense platform", detector: "deviceId + threat.name + threat.severity + platform=iOS|Android in JSON" },

  // ── Batch 22: SELinux/AppArmor, MDM, DNS/DHCP, threat intel, MDE ─────────────
  { name: "SELinux AVC", format: "Audit/Text", vendors: "Linux kernel SELinux mandatory access control", detector: "type=AVC + avc: denied|granted { operation } comm= path= scontext= tcontext= pattern" },
  { name: "AppArmor", format: "Syslog/Text", vendors: "Linux kernel AppArmor mandatory access control", detector: "apparmor=\"DENIED|AUDIT|ALLOWED\" + operation= profile= name= pid= pattern" },
  { name: "Microsoft Windows DNS Server", format: "Syslog/Text", vendors: "Microsoft Windows Server DNS (event log export)", detector: "DNS Server keyword with PACKET|query=|QNAME|NXDOMAIN|SERVFAIL|NOERROR fields" },
  { name: "Microsoft Windows DHCP Server", format: "CSV/Text", vendors: "Microsoft Windows Server DHCP (standard log CSV)", detector: "ID,Date,Time,Description,IP Address,Host Name,MAC Address CSV format with DHCP event IDs" },
  { name: "Kandji MDM", format: "Syslog/Text", vendors: "Kandji Apple MDM (Mac/iPhone/iPad management)", detector: "kandji keyword with device_id=|blueprint=|event_type=|compliance_status= fields" },
  { name: "Hexnode UEM", format: "Syslog/Text", vendors: "Hexnode Unified Endpoint Management", detector: "hexnode keyword with action=|policy=|device=|enrollment|compliance fields" },
  { name: "FortiSIEM (syslog)", format: "Syslog/Text", vendors: "Fortinet FortiSIEM SIEM correlation engine", detector: "fortisiem|FSM keyword with incidentId=|ruleName=|correlation|incident fields" },
  { name: "Cisco Umbrella DNS (syslog)", format: "Syslog/Text", vendors: "Cisco Umbrella DNS Security (distinct from JSON Umbrella)", detector: "umbrella keyword with verdict=|categories=|domain=|identity= fields" },
  { name: "Check Point CloudGuard (JSON)", format: "JSON", vendors: "Check Point CloudGuard, Harmony Endpoint (Management API)", detector: "blade + verdict=Malicious|Suspicious + action + src in JSON" },
  { name: "Sophos Intercept X (JSON)", format: "JSON", vendors: "Sophos Intercept X EDR / XDR (Central API alert)", detector: "endpoint_id + endpoint_hostname + type starting with Event::Endpoint in JSON" },
  { name: "Winlogbeat / ECS", format: "JSON", vendors: "Elastic Winlogbeat Windows event log shipper (ECS format)", detector: "winlog.event_id + winlog.channel + winlog.event_data in JSON" },
  { name: "Shodan Host Data", format: "JSON", vendors: "Shodan internet search engine (host API / search result)", detector: "ip_str + ports[] + org + country_name + vulns{} in JSON" },
  { name: "Censys Host Data", format: "JSON", vendors: "Censys internet intelligence (host API v2)", detector: "ip + services[].port + services[].service_name + location in JSON" },
  { name: "Pulsedive Threat Intel", format: "JSON", vendors: "Pulsedive threat intelligence feed / lookup API", detector: "indicator + type=ip|domain|url + risk=critical|high|medium|low + threats[] in JSON" },
  { name: "FortiSIEM (JSON)", format: "JSON", vendors: "Fortinet FortiSIEM REST API incident export", detector: "incidentId + ruleName + status=active|cleared + eventSeverity in JSON" },
  { name: "Microsoft Defender for Endpoint (JSON)", format: "JSON", vendors: "Microsoft Defender for Endpoint (MDE) SIEM connector alert", detector: "machineId + computerDnsName + alertType + severity=High|Medium|Low + status in JSON" },

  // ── Batch 23: firewalls (OPNsense/Stormshield), policy mgmt, virtualization, backup ──
  { name: "OPNsense", format: "Syslog/filterlog", vendors: "OPNsense open-source firewall (FreeBSD/pf)", detector: "opnsense|OPNsense|filterlog keyword with CSV filterlog fields (rule,subrule,proto,src,dst,port)" },
  { name: "Stormshield Network Security", format: "Syslog/KV", vendors: "Stormshield Network Security (formerly NETASQ)", detector: "stormshield|Stormshield|NETASQ keyword with src=|dst=|proto=|action=pass|block fields" },
  { name: "Tufin SecureTrack / SecureChange", format: "Syslog/Text", vendors: "Tufin Orchestration Suite firewall policy management", detector: "tufin|SecureTrack|SecureChange keyword with policy|rule_change=|device=|action= fields" },
  { name: "OpenStack Keystone (syslog)", format: "Syslog/Text", vendors: "OpenStack Keystone identity service", detector: "keystone keyword with authenticated|Unauthorized|token|user_id|ERROR fields" },
  { name: "Proxmox VE (syslog)", format: "Syslog/Text", vendors: "Proxmox Virtual Environment hypervisor", detector: "proxmox|pveproxy|pvedaemon keyword with authentication|task|backup|migration|qemu|lxc events" },
  { name: "VMware ESXi (syslog)", format: "Syslog/Text", vendors: "VMware ESXi / vSphere (hostd, vpxa, vmkernel, vobd)", detector: "esxi|ESXi|hostd|vpxa|vmkernel|vobd keyword in syslog" },
  { name: "Microsoft Hyper-V", format: "Syslog/Text", vendors: "Microsoft Hyper-V Windows Server virtualization (event log)", detector: "hyper-v|Hyper-V|VMMS|VirtualMachine keyword with VirtualMachineName=|EventID= fields" },
  { name: "Cohesity DataProtect (syslog)", format: "Syslog/Text", vendors: "Cohesity DataProtect backup and recovery platform", detector: "cohesity keyword with job_name=|policy=|backup|recovery|protection|status= fields" },
  { name: "AlgoSec (JSON)", format: "JSON", vendors: "AlgoSec Firewall Analyzer / FireFlow policy change", detector: "changeRequestId + deviceName + riskLevel=Critical|High|Medium|Low + status in JSON" },
  { name: "FireMon Security Intelligence (JSON)", format: "JSON", vendors: "FireMon Security Intelligence / Policy Manager rule analysis", detector: "ruleId + device + risk.level + violations[] + hitCount in JSON" },
  { name: "Rapid7 InsightVM / Nexpose (JSON)", format: "JSON", vendors: "Rapid7 InsightVM / Nexpose vulnerability scan result", detector: "type=site-scan|asset-scan + vulnerabilities.critical + hosts_total in JSON" },
  { name: "OpenStack Keystone (CADF JSON)", format: "JSON", vendors: "OpenStack Keystone identity audit (oslo.messaging CADF format)", detector: "typeURI containing cloud/audit + action + outcome + initiator.id in JSON" },
  { name: "Proxmox VE (JSON)", format: "JSON", vendors: "Proxmox VE REST API task log response", detector: "upid starting with UPID: + type + exitstatus in JSON" },
  { name: "VMware vCenter (JSON)", format: "JSON", vendors: "VMware vCenter / vSphere EventManager REST API event", detector: "event_type ending in Event + userName + vm.name + datacenter.name in JSON" },
  { name: "Cohesity DataProtect (JSON)", format: "JSON", vendors: "Cohesity DataProtect REST API alert", detector: "alertType + severity=kCritical|kWarning|kInfo + alertState=kOpen|kResolved in JSON" },
  { name: "Nessus / Tenable.io Scan (JSON)", format: "JSON", vendors: "Nessus / Tenable.io vulnerability scan summary API", detector: "scan_id + hosts[] + critical + high + hosts_total in JSON" },

  // ── Batch 24: Kaspersky, AWS services (Macie/Inspector/NFW), Azure (KV/FD), Cisco FMC, CloudFront ──
  { name: "Kaspersky Security (syslog)", format: "Syslog/Text", vendors: "Kaspersky Security Center (KSC) / Kaspersky Endpoint Security (KES)", detector: "kaspersky|KES|KSC|KLMS keyword with event=|threat=|result=|Computer=|TaskName= fields" },
  { name: "AWS Macie (syslog)", format: "Syslog/Text", vendors: "Amazon Macie sensitive data classification", detector: "macie|SensitiveData keyword with accountId=|severity=|bucket= fields" },
  { name: "AWS Inspector (syslog)", format: "Syslog/Text", vendors: "Amazon Inspector v2 vulnerability scanner", detector: "inspector keyword with findingArn=|packageVulnerabilityDetails|cvss|severity= fields" },
  { name: "AWS Network Firewall (syslog)", format: "Syslog/Text", vendors: "AWS Network Firewall stateful/stateless rules", detector: "AWSNetworkFirewall|aws.*network.*firewall with firewall-name=|action=PASS|DROP fields" },
  { name: "Azure Key Vault (syslog)", format: "Syslog/Text", vendors: "Azure Key Vault secrets/keys/certificates audit", detector: "AzureKeyVault keyword with operationName=SecretGet|CertificateGet|resultType= fields" },
  { name: "Azure Front Door WAF (syslog)", format: "Syslog/Text", vendors: "Azure Front Door WAF policy events", detector: "AzureFrontDoor|FrontDoor WAF keyword with action=Block|Detect|Allow + clientIP= fields" },
  { name: "Cisco FMC (syslog)", format: "Syslog/Text", vendors: "Cisco Firepower Management Center (FMC) event log", detector: "cisco-fmc|FirepowerManagement keyword with DeviceUUID=|EventType=|Classification=|SrcIP= fields" },
  { name: "Amazon CloudFront (access log)", format: "W3C TSV", vendors: "Amazon CloudFront CDN W3C access log", detector: "date\\ttime\\tedge-location\\tbytes\\tclient-ip\\tmethod\\thost tab-separated format" },
  { name: "Kaspersky Security (JSON)", format: "JSON", vendors: "Kaspersky Security Center (KSC) / KES API event", detector: "computer + event + threatName + detectionResult=Blocked|Quarantined in JSON" },
  { name: "AWS Macie Finding (JSON)", format: "JSON", vendors: "Amazon Macie finding (Security Hub ASFF or raw API)", detector: "type starting with SensitiveData: + severity.description + resourcesAffected.s3Bucket in JSON" },
  { name: "AWS Inspector Finding (JSON)", format: "JSON", vendors: "Amazon Inspector v2 finding (EventBridge event)", detector: "findingArn + type=PACKAGE_VULNERABILITY|NETWORK_REACHABILITY + severity=CRITICAL|HIGH in JSON" },
  { name: "AWS Network Firewall (JSON)", format: "JSON", vendors: "AWS Network Firewall CloudWatch Logs alert JSON", detector: "firewall_name + event.alert.action + event.src_ip + event.dest_ip in JSON" },
  { name: "Azure Key Vault (JSON)", format: "JSON", vendors: "Azure Key Vault diagnostic log (Log Analytics / Monitor)", detector: "operationName=SecretGet|KeyCreate + resultType + callerIpAddress + resourceId in JSON" },
  { name: "Azure Front Door WAF (JSON)", format: "JSON", vendors: "Azure Front Door WAF diagnostic log JSON", detector: "properties.clientIp + properties.action=Block|Log + properties.ruleName in JSON" },
  { name: "Cisco FMC Event (JSON)", format: "JSON", vendors: "Cisco Firepower Management Center REST API / eStreamer event", detector: "eventType=Intrusion|Connection|Malware + srcIp + blocked(bool) + ruleId in JSON" },
  { name: "Amazon CloudFront (JSON)", format: "JSON", vendors: "Amazon CloudFront real-time log delivery (Kinesis) JSON", detector: "c-ip + cs-method + cs-host + sc-status + x-edge-result-type in JSON" },

  // ── Batch 25: GCP services, databases (Mongo/MySQL/PG/MSSQL), observability ──
  { name: "GCP Cloud Armor (syslog)", format: "Syslog/Text", vendors: "Google Cloud Armor WAF security policy", detector: "cloud-armor|CloudArmor keyword with securityPolicy=|outcomeReason=DENY|ALLOW fields" },
  { name: "GCP Cloud Load Balancer (syslog)", format: "Syslog/Text", vendors: "Google Cloud Load Balancing HTTP(S) access log", detector: "gcp-lb|cloudloadbalancing keyword with statusCode=|remoteIp=|method=|urlPath= fields" },
  { name: "MongoDB (syslog)", format: "Syslog/Text", vendors: "MongoDB Community / Enterprise / Atlas mongod audit log", detector: "mongod|MongoDB keyword with atype=|authenticate|createCollection + \"db\": fields" },
  { name: "MySQL Enterprise Audit (syslog)", format: "Syslog/Text", vendors: "MySQL Enterprise Audit plugin (text format)", detector: "mysql keyword with [Audit]|audit_log|querytext=|CONNECT|FAILED CONNECTION fields" },
  { name: "PostgreSQL pgAudit (syslog)", format: "Syslog/Text", vendors: "PostgreSQL pgAudit extension / postgresql.log", detector: "postgres keyword with AUDIT:|LOG:|STATEMENT:|FATAL:|ERROR: fields" },
  { name: "MSSQL Extended Events (syslog)", format: "Syslog/Text", vendors: "Microsoft SQL Server Extended Events / Audit (text export)", detector: "mssql|sqlserver keyword with event_name=sql_statement_|audit_login|login_failed fields" },
  { name: "Grafana Loki (text)", format: "LogQL/Text", vendors: "Grafana Loki log aggregation system", detector: "{job=\"name\"} labels block at start of line (LogQL structured format)" },
  { name: "OpenTelemetry (syslog)", format: "Syslog/Text", vendors: "OpenTelemetry Collector trace/span syslog output", detector: "otelcol|opentelemetry keyword with traceId=|trace_id|service.name fields" },
  { name: "GCP Cloud Armor (JSON)", format: "JSON", vendors: "Google Cloud Armor WAF (Cloud Logging LogEntry)", detector: "jsonPayload.securityPolicy + jsonPayload.outcomeReason + httpRequest.remoteIp in JSON" },
  { name: "MongoDB Atlas Audit (JSON)", format: "JSON", vendors: "MongoDB Atlas audit log / Activity Feed", detector: "atype + param.user + param.db + ts.$date in JSON" },
  { name: "MySQL Enterprise Audit (JSON)", format: "JSON", vendors: "MySQL Enterprise Audit plugin (JSON format, audit_log_format=JSON)", detector: "class=connection|query + event + account.user + account.host in JSON" },
  { name: "PostgreSQL pgAudit (JSON)", format: "JSON", vendors: "PostgreSQL pgAudit extension JSON output", detector: "type=SESSION|OBJECT + subtype + role + statement in JSON" },
  { name: "GCP Cloud Run (JSON)", format: "JSON", vendors: "Google Cloud Run service request log (Cloud Logging)", detector: "resource.type=cloud_run_revision + httpRequest.status + resource.labels.service_name in JSON" },
  { name: "MSSQL Extended Events (JSON)", format: "JSON", vendors: "Microsoft SQL Server Extended Events JSON session export", detector: "name=sql_statement_completed|login_failed + server_principal_name + timestamp in JSON" },
  { name: "Grafana Loki (JSON)", format: "JSON", vendors: "Grafana Loki push API batch (Promtail / fluentbit output)", detector: "streams[].stream.job + streams[].values[[timestamp,logline]] in JSON" },
  { name: "OpenTelemetry (OTLP JSON)", format: "JSON", vendors: "OpenTelemetry Protocol (OTLP) trace spans JSON", detector: "resourceSpans[].scopeSpans[].spans[].traceId + service.name attribute in JSON" },

  // ── Batch 34: Application Security, DevSecOps, SAST/DAST, Observability ─────
  { name: "Checkmarx SAST (syslog)", format: "Syslog/Text", vendors: "Checkmarx Static Application Security Testing", detector: "checkmarx keyword with project=|query=|severity=|language=|status= fields" },
  { name: "Gitleaks Secrets Detection (syslog)", format: "Syslog/Text", vendors: "Gitleaks open-source secrets scanner for git repos", detector: "gitleaks keyword with rule=|file=|commit=|author= fields" },
  { name: "Fortify SSC (syslog)", format: "Syslog/Text", vendors: "Micro Focus / OpenText Fortify Software Security Center SAST", detector: "fortify|ssc.microfocus keyword with kingdom=|issue_type=|severity=|analyzer= fields" },
  { name: "Dynatrace (syslog)", format: "Syslog/Text", vendors: "Dynatrace full-stack observability and APM", detector: "dynatrace keyword with problem_id=|severity=|title=|status= fields" },
  { name: "Checkmarx SAST (JSON)", format: "JSON", vendors: "Checkmarx SAST REST API scan result", detector: "query.name + severity + status in JSON" },
  { name: "Veracode (JSON)", format: "JSON", vendors: "Veracode Application Security SAST/DAST findings", detector: "issue_summary + severity(number) + cwe_id + module_name in JSON" },
  { name: "SonarQube (JSON)", format: "JSON", vendors: "SonarQube / SonarCloud static analysis issues webhook", detector: "rule + severity + type + component in JSON" },
  { name: "Fortify SSC (JSON)", format: "JSON", vendors: "Fortify Software Security Center REST API finding", detector: "kingdom + issueType + friority + analyzer + fullFileName in JSON" },
  { name: "Contrast Security (JSON)", format: "JSON", vendors: "Contrast Security IAST/RASP vulnerability finding", detector: "rule_name + severity + application.name + status in JSON" },
  { name: "GitHub Advanced Security (JSON)", format: "JSON", vendors: "GitHub Advanced Security code scanning alert webhook", detector: "alert.rule.id + alert.state + alert.tool + repository in JSON" },
  { name: "GitGuardian (JSON)", format: "JSON", vendors: "GitGuardian secrets detection webhook event", detector: "detector_name + type + status + repository in JSON" },
  { name: "Trivy (JSON)", format: "JSON", vendors: "Aqua Security Trivy container/filesystem vulnerability scanner", detector: "Results[].Vulnerabilities[].VulnerabilityID + ArtifactName in JSON" },
  { name: "Dynatrace (JSON)", format: "JSON", vendors: "Dynatrace problem webhook / Dynatrace Events API", detector: "problemId + severity + title + status + affectedEntities in JSON" },
  { name: "Jira (JSON webhook)", format: "JSON", vendors: "Atlassian Jira issue webhook for security ticketing", detector: "issue.key + issue.fields.summary + issue.fields.priority in JSON" },
  { name: "Mend / WhiteSource SCA (JSON)", format: "JSON", vendors: "Mend (formerly WhiteSource) Software Composition Analysis", detector: "vulnerability.name + vulnerability.severity + product.name + library in JSON" },

  // ── Batch 33: Email Security, PAM, Identity Providers, Cloud Security ────────
  { name: "Proofpoint TAP (syslog/KV)", format: "Syslog/Text", vendors: "Proofpoint Targeted Attack Protection — syslog KV format", detector: "proofpoint_tap|proofpointTAP keyword (non-JSON) with threat_type=|disposition=|sender= fields" },
  { name: "CyberArk PAS / EPV (syslog)", format: "Syslog/Text", vendors: "CyberArk Privileged Access Security / Enterprise Password Vault", detector: "cyberark keyword with Safe=|Activity=|Requester= fields" },
  { name: "BeyondTrust Privilege Management (syslog)", format: "Syslog/Text", vendors: "BeyondTrust Privilege Management for Workstations/Servers", detector: "beyondtrust keyword with program=|authority=|policy=|status= fields" },
  { name: "Thycotic / Delinea Secret Server (syslog)", format: "Syslog/Text", vendors: "Thycotic Secret Server / Delinea Secret Server PAM", detector: "thycotic|delinea|secret.server keyword with secretname=|action=|user= fields" },
  { name: "Ping Identity / PingFederate (syslog)", format: "Syslog/Text", vendors: "Ping Identity PingFederate SSO and federation", detector: "pingfederate|pingidentity keyword with trackingId=|event=|status=|subject= fields" },
  { name: "OneLogin Identity Platform (syslog/KV)", format: "Syslog/Text", vendors: "OneLogin cloud-based identity and access management — syslog KV format", detector: "onelogin keyword (non-JSON) with event_type=|user_name=|ipaddr= fields" },
  { name: "Proofpoint TAP (JSON)", format: "JSON", vendors: "Proofpoint TAP SIEM API — messagesDelivered/Blocked events", detector: "threatType/classification + sender or messagesDelivered/messagesBlocked array in JSON" },
  { name: "BeyondTrust Privilege Management (JSON)", format: "JSON", vendors: "BeyondTrust Password Safe / Privilege Management REST API", detector: "policy_name + session_id/status in JSON" },
  { name: "GCP Security Command Center (JSON)", format: "JSON", vendors: "Google Cloud Security Command Center (SCC) finding events", detector: "finding.category + finding.severity + finding.resourceName in JSON" },
  { name: "Ping Identity / PingFederate (JSON)", format: "JSON", vendors: "PingFederate audit log JSON export", detector: "event.type + event.result + event.subject/trackingId in JSON" },
  { name: "OneLogin (JSON detailed)", format: "JSON", vendors: "OneLogin event JSON via Webhooks API — detailed event_type_id form", detector: "event_type_id(number) + user_name + ipaddr in JSON" },

  // ── Batch 32: SOAR Platforms, Threat Intelligence, Dark Web Monitoring ──
  { name: "Siemplify / Chronicle SOAR (syslog)", format: "Syslog/Text", vendors: "Siemplify SOAR / Google Chronicle SOAR", detector: "siemplify|Chronicle SOAR keyword with case_id=|rule_name=|siemplify_id= fields" },
  { name: "Torq Security Automation (syslog)", format: "Syslog/Text", vendors: "Torq no-code security automation platform", detector: "torq keyword with workflow=|trigger=|torq_id=|workflow_name= fields" },
  { name: "IBM Resilient SOAR (syslog)", format: "Syslog/Text", vendors: "IBM Security QRadar SOAR (formerly Resilient)", detector: "resilient|ibm.*soar keyword with incident_id=|resilient_id= fields" },
  { name: "RSA Archer GRC (syslog)", format: "Syslog/Text", vendors: "RSA Archer Governance, Risk & Compliance platform", detector: "archer|RSA.*Archer keyword with record_id=|application=|archer_id= fields" },
  { name: "Flashpoint Threat Intel (syslog)", format: "Syslog/Text", vendors: "Flashpoint dark web and threat intelligence platform", detector: "flashpoint keyword with alert_type=|community=|flashpoint_id=|source_site= fields" },
  { name: "Cybersixgill Dark Web Intelligence (syslog)", format: "Syslog/Text", vendors: "Cybersixgill dark web cyber threat intelligence", detector: "cybersixgill|sixgill keyword with alert_name=|actor=|sixgill_id=|site_type= fields" },
  { name: "Anomali ThreatStream (syslog)", format: "Syslog/Text", vendors: "Anomali ThreatStream threat intelligence platform", detector: "anomali|threatstream keyword with intelligence_type=|indicator=|tlp=|confidence= fields" },
  { name: "ThreatQ Intelligence Platform (syslog)", format: "Syslog/Text", vendors: "ThreatQ (ThreatQuotient) threat intelligence platform", detector: "threatq|ThreatQ keyword with event_type=|indicator=|threatq_id=|indicator_type= fields" },
  { name: "Siemplify / Chronicle SOAR (JSON)", format: "JSON", vendors: "Siemplify SOAR / Google Chronicle SOAR API case", detector: "caseId + severity + status + ruleName/title in JSON" },
  { name: "Torq Security Automation (JSON)", format: "JSON", vendors: "Torq no-code security automation workflow execution", detector: "workflow_id/workflow_name + trigger + status + actions_taken in JSON" },
  { name: "IBM Resilient SOAR (JSON)", format: "JSON", vendors: "IBM Security QRadar SOAR incident API", detector: "id(number) + name + severity_code/severity + status in JSON" },
  { name: "Flashpoint Threat Intel (JSON)", format: "JSON", vendors: "Flashpoint threat intelligence API alert", detector: "alert_type + sources + severity + created_at in JSON" },
  { name: "Cybersixgill Dark Web Intelligence (JSON)", format: "JSON", vendors: "Cybersixgill dark web intelligence API alert", detector: "alert_name + threat_type + site + severity in JSON" },
  { name: "Anomali ThreatStream (JSON)", format: "JSON", vendors: "Anomali ThreatStream observable API", detector: "itype + value + confidence(number) in JSON" },
  { name: "ThreatQ Intelligence Platform (JSON)", format: "JSON", vendors: "ThreatQ threat intelligence platform indicator API", detector: "type + value + score(number) + sources/attributes in JSON" },
  { name: "ZeroFox Social Media Threat (JSON)", format: "JSON", vendors: "ZeroFox digital risk and social media threat detection", detector: "alert_id(number) + entity_name/entity_term + network in JSON" },

  // ── Batch 31: IoT/OT Security, NAC, Trellix NX/ETP, Breach Simulation, Mandiant ──
  { name: "Armis Asset Intelligence (syslog)", format: "Syslog/Text", vendors: "Armis asset intelligence and IoT/OT security platform", detector: "armis keyword with alert_title=|device_name=|armis_id= fields" },
  { name: "Asimily Medical IoT (syslog)", format: "Syslog/Text", vendors: "Asimily medical device and clinical IoT security", detector: "asimily keyword with alert_type=|device_category=|asimily_id= fields" },
  { name: "FortiNAC (syslog)", format: "Syslog/Text", vendors: "Fortinet FortiNAC Network Access Control", detector: "fortinac|FortiNAC keyword with event_type=|mac=|host_name= fields" },
  { name: "Trellix Network Security NX (syslog)", format: "Syslog/Text", vendors: "Trellix Network Security (formerly FireEye NX) IPS/malware", detector: "trellix.*nx|FireEye.*NX keyword with alert_type=|malware=|signature= fields" },
  { name: "Trellix Email Threat Prevention ETP (syslog)", format: "Syslog/Text", vendors: "Trellix Email Threat Prevention (formerly FireEye ETP)", detector: "trellix.*etp|FireEye.*ETP keyword with from=|threat=|etp.*alert fields" },
  { name: "AttackIQ Breach & Attack Simulation (syslog)", format: "Syslog/Text", vendors: "AttackIQ Breach and Attack Simulation platform", detector: "attackiq|AttackIQ keyword with scenario=|technique=|test_id=|result= fields" },
  { name: "SafeBreach Security Control Validation (syslog)", format: "Syslog/Text", vendors: "SafeBreach security control validation platform", detector: "safebreach keyword with test_name=|attack_vector=|result= fields" },
  { name: "Mandiant Advantage / Google TI (syslog)", format: "Syslog/Text", vendors: "Mandiant Advantage / Google Threat Intelligence", detector: "mandiant keyword with alert_type=|indicator=|threat_actor=|mandiant_id= fields" },
  { name: "Armis Asset Intelligence (JSON)", format: "JSON", vendors: "Armis asset intelligence and IoT/OT security API alert", detector: "title + severity + device.name/ipAddress + category in JSON" },
  { name: "Asimily Medical IoT (JSON)", format: "JSON", vendors: "Asimily medical device security API alert", detector: "alert_type + device + severity/risk_score in JSON" },
  { name: "FortiNAC (JSON)", format: "JSON", vendors: "Fortinet FortiNAC Network Access Control API event", detector: "event_type/nac_event + mac/host_name + action/policy in JSON" },
  { name: "Trellix Network Security NX (JSON)", format: "JSON", vendors: "Trellix NX (formerly FireEye NX) API alert", detector: "alert_type + severity + src_ip + malware/signature/cnc_host in JSON" },
  { name: "Orca Security (JSON)", format: "JSON", vendors: "Orca Security cloud security posture alert", detector: "type_string + state.severity + asset_id/cloud_provider in JSON" },
  { name: "AttackIQ Breach & Attack Simulation (JSON)", format: "JSON", vendors: "AttackIQ BAS platform result", detector: "scenario_name/test_name + result + technique_id in JSON" },
  { name: "SafeBreach Security Control Validation (JSON)", format: "JSON", vendors: "SafeBreach security validation test result", detector: "test_name + result + tactic/technique/attack_surface in JSON" },
  { name: "Mandiant Advantage / Google TI (JSON)", format: "JSON", vendors: "Mandiant Advantage / Google Threat Intelligence API indicator", detector: "indicator/alert_type + confidence/threat_rating + id in JSON" },

  // ── Batch 30: Data Governance, IGA, SIEM Platforms, Asset Management — Varonis, Netwrix, IBM RACF/Guardium, ArcSight, Silverfort, Saviynt, Oracle ──
  { name: "Varonis DatAdvantage (syslog)", format: "Syslog/Text", vendors: "Varonis DatAdvantage / DatAlert data security platform", detector: "varonis|DatAlert keyword with alert_name=|alert_id= fields" },
  { name: "Netwrix Auditor (syslog)", format: "Syslog/Text", vendors: "Netwrix Auditor IT security and compliance platform", detector: "netwrix keyword with object_type=|action=|who=|where= fields" },
  { name: "IBM RACF (syslog)", format: "Syslog/Text", vendors: "IBM z/OS RACF mainframe security audit log", detector: "RACF|ICH70001I|ICH408I|IRR010I keyword with USER=|RESOURCE=|ACCESS= fields" },
  { name: "IBM Guardium DAM (syslog)", format: "Syslog/Text", vendors: "IBM Guardium Database Activity Monitoring policy violation", detector: "guardium keyword with PolicyViolation|policy_name=|db_user= fields" },
  { name: "ArcSight CEF (syslog)", format: "CEF/Syslog", vendors: "ArcSight / any Common Event Format sender", detector: "CEF:0| prefix with pipe-delimited vendor/product/severity header" },
  { name: "Silverfort Zero Trust MFA (syslog)", format: "Syslog/Text", vendors: "Silverfort zero trust MFA and risk-based authentication", detector: "silverfort keyword with resource=|risk=|mfa_required=|silverfort_policy= fields" },
  { name: "Saviynt IGA (syslog)", format: "Syslog/Text", vendors: "Saviynt Identity Governance & Administration", detector: "saviynt keyword with task_type=|endpoint=|access_name=|saviynt_id= fields" },
  { name: "Oracle DB Unified Audit (syslog)", format: "Syslog/Text", vendors: "Oracle Database Unified Audit Trail", detector: "ORACLE|ORA-NNNNN keyword with AUDIT_TYPE=|DB_USER=|OBJECT_NAME=|ACTION_NAME= fields" },
  { name: "Varonis DatAdvantage (JSON)", format: "JSON", vendors: "Varonis DatAdvantage / DatAlert API alert", detector: "alert_name/rule_name + user_name/by_user + severity in JSON" },
  { name: "Netwrix Auditor (JSON)", format: "JSON", vendors: "Netwrix Auditor API event export", detector: "ObjectType + Action + Who + Where in JSON" },
  { name: "IBM Guardium DAM (JSON)", format: "JSON", vendors: "IBM Guardium REST API policy violation", detector: "policyName/categoryName + dbUser + serverHostname in JSON" },
  { name: "Silverfort Zero Trust MFA (JSON)", format: "JSON", vendors: "Silverfort zero trust MFA API event", detector: "resource + risk_level + user/user_upn + action in JSON" },
  { name: "Saviynt IGA (JSON)", format: "JSON", vendors: "Saviynt Identity Governance & Administration API event", detector: "task_type + username + endpoint in JSON" },
  { name: "Bitsight Security Ratings (JSON)", format: "JSON", vendors: "Bitsight Technologies security rating change / finding", detector: "rating/finding_type + company + severity in JSON" },
  { name: "Axonius Asset Management (JSON)", format: "JSON", vendors: "Axonius cybersecurity asset management compliance alert", detector: "compliance_status/policy_name + asset_type + adapter_count in JSON" },
  { name: "RunZero Network Discovery (JSON)", format: "JSON", vendors: "RunZero (formerly Rumble) network discovery asset change", detector: "change_type + asset.addresses/name + asset.open_ports in JSON" },

  // ── Batch 29: Microsoft Cloud Security — PowerShell, AppLocker, MCAS, M365 Defender, Purview, Entra ID Protection, SharePoint, EOP ──
  { name: "Windows PowerShell Script Block (text)", format: "Syslog/KV", vendors: "Windows PowerShell Script Block Logging (EventID 4103/4104/4105/4106)", detector: "EventID= in {4103,4104,4105,4106} with ScriptBlockText= field" },
  { name: "Windows AMSI Events (text)", format: "Syslog/KV", vendors: "Windows Antimalware Scan Interface (AMSI) detection events", detector: "EventID= in {1116-1120} with amsi|ContentName=|ScanResult= fields" },
  { name: "Windows AppLocker (text)", format: "Syslog/KV", vendors: "Windows AppLocker application control events (EventID 8003/8004/8006/8007)", detector: "EventID= in AppLocker set with PolicyName=|FilePath= fields" },
  { name: "Windows BitLocker (text)", format: "Syslog/KV", vendors: "Windows BitLocker Drive Encryption events (EventID 768-793)", detector: "EventID= in 768-793 range with bitlocker|VolumeMountPoint= keywords" },
  { name: "Windows WMI Events (text)", format: "Syslog/KV", vendors: "Windows WMI activity and subscription events (EventID 19/20/21/5857-5861)", detector: "EventID= in WMI set with wmi|root.subscription|ConsumerName= keywords" },
  { name: "SCCM/ConfigMgr (text)", format: "Syslog/Text", vendors: "Microsoft SCCM / Endpoint Configuration Manager client log", detector: "sccm|CcmExec|CcmMessaging keyword with PackageID=|DeploymentID= fields" },
  { name: "WSUS/Windows Update (text)", format: "Syslog/Text", vendors: "Windows Server Update Services / wuauserv agent log", detector: "wsus|WSUS|wuauserv keyword with ApprovedUpdates=|UpdateID=|ClientId= fields" },
  { name: "Windows RDS/Terminal Services (text)", format: "Syslog/Text", vendors: "Windows Remote Desktop Services session log", detector: "TerminalServices|RDP-Tcp|Remote Desktop Services keyword with SessionName=|ClientName= fields" },
  { name: "MCAS Alert (JSON)", format: "JSON", vendors: "Microsoft Defender for Cloud Apps (formerly MCAS)", detector: "activityId/alertId + severity + user.userName/policyId in JSON" },
  { name: "M365 Defender Incident (JSON)", format: "JSON", vendors: "Microsoft 365 Defender unified XDR incident/alert", detector: "incidentId(number) + displayName + severity + status in JSON" },
  { name: "Microsoft Purview DLP (JSON)", format: "JSON", vendors: "Microsoft Purview Data Loss Prevention alert / activity", detector: "Operation=DlpRuleMatch + PolicyName + SensitiveInfoType in JSON" },
  { name: "Entra ID Protection (JSON)", format: "JSON", vendors: "Microsoft Entra ID Protection risk detection (formerly Azure AD Identity Protection)", detector: "riskEventType + riskLevel + userPrincipalName in JSON" },
  { name: "SharePoint Online Audit (JSON)", format: "JSON", vendors: "SharePoint Online / OneDrive audit log (Office 365 Management API)", detector: "Workload=SharePoint|OneDrive + Operation + ObjectId + UserId in JSON" },
  { name: "Exchange Online Protection (JSON)", format: "JSON", vendors: "Exchange Online Protection (EOP) threat detection", detector: "MessageId/NetworkMessageId + SenderAddress + ThreatName + DeliveryAction in JSON" },
  { name: "Azure Logic Apps (JSON)", format: "JSON", vendors: "Azure Logic Apps workflow run audit log", detector: "resourceId with WORKFLOWS path + operationName=Microsoft.Logic/workflows in JSON" },
  { name: "Power Platform Audit (JSON)", format: "JSON", vendors: "Microsoft Power Automate / Power Apps audit log", detector: "Workload=MicrosoftFlow|PowerApps + Operation + UserId in JSON" },

  // ── Batch 28: Windows Security Event Log — comprehensive Windows event coverage ──
  { name: "Windows Logon/Logoff Events (text)", format: "Syslog/KV/XML", vendors: "Windows Security Event Log (EventIDs 4624/4625/4648/4740 etc.)", detector: "EventID= or <EventID> matching logon/logoff event set with TargetUserName/IpAddress fields" },
  { name: "Windows Account Management Events (text)", format: "Syslog/KV/XML", vendors: "Windows Security Event Log (EventIDs 4720-4799 account management)", detector: "EventID= matching account creation/deletion/group membership change events" },
  { name: "Windows Kerberos/NTLM Events (text)", format: "Syslog/KV/XML", vendors: "Windows Security Event Log Kerberos/NTLM (EventIDs 4768-4777, 4821-4825)", detector: "EventID= matching Kerberos TGT/service ticket and NTLM validation events" },
  { name: "Windows Object Access Events (text)", format: "Syslog/KV/XML", vendors: "Windows Security Event Log object access (EventIDs 4656-4663, 5140-5149)", detector: "EventID= matching file/registry/network share object access events" },
  { name: "Windows Policy Change Events (text)", format: "Syslog/KV/XML", vendors: "Windows Security Event Log policy change (EventIDs 4700-4719, 4944-4958)", detector: "EventID= matching audit policy, firewall rule, trust, and GPO change events" },
  { name: "Windows Privilege Use Events (text)", format: "Syslog/KV/XML", vendors: "Windows Security Event Log privilege use (EventIDs 4672-4674)", detector: "EventID= matching 4672/4673/4674 privilege assignment and use events" },
  { name: "Windows Firewall Audit Events (text)", format: "Syslog/KV/XML", vendors: "Windows Filtering Platform / Windows Firewall audit (EventIDs 4944-4958, 5024-5037)", detector: "EventID= matching Windows Firewall service start/stop/rule change events" },
  { name: "Windows Process Tracking Events (text)", format: "Syslog/KV/XML", vendors: "Windows Security Event Log process tracking (EventIDs 4688/4689/4696)", detector: "EventID= matching 4688/4689/4696 process creation/exit events with CommandLine" },
  { name: "NXLog Windows Event (JSON)", format: "JSON", vendors: "NXLog Community/Enterprise Windows Event Log collector", detector: "EventID(number) + Channel/SourceName + EventData object in JSON" },
  { name: "Elastic Agent Windows Event (JSON)", format: "JSON", vendors: "Elastic Agent / Winlogbeat ECS Windows event format", detector: "event.code + winlog.channel + winlog.event_data in JSON (ECS format)" },
  { name: "Microsoft Sentinel SecurityEvent (JSON)", format: "JSON", vendors: "Microsoft Sentinel SecurityEvent table (Log Analytics workspace)", detector: "EventID(number) + Computer + Activity + Account fields in JSON" },
  { name: "Windows Defender (JSON)", format: "JSON", vendors: "Microsoft Defender Antivirus / Windows Defender", detector: "ThreatName/ThreatID + ComputerName + SeverityName/ActionName in JSON" },
  { name: "Windows RDP Event (JSON)", format: "JSON", vendors: "Windows Remote Desktop Services session audit", detector: "EventID in RDP set + IpAddress/ClientAddress/SessionID in JSON" },
  { name: "Windows Service Event (JSON)", format: "JSON", vendors: "Windows Service Control Manager events (EventID 4697/7045/7040)", detector: "EventID in {4697,7045,7040} + ServiceName in JSON" },
  { name: "Windows Scheduled Task Event (JSON)", format: "JSON", vendors: "Windows Task Scheduler security events (EventID 4698-4702)", detector: "EventID in {4698-4702} + TaskName in JSON" },
  { name: "Windows GPO Event (JSON)", format: "JSON", vendors: "Windows Group Policy Object processing events (EventID 4819/6144/6145)", detector: "EventID in {4819,6144,6145} + Computer + GPOList/PolicyName in JSON" },

  // ── Batch 27: More Endpoint & Email Security — Harfanglab, Cynet, Blackpoint, CP Harmony, Sublime, Cofense, Ironscales, Sekoia ──
  { name: "Harfanglab EDR (syslog)", format: "Syslog/Text", vendors: "Harfanglab ANSSI-certified endpoint detection & response", detector: "harfanglab|HarfangLab keyword with agent_id=|rule_name=|threat_score=|process_name= fields" },
  { name: "Cynet 360 (syslog)", format: "Syslog/Text", vendors: "Cynet 360 autonomous breach protection platform", detector: "cynet|Cynet keyword with alert_type=|threat_name=|cynet_id=|endpoint_name= fields" },
  { name: "Blackpoint Cyber MDR (syslog)", format: "Syslog/Text", vendors: "Blackpoint Cyber managed detection & response", detector: "blackpoint|Blackpoint keyword with incident_id=|threat_type=|endpoint=|blackpoint_id= fields" },
  { name: "Check Point Harmony Endpoint (syslog)", format: "Syslog/Text", vendors: "Check Point Harmony Endpoint / SandBlast Agent", detector: "harmony.*endpoint|SandBlast.*Agent keyword with blade=|protection_name=|confidence_level=|malware_action= fields" },
  { name: "Sublime Security (syslog)", format: "Syslog/Text", vendors: "Sublime Security AI-native email security platform", detector: "sublime.*security|sublimesecurity keyword with message_id=|rule=|from_address=|sublime_score= fields" },
  { name: "Cofense Triage (syslog)", format: "Syslog/Text", vendors: "Cofense PhishMe / Triage phishing intelligence platform", detector: "cofense|Cofense|PhishMe keyword with report_id=|threat_type=|reporter=|phish_score= fields" },
  { name: "Ironscales (syslog)", format: "Syslog/Text", vendors: "Ironscales AI-powered anti-phishing platform", detector: "ironscales|IRONSCALES keyword with incident_id=|threat_type=|mailbox=|ironscales_id= fields" },
  { name: "Sekoia.io XDR (syslog)", format: "Syslog/Text", vendors: "Sekoia.io Intelligence Center / XDR SIEM platform", detector: "sekoia|Sekoia keyword with rule_uuid=|intake_key=|sekoiaio|sekoia.io fields" },
  { name: "Harfanglab EDR (JSON)", format: "JSON", vendors: "Harfanglab ANSSI-certified EDR API alert", detector: "agent_id + rule.name + rule.score/process.name in JSON" },
  { name: "Cynet 360 (JSON)", format: "JSON", vendors: "Cynet 360 autonomous breach protection API alert", detector: "alert_type + endpoint_name + threat_name/cynet_id in JSON" },
  { name: "Blackpoint Cyber MDR (JSON)", format: "JSON", vendors: "Blackpoint Cyber MDR webhook alert", detector: "incident_id + threat_type + endpoint/hostname in JSON" },
  { name: "Check Point Harmony Endpoint (JSON)", format: "JSON", vendors: "Check Point Harmony Endpoint / SandBlast Agent SmartEvent alert", detector: "blade=Anti-Bot|Anti-Virus|Threat Emulation + protection_name in JSON" },
  { name: "Sublime Security (JSON)", format: "JSON", vendors: "Sublime Security email platform API alert", detector: "rule.name + action + message.from.email/sender in JSON" },
  { name: "Cofense Triage (JSON)", format: "JSON", vendors: "Cofense Triage API phishing report", detector: "report_id + threat_type + reporter/reporter_email in JSON" },
  { name: "Ironscales (JSON)", format: "JSON", vendors: "Ironscales API incident webhook", detector: "incident_id + threat_type + mailbox/recipient in JSON" },
  { name: "Sekoia.io XDR (JSON)", format: "JSON", vendors: "Sekoia.io Intelligence Center / XDR API alert", detector: "rule.uuid + rule.name + severity/status in JSON" },

  // ── Batch 26: Endpoint Security — CrowdStrike, Cortex XDR, Trellix/McAfee, Morphisec, Velociraptor ──
  { name: "CrowdStrike Falcon (syslog)", format: "Syslog/Text", vendors: "CrowdStrike Falcon sensor / Streaming API", detector: "crowdstrike|CrowdStrike|falcon.*sensor|event_simpleName= keyword with ComputerName=|aid=|cid= fields" },
  { name: "CrowdStrike Spotlight (syslog)", format: "Syslog/Text", vendors: "CrowdStrike Spotlight vulnerability management", detector: "crowdstrike.*spotlight|CrowdStrike.*CVE keyword with CVE=|severity=|remediationStatus= fields" },
  { name: "CrowdStrike Identity Protection (syslog)", format: "Syslog/Text", vendors: "CrowdStrike Falcon Identity Threat Protection", detector: "falcon.*identity|CrowdStrike.*identity keyword with riskScore=|alertType=|identity.*attack fields" },
  { name: "Palo Alto Cortex XDR (syslog)", format: "Syslog/Text", vendors: "Palo Alto Cortex XDR endpoint detection and response", detector: "cortex.*xdr|CortexXDR keyword with alert_id=|severity=|endpoint_name=|actor_process fields" },
  { name: "Trellix ePO / McAfee (syslog)", format: "Syslog/Text", vendors: "Trellix ePolicy Orchestrator (formerly McAfee ePO)", detector: "trellix|Trellix|McAfee keyword with ThreatName=|ThreatSeverity=|ThreatAction=|AnalyzerName= fields" },
  { name: "Trellix Helix XDR (syslog)", format: "Syslog/Text", vendors: "Trellix Helix / Trellix XDR security operations platform", detector: "trellix.*helix|Trellix.*XDR keyword with rule_name=|event_type=|src_ip=|severity= fields" },
  { name: "Morphisec MTD (syslog)", format: "Syslog/Text", vendors: "Morphisec Moving Target Defense endpoint protection", detector: "morphisec|Morphisec|MTD.*alert keyword with alert_type=|technique=|process=|status= fields" },
  { name: "Velociraptor DFIR (syslog)", format: "Syslog/Text", vendors: "Velociraptor DFIR platform (hunt / artifact collection)", detector: "velociraptor|Velociraptor keyword with client_id=|hunt_id=|flow_id=|artifact= fields" },
  { name: "CrowdStrike Falcon (JSON)", format: "JSON", vendors: "CrowdStrike Falcon Streaming API / Event Streams", detector: "metadata.eventType=DetectionSummaryEvent|AuthActivityAuditEvent|UserActivityAuditEvent + event.ComputerName in JSON" },
  { name: "CrowdStrike Spotlight (JSON)", format: "JSON", vendors: "CrowdStrike Spotlight vulnerability API", detector: "cve.id starting with CVE- + host_info.hostname + status=open|closed|reopen in JSON" },
  { name: "CrowdStrike Identity Protection (JSON)", format: "JSON", vendors: "CrowdStrike Falcon Identity Threat Protection API", detector: "alertType=BruteForce|PasswordSpray|CredentialAccess + identity.primaryDisplayName + riskScore in JSON" },
  { name: "Palo Alto Cortex XDR (JSON)", format: "JSON", vendors: "Palo Alto Cortex XDR alert API / XSOAR feed", detector: "alert_id + name + severity + endpoint_name/host_ip + description in JSON" },
  { name: "Trellix EDR (JSON)", format: "JSON", vendors: "Trellix Endpoint Detection and Response API event", detector: "ruleName + deviceName + deviceIp + severity=s1-s5 + category in JSON" },
  { name: "Trellix Helix XDR (JSON)", format: "JSON", vendors: "Trellix Helix / XDR API alert", detector: "rule_name + event_type + severity + status=new|acknowledged|closed in JSON" },
  { name: "Morphisec MTD (JSON)", format: "JSON", vendors: "Morphisec Moving Target Defense API alert", detector: "alert_type + host + status=blocked|detected + process/technique in JSON" },
  { name: "Velociraptor DFIR (JSON)", format: "JSON", vendors: "Velociraptor DFIR hunt flow export", detector: "client_id starting with C. + flow_id + artifact + state=FINISHED|ERROR in JSON" },
];
