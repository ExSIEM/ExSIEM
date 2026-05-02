/**
 * ExSIEM Out-of-Box Rules & Log Parsers v0.1.0
 *
 * Seeds the database with production-ready correlation rules on first startup.
 * Also provides log normalization for common formats.
 *
 * Rules are based on real-world MITRE ATT&CK techniques and cover:
 *   - Brute force detection (multiple thresholds)
 *   - Privilege escalation indicators
 *   - Lateral movement detection
 *   - Malware/ransomware indicators
 *   - Data exfiltration patterns
 *   - Defense evasion (log clearing, AV disable)
 *   - C2 beaconing heuristics
 *   - Credential dumping indicators
 */

import { db } from "./db";
import { createChildLogger } from "./logger";
const rulesLog = createChildLogger("rules");
import { correlationRules, tenants } from "@shared/schema";
import { eq, sql } from "drizzle-orm";

// ── Out-of-Box Correlation Rules ─────────────────────────────────────────────

interface SeedRule {
  name: string;
  description: string;
  ruleType: "threshold" | "pattern_match" | "sequence" | "aggregation";
  conditions: any[];
  ruleLogic: any;
  timeWindowMinutes: number;
  outputSeverity: "critical" | "high" | "medium" | "low";
  outputCategory: string;
  alertTitle: string;
  mitreTactics: string[];
  mitreTechniqueIds: string[];
}

const OUT_OF_BOX_RULES: SeedRule[] = [
  // ── Credential Access ──────────────────────────────────────────────────
  {
    name: "Brute Force - 5 Failed Logins in 5 Minutes",
    description: "Detects potential brute force attacks based on multiple failed authentication attempts from the same source",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(failed|invalid|incorrect)\\s+(login|logon|auth|password)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Brute Force",
    alertTitle: "Brute Force Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
  {
    name: "Brute Force - 20 Failed Logins in 10 Minutes (Critical)",
    description: "Aggressive brute force attack with high volume of failed attempts",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(failed|invalid)\\s+(login|logon|auth|password)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "sourceIp" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Brute Force",
    alertTitle: "Critical Brute Force Attack",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
  {
    name: "Password Spray - Failed Logins to Multiple Accounts",
    description: "Single source attempting to authenticate to multiple different accounts (password spray technique)",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)failed.{0,30}(login|auth|password)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "sourceIp", uniqueField: "user" },
    timeWindowMinutes: 15,
    outputSeverity: "critical",
    outputCategory: "Credential Attack",
    alertTitle: "Password Spray Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.003"],
  },
  {
    name: "Account Lockout",
    description: "User account has been locked due to excessive failed attempts",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)account\\s+(lock|locked|lockout|disabled)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "high",
    outputCategory: "Credential Attack",
    alertTitle: "Account Lockout",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },

  // ── Privilege Escalation ───────────────────────────────────────────────
  {
    name: "Privilege Escalation - sudo/su Abuse",
    description: "Multiple failed sudo/su attempts or suspicious privilege elevation",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sudo|su\\s|pkexec|doas).{0,50}(fail|denied|incorrect|not\\s+allowed)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "source" },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Privilege Escalation Attempt",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.001"],
  },
  {
    name: "User Added to Admin Group",
    description: "A user was added to an administrative group (admin, sudo, wheel, root, Domain Admins)",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(added|add)\\s+(to|member).{0,30}(admin|sudo|wheel|root|domain\\s+admin|enterprise\\s+admin)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "User Added to Privileged Group",
    mitreTactics: ["TA0004", "TA0003"],
    mitreTechniqueIds: ["T1098"],
  },

  // ── Initial Access ─────────────────────────────────────────────────────
  {
    name: "SQL Injection Attempt",
    description: "Detects SQL injection patterns in web application logs",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(union\\s+select|or\\s+1\\s*=\\s*1|'\\s*or\\s*'|;\\s*drop\\s+table|exec\\s*\\(|xp_cmdshell)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Web Attack",
    alertTitle: "SQL Injection Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Web Shell Detection",
    description: "Potential web shell access or upload detected",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(webshell|web\\s+shell|c99|r57|b374k|cmd=|exec=|passthru|shell_exec|eval\\s*\\()" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "Web Shell Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1505.003"],
  },
  {
    name: "CVE Exploit Attempt",
    description: "Known CVE exploitation attempt detected in logs",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CVE-\\d{4}-\\d+).{0,100}(exploit|attack|payload|attempt)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Exploit",
    alertTitle: "CVE Exploit Attempt",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Execution ──────────────────────────────────────────────────────────
  {
    name: "Encoded PowerShell Execution",
    description: "Base64-encoded PowerShell commands detected — common malware technique",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)powershell.{0,50}(-enc|-encodedcommand|-e\\s+[A-Za-z0-9+/=]{20,})" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Malicious Execution",
    alertTitle: "Encoded PowerShell Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.001"],
  },
  {
    name: "Reverse Shell Detection",
    description: "Reverse shell pattern detected in process execution logs",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(reverse\\s+shell|/dev/tcp/|mkfifo|nc\\s+-[elp]|bash\\s+-i\\s+>&)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Malicious Execution",
    alertTitle: "Reverse Shell Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.004"],
  },

  // ── Defense Evasion ────────────────────────────────────────────────────
  {
    name: "Log Clearing Detected",
    description: "System or security logs were cleared — potential evidence destruction",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wevtutil\\s+cl|Clear-EventLog|auditpol.{0,10}clear|truncat.{0,20}/var/log|event\\s+log\\s+(clear|delet|purg))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Log Clearing Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.001"],
  },
  {
    name: "Security Tool Disabled",
    description: "Antivirus, EDR, or firewall was disabled or stopped",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(antivirus|av|edr|defender|firewall|endpoint\\s+protect).{0,50}(stop|disable|kill|uninstall|tamper)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Security Tool Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Credential Dumping ─────────────────────────────────────────────────
  {
    name: "Credential Dumping Tool Detected",
    description: "Mimikatz, hashdump, or other credential dumping tool signatures in logs",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(mimikatz|sekurlsa|lsadump|hashdump|pwdump|gsecdump|fgdump|wce|rubeus|kerberoast)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Credential Dumping Tool Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.001"],
  },
  {
    name: "Shadow File Access",
    description: "Suspicious access to /etc/shadow or password hash files",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cat|less|more|head|tail|cp|scp).{0,20}(/etc/shadow|/etc/master\\.passwd|SAM|NTDS\\.dit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Password Hash File Accessed",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.008"],
  },

  // ── Lateral Movement ───────────────────────────────────────────────────
  {
    name: "PsExec / Remote Execution Tool",
    description: "PsExec, SMBExec, WMIExec, or similar remote execution tools detected",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(psexec|smbexec|wmiexec|atexec|crackmapexec|evil-winrm)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "Remote Execution Tool Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.002"],
  },
  {
    name: "Pass-the-Hash Detected",
    description: "NTLM hash relay or pass-the-hash authentication pattern detected",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(pass.the.hash|NTLM\\s+(relay|pass|forward)|pth-winexe|overpass.the.hash)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Pass-the-Hash Attack Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1550.002"],
  },

  // ── Impact ─────────────────────────────────────────────────────────────
  {
    name: "Ransomware Indicator",
    description: "Known ransomware family names or encryption patterns detected",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ransomware|wannacry|petya|ryuk|conti|lockbit|blackcat|revil|clop|hive|akira|play|ransom\\s+note|files\\s+encrypted)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Ransomware Activity Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "Shadow Copy Deletion",
    description: "Volume shadow copies deleted — common ransomware precursor",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(vssadmin\\s+delete|wmic\\s+shadowcopy\\s+delete|bcdedit.{0,20}recoveryenabled\\s+no|wbadmin\\s+delete)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Shadow Copy Deletion Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490"],
  },

  // ── Exfiltration ───────────────────────────────────────────────────────
  {
    name: "Large Outbound Data Transfer",
    description: "Unusually large data transfer to external destination detected",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(data\\s+(exfil|leak|loss|transfer)|large\\s+(upload|transfer|outbound).{0,30}(external|internet|cloud))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Data Exfiltration",
    alertTitle: "Potential Data Exfiltration",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "DNS Tunneling Indicator",
    description: "Abnormal DNS patterns suggesting DNS tunneling for data exfiltration or C2",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(dns\\s*(tunnel|exfil|covert)|iodine|dnscat|dns2tcp|unusually\\s+(long|large)\\s+dns)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration / C2",
    alertTitle: "DNS Tunneling Detected",
    mitreTactics: ["TA0010", "TA0011"],
    mitreTechniqueIds: ["T1048", "T1071.004"],
  },

  // ── Reconnaissance ─────────────────────────────────────────────────────
  {
    name: "Port Scan Detected",
    description: "Rapid connection attempts to multiple ports from single source",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(port\\s+scan|SYN\\s+scan|connection\\s+(refused|reset)|nmap|masscan)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "sourceIp" },
    timeWindowMinutes: 2,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Port Scan Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.001"],
  },

  // ── Lateral Movement ───────────────────────────────────────────────────
  {
    name: "Pass-the-Ticket / Kerberos Ticket Anomaly",
    description: "Kerberos ticket reuse or anomalous TGT/TGS activity suggesting lateral movement",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(pass.the.ticket|kerberos.ticket.stolen|golden.ticket|silver.ticket|TGT.request.from.unusual|rubeus|mimikatz.*kerberos|kerberoast)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Kerberos Ticket Attack Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1550.003", "T1558"],
  },
  {
    name: "DCOM Lateral Movement",
    description: "Suspicious DCOM object invocation used for remote code execution",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DCOM.*(lateral|remote.exec|MMC20|ShellWindows|ShellBrowserWindow)|dcomcnfg.*remote|impacket.*dcom)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "DCOM Lateral Movement Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.003"],
  },
  {
    name: "SMB Lateral Movement / Admin Share Access",
    description: "Unusual access to administrative SMB shares (C$, ADMIN$, IPC$) indicating lateral movement",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(smb.*(ADMIN\\$|C\\$|IPC\\$)|\\\\\\\\\\\\\\\\.*\\\\(ADMIN|C)\\$|net\\s+use.*(ADMIN|IPC))" },
    ],
    ruleLogic: { threshold: 3, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "SMB Admin Share Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.002"],
  },

  // ── Credential Access ──────────────────────────────────────────────────
  {
    name: "LSASS Memory Dump",
    description: "Detected attempt to dump credentials from LSASS process memory",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(lsass.*dump|procdump.*lsass|sekurlsa|wce.*lsass|nanodump|comsvcs.*minidump|task.*manager.*lsass|handle.*lsass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "LSASS Credential Dump Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.001"],
  },
  {
    name: "SAM / NTDS Database Access",
    description: "Unauthorized access to SAM or NTDS.dit credential stores",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ntds\\.dit|SAM.*access|secretsdump|impacket.*secretsdump|vssadmin.*shadow.*ntds|reg.*save.*HKLM.*SAM)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "SAM/NTDS Credential Store Access",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.002", "T1003.003"],
  },

  // ── Persistence ────────────────────────────────────────────────────────
  {
    name: "Scheduled Task Created for Persistence",
    description: "New scheduled task creation suggesting persistence mechanism",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(schtasks.*/create|Task\\s+Scheduler.*new.*task|at\\.exe.*add|crontab.*-e|cron.*added|systemd.*service.*enabled)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Scheduled Task Persistence Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.005"],
  },
  {
    name: "Registry Run Key Persistence",
    description: "Modification of registry run keys used for persistence",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run|HKLM.*CurrentVersion.*Run|reg.*add.*\\\\Run|registry.*run.*key)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Registry Run Key Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.001"],
  },
  {
    name: "New Service Installed",
    description: "A new Windows or Linux service was installed, potentially for persistence",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sc\\.exe.*create|New-Service|Service.*installed|systemctl.*enable.*now|service.*start.*auto)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "New Service Installed for Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1543.003"],
  },

  // ── Defense Evasion ────────────────────────────────────────────────────
  {
    name: "AMSI / ETW Bypass Attempt",
    description: "Attempt to bypass Antimalware Scan Interface or Event Tracing for Windows",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(amsi.*bypass|amsiInitFailed|AmsiScanBuffer.*patch|etw.*disable|EtwEventWrite.*patch|SetThreadContext.*amsi)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "AMSI/ETW Bypass Attempted",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "UAC Bypass Technique",
    description: "User Account Control bypass attempt detected",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(uac.*bypass|fodhelper|eventvwr.*hijack|sdclt.*hijack|computerdefaults.*bypass|cmstp.*uac|bypassuac)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "UAC Bypass Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1548.002"],
  },
  {
    name: "Timestomping / File Attribute Manipulation",
    description: "File timestamp modification to hide malicious activity",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(timestomp|SetFileTime.*0x|touch.*-t.*19[0-9]{2}|file.*timestamp.*modif|MACE.*attribute)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Timestomping Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.006"],
  },

  // ── Command & Control ──────────────────────────────────────────────────
  {
    name: "Cobalt Strike Beacon Indicator",
    description: "Network or process indicators matching Cobalt Strike C2 beacon patterns",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cobalt.?strike|cobaltstrike|beacon.*http|sleep.*jitter|malleable.*c2|CS.*listener|post-exploitation.*beacon)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Command & Control",
    alertTitle: "Cobalt Strike Beacon Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071.001", "T1573"],
  },
  {
    name: "C2 Beaconing — Periodic Outbound Connections",
    description: "Regular periodic connections to external host suggesting C2 beaconing",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(beacon|c2.*callback|heartbeat.*external|periodic.*connection|check.in.*C2)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "destinationIp" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Command & Control",
    alertTitle: "C2 Beaconing Pattern Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071", "T1105"],
  },

  // ── Initial Access ─────────────────────────────────────────────────────
  {
    name: "VPN Brute Force",
    description: "Repeated failed VPN authentication attempts suggesting credential stuffing",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(vpn.*(auth.*fail|login.*fail|rejected|denied)|ssl.*vpn.*fail|anyconnect.*fail|globalprotect.*fail)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "sourceIp" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "VPN Brute Force Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1110.001"],
  },
  {
    name: "Phishing Link / Malicious URL Clicked",
    description: "User followed a phishing link or accessed a flagged malicious URL",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(phish|malicious.*url|blocked.*url.*click|safelinks.*detonation|url.*reputation.*malicious|email.*link.*clicked.*threat)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Phishing Link Clicked",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.002"],
  },

  // ── Discovery ──────────────────────────────────────────────────────────
  {
    name: "Active Directory Enumeration",
    description: "BloodHound or LDAP-based AD enumeration suggesting pre-attack reconnaissance",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(bloodhound|sharphound|adrecon|ldap.*enum|LDAP.*search.*samAccountName|Get-ADUser.*-Filter|net\\s+user.*\\/domain)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Active Directory Enumeration Detected",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1087.002", "T1069.002"],
  },

  // ── Cloud Threats ──────────────────────────────────────────────────────
  {
    name: "Cloud Storage Public Exposure",
    description: "S3 bucket or cloud storage blob made publicly accessible",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(s3.*public.*access|bucket.*policy.*public|PutBucketAcl.*public|storage.*public|blob.*public.*access|AllUsers.*FULL_CONTROL)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Cloud Security",
    alertTitle: "Cloud Storage Publicly Exposed",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },
  {
    name: "Cloud IAM Privilege Escalation",
    description: "IAM policy attachment or role modification granting elevated privileges",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AttachRolePolicy.*Admin|PutUserPolicy.*\\*|iam.*privilege.*escalat|AddUserToGroup.*admin|gcloud.*add-iam-policy.*roles\\/owner|az.*role.*assignment.*create.*Owner)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Cloud Security",
    alertTitle: "Cloud IAM Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078.004"],
  },
  {
    name: "Suspicious Cloud API Activity",
    description: "Unusual rate of cloud API calls, possible credential abuse or automated attack",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AccessDenied.*Describe|Unauthorized.*List|api.*rate.*exceeded|cloud.*api.*unusual)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "user" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Cloud Security",
    alertTitle: "Suspicious Cloud API Activity",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1526"],
  },
  {
    name: "Container Escape Attempt",
    description: "Process or capability abuse indicating attempt to escape container isolation",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(container.*escape|privileged.*container.*exec|cap_sys_admin.*exploit|cgroup.*release_agent|docker.*--privileged.*exploit|nsenter.*container)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Cloud Security",
    alertTitle: "Container Escape Attempt",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },

  // ── Reconnaissance ─────────────────────────────────────────────────────
  {
    name: "Network Enumeration - nmap / Masscan",
    description: "Detects active network scanning tools targeting internal systems",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(nmap|masscan|zmap|unicornscan|netdiscover).{0,60}(scan|probe|discover)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "Network Scanner Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.002"],
  },
  {
    name: "Service Discovery via Netstat / SS",
    description: "Potential internal reconnaissance using system-native network tools",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(netstat|ss\\s+-t|ss\\s+-u|lsof\\s+-i).{0,60}(tcp|udp|listen)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Service Discovery Activity",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1049"],
  },

  // ── Insider Threat / Behavioral ────────────────────────────────────────
  {
    name: "Off-Hours Access to Sensitive Systems",
    description: "Privileged access to sensitive data or systems detected outside business hours",
    ruleType: "pattern_match",
    conditions: [
      { field: "level", operator: "eq", value: "info" },
      { field: "message", operator: "regex", value: "(?i)(login|authenticated|access.granted|session.created)" },
    ],
    ruleLogic: { threshold: 1, timeCondition: "outside_business_hours" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Insider Threat",
    alertTitle: "Off-Hours System Access",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Bulk File Download / Data Staging",
    description: "Large number of file downloads or data staging activity from a single user",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(download|export|archive|zip|compress|stage|copy).{0,50}(file|data|document|record)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Data Exfiltration",
    alertTitle: "Bulk File Download / Data Staging",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1074"],
  },

  // ── RDP / Remote Access ────────────────────────────────────────────────
  {
    name: "RDP Brute Force Attack",
    description: "Multiple failed RDP authentication attempts indicating a brute force attack",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(rdp|remote.desktop|terminal.serv).{0,60}(fail|error|denied|invalid|rejected)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Brute Force",
    alertTitle: "RDP Brute Force Attack",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.003"],
  },
  {
    name: "RDP from Unusual Country",
    description: "RDP connection from geographic location not typical for the organization",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(rdp|remote.desktop|terminal.serv).{0,60}(success|authenticated|connected)" },
    ],
    ruleLogic: { threshold: 1, geoFilter: "unusual_country" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "RDP Login from Unusual Country",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.001"],
  },

  // ── Malware / Ransomware Additional ────────────────────────────────────
  {
    name: "Tor Exit Node Communication",
    description: "Network communication to or from known Tor exit nodes",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(tor.exit|onion.relay|tor.proxy|torproject\\.org|hidden.service)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "C2 Communication",
    alertTitle: "Tor Network Communication Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1090.003"],
  },
  {
    name: "Cryptomining Activity",
    description: "Communication with known cryptocurrency mining pools or mining software detected",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(xmrig|monero|mining.pool|stratum\\+tcp|coinhive|cryptonight|minerd|cgminer|nicehash)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Cryptomining Activity Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1496"],
  },
  {
    name: "Malicious File Extension Uploaded",
    description: "Suspicious file extensions uploaded to web servers or file shares",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(upload|post|put|write).{0,80}\\.(exe|bat|cmd|ps1|vbs|js|hta|msi|dll|scr|pif|com|lnk|wsf|jar|php|asp|aspx|jsp)(\\s|$|\")" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Suspicious File Upload",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1608"],
  },

  // ── Identity & Privilege ────────────────────────────────────────────────
  {
    name: "Service Account Interactive Login",
    description: "Service account used for interactive login (unusual behavior indicating compromise)",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(svc_|service.account|svc\\.|_svc).{0,60}(interactive|login|logon|session)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Abuse",
    alertTitle: "Service Account Interactive Login",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.003"],
  },
  {
    name: "Kerberoasting - SPN Service Ticket Request",
    description: "Excessive TGS requests for service principal names may indicate Kerberoasting",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(tgs.request|service.ticket|krb5.tgs|EventID.4769|kerberos.*spn)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Kerberoasting Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1558.003"],
  },
  {
    name: "Admin Account Created Outside Business Hours",
    description: "Administrative account created during off-hours may indicate unauthorized access",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(new.user|useradd|net user.*\\/add|EventID.4720).{0,100}(admin|root|privileged|domain.admin)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Admin Account Created Unexpectedly",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136.001"],
  },
  {
    name: "Multiple Account Creations",
    description: "Rapid creation of multiple accounts may indicate automated attack tooling",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(new.user|useradd|net user.*\\/add|EventID.4720|account.created)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "sourceIp" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Bulk Account Creation Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136"],
  },

  // ── Exfiltration ────────────────────────────────────────────────────────
  {
    name: "Suspicious Email Forwarding Rule",
    description: "Mailbox forwarding rule configured to external domain (BEC indicator)",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(forward.rule|inbox.rule|mail.forwarding|redirectTo|ForwardingSmtpAddress).{0,100}(external|@(?!company))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Data Exfiltration",
    alertTitle: "Suspicious Email Forwarding Rule Created",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1114.003"],
  },
  {
    name: "High-Volume Email Sending",
    description: "Single account sending unusually high volume of emails (spam/exfiltration indicator)",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(email.sent|message.sent|smtp.sent|smtp.*250.ok)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Data Exfiltration",
    alertTitle: "High-Volume Email Sending",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Database Bulk Data Extraction",
    description: "Unusually large database queries potentially indicating data exfiltration",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SELECT.*FROM|rows.returned|query.result).{0,200}(\\d{5,}\\s*rows|large.result)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Data Exfiltration",
    alertTitle: "Database Bulk Extraction",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Living Off the Land (LOLBins) ────────────────────────────────────
  {
    name: "LOLBin - MSHTA Used for Code Execution",
    description: "MSHTA used to execute code from remote or unusual locations",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)mshta\\.exe.{0,200}(http|https|ftp|\\\\\\\\|vbscript:|javascript:)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "LOLBin: MSHTA Code Execution",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218.005"],
  },
  {
    name: "LOLBin - Certutil Download",
    description: "Certutil used to download files from the internet (common LOLBin technique)",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)certutil.{0,50}(-urlcache|-decode|-encode|-split|-ping).{0,200}(http|https|ftp)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "LOLBin: Certutil Download",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218"],
  },
  {
    name: "LOLBin - WMIC Remote Process",
    description: "WMIC used to execute processes on remote systems (lateral movement)",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)wmic.{0,100}(/node:|node:).{0,200}(process.*call.*create|/command:)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "LOLBin: WMIC Remote Execution",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1047"],
  },
  {
    name: "LOLBin - RunDLL32 Suspicious Execution",
    description: "RunDLL32 executing from unusual paths or with suspicious arguments",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)rundll32\\.exe.{0,200}(javascript:|advpack\\.dll.*LaunchINFSection|shell32\\.dll.*ShellExec_RunDLL|ieadvpack|syssetup\\.dll)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "LOLBin: RunDLL32 Suspicious Execution",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218.011"],
  },

  // ── Application-Layer Attacks ───────────────────────────────────────────
  {
    name: "Server-Side Request Forgery (SSRF)",
    description: "Potential SSRF attack attempting to access internal services via the application",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(169\\.254\\.169\\.254|localhost|127\\.0\\.0\\.1|\\[::1\\]|file://|dict://|gopher://).{0,200}(http|request|fetch|url|uri)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Web Attack",
    alertTitle: "SSRF Attempt Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Local File Inclusion (LFI) Attempt",
    description: "Potential LFI attack with path traversal indicators in web requests",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\.\\./|%2e%2e%2f|\\.\\.\\\\.|\\.\\./etc/passwd|/etc/shadow|/proc/self|%00)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Web Attack",
    alertTitle: "Local File Inclusion Attempt",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Command Injection in Web Request",
    description: "Potential command injection payload detected in web application request",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(;\\s*(ls|cat|whoami|id|pwd|uname|echo|curl|wget|bash|sh|cmd)|\\|\\s*(ls|cat|whoami|id)|&&\\s*(ls|cat|whoami|id)|`.*whoami|\\$\\(.*whoami)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Web Attack",
    alertTitle: "Command Injection Attempt",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },

  // ── Cloud-Specific Detections ────────────────────────────────────────
  {
    name: "AWS Root Account Login",
    description: "AWS root account used for console login (security best practice violation)",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(aws.*root.*login|root.*aws.*console|ConsoleLogin.*root|userType.*Root)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Cloud Security",
    alertTitle: "AWS Root Account Login",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.004"],
  },
  {
    name: "Cloud API Keys Exposed in Logs",
    description: "AWS/Azure/GCP API keys or credentials detected in log output",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|ya29\\.[0-9A-Za-z_-]{68})" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Cloud API Key Exposed in Logs",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "Security Group Rule Allows All Traffic",
    description: "Cloud security group or firewall rule created allowing unrestricted inbound traffic",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(authorize.ingress|security.group.*0\\.0\\.0\\.0/0|inbound.*allow.*all|firewall.*rule.*any.source|NSG.*allow.*\\*)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Cloud Security",
    alertTitle: "Overly Permissive Security Group Rule",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.007"],
  },

  // ── Active Directory / Kerberos Attacks ──────────────────────────────────────
  {
    name: "DCSync Attack - Directory Replication Request",
    description: "Replication request from non-DC host detected, indicating potential DCSync credential theft",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DS-Replication-Get-Changes|GetNCChanges|drsuapi|4662.*1131f6aa|mimikatz.*dcsync|dcsync|lsadump::dcsync)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "DCSync Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.006"],
  },
  {
    name: "Golden Ticket - Abnormal Kerberos TGT",
    description: "Kerberos ticket with unusually long validity or anomalous krbtgt usage indicating golden ticket forgery",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(golden.ticket|krbtgt.*forged|kerberos.*10.years|ticket.*lifetime.*exceed|mimikatz.*kerberos.*golden|4768.*0x1f)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Golden Ticket Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1558.001"],
  },
  {
    name: "LDAP Reconnaissance - BloodHound / SharpHound",
    description: "High-volume LDAP queries or SharpHound/BloodHound tooling signatures indicating AD enumeration",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SharpHound|BloodHound|ldap.*memberof.*ldap.*samaccountname|neo4j.*domain.*trust|389.*bulk.*query|LDAP.*objectclass=\\*)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Active Directory Reconnaissance Detected",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1069.002", "T1087.002"],
  },
  {
    name: "NTDS.dit Database Dump Attempt",
    description: "Attempt to access or copy the Active Directory database file",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ntds\\.dit|ntdsa\\.dll.*copy|vss.*ntds|diskshadow.*ntds|secretsdump|ntdsutil.*ifm)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "NTDS.dit Dump Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.003"],
  },

  // ── Persistence Mechanisms ────────────────────────────────────────────────────
  {
    name: "Scheduled Task Created - Suspicious Binary",
    description: "Scheduled task or cron job created pointing to suspicious binary or remote path",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(schtasks.*create|at\\.exe.*add|crontab.*-e|New-ScheduledTask).*(temp|appdata|programdata|%public%|http:|\\\\\\\\)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Suspicious Scheduled Task Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.005"],
  },
  {
    name: "Registry Run Key Persistence",
    description: "New autorun entry added to registry run keys for persistence",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HKLM|HKCU)\\\\(SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run|SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Winlogon).*(Set-ItemProperty|reg.*add|RegSetValueEx)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Registry Run Key Modified for Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.001"],
  },
  {
    name: "Service Installed - Suspicious Binary",
    description: "New Windows service created pointing to temp directory or remote path",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sc.*create|New-Service|7045).*(temp|appdata|%public%|http:|\\\\\\\\|binpath.*cmd|binpath.*powershell)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Suspicious Windows Service Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1543.003"],
  },

  // ── Living Off the Land (LOLBAS) ─────────────────────────────────────────────
  {
    name: "LOLBin - WScript / CScript Execution",
    description: "Script interpreter executing files from temp or network paths",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wscript|cscript).*\\.(vbs|js|wsf|hta).*(temp|appdata|\\\\c\\$|http:|ftp:)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Suspicious Script Interpreter Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.005", "T1059.007"],
  },
  {
    name: "LOLBin - Regsvr32 COM Scriptlet",
    description: "Regsvr32 executing remote SCT/COM scriptlet to bypass application whitelisting",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)regsvr32.*(scrobj\\.dll|http:|ftp:|/s.*\\.sct|/u.*\\.sct)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Regsvr32 Squiblydoo Attack",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218.010"],
  },
  {
    name: "LOLBin - BITSAdmin Download",
    description: "BITSAdmin used to download files from external URLs",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)bitsadmin.*(transfer|create|addfile|resume).*(http:|ftp:|https:)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "BITSAdmin Remote File Download",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1197"],
  },
  {
    name: "LOLBin - Msiexec Remote Package",
    description: "MSI installer executing package from remote URL",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)msiexec.*(http:|ftp:|https:|\\\\\\\\).*(quiet|passive|norestart)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Msiexec Remote Package Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1218.007"],
  },

  // ── Web / Application Attacks ─────────────────────────────────────────────────
  {
    name: "Log4Shell / Log4j Exploit Attempt",
    description: "JNDI lookup string in HTTP headers or request body indicating Log4Shell exploitation attempt",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\$\\{jndi:(ldap|rmi|dns|ldaps)://|\\$\\{\\$\\{|\\$\\{lower:|\\$\\{upper:|%24%7Bjndi)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Log4Shell Exploit Attempt Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Path Traversal Attack",
    description: "Directory traversal sequence detected in web request",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\.\\./\\.\\./|\\.\\.\\\\\\.\\.|%2e%2e%2f|%2e%2e/|\\.\\.%2f|%252e%252e|\\.\\.%5c).*\\.(txt|conf|passwd|shadow|ini|cfg)" },
    ],
    ruleLogic: { threshold: 5, timeWindowSeconds: 60 },
    timeWindowMinutes: 2,
    outputSeverity: "high",
    outputCategory: "Web Attack",
    alertTitle: "Path Traversal Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "XML External Entity (XXE) Injection",
    description: "XXE payload detected in web request targeting internal resources",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(<!DOCTYPE|<!ENTITY.*SYSTEM|<!ENTITY.*PUBLIC|file:///etc|file:///c:|SYSTEM.*file://|entity.*&xxe)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Web Attack",
    alertTitle: "XXE Injection Attempt Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Identity and Access ───────────────────────────────────────────────────────
  {
    name: "MFA Bypass or OTP Fatigue Attack",
    description: "Repeated MFA push/OTP failures suggesting MFA fatigue bombing or bypass attempt",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(mfa.*denied|push.*rejected|otp.*failed|mfa.*timeout|authenticator.*rejected|duo.*denied)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "userId" },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "MFA Fatigue Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1621"],
  },
  {
    name: "OAuth Token Abuse - Refresh Token Reuse",
    description: "OAuth refresh token reused from multiple IPs or geographic locations",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(refresh.token.*reuse|token.*replay|oauth.*invalid_grant|token.*revoked.*reuse|access.token.*multiple.ip)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "userId" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "OAuth Token Abuse Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1550.001"],
  },
  {
    name: "Service Account Password Spray",
    description: "Multiple service accounts experiencing authentication failures from the same source",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(svc[-_]|service.account|sa[-_]).*(login.*fail|auth.*fail|bad.password|4625)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "sourceIp" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Service Account Password Spray",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.003"],
  },

  // ── Network Threats ───────────────────────────────────────────────────────────
  {
    name: "DNS Domain Generation Algorithm (DGA)",
    description: "High-entropy or algorithmically generated domain names in DNS queries suggesting C2 communication",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(dns.*query.*[a-z0-9]{15,}\\.(?:com|net|org|info)|nxdomain.*[a-z0-9]{12,})" },
    ],
    ruleLogic: { threshold: 20, groupBy: "sourceIp" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "DNS DGA Activity Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1568.002"],
  },
  {
    name: "WMI Lateral Movement",
    description: "WMI used for remote process execution indicating lateral movement",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wmic.*(process.*call.*create|node.*process|os.*get)|Win32_Process.*Create|wmiexec|wmipersist|Invoke-WmiMethod)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "WMI-Based Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.006"],
  },
  {
    name: "SMB Lateral Movement - Admin Share Access",
    description: "Connections to administrative shares (ADMIN$, C$, IPC$) from unusual source",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\\\\\\\.*\\\\(ADMIN|C|IPC)\\$|smb.*admin.share|5145.*ADMIN\\$|5145.*C\\$)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "sourceIp" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "SMB Admin Share Access Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.002"],
  },
  {
    name: "ICMP Tunneling / Covert Channel",
    description: "Unusually large or frequent ICMP packets suggesting data exfiltration via ICMP tunnel",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(icmp.*size [89][0-9]{2,}|icmp.*(1[0-9]{3,}|[2-9][0-9]{3,}) bytes|ping.*-l [5-9][0-9]{2,}|ptunnel|icmptunnel)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "ICMP Tunneling Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1095"],
  },

  // ── Sensitive Data / Compliance ───────────────────────────────────────────────
  {
    name: "PII in Log Output",
    description: "Social security numbers, credit card numbers, or passport numbers appearing in log data",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?:\\b[0-9]{3}-[0-9]{2}-[0-9]{4}\\b|\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Data Exposure",
    alertTitle: "PII Detected in Logs",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },
  {
    name: "Database - Bulk DELETE or DROP Statement",
    description: "Mass delete or DROP TABLE operation detected in database activity logs",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DROP\\s+TABLE|TRUNCATE\\s+TABLE|DELETE\\s+FROM.*WHERE\\s+1=1|DELETE\\s+FROM.*WITHOUT\\s+WHERE|TRUNCATE\\s+DATABASE)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Destructive Database Operation Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
  },

  // ── Endpoint Security ─────────────────────────────────────────────────────────
  {
    name: "Fileless Malware - Process Injection",
    description: "Suspicious process injection techniques detected including hollowing, doppelgänging, or reflective DLL loading",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|process.hollowing|reflective.dll|process.doppelgang|shellcode.inject)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Process Injection / Fileless Malware Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055"],
  },
  {
    name: "Antivirus Real-Time Protection Disabled",
    description: "Antivirus or EDR real-time protection turned off",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Real-time.*protection.*disabled|Windows Defender.*turned.off|antivirus.*disabled|Set-MpPreference.*-DisableRealtimeMonitoring.*true|tamper.protection.*disabled)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Antivirus Protection Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Firewall Disabled or Rules Flushed",
    description: "Host-based firewall disabled or all rules removed",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(netsh.*firewall.*set.*opmode.*disable|ufw.*disable|iptables.*-F|firewall.*stopped|firewalld.*stopped|Windows Firewall.*off)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Host Firewall Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.004"],
  },

  // ── Cloud Security Rules ───────────────────────────────────────────────────
  {
    name: "AWS Root Account Login Detected",
    description: "Detects sign-in events using the AWS root account, which should never be used for routine operations.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "CloudTrail" },
      { field: "message", operator: "regex", value: "(?i)(ConsoleLogin.*root|userIdentity.*type.*Root)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "AWS Root Account Login",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.004"],
  },
  {
    name: "AWS IAM Policy Privilege Escalation",
    description: "Detects IAM policy modifications that could grant excessive permissions, including attaching admin policies or creating new admin users.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "CloudTrail" },
      { field: "message", operator: "regex", value: "(?i)(AttachUserPolicy|AttachRolePolicy|PutUserPolicy|PutRolePolicy|CreatePolicyVersion|SetDefaultPolicyVersion).*AdministratorAccess" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "AWS IAM Admin Policy Attached",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098.003"],
  },
  {
    name: "AWS Security Group Opened to Internet",
    description: "Detects when AWS security groups are modified to allow unrestricted inbound access (0.0.0.0/0 or ::/0).",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "CloudTrail" },
      { field: "message", operator: "regex", value: "(?i)(AuthorizeSecurityGroupIngress|AuthorizeSecurityGroupEgress).*(0\\.0\\.0\\.0/0|::/0)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "AWS Security Group Opened to Internet",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.007"],
  },
  {
    name: "AWS S3 Bucket Made Public",
    description: "Detects when an S3 bucket's ACL or policy is changed to allow public access, which could expose sensitive data.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "CloudTrail" },
      { field: "message", operator: "regex", value: "(?i)(PutBucketAcl|PutBucketPolicy).*(AllUsers|AuthenticatedUsers|Principal.*\\*)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "AWS S3 Bucket Made Public",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
  },
  {
    name: "AWS CloudTrail Logging Disabled",
    description: "Detects when CloudTrail logging is stopped or a trail is deleted, which would blind security monitoring.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "CloudTrail" },
      { field: "message", operator: "regex", value: "(?i)(StopLogging|DeleteTrail|UpdateTrail.*IsLogging.*false)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "AWS CloudTrail Logging Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Azure Global Administrator Role Assigned",
    description: "Detects assignment of the Global Administrator role in Azure AD, the highest privilege role in Microsoft 365 / Entra ID.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "AzureAD" },
      { field: "message", operator: "regex", value: "(?i)(Add member to role|RoleAssignment).*(Global Administrator|Company Administrator|62e90394-69f5-4237-9190-012177145e10)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Azure Global Admin Role Assigned",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098.003"],
  },
  {
    name: "Azure Suspicious OAuth Application Consent",
    description: "Detects when users consent to OAuth applications requesting high-risk permissions such as Mail.Read, Files.ReadWrite, or full_access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "AzureAD" },
      { field: "message", operator: "regex", value: "(?i)(Consent to application|Add OAuth2PermissionGrant).*(Mail\\.Read|Files\\.ReadWrite\\.All|full_access_as_user|Directory\\.ReadWrite\\.All)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Suspicious OAuth App Consent Granted",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1528"],
  },
  {
    name: "Azure AD Conditional Access Policy Disabled",
    description: "Detects modification or disabling of Azure AD Conditional Access policies, which could weaken MFA and access controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "AzureAD" },
      { field: "message", operator: "regex", value: "(?i)(Update conditional access policy|Delete conditional access policy).*(disabled|deleted)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Azure Conditional Access Policy Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1556.006"],
  },
  {
    name: "GCP IAM Binding with Primitive Role",
    description: "Detects assignment of primitive IAM roles (roles/owner, roles/editor) in GCP, which grant broad access and violate least-privilege.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "GCP" },
      { field: "message", operator: "regex", value: "(?i)(SetIamPolicy|projects\\.setIamPolicy).*(roles/owner|roles/editor)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "GCP Primitive IAM Role Assigned",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098.003"],
  },
  {
    name: "GCP Firewall Rule Allowing All Traffic",
    description: "Detects creation or modification of GCP firewall rules that allow all ingress traffic from any source.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "GCP" },
      { field: "message", operator: "regex", value: "(?i)(firewalls\\.insert|firewalls\\.patch).*(0\\.0\\.0\\.0/0|::/0).*(allowed|direction.*INGRESS)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "GCP Firewall Rule Opened to Internet",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.007"],
  },

  // ── Email / Phishing Detection Rules ──────────────────────────────────────
  {
    name: "Phishing Link Clicked - Multiple Users",
    description: "Detects when multiple users click on the same suspicious URL within a short time window, indicating a phishing campaign.",
    ruleType: "threshold",
    conditions: [
      { field: "category", operator: "equals", value: "phishing" },
      { field: "message", operator: "regex", value: "(?i)(url.*clicked|link.*followed|proxy.*allow|web.*filter.*allowed)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "url" },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Phishing Campaign",
    alertTitle: "Phishing URL Clicked by Multiple Users",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.002"],
  },
  {
    name: "Email Attachment Malware Detected",
    description: "Detects when an email gateway or endpoint security solution identifies a malicious attachment.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(malicious.*attachment|attachment.*malware|email.*threat.*detected|attachment.*blocked.*(trojan|ransomware|malware|virus|exploit))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Malicious Email Attachment Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.001"],
  },
  {
    name: "Executive Email Impersonation",
    description: "Detects emails impersonating executives (CEO, CFO, CISO) with suspicious sender domains, commonly used in BEC attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(from.*(ceo|cfo|ciso|president|director).*(gmail|yahoo|hotmail|outlook\\.com|proton)|display.*name.*(ceo|cfo|ciso).*mismatch)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Phishing",
    alertTitle: "Executive Email Impersonation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.003"],
  },
  {
    name: "Email Forwarding Rule Created to External Domain",
    description: "Detects when an inbox forwarding rule is created that forwards emails to an external, non-corporate email address.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "regex", value: "(?i)(Exchange|Office365|Gmail|O365)" },
      { field: "message", operator: "regex", value: "(?i)(Set-InboxRule|New-InboxRule|createRule|forwardTo|redirectTo).*(external|gmail|yahoo|hotmail|proton|@(?!corp\\.|company\\.))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Email Forwarding to External Address Created",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1114.003"],
  },
  {
    name: "Mass Email Deletion",
    description: "Detects bulk deletion of emails which may indicate an attacker covering tracks or a compromised account being cleaned out.",
    ruleType: "threshold",
    conditions: [
      { field: "source", operator: "regex", value: "(?i)(Exchange|Office365|Gmail)" },
      { field: "message", operator: "regex", value: "(?i)(HardDelete|MoveToDeletedItems|Purge|EmptyFolder|batch.*delete.*email)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Mass Email Deletion Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.008"],
  },

  // ── Container / Kubernetes Security Rules ─────────────────────────────────
  {
    name: "Privileged Container Started",
    description: "Detects when a Docker or Kubernetes container is started with privileged mode, which grants full host access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(docker.*run.*--privileged|privileged.*true|privileged.*container.*started|securityContext.*privileged.*true)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Privileged Container Launched",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },
  {
    name: "Kubernetes Pod Exec into Running Container",
    description: "Detects kubectl exec commands into running containers, which may indicate an attacker exploring the environment.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "Kubernetes" },
      { field: "message", operator: "regex", value: "(?i)(pods/exec|kubectl.*exec|exec.*container|create.*pods.*exec)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Execution",
    alertTitle: "Kubernetes Container Exec Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1609"],
  },
  {
    name: "Kubernetes RBAC Cluster Admin Binding Created",
    description: "Detects creation of ClusterRoleBindings that assign the cluster-admin role, granting full cluster control.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "Kubernetes" },
      { field: "message", operator: "regex", value: "(?i)(ClusterRoleBinding.*cluster-admin|clusterrolebindings.*create.*cluster-admin)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Kubernetes Cluster-Admin Binding Created",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098"],
  },
  {
    name: "Container Escape Attempt Detected",
    description: "Detects known container escape techniques including mounting /proc, /sys, or using nsenter to break out to the host.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(nsenter.*--mount|mount.*--bind.*/proc|docker.*--pid.*host|runc.*override|cgroup.*release_agent.*exploit|/proc/1/root)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Container Escape Attempt",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },
  {
    name: "Kubernetes API Server Anonymous Access Attempt",
    description: "Detects unauthenticated requests to the Kubernetes API server, which may indicate misconfiguration or active probing.",
    ruleType: "threshold",
    conditions: [
      { field: "source", operator: "contains", value: "Kubernetes" },
      { field: "message", operator: "regex", value: "(?i)(system:anonymous|anonymous.*unauthorized|401.*anonymous)" },
    ],
    ruleLogic: { threshold: 5 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "Kubernetes Anonymous API Access Attempts",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1592"],
  },

  // ── Database Security Rules ────────────────────────────────────────────────
  {
    name: "SQL Injection Attack Pattern Detected",
    description: "Detects classic SQL injection patterns in web application or database logs including UNION SELECT, OR 1=1, and comment-based injections.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)('\\s*(OR|AND)\\s*'?1'?\\s*=\\s*'?1|UNION\\s+SELECT|SELECT\\s+.*FROM\\s+information_schema|'; *DROP\\s+TABLE|xp_cmdshell|WAITFOR\\s+DELAY|EXEC\\s*\\(|CAST\\s*\\(.*AS\\s+VARCHAR)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "SQL Injection Attack Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Database Bulk Data Export",
    description: "Detects large-scale SELECT queries or database export operations that may indicate data exfiltration.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SELECT .* FROM .* LIMIT [0-9]{5,}|mysqldump|pg_dump|SELECT INTO OUTFILE|BULK INSERT|bcp.*out|xp_cmdshell.*bcp)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Database Bulk Export Operation",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Database Stored Procedure Abuse",
    description: "Detects use of dangerous stored procedures like xp_cmdshell, sp_OACreate, or OPENROWSET for command execution or external access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(xp_cmdshell|sp_OACreate|sp_OAMethod|OPENROWSET|OPENDATASOURCE|sp_addextendedproc|sp_executesql.*EXEC)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Dangerous Database Stored Procedure Executed",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1505.001"],
  },
  {
    name: "Database Schema Modification in Production",
    description: "Detects DDL operations (DROP, TRUNCATE, ALTER) on production databases outside maintenance windows.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DROP\\s+TABLE|DROP\\s+DATABASE|TRUNCATE\\s+TABLE|ALTER\\s+TABLE.*DROP|DROP\\s+COLUMN)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Destructive DDL Operation on Production Database",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
  },

  // ── Insider Threat / Data Loss Prevention ─────────────────────────────────
  {
    name: "Large File Upload to External Storage",
    description: "Detects large file transfers to cloud storage services such as Dropbox, Google Drive, Box, or personal OneDrive accounts.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(upload.*dropbox|google.*drive.*upload|box\\.com.*upload|onedrive.*personal.*upload|mega\\.nz|wetransfer|bytes.*sent.*[0-9]{7,})" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Large File Upload to Personal Cloud Storage",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.002"],
  },
  {
    name: "Sensitive File Access After Business Hours",
    description: "Detects access to sensitive or classified documents outside normal business hours (9pm-6am), which may indicate insider threat activity.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(confidential|classified|sensitive|restricted|secret|financial.*report|hr.*data|pii|customer.*data)" },
      { field: "message", operator: "regex", value: "(?i)(file.*access|read.*file|document.*open|sharepoint.*download)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "After-Hours Sensitive File Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "USB Mass Storage Device Connected",
    description: "Detects connection of USB mass storage devices which could be used to exfiltrate data or introduce malware.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(USB.*mass.*storage|removable.*drive.*connected|usbstor|USB.*device.*plugged|DriveLetter.*assigned.*removable)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "USB Storage Device Connected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1052.001"],
  },
  {
    name: "Terminated Employee Account Activity",
    description: "Detects any authentication or resource access from accounts belonging to recently terminated employees.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(terminated.*user.*login|disabled.*account.*active|offboarded.*account.*access|former.*employee.*authenticated)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Terminated Employee Account Active",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.002"],
  },

  // ── Network Anomaly & Exfiltration Rules ──────────────────────────────────
  {
    name: "DNS Tunneling Detected",
    description: "Detects potential DNS tunneling by identifying unusually long DNS queries, high-entropy subdomains, or excessive TXT record lookups.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(dns.*query.*length.*[0-9]{3,}|TXT.*record.*query|dns.*[a-z0-9]{30,}\\.|iodine|dnscat|dns2tcp)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "source_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "DNS Tunneling Activity Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048.003"],
  },
  {
    name: "Tor Exit Node Communication",
    description: "Detects network connections to known Tor exit nodes, which are commonly used to anonymize attacker traffic.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(tor.*exit.*node|9001|9050|9150|torbrowser|torproject\\.org)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Tor Network Communication Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1090.003"],
  },
  {
    name: "Large Outbound Data Transfer",
    description: "Detects unusually large outbound data transfers that may indicate data exfiltration.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(bytes.*out|sent.*bytes|outbound.*transfer|egress.*bytes)" },
      { field: "message", operator: "regex", value: "[0-9]{8,}" },
    ],
    ruleLogic: { threshold: 5, groupBy: "source_ip" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Large Outbound Data Transfer Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "ICMP Tunneling Activity",
    description: "Detects unusually large or frequent ICMP packets that may be used to tunnel data out of the network.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ICMP|ping).*(payload.*length.*[0-9]{3,}|type.*8|echo.*request)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "source_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "ICMP Tunneling Activity Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1095"],
  },

  // ── Vulnerability Exploitation Rules ──────────────────────────────────────
  {
    name: "Log4Shell Exploitation Attempt",
    description: "Detects exploitation attempts targeting the Log4Shell vulnerability (CVE-2021-44228) using JNDI lookup strings.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\$\\{jndi:(ldap|rmi|dns|iiop|corba|nds|nis)://|jndi.*lookup|log4j.*CVE-2021-44228)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Log4Shell Exploitation Attempt (CVE-2021-44228)",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "ProxyLogon / Exchange RCE Attempt",
    description: "Detects exploitation attempts targeting Microsoft Exchange Server vulnerabilities (ProxyLogon, ProxyShell) via suspicious OWA/ECP requests.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(/owa/auth|/ecp/[a-z0-9]+\\.js|autodiscover.*xml.*powershell|X-AnonResource-Backend|X-BEResource)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Exchange Server RCE Exploitation Attempt",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Web Shell Upload or Access Detected",
    description: "Detects web shell uploads or access patterns including PHP/ASPX/JSP shells commonly used for persistent access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((shell|cmd|exec|eval|webshell)\\.(php|aspx|asp|jsp|cfm)|c99\\.php|r57\\.php|b374k|weevely|chopper|POST.*(cmd=|exec=|command=|shell=))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Web Shell Activity Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1505.003"],
  },
  {
    name: "Exploit Framework Traffic Detected",
    description: "Detects network signatures associated with common exploit frameworks including Metasploit, Cobalt Strike, and Sliver.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(metasploit|meterpreter|cobalt.*strike|beacon.*staging|sliver.*implant|msf.*payload|msfvenom|shellcode.*detected)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Exploit Framework Activity Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },

  // ── Endpoint Security Rules ────────────────────────────────────────────────
  {
    name: "Living-off-the-Land Binary (LOLBin) Abuse",
    description: "Detects abuse of legitimate Windows binaries (LOLBins) for malicious purposes including certutil, regsvr32, mshta, and wmic downloads.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(certutil.*-urlcache|-decode.*http|regsvr32.*http|mshta.*http|wmic.*process.*call.*create|rundll32.*javascript|InstallUtil.*http)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "LOLBin Abuse for Download or Execution",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218"],
  },
  {
    name: "AMSI Bypass Attempt",
    description: "Detects attempts to bypass the Antimalware Scan Interface (AMSI) which is commonly used to evade PowerShell-based detection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AmsiScanBuffer|amsiContext|amsiResult|AmsiUtils|Bypass.*AMSI|Disable.*AMSI|amsi.*patch|reflection.*amsi)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "AMSI Bypass Attempt Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Process Hollowing or Injection Detected",
    description: "Detects process injection and hollowing techniques using Windows API calls commonly abused by malware.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|ZwUnmapViewOfSection|SetThreadContext.*ResumeThread|process.*hollow)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Process Injection or Hollowing Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055"],
  },
  {
    name: "Suspicious Scheduled Task Created",
    description: "Detects creation of scheduled tasks from unusual locations or with suspicious commands, commonly used for persistence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(schtasks.*(create|/create)|New-ScheduledTask|Register-ScheduledTask).*(AppData|Temp|Public|ProgramData|%APPDATA%|powershell|cmd\\.exe|wscript|cscript)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Suspicious Scheduled Task Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.005"],
  },
  {
    name: "Registry Run Key Persistence",
    description: "Detects modification of standard Windows Run/RunOnce registry keys for persistence establishment.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HKCU.*Software.*Microsoft.*Windows.*CurrentVersion.*Run|HKLM.*Software.*Microsoft.*Windows.*CurrentVersion.*Run|reg.*add.*Run|Set-ItemProperty.*Run)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Registry Run Key Modified for Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.001"],
  },

  // ── Active Directory Advanced Threats ────────────────────────────────────
  {
    name: "DCSync Attack Detected",
    description: "Detects DCSync attacks where adversaries impersonate a domain controller to request password hashes via replication protocols.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DS-Replication-Get-Changes-All|GetNCChanges|replicateSingleObject|drsuapi|mimikatz.*dcsync|impacket.*secretsdump)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "DCSync Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.006"],
  },
  {
    name: "LDAP Reconnaissance Against Active Directory",
    description: "Detects bulk LDAP queries commonly used for Active Directory reconnaissance to enumerate users, groups, and policies.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(LDAP.*query|ldapsearch|Get-ADUser|Get-ADGroup|Get-ADComputer|BloodHound|SharpHound|ldap.*objectClass)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "source_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "LDAP AD Reconnaissance Detected",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1018"],
  },
  {
    name: "AdminSDHolder Modification",
    description: "Detects modifications to the AdminSDHolder object which can be used to establish persistent privileged access in Active Directory.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AdminSDHolder|CN=AdminSDHolder|SDProp|Object.*Modified.*AdminSDHolder|dacl.*AdminSDHolder)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Active Directory AdminSDHolder Modified",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1484.001"],
  },
  {
    name: "Group Policy Object Modified by Non-Admin",
    description: "Detects when Group Policy Objects are modified by accounts that are not expected to have GPO edit rights.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Group Policy Object.*modified|GPO.*modified|Set-GPOPermission|New-GPO.*Link)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Group Policy Object Modified",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1484.001"],
  },

  // ── Ransomware Detection Rules ─────────────────────────────────────────────
  {
    name: "Ransomware File Extension Mass Rename",
    description: "Detects rapid mass file renaming with known ransomware extensions (.locked, .encrypted, .ransom, .crypt, etc.).",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(file.*rename|mv.*\\.locked|\\.encrypted|\\.ransom|\\.crypt|\\.crypted|\\.enc|\\.vault|\\.zepto|\\.cerber|\\.locky|\\.wncry|\\.wannacry)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "host" },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Ransomware File Encryption Activity Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "Shadow Copy Deletion Detected",
    description: "Detects deletion of Windows Volume Shadow Copies, a primary ransomware tactic to prevent recovery.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|bcdedit.*recoveryenabled.*no|wbadmin.*delete.*catalog|DisableLastSuccessfulRecovery)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Shadow Copy Deletion Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490"],
  },
  {
    name: "Ransomware Ransom Note Created",
    description: "Detects creation of files with typical ransomware ransom note names across multiple directories.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HOW.TO.DECRYPT|README.*DECRYPT|RESTORE.*FILES|RECOVER.*FILES|YOUR.FILES.*ENCRYPTED|RANSOM.*NOTE|DECRYPT.*INSTRUCTIONS)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "host" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Ransomware Note Files Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
];

// ── Seed function (runs on first startup) ────────────────────────────────────

export async function seedOutOfBoxRules(): Promise<{ seeded: number; skipped: number }> {
  let seeded = 0;
  let skipped = 0;

  try {
    // Use a PostgreSQL advisory lock so only one cluster worker runs seeding
    // at a time. Lock key 15204669 (0xE7D36D, "ExSIEM") is arbitrary but fixed.
    await db.execute(sql.raw(`SELECT pg_advisory_lock(15204669)`));

    try {
      const allTenants = await db.select({ id: tenants.id }).from(tenants).limit(5000);

      if (allTenants.length === 0) {
        rulesLog.info("[Seed] No tenants found — rules will be seeded when first tenant is created");
        return { seeded: 0, skipped: 0 };
      }

      for (const tenant of allTenants) {
        const existing = await db.select().from(correlationRules)
          .where(eq(correlationRules.tenantId, tenant.id));

        if (existing.length > 0) {
          skipped += OUT_OF_BOX_RULES.length;
          continue;
        }

        // Insert all rules — onConflictDoNothing guards against any residual race
        for (const rule of OUT_OF_BOX_RULES) {
          const result = await db.insert(correlationRules).values({
            tenantId: tenant.id,
            name: rule.name,
            description: rule.description,
            isEnabled: true,
            ruleType: rule.ruleType,
            conditions: rule.conditions,
            ruleLogic: rule.ruleLogic,
            timeWindowMinutes: rule.timeWindowMinutes,
            outputSeverity: rule.outputSeverity,
            outputCategory: rule.outputCategory,
            alertTitle: rule.alertTitle,
            mitreTactics: rule.mitreTactics,
            mitreTechniqueIds: rule.mitreTechniqueIds,
          }).onConflictDoNothing();
          seeded++;
        }

        rulesLog.info(`[Seed] Seeded ${OUT_OF_BOX_RULES.length} correlation rules for tenant ${tenant.name}`);
      }
    } finally {
      await db.execute(sql.raw(`SELECT pg_advisory_unlock(15204669)`));
    }
  } catch (err: any) {
    rulesLog.error("[Seed] Failed to seed rules:", { error: err?.message });
  }

  return { seeded, skipped };
}


// ── Log Parsers (re-exported from logParsers.ts — 30 formats) ────────────────

export { parseLogLine, parseLogFile, PARSER_REGISTRY } from "./logParsers";
export type { NormalizedLog } from "./logParsers";

export { OUT_OF_BOX_RULES };
