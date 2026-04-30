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

  // ── Execution ──────────────────────────────────────────────────────────────
  {
    name: "LOLBins - Living Off the Land Binary Abuse",
    description: "Detects abuse of legitimate Windows binaries commonly used in fileless attacks: certutil, mshta, regsvr32, wscript, cscript, rundll32, msiexec",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(certutil.{0,40}(-urlcache|-encode|-decode)|mshta.{0,40}(http|vbscript|javascript)|regsvr32.{0,40}(/s|scrobj)\\.dll|rundll32\\.exe.{0,40}javascript:|msiexec.{0,40}http|wscript\\.exe.{0,40}\\.(vbs|js)|cscript\\.exe.{0,40}\\.(vbs|js))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "LOLBin Abuse Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1218"],
  },
  {
    name: "WMI Execution / Lateral Movement",
    description: "Detects WMI used for process creation or remote execution — common fileless technique and lateral movement vector",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wmic.{0,60}(process\\s+call\\s+create|/node:)|Win32_Process.{0,40}Create|Invoke-WmiMethod|wmiprvse\\.exe.{0,40}cmd\\.exe)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "WMI Process Execution Detected",
    mitreTactics: ["TA0002", "TA0008"],
    mitreTechniqueIds: ["T1047"],
  },
  {
    name: "Suspicious Scheduled Task Creation",
    description: "Detects creation of scheduled tasks — common persistence and execution mechanism used by malware and red teams",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(schtasks\\.exe.{0,60}/create|Register-ScheduledTask|New-ScheduledTask|at\\.exe\\s+\\d+:\\d+.{0,30}cmd|Task\\s+Scheduler.{0,40}(creat|register))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Scheduled Task Created",
    mitreTactics: ["TA0003", "TA0002"],
    mitreTechniqueIds: ["T1053.005"],
  },

  // ── Persistence ────────────────────────────────────────────────────────────
  {
    name: "Registry Run Key Persistence",
    description: "Detects writes to registry Run/RunOnce keys — most common malware persistence mechanism on Windows",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER).{0,100}\\\\(Run|RunOnce|RunServices|RunServicesOnce)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Registry Run Key Modified",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.001"],
  },
  {
    name: "SSH Authorized Keys Modified",
    description: "Detects modifications to SSH authorized_keys files — standard Linux persistence mechanism",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(authorized_keys.{0,80}(written|modified|added|updated|append)|echo.{0,120}\\.ssh.{0,30}authorized_keys|tee.{0,60}authorized_keys)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "SSH Authorized Keys Modified",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.004"],
  },
  {
    name: "Cron / Systemd Persistence Installed",
    description: "Detects new cron jobs or systemd services being installed — common Linux persistence mechanisms",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(crontab\\s+-[eil]\\s|new\\s+cron\\s+job|/etc/cron\\.d/\\w.{0,30}(creat|modif|write)|systemctl\\s+(enable|daemon-reload).{0,60}\\.service|systemd.{0,40}service.{0,30}install)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Cron / Systemd Persistence Installed",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.003", "T1543.002"],
  },

  // ── Credential Access ──────────────────────────────────────────────────────
  {
    name: "Kerberoasting Attack Detected",
    description: "Detects Kerberoasting — requesting service tickets for many SPNs to crack offline, a common AD credential theft technique",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(kerberoast|GetUserSPNs|Invoke-Kerberoast|TGS.{0,40}RC4.{0,40}service|RequestTGS|Impacket.{0,40}GetUserSPNs)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Kerberoasting Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1558.003"],
  },
  {
    name: "DCSync / Domain Controller Replication Attack",
    description: "Detects DCSync — using directory replication APIs to extract password hashes from a Domain Controller without touching lsass",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(dcsync|drsuapi|DsGetNCChanges|DS-Replication-Get-Changes|mimikatz.{0,30}lsadump.*dcsync|replication.{0,30}DsGetNCChanges)" },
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
    name: "RDP Brute Force - Multiple Failed Logins",
    description: "Detects repeated RDP authentication failures from the same source — brute force against Remote Desktop Protocol",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(RDP|Remote\\s+Desktop|TermService|NLA|EventID.{0,10}4625).{0,80}(fail|error|invalid|reject|denied)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Brute Force",
    alertTitle: "RDP Brute Force Detected",
    mitreTactics: ["TA0006", "TA0001"],
    mitreTechniqueIds: ["T1110", "T1021.001"],
  },
  {
    name: "MFA Push Fatigue Attack",
    description: "Detects high volume of MFA push denials from the same user — attacker sends repeated pushes hoping user accidentally approves one",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(MFA|2FA|push.{0,20}(denied|timeout|rejected)|authenticator.{0,20}(denied|timed.out)|Duo.{0,30}(denied|timeout))" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "MFA Push Fatigue Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1621"],
  },

  // ── Lateral Movement / Discovery ───────────────────────────────────────────
  {
    name: "Active Directory Enumeration",
    description: "Detects LDAP/AD enumeration tools — BloodHound, SharpHound, PowerView, net commands — used for domain discovery before lateral movement",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(bloodhound|sharphound|ldapdomaindump|net\\s+(user|group|localgroup).{0,30}/domain|AdFind|PowerView|Get-ADUser.{0,60}-Filter|Get-ADGroup|Get-ADComputer)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "Active Directory Enumeration Detected",
    mitreTactics: ["TA0007", "TA0043"],
    mitreTechniqueIds: ["T1087.002", "T1482"],
  },

  // ── Impact ─────────────────────────────────────────────────────────────────
  {
    name: "Disk Wipe / Data Destruction",
    description: "Detects commands used to overwrite or destroy disk data — indicator of wiper malware or a destructive intrusion",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(dd\\s+if=/dev/(zero|urandom|null)\\s+of=|shred\\s+.{0,30}/dev/|wipe\\s+.{0,30}/dev/|diskpart.{0,40}clean\\s+all|cipher\\.exe\\s+/w)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Disk Wipe / Data Destruction Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1561"],
  },

  // ── Cloud / Identity ───────────────────────────────────────────────────────
  {
    name: "AWS Root Account Activity",
    description: "Detects any use of the AWS root account — root should never be used for routine operations; any activity requires immediate investigation",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AWS.{0,30}root.{0,30}(login|signin|ConsoleLogin)|userIdentity.{0,30}type.{0,10}Root|arn:aws:iam::\\d+:root)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Cloud Security",
    alertTitle: "AWS Root Account Used",
    mitreTactics: ["TA0001", "TA0004"],
    mitreTechniqueIds: ["T1078.004"],
  },
  {
    name: "Cloud Metadata Service Probing (IMDS Attack)",
    description: "Detects access to cloud instance metadata endpoints — can indicate SSRF exploitation leading to IAM credential theft",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(169\\.254\\.169\\.254|metadata\\.google\\.internal|169\\.254\\.170\\.2|/latest/meta-data|/computeMetadata/v1|instance-data.{0,30}iam)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Cloud Security",
    alertTitle: "Cloud Metadata Service Probed (IMDS)",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.005"],
  },
  {
    name: "New Privileged Account Created",
    description: "Detects creation of administrator, root, or privileged accounts — may indicate persistence or insider threat",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(new.{0,20}(account|user).{0,60}(admin|root|sudo|wheel|domain.admin)|net.{0,20}(user|localgroup).{0,40}/add.{0,30}admin|useradd.{0,40}-g.{0,10}(sudo|wheel|admin)|EventID.{0,10}4720)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Privileged Account Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136"],
  },
  {
    name: "Kubernetes RBAC Privilege Escalation",
    description: "Detects suspicious Kubernetes RBAC changes — ClusterRoleBindings granting cluster-admin or elevated rights",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(kubectl.{0,60}(clusterrolebinding|rolebinding).{0,60}cluster-admin|serviceaccount.{0,60}cluster-admin|RBAC.{0,40}(clusterrole|rolebinding).{0,40}admin)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Cloud Security",
    alertTitle: "Kubernetes Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },

  // ── Web Attacks ────────────────────────────────────────────────────────────
  {
    name: "Path Traversal Attack",
    description: "Detects path traversal sequences in HTTP requests — attempts to access files outside the web root",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((\\.\\./){2,}|%2e%2e%2f|%252e%252e|%2e%2e%5c|\\.\\.\\\\.{2,}|/etc/passwd|/etc/shadow|/proc/self/environ|/windows/win\\.ini)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Web Attack",
    alertTitle: "Path Traversal Attack Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1083"],
  },
  {
    name: "Server-Side Template Injection / Command Injection",
    description: "Detects SSTI payloads or OS command injection in HTTP requests — can lead to remote code execution",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\{\\{.{0,80}\\}\\}|\\$\\{.{0,80}\\}|\\{%.{0,80}%\\}|;\\s*(id|whoami|uname|cat\\s+/etc|curl|wget|bash|sh)\\b|\\|\\s*(id|whoami|uname)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Web Attack",
    alertTitle: "SSTI / Command Injection Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059", "T1190"],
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
