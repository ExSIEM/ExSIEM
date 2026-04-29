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
