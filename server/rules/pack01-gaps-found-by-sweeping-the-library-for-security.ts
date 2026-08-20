/**
 * ExSIEM Out-of-Box Rules — pack 01 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK01: SeedRule[] = [  // ── Gaps found by sweeping the library for security event-ID coverage ─────
  // 25 of 51 high-value Windows event ids appeared in no rule condition at all.
  // Most of the absentees are benign-only (a logoff, a session reconnect) or
  // covered by equivalent text, but these two were real holes with no equivalent
  // anywhere: the library detected log CLEARING (1102) but not audit DISABLING,
  // and had nothing at all for the classic AD backdoor.
  {
    name: "Windows Audit Policy Disabled or Weakened",
    description: "Audit policy, domain policy or Kerberos policy changed — an intruder turning off the logging that would record what they do next.",
    ruleType: "pattern_match",
    conditions: [
      // Clearing the log (1102) is loud and already covered. Turning auditing OFF
      // is quieter and strictly better for the attacker: nothing is deleted, the
      // events simply stop being written, so a "no alerts" console looks healthy.
      // auditpol /get is read-only and deliberately excluded.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})(4719|4739|4713)\\b|system audit policy was changed|auditpol[^\\n]{0,40}/(\\bset|\\bclear|\\bremove)|Set-AuditPolic|wevtutil[^\\n]{0,20}(\\bsl|\\bcl)[^\\n]{0,30}/e:false|Disable-WinEventLog)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Windows Audit Policy Changed - Logging May Be Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.002"],
  },
  {
    name: "Shadow Credentials Added to Account (msDS-KeyCredentialLink)",
    description: "A key credential was written to an account's msDS-KeyCredentialLink attribute — a certificate-based backdoor that authenticates as that account and survives a password reset.",
    ruleType: "pattern_match",
    conditions: [
      // Nothing in the library covered this. Writing msDS-KeyCredentialLink
      // attaches a key pair that can request a TGT as the victim, and it survives
      // a password reset — the standard response to compromise — so missing it
      // means the attacker keeps the account after the incident is closed.
      //
      // SCOPED, and the scope costs real coverage. The attribute alone fired on
      // every Windows Hello for Business enrolment (100/100 in the FP gate):
      // Hello is the one legitimate writer, and in a Hello-enabled organisation a
      // critical per enrolment is a rule that gets switched off within a week —
      // which loses ALL of this coverage, not some of it. So the attribute branch
      // requires a COMPUTER or DOMAIN CONTROLLER target, where there is no Hello
      // equivalent, and the tool names carry the rest.
      //
      // Stated plainly: shadow credentials written to a privileged USER account
      // are NOT caught by the attribute branch. They are caught when Whisker or
      // pywhisker is named. Closing that gap needs subject≠target correlation,
      // which a single-event pattern rule cannot express.
      // This rule owns shadow credentials outright now. It used to read only
      // computer-object targets, so a key credential written to CN=Administrator
      // fell to the generic attribute-tampering rule instead — two rules, one
      // technique, and the purpose-named one silent on the worst case. The
      // privileged-user targets moved here; the generic rule no longer reads the
      // attribute at all. Windows Hello writes it on every enrolment, which is
      // why a bare match is never enough.
      { field: "message", operator: "regex", value: "(?i)(\\bWhisker\\.exe|\\bpywhisker|shadow[ _-]?credential|msDS-KeyCredentialLink[^\\n]{0,120}(OU=Domain Controllers|CN=Computers|administrator|krbtgt|domain[\\s_-]?admin|[A-Za-z0-9]\\$)|(OU=Domain Controllers|CN=Computers|administrator|krbtgt|domain[\\s_-]?admin|[A-Za-z0-9]\\$)[^\\n]{0,120}msDS-KeyCredentialLink)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Shadow Credentials Backdoor Added to Account",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1556"],
  },
  {
    name: "Mailbox Exported to PST or eDiscovery Export",
    description: "A whole mailbox was exported server-side — New-MailboxExportRequest, Export-Mailbox or an eDiscovery export action. The standard way an attacker with Exchange admin, or a departing insider, takes an entire inbox.",
    ruleType: "pattern_match",
    conditions: [
      // The library covered LOCAL .pst file access and nothing at all for the
      // SERVER-side export, which is the one that does not require touching the
      // victim's machine: an Exchange admin can export the CEO's mailbox to a
      // share and read it offline. Legitimate uses exist — legal hold, migration —
      // which is why this is a detection to triage rather than to suppress.
      { field: "message", operator: "regex", value: "(?i)(New-MailboxExportRequest|MailboxExportRequest|Export-Mailbox\\b|New-ComplianceSearchAction[^\\n]{0,60}Export|eDiscovery[^\\n]{0,30}export[^\\n]{0,30}mailbox|\\.pst\\b[^\\n]{0,60}(\\bexport|\\bcreated|\\bwritten)|(\\bexport|\\bdump)[^\\n]{0,40}mailbox[^\\n]{0,40}\\.pst)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Mailbox Exported - Possible Mail Theft",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1114.001"],
  },
  {
    name: "Directory Services Restore Mode Password Set",
    description: "The DSRM administrator password was set, or DSRM logon was enabled — a domain-controller backdoor that survives a password reset of every normal account.",
    ruleType: "pattern_match",
    conditions: [
      // DSRM is the DC's local recovery account. Setting its password, or setting
      // DsrmAdminLogonBehavior so it can log on over the network, gives an
      // attacker an account that is not in AD and so is missed by every "reset
      // all domain passwords" response. Legitimately touched about once, at
      // promotion — this is close to zero-noise and near-certain when it fires.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4794\\b|directory services restore mode[^\\n]{0,40}password|DSRM[^\\n]{0,30}(\\bpassword|admin logon)|DsrmAdminLogonBehavior)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Domain Controller DSRM Backdoor Configured",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098"],
  },
  // ── Discovery / Command & Control ──────────────────────────────────────
  // Added after a detection-efficacy audit found NO rule fired on a firewall
  // mass-deny or on a proxy CONNECT to a suspicious host — two of the most
  // common early-stage signals a small business actually sees. Both are
  // THRESHOLD rules: one denied packet or one odd domain is noise, the burst is
  // the signal, so a single benign line cannot raise an alert.
  {
    name: "Port Scan - Firewall Mass Deny From One Source",
    description: "Many denied/blocked connections from a single source IP in a short window — the classic port/host scan that precedes exploitation.",
    ruleType: "threshold",
    conditions: [
      // Must be an explicit DENY verdict. An earlier draft also accepted a bare
      // destination-port field (dpt=/dport=), which every firewall log carries —
      // it matched ~37% of a benign corpus. Verdict tokens only.
      { field: "message", operator: "regex", value: "(?i)(iptables-deny|ufw block|action\\s*=\\s*(\\bdeny|\\bblock|\\bdrop)|disposition\\s*=\\s*block|\\b(denied|blocked|rejected)\\b)" },
      { field: "message", operator: "regex", value: "(?i)(dpt=|dport=|dst_?port|destination\\s*port|proto=tcp|proto=udp|\\btcp\\b|\\budp\\b)" },
    ],
    ruleLogic: { threshold: 15, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Port Scan Detected - Mass Firewall Denies From One Source",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1046"],
  },
  {
    name: "Port Scan - Single Source Hitting Many Destination Ports",
    description: "One source touching many distinct destination ports — a horizontal/vertical scan, counted by DISTINCT port rather than raw event volume.",
    ruleType: "threshold",
    conditions: [
      // Same discipline: the DISTINCT-port count is what makes this a scan, so
      // the condition must still require a deny verdict — not merely the
      // presence of a destination-port field.
      { field: "message", operator: "regex", value: "(?i)(iptables-deny|ufw block|action\\s*=\\s*(\\bdeny|\\bblock|\\bdrop)|disposition\\s*=\\s*block|\\b(denied|blocked|rejected)\\b)" },
      { field: "message", operator: "regex", value: "(?i)(dpt=|dport=|dst_?port|destination\\s*port|proto=tcp|proto=udp|\\btcp\\b|\\budp\\b)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "sourceIp", uniqueField: "port" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Port Scan Detected - Many Distinct Ports From One Source",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1046"],
  },
  {
    name: "C2 Beacon - Repeated Connections To Suspicious Host",
    description: "Repeated outbound connections to a host on a high-abuse TLD or dynamic-DNS provider — beaconing to command-and-control infrastructure.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bconnect|tcp_miss|\\btunnel|established|\\ballowed)" },
      { field: "message", operator: "regex", value: "(?i)(\\.top\\b|\\.xyz\\b|\\.tk\\b|\\.gq\\b|\\.ml\\b|\\.cf\\b|\\.ga\\b|\\.buzz\\b|\\.click\\b|duckdns\\.org|no-ip\\.|ddns\\.net|\\.onion\\b)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "sourceIp" },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Possible C2 Beaconing To Suspicious Host",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "DGA Domain Lookup - Long Random Label",
    description: "DNS lookups for very long algorithmically-generated labels — the domain-generation-algorithm pattern malware uses to find its C2 when hardcoded domains are sinkholed. Three shipped DGA rules existed but none matched a real DGA lookup; this one is split into a DNS-context test and a label-shape test so each half is simple enough to verify.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\\b[a-z0-9]{17,}\\.(\\bcom|\\bnet|\\borg|\\binfo|\\bbiz|\\bru|\\bcn|\\btop|\\bxyz|\\bcc|\\bpw|\\btk|\\bml|\\bga|\\bcf|\\bgq|\\bsu)\\b" },
      { field: "message", operator: "regex", value: "(?i)\\b[a-z0-9]{15,}\\.(\\bcom|\\bnet|\\borg|\\binfo|\\bbiz|\\bru|\\bcn|\\btop|\\bxyz|\\bcc|\\bpw|\\btk|\\bml|\\bga|\\bcf|\\bgq|\\bsu|\\binfo)\\b" },
      // A negation, because raising the length bar cannot do this alone:
      // "msftconnecttest" is exactly 15 characters — Windows' own connectivity
      // probe, resolved constantly by every estate — and the bar was 15, so the
      // rule alerted on it. "googleusercontent" is 17 and "sharepointonline" 16,
      // so they survive any bar a real DGA label would also clear. The length is
      // now 17 and these are named outright.
      { field: "message", operator: "not_regex", value: "(?i)(msftconnecttest|googleusercontent|sharepointonline|trafficmanager|cloudfront|akamaihd|akamaiedge|akadns|edgesuite|windowsupdate|azureedge|azurewebsites|cloudapp|digicert|globalsign|office365|outlook|onmicrosoft|gstatic|googleapis|googlevideo|doubleclick|amazonaws|cloudflare|fastly|awsglobal)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "sourceIp" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Command and Control",
    alertTitle: "Possible DGA Domain Lookups From One Host",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1568.002"],
  },
  {
    name: "RDP Brute Force - Repeated Failed Logons",
    description: "Repeated failed RDP logons (Windows 4625, Logon Type 10) from one source — the single most common ransomware entry vector against small businesses. The only shipped RDP rule was 'RDP from Unusual Country', correctly DISABLED because its geoFilter has no reader in the correlator, which left RDP with no enabled detection at all.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4625\\b|failed to log on|logon failure|authentication failure|invalid credential)" },
      { field: "message", operator: "regex", value: "(?i)(logon\\s*type:?\\s*(10|7)\\b|\\brdp\\b|remote.?desktop|termservice|terminal.?serv|:3389\\b|port\\s*3389)" },
    ],
    ruleLogic: { threshold: 8, groupBy: "sourceIp" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Brute Force",
    alertTitle: "RDP Brute Force - Repeated Failed Remote Desktop Logons",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.001", "T1021.001"],
  },
  {
    name: "LSASS Process Memory Accessed",
    description: "A process opened a handle to lsass.exe with memory-read rights — the core credential-dumping primitive behind Mimikatz, procdump, comsvcs.dll and most infostealers, regardless of the tool name on disk.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\\blsass" },
      // Absorbs "LSASS Memory Dump", "LSASS Memory Dump via ProcDump" and
      // "Mimikatz LSASS Memory Dump". SIX rules shipped for T1003.001, all
      // critical, all firing on the same line — procdump against lsass raised
      // five alerts and a mimikatz dump raised four. They collapse to two with a
      // real distinction: THIS rule is behavioural (something touched the
      // process), and "Credential Dumping Tool Detected" is a named-tool
      // signature. Both firing on one event is legitimate — a tool verdict and a
      // behaviour are different evidence. Five copies of one sentence are not.
      //
      // The first condition above pins this to lsass, which is what makes a bare
      // \bdump\b safe here: it can only match alongside the process name.
      { field: "message", operator: "regex", value: "(?i)(process\\s*access|processaccess|granted\\s*access|grantedaccess|\\b0x1010|\\b0x1410|createremotethread|open\\s*process|mini\\s?dump|\\bcomsvcs|\\bprocdump|\\bnanodump|\\bdumpert|\\bdump\\b|\\bhandle\\b|\\bsekurlsa|\\bwce\\b|task\\s*manager)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "LSASS Memory Access - Possible Credential Dumping",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.001"],
  },
  {
    name: "Linux Cron Persistence - Crontab Modified",
    description: "A crontab was installed/replaced or a cron directory file was written with a downloader or shell payload — a standard Linux persistence foothold.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bcrontab|cron\\.d|cron\\.daily|cron\\.hourly|/etc/cron|/var/spool/cron)" },
      { field: "message", operator: "regex", value: "(?i)(\\breplace|\\binstalled|\\bwritten|\\bcreated|\\bmodified|curl |wget |/bin/sh|/bin/bash|\\bbase64|python -c|perl -e|nc )" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Linux Cron Persistence - Crontab Modified",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.003"],
  },
  // ── Credential Access ──────────────────────────────────────────────────
  {
    name: "Brute Force - 5 Failed Logins in 5 Minutes",
    description: "Detects potential brute force attacks based on multiple failed authentication attempts from the same source",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bfailed|\\binvalid|\\bincorrect)\\s+(\\blogin|\\blogon|\\bauth|\\bpassword)" },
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
      { field: "message", operator: "regex", value: "(?i)(\\bfailed|\\binvalid)\\s+(\\blogin|\\blogon|\\bauth|\\bpassword)" },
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
      // `fail\\w*.{0,30}(logon|password|credential)` -- "0 failed disks" in a SAN
      // health line, followed within thirty characters by a password mentioned in
      // an unrelated record, read as one phrase. The failure and the thing that
      // failed must now be adjacent. The bare `4625` is anchored the way the
      // integer-collision audit requires, because `inside:10.0.0.7/4625` is a PORT
      // and a firewall writes thousands of them an hour.
      { field: "message", operator: "regex", value: "(?i)((authentication|\\blogon|\\blogin|sign[\\s_-]?in|\\bbind|\\bpassword|\\bcredential)[\\s_-]{0,3}(failure|failed|denied|rejected|incorrect|invalid)|(\\bfailed|\\bfailure|\\binvalid|\\bincorrect|\\bbad|\\bdenied|\\brejected)[\\s_-]{0,3}(authentication|logon|login|sign[\\s_-]?in|password|credential|username|user\\s?name)|\\bauth\\w{0,10}[\\s_-]{0,3}fail|(?:^|Event\\s?ID\\D{0,4})4625\\b|err=49|\\bAccess[\\s_-]denied\\b[^\\n]{0,40}(\\blogon|\\blogin|\\bauth)|incorrect password attempt)" },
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
      { field: "message", operator: "regex", value: "(?i)account\\s+(\\block|\\blocked|\\blockout|\\bdisabled)" },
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
      { field: "message", operator: "regex", value: "(?i)(\\bsudo|su\\s|\\bpkexec|\\bdoas).{0,50}(\\bfail|\\bdenied|\\bincorrect|not\\s+allowed)" },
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
      // `\\badd(ed|s)?\\b[^\\n]{0,200}(...|\\broot\\b)` -- the word "added" and, two
      // hundred characters later, the word "root". A Windows Hello key enrolment
      // logged beside `USER=root` in a sudo line was a CRITICAL privilege
      // escalation. Group membership is the observable: the Windows events that
      // mean it, or a command that names a group and a member.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})(4728|4732|4756)\\b|(member[\\s_-]?added|added[\\s_-]?to[\\s_-]?group|add[\\s_-]?member)[^\\n]{0,80}(domain\\s?admin|enterprise\\s?admin|administrators|\\bsudo\\b|\\bwheel\\b|\\badm\\b)|(usermod\\s{1,3}-a?G|gpasswd\\s{1,3}-a|dsmod\\s{1,3}group)[^\\n]{0,60}(\\bsudo|\\bwheel|\\badmin|\\broot)|Add-(ADGroupMember|LocalGroupMember)[^\\n]{0,80}(\\badmin|\\bsudo|\\bwheel)|net\\w{0,4}\\s{1,3}\\w{0,5}group[^\\n]{0,40}/add)" },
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
      // `DROP.{0,10}TABLE` removed. It fired on `DROP TABLE legacy_sessions` in
      // a scheduled migration — a planned schema change is not an injection —
      // and it made this rule co-fire with every database DDL rule in the
      // library. The injection signature is the statement terminator that
      // precedes it, `;\s*DROP\s+TABLE`, which was already present.
      //
      // `EXEC\s*\(` likewise fired on every T-SQL stored-procedure call; it now
      // requires the dynamic-SQL argument (`@var`, `0x`, `char(`, `concat`)
      // that makes an EXEC an injection primitive.
            // Survivor of a three-way family: one xp_cmdshell line raised THREE separate
      // SQL-injection criticals. Widened to the proven union first —
      // information_schema, WAITFOR DELAY, CAST(... AS VARCHAR), EXEC sp_ and the
      // WAF/IPS labels were each unique to a retired rule, and every retired
      // alternative was re-checked against this pattern before the retirement was
      // written. An ordinary parameterised SELECT stays quiet.
      { field: "message", operator: "regex", value: "(?i)('\\s*(\\bOR|\\bAND)\\s*'?1'?\\s*=\\s*'?1|\\bor\\s+1\\s*=\\s*1|UNION[^\\n]{0,10}SELECT|SELECT\\s+[^\\n]{0,40}FROM\\s+information_schema|;\\s*DROP\\s+TABLE|INSERT[^\\n]{0,20}INTO[^\\n]{0,20}--|xp_cmdshell|EXEC\\s*\\(\\s*(@|0x|char\\s*\\(|concat)|EXEC[^\\n]{0,10}sp_|WAITFOR\\s+DELAY|CAST\\s*\\([^\\n]{0,20}AS\\s+VARCHAR|SQL.?Injection|SQLi[^\\n]{0,10}payload|sql[^\\n]{0,10}(\\battack|\\bprevention)|'\\s*or\\s*')" },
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
      // The shell FAMILY names are bare substrings no longer: `r57` matched the
      // username "user57" and `c99` matches any id containing c99, so this
      // CRITICAL rule paged on ordinary logons, VPN connects and Kerberos TGTs
      // (measured: tools/bench-false-positives.ts). Word-bounded, and the
      // generic PHP primitives now require the `(` that makes them a call rather
      // than the word appearing in prose.
      // `eval\s*\(` on its own is a JavaScript idiom, and it fired CRITICAL on a
      // rundll32 command line that happened to contain one — a living-off-the-land
      // execution reported as a web shell. The PHP/ASP callables now need a web
      // context beside them: request superglobals, base64_decode, php://input, or
      // a server-side script extension.
      { field: "message", operator: "regex", value: "(?i)(\\bwebshell|web\\s+shell|\\bc99\\b|\\br57\\b|\\bb374k\\b|china\\s?chopper|[?&](cmd|exec|shell)=|(\\bpassthru|shell_exec|proc_open|\\bpopen)\\s*\\(|eval\\s*\\([^\\n]{0,80}(\\$_(GET|POST|REQUEST|COOKIE)|base64_decode|\\bgzinflate|php://input)|(\\$_(GET|POST|REQUEST))[^\\n]{0,60}(\\beval|\\bsystem|\\bassert|\\bexec)\\s*\\(|\\.(\\bphp|\\basp|\\baspx|\\bjsp)[^\\n]{0,80}(\\beval|\\bsystem|\\bcmd)\\s*\\()" },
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
      { field: "message", operator: "regex", value: "(?i)(CVE-\\d{4}-\\d+).{0,100}(\\bexploit|\\battack|\\bpayload|\\battempt)" },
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
      // Widened with `pwsh` — the cross-platform binary, and the ONE thing the
      // retired duplicate covered that this did not. Every other alternative of
      // "PowerShell Encoded Command Execution" was already subsumed here, and each
      // was re-checked against this pattern before the retirement was written.
      { field: "message", operator: "regex", value: "(?i)(\\bpowershell|\\bpwsh)[^\\n]{0,50}(-enc|-encodedcommand|-e\\s+[A-Za-z0-9+/=]{20,})" },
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
      { field: "message", operator: "regex", value: "(?i)(reverse\\s+shell|/dev/tcp/|\\bmkfifo|nc\\s+-[elp]|bash\\s+-i\\s+>&)" },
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
      // `\b1102\b` was a bare number: it matched TCP PORT 1102 and fired this
      // CRITICAL rule on permitted firewall flows, VPN connects, SSH logons and
      // SNMP polls (measured: tools/bench-false-positives.ts). A Windows event id
      // is only an event id when something says so, so it now requires the
      // EventID/Event ID prefix — the textual branches below already catch the
      // message form that 1102 actually emits.
      // Survivor of FOUR log-clearing rules at two severities. Adds the Linux half
      // none of them had — journalctl --vacuum and truncating /var/log — and the
      // 1100 "event logging service was shut down" case.
      { field: "message", operator: "regex", value: "(?i)(audit log was cleared|log was cleared|(?:^|Event\\s?ID\\D{0,4})(1102|1100|104)\\b|EventID=?\\s*(1102|1100|104)\\b|wevtutil[^\\n]{0,20}(\\bcl|clear-log)\\b|Clear-EventLog|\\bEvtClear|auditpol[^\\n]{0,20}(\\bclear|/clear)|(\\btruncate|\\bshred|\\brm)[^\\n]{0,30}/var/log|journalctl[^\\n]{0,20}--vacuum|event[^\\n]{0,10}log[^\\n]{0,10}(\\bclear|\\bwipe|\\bdelet))" },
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
      // A product word ANYWHERE and a stop word ANYWHERE. "firewall" appears in
      // ordinary network records and "remove" in ordinary package records, so
      // `apt: Removing linux-firmware-image` and `admin removed firewall rule`
      // both satisfied it. The thing being stopped now has to BE the agent: a
      // service or driver name, a Defender preference, or a filter unload.
      // Narrowing it the first time dropped two real detections the efficacy
      // suite caught immediately -- `net stop "Sophos Endpoint Defense Service"`
      // and `sc config VeeamBackupSvc start= disabled`, both ransomware
      // preparation. A service-stop verb naming a security or BACKUP product is
      // its own branch now; `net stop spooler` still stays quiet.
      { field: "message", operator: "regex", value: "(?i)((stop|disabl|kill|uninstall|unload|remov|terminat)\\w{0,4}[^\\n]{0,40}\\b(windefend|msmpeng|csfalcon|cbdefense|sentinelagent|xagt|cylancesvc|amsi|wdfilter|sysmon)|(net(\\.exe)?\\s{1,3}stop|sc(\\.exe)?\\s{1,3}(stop|config)|Stop-Service|Set-Service)[^\\n]{0,70}(defender|sophos|symantec|mcafee|kaspersky|\\beset\\b|bitdefender|carbonblack|crowdstrike|falcon|sentinelone|cylance|veeam|acronis|backup|commvault)|Disable(Realtime|AntiSpy|Behavior)\\w{0,12}|TamperProtection[^\\n]{0,20}\\b0\\b|fltmc[^\\n]{0,20}unload)" },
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
      // `rubeus` and `kerberoast` removed: Rubeus requests Kerberos tickets, it
      // does not read LSASS, and "Kerberoasting Attack Detected" matches both
      // strings already. Keeping them here meant one Rubeus command line paged
      // twice under two different names.
      // Absorbs "Mimikatz Credential Dumping Activity" — the same tool list under
      // a narrower name. Also fixes a substring hazard that was already here:
      // bare `wce` matched inside ordinary words like "showcase", so it is now
      // word-bounded.
      { field: "message", operator: "regex", value: "(?i)(\\bmimikatz|\\bsekurlsa|\\blsadump|\\bhashdump|\\bpwdump|\\bgsecdump|\\bfgdump|\\bwce\\b|privilege::debug|secretsdump|\\blazagne|\\bsafetykatz|\\bpypykatz|\\bdumpert|\\bnanodump)" },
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
      // `SAM` was unanchored, so it matched INSIDE ordinary words. The AI
      // control-plane feed made that visible immediately: an MCP record reading
      // `resource=thirdparty-mcp method=sampling/createMessage` matched via the
      // `cp` of "mcp" and the `sam` of "sampling", firing a critical
      // credential-access alert on a routine protocol call. Word-bounded.
      { field: "message", operator: "regex", value: "(?i)(\\bcat|\\bless|\\bmore|\\bhead|\\btail|\\bcp|\\bscp).{0,20}(/etc/shadow|/etc/master\\.passwd|\\bSAM\\b|NTDS\\.dit)" },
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
      { field: "message", operator: "regex", value: "(?i)(\\bpsexe|\\bpaexec|\\bremcom|\\bsmbexec|\\bwmiexec|\\batexec|\\bdcomexec|crackmapexec|\\bcme\\b|evil-winrm|\\bimpacket)" },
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
      // Absorbs "Pass-the-Hash Authentication Detected", which fired on the same
      // events for the same technique under the same alert title — two criticals
      // for one attack. The union keeps this rule's tool-side branches
      // (crackmapexec -H, --hashes, the empty-LM constant) and adds the 4624
      // SHAPES Windows actually writes: Logon Type 9 via seclogo is `runas
      // /netonly`, and Type 3 NTLM with Key Length 0 is the classic signature.
      // Ordinary NTLM file-share logons carry a key length, so they stay quiet —
      // which matters, because a bare "Type 3 + NTLM" rule would alert on half
      // the logons in a Windows estate.
      { field: "message", operator: "regex", value: "(?i)(pass.the.hash|pth-winexe|sekurlsa::pth|invoke-thehash|\\bpth\\b[^\\n]{0,30}(\\bntlm|\\bhash|\\battack)|-H\\s+[a-f0-9]{32}|--hashes\\s|:[a-f0-9]{32}\\s|aad3b435b51404eeaad3b435b51404ee|NTLM[^\\n]{0,10}(\\brelay|\\bforward)|NTLM[^\\n]{0,30}hash[^\\n]{0,30}auth|Logon Type:?\\s*9\\b[^\\n]{0,200}seclogo|seclogo[^\\n]{0,200}Logon Type:?\\s*9\\b|Logon Type:?\\s*3\\b[^\\n]{0,300}Authentication Package:?\\s*NTLM[^\\n]{0,200}Key Length:?\\s*0\\b|Impacket[^\\n]{0,20}(\\bsmbexec|\\bwmiexec|\\batexec|\\bpsexec)|invoke-?(smbexec|wmiexec))" },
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
      // Every family name was an unbounded SUBSTRING, and several are ordinary
      // English: `play` matched "displayName" — so this CRITICAL rule fired on
      // EVERY successful Okta login (100/100, measured). `conti` is inside
      // "container"/"continue", `hive` inside "archive", `clop` inside "cyclops".
      // Word boundaries fix the containment cases; the families whose names are
      // still common words on their own (play, hive, akira, conti) additionally
      // require ransomware context, because a boundary alone would not save
      // "the play button" or "archive hive".
      { field: "message", operator: "regex", value: "(?i)(\\bransomware|\\bwannacry\\b|\\bpetya\\b|\\bryuk\\b|\\block ?bit\\b|\\bblackcat\\b|\\brevil\\b|ransom\\s*note|files\\s+encrypted|\\b(conti|clop|hive|akira|play)\\b[^\\n]{0,40}(\\bransom|\\bencrypt|\\.onion|\\bextortion|leak\\s*site))" },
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
      // Survivor of a three-way family. One ransomware command line — wbadmin
      // delete catalog plus two bcdedit calls — raised THREE separate criticals
      // all saying "recovery was destroyed": this rule, "Ransomware Backup
      // Catalog Deletion" and "Ransomware Inhibit System Recovery". One is right.
      //
      // Widened to the proven union first: systemstatebackup, safeboot,
      // `reagentc /disable`, `diskpart automount disable` and bcdedit-via-wmic
      // were each unique to a retired rule, and every retired alternative was
      // re-checked against this pattern before the retirements were written.
      //
      // Written with bounded `.{0,N}` rather than `[^\\n]{0,N}`: the readable form
      // came to 562 characters, over the ReDoS shape gate's 500-char cap, and a
      // rejected pattern does not error — it ships the rule enabled and dead.
      // The read-only verbs (`vssadmin list`, `wbadmin get versions`) stay quiet.
      // The bcdedit branches moved out to "Windows Boot Configuration Modified",
      // which is named for them. One `bcdedit /set recoveryenabled no` was
      // raising this rule, the BCD rule and its duplicate all at once.
      { field: "message", operator: "regex", value: "(?i)(vssadmin[^\\n]{0,40}delete[^\\n]{0,20}shadow|wmic[^\\n]{0,40}shadowcopy[^\\n]{0,20}delete|wbadmin[^\\n]{0,30}delete[^\\n]{0,30}(\\bcatalog|\\bbackup)|Windows[^\\n]{0,20}Backup[^\\n]{0,20}catalog[^\\n]{0,20}delet|Remove-VolumeShadowCopy|Win32_ShadowCopy[^\\n]{0,20}Delete|diskshadow[^\\n]{0,20}delete|reagentc[^\\n]{0,10}/disable|diskpart[^\\n]{0,20}automount[^\\n]{0,10}disable)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Recovery Destroyed - Shadow Copies, Backup Catalog or Boot Recovery",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490"],
  },

  // ── Exfiltration ───────────────────────────────────────────────────────
  {
    name: "Large Outbound Data Transfer",
    description: "Unusually large data transfer to external destination detected",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the last split family, and the one the seeder renamed by
      // ruleType rather than by number -- 'Large Outbound Data Transfer
      // (threshold)' -- which is why it hid from a sweep looking for
      // '(variant N)'. That twin was `(bytes.*out|sent.*bytes|...)` ANDed with a
      // bare `[0-9]{8,}`: ANY eight-digit number in the line. An epoch timestamp
      // is ten digits and a session id is often eight, so every firewall record
      // that said 'bytes out' and carried a timestamp raised a HIGH exfiltration
      // alert. The count now has to BE the byte count -- 1 GB on the byte forms,
      // or a GB/TB figure the vendor rendered itself. The count must be
      // ADJACENT to the verb, not merely near it: the key-value parser reorders
      // and repeats fields, so `bytes out 8120 app=ssl` comes back as
      // `bytes out 8120 time=1754913960 ...` and a `[^\n]{0,12}` gap let the
      // EPOCH TIMESTAMP of the next field supply the nine digits. Found by the
      // clean corpus, which grades against the PARSED message, not the raw line.
      { field: "message", operator: "regex", value: "(?i)((\\bbytes|\\boctets)[\\s_-]{0,3}(sent|out|xfer|transferred)\\s{0,3}[:=]?\\s{0,3}[1-9]\\d{8,}|(\\bsent|\\bout|\\begress|\\bupload)[\\s_-]{0,3}(bytes|octets)\\s{0,3}[:=]?\\s{0,3}[1-9]\\d{8,}|\\b[1-9]\\d{9,}\\s{0,3}bytes\\b|\\b[1-9][\\d.]{0,6}\\s{0,2}(\\bGB|\\bTB|\\bGiB|\\bTiB)\\b[^\\n]{0,40}(\\bout|\\bsent|\\bupload|\\begress|\\bexfil)|(\\bout|\\bsent|\\bupload|\\begress)[^\\n]{0,20}\\b[1-9][\\d.]{0,6}\\s{0,2}(\\bGB|\\bTB|\\bGiB|\\bTiB)\\b|data[^\\n]{0,4}(\\bexfil|\\bleak))" },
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
      // DoH added when the seeder-orphan sweep removed 'DNS Tunneling Detected
      // (pattern match)' -- a rule retired in SOURCE that was still running in
      // every existing install under a name the seeder invented. Retiring the
      // base name mapped it here, but this survivor did not cover the
      // DNS-over-HTTPS shape the orphan did, so the sweep would have cost one
      // event its only single-event rule. A browser using DoH normally -- which
      // Firefox and Chrome both do by default -- stays quiet: the tunnel or
      // exfil wording has to be beside it.
      { field: "message", operator: "regex", value: "(?i)(dns.{0,2}(\\btunnel|\\bexfil|\\bcovert)|\\bDoH\\b[^\\n]{0,24}(\\btunnel|\\bexfil|\\bcovert|\\bc2|\\bbeacon)|(\\btunnel|\\bexfil|\\bcovert|\\bc2)[^\\n]{0,24}\\bDoH\\b|\\biodine|\\bdnscat|\\bdns2tcp|\\bqtype[= ]*(TXT|NULL)\\b|query:\\s*[a-z0-9+/=_-]{30,}\\.|IN\\s+(\\bTXT|\\bNULL)\\s|[a-zA-Z0-9+/=-]{30,}\\.[a-z0-9.-]{2,30}\\t|long.*subdomain.*dns|named.*query.*base64)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration / C2",
    alertTitle: "DNS Tunneling Detected",
    mitreTactics: ["TA0010", "TA0011"],
    mitreTechniqueIds: ["T1048", "T1071.004"],
  },

  {
    name: "DNS Tunneling over TXT/NULL Records - Long Encoded Label",
    description:
      "A DNS query whose FIRST label is 30+ characters of encoded data, asked as TXT or NULL. Both halves are required and that is the point. 'DNS Tunneling Indicator' already covers BIND/named text logs, but its patterns assume that format throughout — `qtype[= ]*TXT` cannot match JSON's `\"qtype\":\"TXT\"`, and its long-label branch requires a literal TAB that only BIND's query log emits — so a resolver exporting JSON matched nothing at all. Matching the long label ALONE was the obvious fix and is wrong: a CDN hostname like `d1234567890abcdef1234567890abcdef.cloudfront.net` is a 32-character label and entirely ordinary, which is how a DNS rule becomes a noise cannon that gets muted before it ever catches anything. Requiring TXT/NULL alongside it is what separates chunked exfiltration from a hashed CDN name, because a CDN lookup is an A or AAAA query.",
    ruleType: "pattern_match",
    conditions: [
      // Split into two ANDed conditions rather than one pattern. Both must hold,
      // and each half stays linear on its own — a single combined pattern that
      // sandwiched the two around a wildcard is the shape the ReDoS gate
      // rejects, and a rejected pattern is a rule that silently never runs.
      // BOTH spellings, and that is the whole lesson of this rule. A JSON DNS
      // line does not reach a rule as JSON: parseLogLine normalises it to
      // `src=... dns_query=... qtype=TXT ...`, and rule conditions read
      // log.message with no access to the raw payload. A pattern written against
      // the wire format therefore matches in a fixture built from raw lines and
      // never fires on a single real event. The JSON form is kept because the
      // structured ingest path passes an explicit message through unparsed.
      { field: "message", operator: "regex", value: "(?i)(?:\"(?:dns_)?query\"\\s*:\\s*\"|\\b(?:dns_)?query=)[a-z0-9+/=_-]{30,}\\." },
      { field: "message", operator: "regex", value: "(?i)(?:\"q(?:type|uery_type)\"\\s*:\\s*\"(?:\\bTXT|\\bNULL)\"|\\bq(?:type|uery_type)=(?:\\bTXT|\\bNULL)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration / C2",
    alertTitle: "DNS Tunneling Detected - Encoded Data in TXT Query",
    mitreTactics: ["TA0010", "TA0011"],
    mitreTechniqueIds: ["T1048.003", "T1071.004"],
  },

  // ── Reconnaissance ─────────────────────────────────────────────────────
  {
    name: "Port Scan Detected",
    description: "Rapid connection attempts to multiple ports from single source",
    ruleType: "threshold",
    conditions: [
      // `connection\s+(refused|reset)` removed. One refused connection is a
      // closed port, which every load balancer, health check and mistyped
      // hostname produces continuously — it was the single broadest branch in
      // this rule and it described normal TCP, not a scan. Absorbed zmap,
      // unicornscan and netdiscover from "Network Enumeration - nmap /
      // Masscan", which is withdrawn into this rule.
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(\\bport\\s?scan|SYN\\s+scan|SNORT_PORTSCAN|snort[^\\n]{0,20}portscan|PortScan[^\\n]{0,20}from|IDS[^\\n]{0,20}port[^\\n]{0,20}scan[^\\n]{0,20}alert)" },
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
      // Stopped claiming golden tickets, silver tickets and kerberoasting as its
      // own — it listed all three, so it fired a fourth CRITICAL on every one of
      // them. Pass-the-ticket is a ticket MOVED between hosts, and the evidence
      // for that is a ticket artefact on disk (.kirbi, .ccache), a klist export,
      // or Rubeus being handed a ticket to inject.
      { field: "message", operator: "regex", value: "(?i)(pass.the.ticket|\\bPtT\\b|kerberos[^\\n]{0,24}ticket[^\\n]{0,24}(\\bstolen|\\breused|\\breplay|\\bimported|\\binjected)|klist[^\\n]{0,20}(\\bpurge|\\bexport)|\\.kirbi\\b|\\.ccache\\b|ticket[^\\n]{0,10}(\\bdump|\\bexport)[^\\n]{0,20}(\\bbase64|\\bkirbi)|Rubeus[^\\n]{0,20}(\\bptt|/ticket:))" },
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
      { field: "message", operator: "regex", value: "(?i)(DCOM.*(\\blateral|remote.exec|\\bMMC20|ShellWindows|ShellBrowserWindow)|dcomcnfg.*remote|impacket.*dcom)" },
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
      { field: "message", operator: "regex", value: "(?i)(smb.*(ADMIN\\$|C\\$|IPC\\$)|\\\\\\\\\\\\\\\\.*\\\\(\\bADMIN|C)\\$|net\\s+use.*(\\bADMIN|\\bIPC))" },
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
    name: "SAM / NTDS Database Access",
    description: "Unauthorized access to SAM or NTDS.dit credential stores",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of FOUR rules that all read `reg save HKLM\SAM`, all critical.
      // Also drops `SAM.*access` — "SAM" followed by "access" anywhere in a line
      // is not evidence of anything; the registry path and the dump verbs are.
      { field: "message", operator: "regex", value: "(?i)(reg(\\.exe)?[^\\n]{0,20}save[^\\n]{0,40}HKLM[\\\\/](SAM|SYSTEM|SECURITY)|reg(\\.exe)?[^\\n]{0,20}export[^\\n]{0,40}HKLM[\\\\/](SAM|SECURITY)|(\\bvss|volume shadow|shadow copy)[^\\n]{0,60}\\bSAM\\b|registry[^\\n]{0,20}hive[^\\n]{0,20}(\\bextract|\\bdump)|SAM[^\\n]{0,10}(\\bhive|\\bdatabase)[^\\n]{0,20}(\\bdump|\\bextract|\\bcop))" },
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
    name: "Registry Run Key Persistence",
    description: "Modification of registry run keys used for persistence",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 3 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:((?:registry value set|reg(?:\\.exe)?\\s+add|set-itemproperty|new-itemproperty|regsetvalue)[^\\n]{0,160}CurrentVersion[^\\n]{0,40}(\\bRun|\\bWinlogon)|HK(CU|LM)[^\\n]{0,80}CurrentVersion\\\\(Run\\\\|Winlogon\\\\(\\bShell|\\bUserinit))|\\bregistry\\b[^\\n]{0,20}\\brun\\b[^\\n]{0,10}\\bkey\\b[^\\n]{0,30}(\\bcreat|\\badd|\\bset|\\bwrit)))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Registry Run Key Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.001"],
  },

  // ── Defense Evasion ────────────────────────────────────────────────────
  {
    name: "AMSI / ETW Bypass Attempt",
    description: "Attempt to bypass Antimalware Scan Interface or Event Tracing for Windows",
    ruleType: "pattern_match",
    conditions: [
      // A substring bug with a nasty outcome. `etw.*disable` matched "N-etw-ork
      // Address … not disabled", so a TERMINATED EMPLOYEE'S LOGON was reported
      // as an AMSI bypass — critical severity, entirely the wrong incident, and
      // the real finding (a leaver whose account was never disabled) went to
      // nobody. `etw` is only ever a token, never a fragment.
      // Survivor of FIVE rules that were one detection written five times: "AMSI
      // Bypass Attempt", "AMSI Bypass Detected", "AMSI Bypass Attempt Detected"
      // and "AMSI Bypass Technique Detected" all fired on the same 4104 line.
      // The duplication had never shown up because four of the five were built
      // out of `AMSI.*bypass.*detect` phrasings and none of them fired — two
      // rules that never fire never co-fire. Rewriting one of them on real
      // evidence is what made the other four visible. This is the union: it also
      // keeps the ETW half, which is the one thing the others did not cover.
      { field: "message", operator: "regex", value: "(?i)(amsiInitFailed|\\bAmsiUtils\\b|AmsiScanBuffer|amsiContext[^\\n]{0,20}(disabl|corrupt|null)|amsi\\.dll[^\\n]{0,40}(patch|unhook|hook|bypass|VirtualProtect|WriteProcessMemory)|\\bAMSI\\b[^\\n]{0,20}(bypass|tamper|forcibly disabled)|AmsiEnable[^\\n]{0,20}(0x0\\b|=\\s{0,2}0\\b)|amsi[^\\n]{0,20}provider[^\\n]{0,20}unload|\\bETW\\b[^\\n]{0,20}(\\bdisabl|\\bpatch|\\bunhook|\\bbypass)|EtwEventWrite[^\\n]{0,20}patch)" },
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
      { field: "message", operator: "regex", value: "(?i)(uac.*bypass|\\bfodhelper|eventvwr.*hijack|sdclt.*hijack|computerdefaults.*bypass|cmstp.*uac|\\bbypassuac)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "UAC Bypass Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1548.002"],
  },

  // ── Command & Control ──────────────────────────────────────────────────
  {
    name: "Cobalt Strike Beacon Indicator",
    description: "Network or process indicators matching Cobalt Strike C2 beacon patterns",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of 2 rules that all fired on each other's constructed
      // records. A library-wide multiplicity sweep found them: the alert bench
      // only measures rules a SCENARIO reaches, and none of these had one, so
      // the duplication cost nothing until the signal arrived. The naive union
      // of their patterns overflowed the 500-char shape ceiling -- because
      // near-duplicates repeat each other -- so this is written out by hand,
      // and the shared evidence collapsing makes it shorter AND better than any
      // single member was. Invariant 786 caught the first attempt dropping two
      // indicators the retired twins carried (`msf…beacon`, `malleable…c2`): a
      // fold that quietly loses an IOC is strictly worse than the duplication
      // it was meant to fix, so both are restored here. The same audit later
      // found two MORE dropped indicators (`beacon … watermark`, `beacon …
      // sleep/jitter` — the rule-fixtures corpus and the alias-consolidation
      // gate both encode them): restored as one beacon-anchored branch, so a
      // bare "watermark"/"jitter" in an unrelated record stays quiet.
      { field: "message", operator: "regex", value: "(?i)(cobalt\\s?strike|\\bbeacon\\.(dll|exe|x64|smb)\\b|\\bbeacon\\b[^\\n]{0,30}(watermark|sleep|jitter)|\\bteamserver\\b|msf[^\\n]{0,20}beacon|malleable[^\\n]{0,20}c2|c2profile|c2\\.profile|\\\\\\\\\\.\\\\pipe\\\\(msagent|postex|status|mojo)_[0-9a-f]{2,}|jquery-3\\.3\\.[12]\\.min\\.js[^\\n]{0,40}(POST|/submit\\.php|/pixel)|(/pixel\\.gif|/submit\\.php|/updates\\.rss|/__utm\\.gif)[^\\n]{0,60}(MSIE|Mozilla/4)|\\bartifact(32|64)?\\.exe\\b|rundll32[^\\n]{0,40}\\.dll,?\\s?(StartW|ReflectiveLoader))" },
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
      { field: "message", operator: "regex", value: "(?i)(\\bbeacon|c2.*callback|heartbeat.*external|periodic.*connection|check.in.*C2)" },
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
      { field: "message", operator: "regex", value: "(?i)(vpn.*(auth.*fail|login.*fail|\\brejected|\\bdenied)|ssl.*vpn.*fail|anyconnect.*fail|globalprotect.*fail)" },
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
      // A leading \b with no TRAILING one does not scope a short token: `\bESC8`
      // matches the ticket id ESC81042, `\bzmap` matches zmap1042, `\bphish`
      // matches phish1042. Found by embedding each rule's own shortest satisfying
      // string mid-word in ordinary log lines — the alphanumeric counterpart to
      // the integer-collision audit, which asks the same question about numbers.
      { field: "message", operator: "regex", value: "(?i)(\\bphish(ing|ed|er|es)?\\b|malicious[^\\n]{0,20}url|blocked[^\\n]{0,20}url[^\\n]{0,20}click|safelinks[^\\n]{0,20}detonation|url[^\\n]{0,20}reputation[^\\n]{0,20}malicious|email[^\\n]{0,20}link[^\\n]{0,20}clicked[^\\n]{0,20}threat)" },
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
      // Survivor of FOUR rules that all fired on one SharpHound run. Splitting
      // "a named tool ran" from "someone enumerated the directory" adds an alert
      // without adding information here — unlike LSASS, where the tool name and
      // the memory access are genuinely separate evidence, SharpHound IS the
      // enumeration. One technique, one finding, carrying the union of all four.
      { field: "message", operator: "regex", value: "(?i)(bloodhound(\\.py)?|\\bsharphound|\\badrecon|\\bADExplorer|neo4j[^\\n]{0,20}(\\bdomain|\\bbloodhound)|ldap[^\\n]{0,20}(\\benum|\\bdump)|ldapsearch[^\\n]{0,80}objectClass|LDAP[^\\n]{0,20}objectclass=\\*|ldap[^\\n]{0,30}(\\bsearch|\\bquery)[^\\n]{0,20}samAccountName|Get-ADUser[^\\n]{0,20}-Filter|net\\s+user[^\\n]{0,20}/domain|SamrQueryInformationGroup|LDAP[^\\n]{0,20}GroupMemberships[^\\n]{0,20}batch|389[^\\n]{0,20}(\\bbulk|\\blarge)[^\\n]{0,20}(\\bquery|\\bresponse))" },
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

  // ── Reconnaissance ─────────────────────────────────────────────────────
  // ── Reconnaissance ─────────────────────────────────────────────────────
  {
    name: "Network Enumeration - nmap / Masscan",
    description: "Detects active network scanning tools targeting internal systems",
    ruleType: "pattern_match",
    conditions: [
      // Briefly withdrawn into "Port Scan Detected" as a duplicate, and put
      // back: that rule is a THRESHOLD rule (10 firewall denies in 2 minutes),
      // so folding this one into it converted "alert the moment a scanner is
      // named" into "alert after the tenth deny". A named scanner is conclusive
      // on a SINGLE event and has to page on sight, which is why the two rules
      // co-exist — the duplication was the bare tool names appearing in both,
      // and those now live only here.
      //
      // A pattern rule must never be folded into a threshold rule. The
      // alert-multiplicity bench caught it because its detected-event count is
      // measured over single-event rules only; the efficacy gate did not,
      // because it counts a threshold rule as coverage.
      { field: "message", operator: "regex", value: "(?i)(\\bnmap|\\bmasscan|\\bzmap\\b|unicornscan|netdiscover)[^\\n]{0,60}(\\bscan|\\bprobe|\\bdiscover|\\bsweep|-sS\\b|-sV\\b|-sU\\b|-p\\d)" },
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
      { field: "message", operator: "regex", value: "(?i)(\\bnetstat|ss\\s+-t|ss\\s+-u|lsof\\s+-i).{0,60}(\\btcp|\\budp|\\blisten)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Service Discovery Activity",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1049"],
  },
  {
    // Nothing in the library saw a host sweep. Port-scan rules key on the
    // FIREWALL's view (many denies from one source), which never sees a sweep
    // run from a machine we already own, and the nmap rule wants the word
    // "scan" next to the tool name. So `for /L %i in (1,1,254) do @ping` — the
    // first thing a foothold does — was silent on the endpoint that ran it.
    //
    // The discriminator is ITERATION, not ICMP. A ping is a help-desk keystroke;
    // a ping in a counted loop, an fping -g range, nmap -sn, or 1..254 piped
    // into Test-Connection is a sweep. Every branch requires the loop.
    name: "Host Discovery Sweep from an Endpoint",
    description: "Detects subnet-wide host discovery run from a managed endpoint — a counted ping loop, fping -g, nmap -sn, netdiscover or a PowerShell Test-Connection range.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(for\\s+/L\\s+%+\\w+\\s+in\\s*\\([^)]{0,30}\\)[^\\n]{0,80}ping|ping[^\\n]{0,40}(10|172|192)\\.[0-9.]{1,12}%+\\w|fping\\s+(-g|-f)|nmap[^\\n]{0,20}-sn|netdiscover|(Test-Connection[^\\n]{0,60}(1\\.\\.[0-9]{2,}|\\bForEach)|1\\.\\.[0-9]{2,}[^\\n]{0,80}Test-Connection)|arp\\s+-a[^\\n]{0,40}(\\||>)[^\\n]{0,40}(\\bfindstr|\\bgrep|Out-File)|(\\bnbtstat|\\bnbtscan)\\s+-[Aa]\\b[^\\n]{0,60}(\\bfor|\\bfor\\b|%%|\\$i)|\\b(ping|icmp)\\s+sweep\\b|sweep[^\\n]{0,10}(\\bscan|of[^\\n]{0,6}subnet))" },
    ],
    ruleLogic: { threshold: 1, groupBy: "hostname" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Subnet Host Discovery Sweep",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1018"],
  },

  // ── Insider Threat / Behavioral ────────────────────────────────────────
  {
    name: "Off-Hours Access to Sensitive Systems",
    description: "Privileged access to sensitive data or systems detected outside business hours",
    ruleType: "pattern_match",
    conditions: [
      { field: "level", operator: "equals", value: "info" },
      { field: "message", operator: "regex", value: "(?i)(\\blogin|authenticated|access.granted|session.created)" },
    ],
    ruleLogic: { threshold: 1, timeCondition: "outside_business_hours" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Insider Threat",
    alertTitle: "Off-Hours System Access",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1078"],
    // DISABLED: `timeCondition: outside_business_hours` has no reader in the
    // correlation engine, so with threshold:1 this fired on EVERY info-level
    // login regardless of the hour — a false-positive storm during business
    // hours, the exact opposite of the rule's intent. Ship disabled until a
    // per-tenant business-hours/timezone gate exists.
    isEnabled: false,
  },
  {
    name: "Bulk File Download / Data Staging",
    description: "Large number of file downloads or data staging activity from a single user",
    ruleType: "threshold",
    conditions: [
      // Two bugs in one pattern, both found by tools/rule-verification-ledger.mjs
      // flagging this rule as counting benign traffic toward its 50-per-user
      // window. (1) A bare `download` matched `C:\Users\<who>\Downloads\`, so
      // every Sysmon FileCreate under the default folder was staging evidence.
      // (2) The stems were exact, so "archivING customer DATA" and "copIED 900
      // documents" — the actual wording of real staging — did NOT match. It was
      // simultaneously too broad on paths and too narrow on verbs.
      { field: "message", operator: "regex", value: "(?i)((?<![\\\\/])\\b(?:download(?:ed|ing|s)?|export(?:ed|ing|s)?|archiv(?:e|ed|ing)|compress(?:ed|ing)?|stag(?:e|ed|ing)|cop(?:y|ied|ying))\\b(?![\\\\/])|\\.zip\\b)[^\\n]{0,50}\\b(file|data|document|record)s?\\b" },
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
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(\\brdp|remote.desktop|terminal.serv).{0,60}(\\bfail|\\berror|\\bdenied|\\binvalid|\\brejected))|(?:(RDP.*brute.*force|DPT=3389.*brute|DPT=3389.*BLOCK.*brute|UFW.*BLOCK.*3389|rdp.*brute.*force.*attack|port.*3389.*brute.*force))" },
    ],
    ruleLogic: { threshold: 10, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Brute Force",
    alertTitle: "RDP Brute Force Attack",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.003","T1110.001"],
  },
  {
    name: "RDP from Unusual Country",
    description: "RDP connection from geographic location not typical for the organization",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\brdp|remote.?desktop|terminal.?serv|termservice|logon\\s*type:?\\s*(10|7)\\b|\\bmstsc\\b|port\\s*3389|:3389\\b)" },
    ],
    ruleLogic: { threshold: 1, geoFilter: "unusual_country" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "RDP Login from Unusual Country",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.001"],
    // DISABLED: `geoFilter: unusual_country` has no reader in the correlation
    // engine, so with threshold:1 this fired a HIGH alert on EVERY successful
    // RDP session (normal in-office logons included). Geo scoping needs GeoIP +
    // per-org baseline the flat-AND correlator doesn't have; ship disabled until
    // the geo subsystem wires it in.
    isEnabled: false,
  },

  // ── Malware / Ransomware Additional ────────────────────────────────────
  {
    name: "Tor Exit Node Communication",
    description: "Network communication to or from known Tor exit nodes",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(tor.exit|onion.relay|tor.proxy|torproject\\.org|hidden.service))|(?:(tor[^\\n]{0,20}exit[^\\n]{0,20}node|\\btorbrowser|torproject\\.org|\\btor2web\\b|(?:\\d[\\d.]{6,14}[:\\/]|:|->|\\b(?:d(?:e?st)?_?port|port|dpt)\\s*[=: ]\\s*)(?:9001|9050|9150)\\b))" },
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
      // A leading \b with no TRAILING one does not scope a short token: `\bESC8`
      // matches the ticket id ESC81042, `\bzmap` matches zmap1042, `\bphish`
      // matches phish1042. Found by embedding each rule's own shortest satisfying
      // string mid-word in ordinary log lines — the alphanumeric counterpart to
      // the integer-collision audit, which asks the same question about numbers.
      // Survivor of FOUR cryptomining rules, all high, all reading the same miner
      // names and pool hosts. Unlike the LSASS pair there is no behaviour /
      // signature split worth preserving here — "XMRig Monero Miner Detected" was
      // simply a narrower copy of this list. One finding, one alert.
      { field: "message", operator: "regex", value: "(?i)(\\bxmrig\\b|\\bcgminer\\b|\\bnbminer\\b|\\bethminer\\b|phoenixminer|\\bgminer\\b|\\bminerd\\b|\\bcpuminer\\b|\\bnicehash\\b|\\bcoinhive\\b|cryptonight|t-rex[^\\n]{0,10}miner|stratum\\+(tcp|ssl)|(pool\\.(\\bsupportxmr|\\bminexmr)|xmrpool\\.eu|nanopool\\.org|2miners\\.com|ethermine\\.org|f2pool\\.com|miningpoolhub|donate\\.v2\\.xmrig)\\b|mining[^\\n]{0,10}pool[^\\n]{0,20}(\\bconnect|\\bhashrate|\\bshare)|monero[^\\n]{0,20}(\\bmine|\\bminer|\\bhashrate))" },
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
      // `POST` within 80 characters of `.aspx` is not an upload -- it is how every
      // ASP.NET form on earth submits, and `.jsp` and `.php` are the same story.
      // Surfaced by the MOVEit cluster on the multiplicity bench (four alerts on
      // one webshell drop), but the cost is much wider than duplication: any
      // company running an intranet on ASP.NET got a HIGH malware alert on every
      // form submission. The extension now has to be on a FILENAME -- a multipart
      // filename=, a path the server says it stored, or a WebDAV PUT.
      { field: "message", operator: "regex", value: "(?i)((filename\\s*=\\s*\"?[^\"\\n]{0,80}|stored[\\s_-]{0,3}as[\\s:]{0,3}|saved[\\s_-]{0,3}to[\\s:]{0,3}|upload\\w{0,3}[\\s:]{0,3})[^\\n\"]{0,80}\\.(exe|bat|cmd|ps1|vbs|hta|msi|dll|scr|pif|lnk|wsf|jar|php|asp|aspx|jsp|jspx|war)\\b|\\bPUT\\b[^\\n]{0,80}\\.(exe|bat|cmd|ps1|vbs|hta|msi|scr|php|asp|aspx|jsp|jspx|war)(\\s|$|\"|\\?)|multipart/form-data[^\\n]{0,200}filename[^\\n]{0,60}\\.(exe|bat|cmd|ps1|vbs|hta|msi|dll|scr|php|asp|aspx|jsp|war)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Suspicious File Upload",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1608"],
  },
  {
    // Found by running the parser-fidelity corpus through the live engine after
    // the Zeek files.log fix: a PE binary pulled over HTTP (setup.exe,
    // application/x-dosexec, md5+sha1 recorded) reached the engine with every
    // field intact and matched NOTHING. The library covered executables being
    // UPLOADED and executables being RUN, but never the transfer itself.
    //
    // Anchored on `mime=` deliberately. That token is emitted only by parsers
    // that identified the CONTENT of a transferred file (Zeek files.log today),
    // so the rule cannot be tripped by the constant background chatter of
    // endpoint logs naming .exe paths. Coverage is therefore as wide as the
    // sensors that report file MIME types and no wider — stated here rather
    // than implied by a broader-sounding name.
    //
    // Severity is medium on purpose: software distribution moves executables
    // over HTTP legitimately all day. The value is the pivot — filename, MIME
    // and hashes are on the alert, so threat-intel matching and retro-hunting
    // have something to join on.
    name: "Executable Binary Transferred Over the Network",
    description: "A sensor that inspects file content observed an executable binary (PE/ELF/Mach-O) crossing the network. Benign for software distribution; the alert exists to surface the filename and hashes for IOC matching.",
    ruleType: "pattern_match",
    conditions: [
      // Two spellings of the same evidence. Zeek files.log reports the MIME
      // type it identified; Suricata's fileinfo records report libmagic's
      // description ('PE32 executable (GUI) Intel 80386'). Both are
      // content-identification output from a sensor that inspected the bytes —
      // neither can be produced by a log merely NAMING a .exe.
      { field: "message", operator: "regex", value: "(?i)(mime=application/(x-dosexec|x-msdownload|vnd\\.microsoft\\.portable-executable|x-executable|x-elf|x-sharedlib|x-mach-binary|x-ms-shortcut)|magic=\"(\\bPE32|MS-DOS executable|ELF (32|64)-bit|Mach-O))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Malware",
    alertTitle: "Executable Binary Transferred Over the Network",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1105"],
  },
  {
    // "EDR High-Confidence Malware Detection" gates on `source` matching a
    // hard-coded vendor list (CrowdStrike|SentinelOne|Carbon Black|Defender
    // ATP|Cortex XDR). Running the parser corpus through the live engine showed
    // what that costs: a Cylance quarantine of crack.exe and an Elastic
    // Endpoint malware PREVENTION alert — both fully parsed, both carrying a
    // SHA256 — matched no rule at all, because their vendor is not on the list.
    // A vendor allowlist is a maintenance treadmill that fails silently, and
    // "silently" is the problem: nobody notices the rule that stopped covering
    // a product.
    //
    // This one reads the platform's OWN normalization instead: `category` AND
    // `action` (which normalizeAction folds to the canonical block/quarantine
    // buckets). It
    // fires when any security product reports that it stopped malware, whoever
    // makes it — including vendors added after this rule was written.
    name: "Endpoint Security Product Blocked Malware",
    description: "A security product reported that it blocked or quarantined malware, read from the normalized category and verdict rather than a vendor allowlist — so it covers EDR vendors the library has no specific rule for.",
    ruleType: "pattern_match",
    conditions: [
      // The category list was written from an assumption about what the parsers
      // emit — the comment above used to assert "malware/ransomware/edr" — and
      // that assumption was never checked. `endpoint` is what 63 parsers
      // actually set, including CrowdStrike and Microsoft Defender, and it was
      // NOT in this list; `ransomware` was, and no parser emits it. So the rule
      // that is supposed to fire whenever an endpoint product stops malware
      // matched none of the five biggest EDR products.
      //
      // TRADE-OFF, stated rather than hidden: `endpoint` is broader than the
      // rule's title. Paired with a block/quarantine verdict it will also match
      // a device-control block (a USB refused), which is not malware. That is
      // accepted deliberately — a rule that fires on some adjacent endpoint
      // preventions is worth more than one that fires on nothing at all — and
      // it is the reason the categories are listed explicitly here instead of
      // being widened to every value a parser might emit.
      { field: "category", operator: "regex", value: "(?i)^(\\bmalware|\\bransomware|\\bedr|\\bendpoint|endpoint-security|endpoint_protection|\\bantivirus)$" },
      { field: "action", operator: "regex", value: "(?i)^(\\bblock|\\bquarantine)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Endpoint Security Product Blocked Malware",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },

  // ── Identity & Privilege ────────────────────────────────────────────────
  {
    name: "Service Account Interactive Login",
    description: "Service account used for interactive login (unusual behavior indicating compromise)",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(svc_|service.account|svc\\.|_svc)[^\\n]{0,80}(logon\\s*type\\s*[:=]?\\s*(2|10|11)\\b|interactive\\s+logon|console\\s+logon|rdp\\s+logon))|(?:(svc_|sa_|service.account)[^\\n]{0,80}(logon\\s*type\\s*[:=]?\\s*(2|10|11)\\b|interactive\\s+log(on|in)|console\\s+log(on|in)|rdp\\s+log(on|in)))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Abuse",
    alertTitle: "Service Account Interactive Login",
    mitreTactics: ["TA0001","TA0006"],
    mitreTechniqueIds: ["T1078.003","T1078.002"],
  },
  {
    name: "Admin Account Created Outside Business Hours",
    description: "Administrative account created during off-hours may indicate unauthorized access",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(new.user|\\buseradd|net user.*\\/add|(?:^|Event\\s?ID\\D{0,4})4720\\b).{0,100}(\\badmin|\\broot|\\bprivileged|domain.admin)" },
      // Named for a clock it never read: nothing in this rule tested when the
      // account was created, so it fired on every privileged account creation
      // at any hour. The hour range is the one its sibling "Sensitive File
      // Access After Business Hours" already uses — 19:00-06:59 read out of the
      // message timestamp. Approximate by nature (it needs the line to carry a
      // time), and far better than a name that promises a check and performs
      // none.
      { field: "message", operator: "regex", value: "(?i)\\b(19|2[0-3]|0[0-6]):[0-5]\\d:[0-5]\\d\\b" },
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
      { field: "message", operator: "regex", value: "(?i)(new.user|\\buseradd|net user.*\\/add|(?:^|Event\\s?ID\\D{0,4})4720\\b|account.created)" },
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
      { field: "message", operator: "regex", value: "(?i)(forward.rule|inbox.rule|mail.forwarding|\\bredirectTo|ForwardingSmtpAddress).{0,100}(\\bexternal|@(?!company))" },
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
    name: "LOLBin - RunDLL32 Suspicious Execution",
    description: "RunDLL32 executing from unusual paths or with suspicious arguments",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the rundll32 pair — two rules, same sub-technique, same
      // severity, both firing on one command line. The union also adds the
      // masquerade case (a DLL delivered as .png/.tmp/.dat), and narrows the UNC
      // branch to a UNC path ending in .dll: `printui.dll,PrintUIEntry /n
      // \\prn01\HP` is a printer being installed, not an attack.
      { field: "message", operator: "regex", value: "(?i)(rundll32(\\.exe)?[^\\n]{0,200}(javascript:|vbscript:|https?:|\\\\\\\\[^\\n]{0,80}\\.dll|advpack\\.dll[^\\n]{0,40}LaunchINFSection|\\bieadvpack|syssetup\\.dll|shell32\\.dll[^\\n]{0,40}ShellExec_RunDLL|url\\.dll[^\\n]{0,20}OpenURL|pcwutl\\.dll|zipfldr\\.dll[^\\n]{0,20}RouteTheCall)|rundll32[^\\n]{0,120}\\.(\\btmp|\\bdat|\\bpng|\\bjpg|\\btxt|\\blog|\\bbin),\\s*\\w)" },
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
      // A bare `\bSSRF\b` matched "/docs/ssrf-training-slides.pdf" — and a
      // Confluence page titled SSRF, and every security-awareness deck. A WAF
      // naming SSRF in its VERDICT is real evidence; the acronym on its own is
      // a word. It now needs the verdict context on one side or the other.
      // `(localhost|127.0.0.1|file://).{0,200}(http|request|fetch|url|uri)` -- in
      // practice, the letters "uri" within 200 characters of "localhost". An MCP
      // agent reading `uri=file:///srv/docs/handbook.md` matched it. The
      // observable is a request PARAMETER whose VALUE points at the cloud
      // metadata service, at loopback, or at a non-HTTP scheme -- and a health
      // check FROM 127.0.0.1 is not a request TO it.
      { field: "message", operator: "regex", value: "(?i)([?&][a-z_]{0,16}(url|uri|target|dest|redirect|src|feed|proxy|callback|host)\\s{0,2}=\\s{0,2}[^\\n\"&\\s]{0,20}(169\\.254\\.169\\.254|metadata\\.google\\.internal|127\\.0\\.0\\.1|\\blocalhost|\\[::1\\]|0\\.0\\.0\\.0|file:|dict:|gopher:|ldap:)|(169\\.254\\.169\\.254|metadata\\.google\\.internal)[^\\n]{0,60}(latest/meta-data|computeMetadata|instance/service-acc)|\\bSSRF\\b[^\\n]{0,24}(attempt|block|detect|payload|attack)|(block|deny|alert|waf)[^\\n]{0,24}\\bSSRF\\b|server[\\s_-]side[\\s_-]request[\\s_-]forger)" },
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
      { field: "message",       // Bare "/etc/shadow" / "/proc/self" fired on ANY log naming those paths — an
      // auditd type=PATH record, a monitoring agent reading /proc/self/status, a
      // config-management run. None of those is a Local File Inclusion, and the
      // alert title sent the analyst hunting a web attack that never happened.
      // `\.\.\\.` was equally loose: it matched "..\m" inside a rundll32
      // command line. An LFI needs a traversal SEQUENCE, an encoded one, a null
      // byte, or the sensitive path arriving as a REQUEST PARAMETER.
      //
      // The parameter branch anchors on the value's FIRST characters. A draft
      // that allowed the slash anywhere within 10 characters matched
      // "?page=2 HTTP/1.1" — every paginated URL on the internet — and the
      // false-positive gate caught it at 100/100 before it shipped.
operator: "regex", value: "(?i)(\\.\\./|%2e%2e%2f|%2e%2e/|\\.\\.%2f|\\.\\.\\\\\\.\\.|%252e%252e|\\.\\.%5c|%00|[?&][a-z0-9_]{1,32}=[^&\\s\\n]{0,40}(/etc/(\\bpasswd|\\bshadow)|/proc/self)|[?&](file|page|template|include|path|doc|document|folder|root)=(\\.\\.|/[a-z]|%2e|%2f))" },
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
      // The rule is named "in Web Request" but had NOTHING requiring a web
      // request, so it ran against every log on the box. Combined with the
      // shell-metacharacter pattern below that made it fire a CRITICAL on
      // ordinary sudo, which formats as
      //   sudo: user : TTY=pts/0 ; PWD=/home/user ; USER=root ; COMMAND=…
      // — "; PWD=" matched `;\s*pwd`, case-insensitively. Every sudo line on
      // every Linux host in the estate, 100/100 measured by
      // tools/bench-false-positives.ts, at the highest severity the product has.
      // The parameter branch now needs a QUERY STRING marker. Without it,
      // "pg_dump --file=/backups/app.dump" — an ordinary CLI flag — matched, and
      // the nightly backup raised a HIGH LFI. A traversal sequence keeps its own
      // branch, so nothing that is actually an LFI depends on this one.
      { field: "message", operator: "regex", value: "(?i)(\\bHTTP/[0-9]|\\b(GET|POST|PUT|PATCH|DELETE|HEAD)\\s+/|\\brequest_uri\\b|\\bcs-uri\\b|\\buser[-_]agent\\b|\\bquery_string\\b|\\?[a-z0-9_]{1,32}=)" },
      // `(?!\s*=)` after each token: a shell metacharacter followed by NAME= is a
      // key/value pair (sudo's "; PWD=", "; ID=", syslog KV), not a chained
      // command. An injected command is followed by an argument or a delimiter,
      // never by an equals sign.
      { field: "message", operator: "regex", value: "(?i)(;\\s*(\\bls|\\bcat|\\bwhoami|\\bid|\\bpwd|\\buname|\\becho|\\bcurl|\\bwget|\\bbash|\\bsh|\\bcmd)\\b(?!\\s*=)|\\|\\s*(\\bls|\\bcat|\\bwhoami|\\bid)\\b(?!\\s*=)|&&\\s*(\\bls|\\bcat|\\bwhoami|\\bid)\\b(?!\\s*=)|`[^`\\n]{0,80}whoami|\\$\\([^)\\n]{0,80}whoami)" },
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
      { field: "message",       // "ingress" matched RevokeSecurityGroupIngress too, so CLOSING an
      // internet-exposed port raised a HIGH saying it had been opened. Third rule
      // found firing on remediation — an S3 rule fired on making a bucket private
      // and an IAM rule on revoking admin. The negative lookahead makes the
      // grant/revoke distinction explicit.
operator: "regex", value: "(?i)^(?!.*(Revoke|Delete|Remove)\\w{0,24}(Ingress|Egress|Rule|SecurityGroup)).*(Authorize\\w{0,20}Ingress|security.?group|firewall.?rule|\\bNSG\\b|\\binbound|\\bingress)" },
      { field: "message", operator: "regex", value: "(?i)(0\\.0\\.0\\.0/0|::/0|\\bany\\b.{0,12}(\\bsource|\\bsrc)|source.{0,12}\\bany\\b|allow.{0,10}(\\ball|\\bany)|permit.{0,10}(\\ball|\\bany))" },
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
      // Survivor of FOUR DCSync rules (this, a "Domain Replication Request"
      // twin, and "DCSync Attack Detected" which shipped twice) — one technique,
      // four criticals on one 4662. The union keeps every real observable: the
      // extended-right GUIDs 1131f6aa/1131f6ad, the DRSUAPI call, and the tool
      // names. `dcsync` is word-bounded so it cannot match inside another token.
      //
      // The first version of this union shipped DOUBLE-ESCAPED — `\\b4662\\b` in
      // the source, which the engine reads as a literal backslash. It compiled,
      // passed the ReDoS shape gate, and matched nothing at all. Two efficacy
      // scenarios failed on the next run, which is the entire reason they exist:
      // a pattern that compiles is not a pattern that works.
      //
      // A second gap the same run exposed: Windows renders the extended right in
      // two forms. The GUID-bearing 4662 is one; a collector that resolves the
      // GUID writes "Properties: Replicating Directory Changes All" and no GUID
      // at all. Only the twin being folded away had covered that spelling.
      { field: "message", operator: "regex", value: "(?i)(DS-Replication-Get-Changes(-All)?|Replicating Directory Changes|GetNCChanges|replicateSingleObject|\\bdrsuapi|\\b4662\\b[^\\n]{0,400}1131f6a[ad]|1131f6a[ad][^\\n]{0,200}(\\breplicat|4662)|(\\bmimikatz|\\blsadump)[^\\n]{0,20}::?dcsync|\\bdcsync\\b|impacket[^\\n]{0,20}secretsdump)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "DCSync Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.006"],
  },

  // ── Persistence Mechanisms ────────────────────────────────────────────────────
  {
    name: "Service Installed - Suspicious Binary",
    description: "New Windows service created pointing to temp directory or remote path",
    ruleType: "pattern_match",
    conditions: [
      // Not a consolidation — a substring bug. `sc.*create` matched
      // "s-c-htasks.exe /create", so EVERY suspicious scheduled task also raised
      // "Service Installed - Suspicious Binary", with the wrong persistence
      // mechanism named on it. The service verbs are now word-bounded.
      { field: "message", operator: "regex", value: "(?i)((\\bsc\\.exe\\b|\\bsc\\s+[^\\n]{0,24}create\\b|New-Service|\\b7045\\b|service\\s+install)[^\\n]{0,200}(\\btemp|\\bappdata|%public%|\\\\Users\\\\Public|programdata|http:|\\\\\\\\|binpath[^\\n]{0,20}(\\bcmd|\\bpowershell))|(New-Service|\\b7045\\b)[^\\n]{0,200}(\\bunsigned|\\bunquoted))" },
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
      { field: "message", operator: "regex", value: "(?i)(\\bwscript|\\bcscript).*\\.(\\bvbs|\\bjs|\\bwsf|\\bhta).*(\\btemp|\\bappdata|\\\\c\\$|http:|ftp:)" },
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
      // Survivor of THREE regsvr32 rules, all T1218.010, at two different
      // severities — one squiblydoo raised three alerts and the analyst had to
      // decide which severity to believe.
      { field: "message", operator: "regex", value: "(?i)(\\bsquiblydoo|regsvr32(\\.exe)?[^\\n]{0,200}(scrobj\\.dll|\\.sct\\b|/i:https?:|/i:ftp:|/i:\\\\\\\\|\\bscriptlet)|scrobj\\.dll[^\\n]{0,80}regsvr32)" },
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
    name: "LOLBin - Msiexec Remote Package",
    description: "MSI installer executing package from remote URL",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)msiexec.*(http:|ftp:|https:|\\\\\\\\).*(\\bquiet|\\bpassive|\\bnorestart)" },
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
      // Survivor of a pair. "Apache Log4j JNDI Callback Detected" claimed in its
      // description to prove a SUCCESSFUL callback "not just the probe" — and
      // then matched the probe payload, exactly as this rule does. Two names,
      // one detection. Union of both, including the ${lower:j} obfuscation and
      // CVE-2021-45105.
      { field: "message", operator: "regex", value: "(?i)(\\$\\{jndi:|%24%7bjndi|\\$\\{\\s{0,2}\\$\\{|\\$\\{lower:j|\\$\\{upper:j|jndi[\\s_-]{0,4}(ldaps?|\\brmi|\\bdns|\\bcorba|\\biiop|\\bnis)[\\s_-]{0,4}:|CVE-2021-(44228|45046|45105)|\\blog4shell\\b)" },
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
      { field: "message", operator: "regex", value: "(?i)(\\.\\./\\.\\./|\\.\\.\\\\\\.\\.|%2e%2e%2f|%2e%2e/|\\.\\.%2[Ff]|%252e%252e|\\.\\.%5[Cc]|/etc/(\\bpasswd|\\bshadow)|\\bwin\\.ini\\b|boot\\.ini|directory.*traversal|path.*traversal|dotdot.*path|\\.\\.%252f)" },
      // The bare `/etc/(passwd|shadow)` alternative is a traversal indicator in a URL
      // and nothing at all in a host audit record — but the rule had no context
      // guard, so `cat /etc/shadow` logged by auditd raised "Path Traversal Attack —
      // Directory traversal sequence detected in web request". A local file read is
      // not a web request. Host audit records are excluded; every genuine web
      // traversal (../../, %2e%2e, LFI on a real URL) still matches.
      { field: "message", operator: "not_regex", value: "(?i)type=(?:SYSCALL|EXECVE|PATH|AVC|USER_[A-Z]+)\\b" },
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
      // Materialised: 3 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(<!DOCTYPE|<!ENTITY.*SYSTEM|<!ENTITY.*PUBLIC|SYSTEM.*file://|entity.*&xxe))|(?:(XXE.*inject.*detect|XML.*external.*entity.*attack|<!ENTITY.*SYSTEM.*file|DOCTYPE.*ENTITY.*SYSTEM|xml.*xxe.*vulnerability.*exploit|xml.*entity.*ssrf.*via.*XXE))|(?:(xxe.*inject|DOCTYPE.*SYSTEM.*file|xml.*external.*entity|ENTITY.*file:///|xml.*entity.*inject|xxe.*detect|DOCTYPE.*ENTITY.*attack|xml.*SYSTEM.*etc.*passwd|xxe.*payload))" },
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
      { field: "message", operator: "regex", value: "(?i)(mfa[^\\n]{0,24}(\\bdenied|\\bdeny|\\bbypass)|push[^\\n]{0,16}(rejected|denied|fatigue)|otp[^\\n]{0,16}(failed|reuse|replay)|authenticator[^\\n]{0,16}rejected|duo[^\\n]{0,16}denied|resultType\\D{0,4}(500121|50074|50076|50158)\\b|strong.?authentication[^\\n]{0,24}(\\bdenied|\\brequired)|user[^\\n]{0,12}declined[^\\n]{0,24}(\\bmfa|verification)|mfa[^\\n]{0,24}(\\bchallenge|verification)[^\\n]{0,24}(\\bfail|\\bdeny|\\bdenied))" },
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
      // Every branch here is already the IdP's own conclusion that a token was
      // abused, so three of them in half an hour was the wrong bar — one is the
      // finding. The added branches are what Entra actually writes: risk lives in
      // `riskDetail`/`riskEventType` as tokenIssuerAnomaly or anomalousToken, and
      // the old pattern read neither, so a replayed token logged us nothing.
      { field: "message", operator: "regex", value: "(?i)(refresh.token[^\\n]{0,20}reuse|token[^\\n]{0,10}replay|oauth[^\\n]{0,20}invalid_grant|token[^\\n]{0,20}revoked[^\\n]{0,20}reuse|access.token[^\\n]{0,20}multiple.ip|tokenIssuerAnomaly|riskEventType[^\\n]{0,30}(anomalousToken|tokenIssuerAnomaly)|anomalous[^\\n]{0,10}token)" },
    ],
    ruleLogic: { threshold: 1, groupBy: "userId" },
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
      // Two lookaheads over the whole record: a service-account-looking token
      // ANYWHERE and an auth failure ANYWHERE. An LDAP bind SUCCESS for svc-app
      // logged beside an unrelated VPN failure satisfied both. The account and
      // the failure must now be in the same clause, and an explicit SUCCESS
      // marker in the record settles it -- `err=0`, `4624`, `Result Code: 0x0`.
      // The bare `4625` is anchored too: a firewall writes `inside:10.0.0.7/4625`
      // as a source PORT thousands of times an hour.
      { field: "message", operator: "regex", value: "(?i)((\\baccount|\\buser|\\blogon|\\bprincipal|\\bdn\\b|\\bupn)[^\\n]{0,20}(svc[-_.]|service[-_]?account|\\bsa[-_])[^\\n]{0,120}(login[\\s_-]{0,3}fail|auth\\w{0,10}[\\s_-]{0,3}fail|bad[\\s_-]?password|failed to log on|logon failure|invalid credential|(?:^|Event\\s?ID\\D{0,4})4625\\b|err=49)|(bad[\\s_-]?password|failed to log on|logon failure|(?:^|Event\\s?ID\\D{0,4})4625\\b|err=49)[^\\n]{0,120}(\\baccount|\\buser|\\bupn)[^\\n]{0,20}(svc[-_.]|service[-_]?account|\\bsa[-_]))" },
      { field: "message", operator: "not_regex", value: "(?i)(\\berr=0\\b|Result Code: 0x0|\\b4624\\b|success=yes|\"?result\"?\\s*[:=]\\s*\"?(success|ok)\\b)" },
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
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(\\bnxdomain|non.existent domain|name error|rcode\\s*[=:]\\s*3\\b|status\\s*[=:]\\s*nxdomain))|(?:(\\t[a-z0-9]{10,}\\.(\\bru|\\bcc|\\btop|\\bxyz|\\bpw|\\bbiz|\\btk|\\bml|\\bga|\\bcf|\\bgq)\\t|dga.*dns.*detect|dns.*high.*entropy.*domain|dns.*dga.*algorithm))" },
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
    name: "SMB Lateral Movement - Admin Share Access",
    description: "Connections to administrative shares (ADMIN$, C$, IPC$) from unusual source",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\\\\\\\.*\\\\(\\bADMIN|C|\\bIPC)\\$|smb.*admin.share|5145.*ADMIN\\$|5145.*C\\$)" },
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
      { field: "message", operator: "regex", value: "(?i)(icmp.*size [89][0-9]{2,}|icmp.*(1[0-9]{3,}|[2-9][0-9]{3,}) bytes|ping.*-l [5-9][0-9]{2,}|\\bptunnel|\\bicmptunnel)" },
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
      // Survivor of the PII pair: both twins read the same three card prefixes and
      // the same SSN shape, so every card number raised two HIGH alerts under two
      // different technique ids. Gains the Discover prefix, the IBAN shape and the
      // named SSN/passport forms, which neither twin had.
      { field: "message", operator: "regex", value: "(?i)(\\b\\d{3}-\\d{2}-\\d{4}\\b|\\b4\\d{12}(\\d{3})?\\b|\\b5[1-5]\\d{14}\\b|\\b3[47]\\d{13}\\b|\\b6(011|5\\d{2})\\d{12}\\b|\\b[A-Z]{2}\\d{2}[A-Z0-9]{11,26}\\b(?=[^\\n]{0,30}(IBAN|iban))|(social[\\s_-]?security[\\s_-]?number|\\bSSN\\b)[^\\n]{0,20}[:=][^\\n]{0,4}\\d|(\\bpassport|national[\\s_-]?insurance)[\\s_-]?(number|no)[^\\n]{0,10}[:=])" },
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
      // Survivor of three rules on the same DDL. "Database Schema Modification
      // in Production" was named for an environment check it never performed —
      // nothing in it read an environment — and "Database Table Destruction"
      // asked for `destruction.*DROP` and `destroy.*mass`, words a database
      // does not use about itself. Their genuine additions (DROP DATABASE, DROP
      // SCHEMA, ALTER TABLE … DROP COLUMN) moved here; their verdict vocabulary
      // did not.
      { field: "message", operator: "regex", value: "(?i)(DROP\\s+TABLE|DROP\\s+DATABASE|DROP\\s+SCHEMA|TRUNCATE\\s+TABLE|TRUNCATE\\s+DATABASE|ALTER\\s+TABLE[^\\n]{0,60}DROP\\s+COLUMN|DELETE\\s+FROM[^\\n]{0,60}WHERE\\s+1\\s*=\\s*1|DELETE\\s+FROM[^\\n]{0,40}WITHOUT\\s+WHERE)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    // Lowered from critical. On a SINGLE statement nothing separates a planned
    // migration from a destructive wipe — the false-positive bench fires this
    // rule on every `DROP TABLE legacy_sessions` a migration tool runs. Paging
    // at the same level as an actual wipe trains people to close it, which
    // costs more than the alert is worth. High still surfaces it.
    outputSeverity: "high",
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
      { field: "message", operator: "regex", value: "(?i)(CreateRemoteThread|NtCreateThreadEx|RtlCreateUserThread|QueueUserAPC|SetWindowsHookEx|process[^\\n]{0,10}hollow|hollow[^\\n]{0,10}process|WriteProcessMemory|VirtualAllocEx|NtMapViewOfSection|SetThreadContext|reflective[^\\n]{0,10}(\\bdll|\\bload|\\binject))" },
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
    name: "Firewall Disabled or Rules Flushed",
    description: "Host-based firewall disabled or all rules removed",
    ruleType: "pattern_match",
    conditions: [
      // Turning the firewall off from the GUI or by Group Policy never runs netsh:
      // Windows logs EventID 2003/2009 with "New Setting: EnableFirewall Value: No".
      // The rule read only the command lines, so the quietest way to disable a
      // host firewall was the one way we could not see. EventID 2004 (a rule was
      // ADDED) stays out — that is routine admin, not evasion.
      { field: "message", operator: "regex", value: "(?i)(netsh.{0,30}firewall.{0,40}(state\\s*off|opmode.{0,10}disable|/disable)|Set-NetFirewallProfile.{0,40}(\\bfalse|\\bdisabled)|ufw\\s+disable|iptables\\s+(-F|--flush)|nft\\s+flush\\s+ruleset|(\\bstop|\\bdisabl|\\bmask)\\w*\\s+firewalld|firewalld?\\.service.{0,30}(\\bstop|\\bdeactivat)|Windows Firewall.{0,20}off|EventID=200[39][^\\n]{0,200}EnableFirewall[^\\n]{0,20}(\\bNo|0)|Firewall[^\\n]{0,60}setting[^\\n]{0,40}changed[^\\n]{0,80}EnableFirewall[^\\n]{0,20}(\\bNo|0))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Host Firewall Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.004"],
  },
  // The verification ledger and the efficacy corpus both name these next two
  // rules — the ledger even recorded them PROVEN — but they were never in the
  // source library: the ledger run that recorded them read a development
  // database holding rows no pack defines, so every clean install shipped
  // without them and the efficacy scenarios for both techniques went undetected.
  {
    name: "Windows Defender Exclusion Added",
    description: "A path, process, or extension exclusion was added to Microsoft Defender — a standard precursor to dropping tooling the attacker does not want scanned",
    ruleType: "pattern_match",
    conditions: [
      // Two vectors: the registry write Sysmon records (Exclusions\Paths\…) and
      // the PowerShell cmdlets (Add/Set-MpPreference -ExclusionPath …). The
      // registry branch keys on the full `Windows Defender\Exclusions\<class>`
      // path, which nothing benign writes outside managed policy rollouts.
      { field: "message", operator: "regex", value: "(?i)(Windows Defender\\\\Exclusions\\\\(Paths|Processes|Extensions|IpAddresses|TemporaryPaths)|(Add|Set)-MpPreference[^\\n]{0,80}-?Exclusion(Path|Process|Extension|IpAddress))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Microsoft Defender Exclusion Added",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001", "T1112"],
  },
  {
    name: "Remote Desktop Enabled on a Host",
    description: "Remote Desktop was switched on by clearing fDenyTSConnections — attackers enable RDP for lateral movement and persistence; admins do it through Group Policy, not a registry write on one host",
    ruleType: "pattern_match",
    conditions: [
      // Fires only on ENABLING (value 0 / false / `/d 0`); setting the flag to 1
      // is hardening and must stay quiet. Covers the Sysmon registry-set event,
      // `reg add`, and `Set-ItemProperty` command lines.
      { field: "message", operator: "regex", value: "(?i)fDenyTSConnections[^\\n]{0,60}(\\(0x0+\\)|\\b0x0+\\b|value[^\\n]{0,12}\\b0\\b|/d\\s*0\\b|\\bfalse\\b|-Value\\s*0\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "Remote Desktop Enabled via Registry",
    mitreTactics: ["TA0008", "TA0005"],
    mitreTechniqueIds: ["T1021.001", "T1112"],
  },
  // ── Purple-team inert-scenario sweep (backlog #171 continuation) ────────────
  // Three shipped purple-team scenarios could never score `detected`: every
  // library rule that even MATCHED their telemetry was a threshold rule grouped
  // by an entity (host/user) the simulator's injected rows never populate, so
  // no enabled rule could fire and coverage was structurally under-reported.
  // These are single-event, high-confidence composite indicators — each one is
  // an incident on its own the first time it appears, which is what justifies
  // threshold 1 out of the box.
  {
    name: "Critical Service Stopped - Core Infrastructure",
    description: "A core infrastructure service (NTDS, Kdc, Netlogon, DNS, MSSQLSERVER, EventLog) entered the stopped state, or `net stop`/`sc stop` was issued against one. Ransomware operators stop directory, database and logging services before encryption so files unlock and the trail goes dark; outside change windows this is service disruption either way. Windows 7036 service-state transitions carry no source IP or user, so per-entity threshold rules never see them — the first stop of a critical service is the alert.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\"ServiceName\":\"(\\bNTDS|\\bKdc|\\bNetlogon|\\bDNS|MSSQLSERVER|\\bEventLog)\"[^\\n]{0,80}\"ServiceState\":\"stopped\"|(\\bnet|\\bsc)\\s+stop\\s+[\"']?(NTDS|Kdc|Netlogon|DNS|MSSQLSERVER|EventLog)\\b|The (Active Directory Domain Services|Kerberos Key Distribution Center|\\bNetlogon|DNS Server|SQL Server) service entered the stopped state)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Critical Service Stopped - Possible Service Disruption Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1489"],
  },
  {
    name: "Cloud Storage Exfiltration Tooling (rclone/Mega/S3)",
    description: "Execution of bulk cloud-copy tooling with an upload-shaped command line: rclone copy/sync/move to a remote, MEGAcmd/MEGAsync, or aws s3 cp/sync pushing local paths to a bucket. rclone-to-Mega is the single most common exfiltration channel in ransomware double-extortion casework; legitimate rclone backup jobs exist, which is why the rule requires the transfer-verb + remote shape rather than the bare binary name.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(rclone(\\.exe)?\\b[^\\n]{0,60}\\b(copy|sync|move|mount)\\b[^\\n]{0,120}\\w[\\w.-]*:|mega(cmd|sync|-put)\\b|aws\\s+s3\\s+(\\bcp|\\bsync)\\b[^\\n]{0,120}s3:)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Cloud Storage Exfiltration - Bulk Upload Tooling Executed",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.002"],
  },
  {
    name: "Ransomware Mass File Rename",
    description: "A file-integrity or EDR product reported a mass rename to an encryption extension (.locked/.encrypted/.crypt…). This coverage lived in the retired 'Ransomware Activity - Mass Rename or Ransom Note' at threshold 1; folding it into 'Ransomware Ransom Note Created' kept the PATTERN but not the SEMANTICS — that survivor needs three note-events per host, so a single mass-rename verdict (the strongest line a monitoring product emits, already summarizing thousands of renames) no longer alerted. A verdict that itself aggregates the burst is an incident on first sight, which is what justifies threshold 1 here.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(mass\\s+file\\s+rename[^\\n]{0,80}\\.(\\blocked|\\bencrypted|crypt\\w{0,8})|\\bfiles\\s+renamed\\b[^\\n]{0,60}\\.(\\blocked|\\bencrypted|crypt\\w{0,8}))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Ransomware Mass File Rename Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
];
