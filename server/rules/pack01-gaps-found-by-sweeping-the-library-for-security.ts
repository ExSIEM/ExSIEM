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
      // `Services\EventLog\<log>\MaxSize` is the quiet version of the same
      // technique and was uncovered: shrink the Security log to 20KB and it
      // rolls over before anyone reads it, with no event saying anything was
      // turned off. Measured MISS against the whole library.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})(4719|4739|4713)\\b|system audit policy was changed|auditpol[^\\n]{0,40}/(\\bset|\\bclear|\\bremove)|Set-AuditPolic|wevtutil[^\\n]{0,20}(\\bsl|\\bcl)[^\\n]{0,30}/e:false|Disable-WinEventLog|Services[\\\\/]EventLog[\\\\/][^\\n]{0,20}[\\\\/](MaxSize|Retention)\\b)" },
      // AND IT HAD NO DIRECTION. The rule is named "Disabled or Weakened" and a
      // bare 4719 satisfied it, so audit policy being STRENGTHENED raised a
      // HIGH — `Changes: Success added, Failure added`, which is somebody
      // turning logging ON. Measured while withdrawing the duplicate rule
      // beside it.
      //
      // The lookahead is why this is one condition rather than two: a single
      // 4719 can say `Success removal, Failure added`, and that still removes
      // something. Only a change that is PURELY additive is rejected.
      { field: "message", operator: "not_regex", value: "(?i)Changes:(?![^\\n]{0,80}remov)[^\\n]{0,60}\\badded\\b" },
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
      // `SearchExported` and `SearchExportDownloaded` are what the Microsoft 365
      // unified audit log actually writes when an eDiscovery or Content Search
      // export runs and when somebody collects the result. The rule named the
      // PowerShell cmdlet that creates the export action
      // (`New-ComplianceSearchAction … Export`) and the phrase "eDiscovery
      // export mailbox", and neither appears in the audit record — so the
      // portal route, which is the one an attacker with a compliance role uses,
      // was silent. Measured MISS on all three: SearchExported,
      // SearchExportDownloaded and New-ComplianceSearch scoped to every mailbox.
      //
      // A search being CREATED is included only when it is scoped to the whole
      // tenant (`ExchangeLocation=All`): creating a narrow search is ordinary
      // legal-hold work, while pointing one at every mailbox is the collection
      // step whatever the intent.
      { field: "message", operator: "regex", value: "(?i)(New-MailboxExportRequest|MailboxExportRequest|Export-Mailbox\\b|New-ComplianceSearchAction[^\\n]{0,60}Export|\\bSearchExport(ed|Downloaded)\\b|New-ComplianceSearch\\b[^\\n]{0,80}ExchangeLocation=All\\b|eDiscovery[^\\n]{0,30}export[^\\n]{0,30}mailbox|\\.pst\\b[^\\n]{0,60}(\\bexport|\\bcreated|\\bwritten)|(\\bexport|\\bdump)[^\\n]{0,40}mailbox[^\\n]{0,40}\\.pst)" },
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
    name: "Firewall Deny Burst From One Source",
    description: "Many denied/blocked connections from a single source IP in a short window — the classic port/host scan that precedes exploitation.",
    ruleType: "threshold",
    conditions: [
      // Renamed only; the pattern and the threshold are unchanged. Its conditions are
      // IDENTICAL to "Port Scan - Single Source Hitting Many Destination Ports" and
      // only the aggregation differs -- that rule counts DISTINCT PORTS, which is
      // what defines a scan, while this one counts denies and will reach fifteen from
      // a single port being hammered. Calling both a port scan meant a brute force
      // being blocked raised one, under a title asserting a breadth nobody had
      // checked. The evidence-overlap audit scored the pair 1.00; the threshold rules
      // are excluded from the multiplicity bench, so nothing else would have.
      //
      // THE VERBS WERE ONLY RECOGNISED IN SOME VENDORS' SPELLINGS. `action=deny`
      // and `blocked` were here; pfsense's `filter block in on igb0` and a bare
      // iptables `DENY` prefix were not, so neither reached this rule — they
      // reached `RDP Brute Force - Repeated Failed Logons` instead, whose own
      // block/deny lane then reported blocked packets as failed logons.
      // Widening this had to come FIRST: removing that lane without it would
      // have dropped the traffic entirely rather than moving it. The past-tense
      // forms stay and the bare action verbs join them, which is how pfsense,
      // iptables and ipfw all write it; the port/proto condition below is what
      // stops a bare verb matching ordinary prose. The same edit is applied to
      // the port-scan rule beside this one, which shares these conditions
      // verbatim and differs only in what it aggregates.
      { field: "message", operator: "regex", value: "(?i)(iptables-deny|ufw block|action\\s*=\\s*(\\bdeny|\\bblock|\\bdrop)|disposition\\s*=\\s*block|filter\\s+block\\b|\\bblock\\s+(in|out)\\b|\\b(denied|blocked|rejected|deny|drop|reject)\\b)" },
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
      { field: "message", operator: "regex", value: "(?i)(iptables-deny|ufw block|action\\s*=\\s*(\\bdeny|\\bblock|\\bdrop)|disposition\\s*=\\s*block|filter\\s+block\\b|\\bblock\\s+(in|out)\\b|\\b(denied|blocked|rejected|deny|drop|reject)\\b)" },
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
      // The destination half. Absorbed 'Beaconing Behavior Detected' (pack03),
      // which was the same detection built worse: one condition instead of two,
      // a shorter TLD list, threshold 10 instead of 5, and a
      // `ruleLogic.pattern: "periodic"` that the DETECTION PIPELINE never reads
      // — nothing in realtimePipeline touches `pattern`, so the periodicity its
      // name and description both promised was never computed and it ran as a
      // plain count of ten. The key is not inert everywhere, which is worse:
      // the rule-preview endpoint in routes/productionSiem.ts compiles it as a
      // REGEX over message/source, so "periodic" behaved there as /periodic/i
      // and filtered the preview down to lines containing that literal word.
      // Preview and production therefore disagreed about the same rule.
      // Two of its branches were dropped rather than merged:
      // `user-agent:\s*$` matches any proxy line that logs an empty UA field,
      // and ports 8080/8443 are the corporate proxy and alt-HTTPS — at ten
      // events per source per hour that is a description of a working network.
      // 4444 (Metasploit's default handler) and 50050 (the Cobalt Strike team
      // server) carried the actual signal and are kept, because neither has an
      // ordinary reason to appear beside an allowed outbound connection.
      //
      // BOTH spellings of the port, because the inherited one only had the
      // colon form. A netfilter line writes `DPT=4444`, not `:4444`, and
      // netfilter is the dominant producer of these events - so `:PORT`
      // alone matched proxy and URL text while missing the firewall logs
      // this branch exists to read. Probed, not assumed: the colon-only
      // pattern returned no hit on `ACCEPT ... DPT=4444 connect established`.
      { field: "message", operator: "regex", value: "(?i)(\\.top\\b|\\.xyz\\b|\\.tk\\b|\\.gq\\b|\\.ml\\b|\\.cf\\b|\\.ga\\b|\\.buzz\\b|\\.click\\b|duckdns\\.org|no-ip\\.|ddns\\.net|\\.onion\\b|\\b(?:dpt|dport|dst_port|port)[=: ]*(?:4444|50050)\\b|:(?:4444|50050)\\b)" },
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
      // Absorbs `RDP Brute Force Attack` -- same technique, same severity, both
      // counting failures per source IP, so one password-spray raised two
      // alerts eight and ten attempts in. This one was the better built of the
      // two: 4625 with an RDP logon type rather than a prose chain ending in
      // rdp.*brute.*force.*attack. The lane it did NOT have is the retired
      // rule's: a firewall counting blocked connections to 3389, which is the
      // same attack seen from the network instead of the host. DPT=3389 and the
      // BLOCK/DROP/DENY verbs were carried across so that lane survived the
      // merge.
      //
      // THAT LANE IS NOW GONE, because a blocked packet is not a failed logon
      // and this rule says it is. `filter block in on igb0 … to 10.0.4.12:3389`
      // raised "RDP Brute Force - Repeated Failed Logons" — an alert telling the
      // analyst to go and look at account lockouts for a connection that never
      // reached authentication at all. Every internet-facing firewall logs this
      // continuously: 3389 is scanned around the clock, and at threshold 8 per
      // source a single scanner tripped it.
      //
      // The traffic is not lost, it is moved to the rules that mean it:
      // `Firewall Deny Burst From One Source` and `Port Scan - Single Source
      // Hitting Many Destination Ports`, both widened in this same release to
      // recognise pfsense and bare-iptables spellings, which is the only reason
      // they were not already catching it. Checked by replay before and after.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4625\\b|failed to log on|logon failure|authentication failure|invalid credential)" },
      { field: "message", operator: "regex", value: "(?i)(logon\\s*type:?\\s*(10|7)\\b|\\brdp\\b|remote.?desktop|termservice|terminal.?serv|:3389\\b|port\\s*3389|DPT=3389\\b|dport=3389\\b)" },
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
      // ReadProcessMemory added to the evidence condition. It was the one
      // branch `Hypothesis: Cross-Process Memory Reads` carried that this rule
      // did not, and lsass beside a ReadProcessMemory call is exactly what this
      // rule exists for -- so it belongs here at critical rather than in a
      // hunting rule at high.
      { field: "message", operator: "regex", value: "(?i)\\blsass" },
      { field: "message", operator: "regex", value: "(?i)(\\b0x1010\\b|\\b0x1410\\b|\\b0x1418\\b|\\b0x1438\\b|\\b0x143a\\b|\\b0x1f[13]fff\\b|\\b0x1fffff\\b|granted\\s?access[^\\n]{0,6}0x[0-9a-f]{0,3}1[04]1[08]\\b|createremotethread|mini\\s?dump|MiniDumpWriteDump|ReadProcessMemory|\\bcomsvcs|\\bprocdump|\\bnanodump|\\bdumpert|\\bhandlekatz|\\bsekurlsa|\\bmimikatz|\\bwce\\b|\\bdump\\b|lsass\\.dmp|PROCESS_VM_READ|task\\s?manager)" },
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
      // Absorbs four rules, all T1053.003, all threshold 1: `Cron Job Added by
      // Non-Root User`, `Linux Cron Job Persistence Added`, `Linux Cron Job
      // Hijacking` and `Cron Job Created for Persistence`. Five rules matched
      // one crontab edit. This one survived because it was the only one built
      // as cron-surface AND write-evidence rather than as a prose chain; the
      // branches carried across are the ones that were real -- auditd's
      // key=cron_modify and its PATH record, and crontab's own BEGIN EDIT.
      // syscall numbers are in the second condition because an auditd FIM
      // record names the file and never uses any of the English verbs. The
      // third condition is the config-management guard: puppet creating
      // /etc/cron.d/monitoring satisfied both of the others, and an estate
      // running puppet, chef or ansible writes cron.d on every run.
      { field: "message", operator: "regex", value: "(?i)(\\bcrontab|cron\\.d\\b|cron\\.(?:daily|hourly|weekly|monthly)|/etc/cron|/var/spool/cron|\\bkey=\"?[a-z_]{0,12}cron)" },
      { field: "message", operator: "regex", value: "(?i)(\\breplace|\\binstalled|\\bwritten|\\bcreated|\\bmodif|BEGIN\\s+EDIT|new\\s+entry|curl\\s|wget\\s|/bin/sh|/bin/bash|\\bbase64|python\\s+-c|perl\\s+-e|\\bnc\\s|\\btee\\b|>>|syscall=(?:82|87|257|263|316))" },
      { field: "message", operator: "not_regex", value: "(?i)(/Stage\\[[a-z]{2,12}\\]/|\\bensure:\\s|TASK\\s\\[|\\bansible\\b|\\bpuppet\\b|chef-client|Chef\\s+Client|salt-minion|saltstack|\\bterraform\\b)" },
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
    // THE COLUMNS, NOT THE PROSE. This rule read `message` for the words
    // "failed login" ADJACENT, and measured against the 3,255-record corpus it
    // reached 9 of the 93 records that are an authentication failure by column
    // — because those 93 come from 55 different parsers and carry 81 distinct
    // message prefixes. "Authentication failure for user jdoe", "An account
    // failed to log on", "sign-in failure", "Invalid credentials supplied":
    // one regex cannot be every vendor's sentence, which is the whole reason
    // the normalizer fills `event.outcome` and `category` in the first place.
    //
    // 9 -> 94. The prose condition is replaced rather than kept alongside,
    // because the conditions of a threshold rule are ANDed — keeping both would
    // have made the rule stricter, not broader. Measured before replacing: of
    // the 9 the regex matched, 8 are in the structured set, and the 1 that was
    // not is a failed sudo whose outcome the authlog parser did not state —
    // fixed in the same change, so nothing the regex reached is lost.
    conditions: [
      { field: "event.outcome", operator: "equals", value: "failure" },
      { field: "category", operator: "contains", value: "auth" },
      // A FAILED SIGN-IN THAT IS NOT A GUESS AT A PASSWORD. Reading the columns
      // instead of the prose took this rule from 9 of 93 authentication failures
      // to 94 — and it also handed it every OTHER kind of non-success, which the
      // threshold bench made visible the hour it began filling the normalized
      // payload: both brute-force rules fired on an attack-free day, grouped by
      // source address, at HIGH and at CRITICAL.
      //
      // The interrupt class — a silent token refresh, an MFA challenge, a
      // re-authentication — is fixed where the defect is, in the Entra parser,
      // which now answers `unknown` for those codes (_AAD_INTERRUPT_CODES): they
      // are not a failure of anything and no rule should see one. What is left
      // here is the class that genuinely FAILED without a credential being
      // guessed, and that this rule must not count:
      //
      //   53000-53004  Conditional Access BLOCKED the sign-in. The control
      //                working. A policy that blocks legacy authentication
      //                writes one of these per IMAP poll, so thirty staff behind
      //                one office address produce them continuously — measured
      //                at 20 inside ten minutes, which is this rule's critical
      //                sibling exactly.
      //   500121       the user DENIED the MFA prompt, which means the password
      //                was RIGHT. A worse finding than a brute force, and the
      //                MFA-fatigue rules own it.
      //
      // BOTH SPELLINGS, because there are two ingest paths: a parsed record
      // composes `errorCode=`, a record POSTed to the ingest API keeps the
      // vendor's `"resultType": "53003"`. The interrupt codes are listed as well
      // even though the parser now excludes them by outcome — the pushed path
      // does not run that parser, and a rule that is only correct on one route is
      // only correct for some customers.
      { field: "message", operator: "not_regex", value: "(?i)(errorCode=|resultType[\"':\\s]{1,4}\"?)(50058|50072|50074|50076|50079|50097|50125|50129|50140|50143|50158|50173|50199|500121|53000|53001|53002|53003|53004)\\b" },
      // THE SAME ARGUMENT IN WINDOWS' VOCABULARY, and the same one its
      // password-spray sibling already carries. A 4625 whose Status is
      // 0xC0000071 is a password that EXPIRED, 0xC0000072 an account the
      // administrator DISABLED, 0xC0000193 an account that expired: in all three
      // the platform refused the ACCOUNT and the credential presented is beside
      // the point. Through a Remote Desktop Gateway every session shares one
      // address, so a ninety-day expiry policy lands this rule's whole threshold
      // on one Monday morning. A real guess is 0xC000006A (bad password) or
      // 0xC0000064 (no such user) and both are untouched; the refused-account
      // case has its own rule, `Disabled or Expired Account Still Being Used`.
      { field: "message", operator: "not_regex", value: "(?i)Status[\"':=\\s]{1,4}0xC0000(?:072|071|193)\\b" },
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
    // Same change as its 5-in-5 sibling above, and for the same measurement:
    // the prose regex reached 9 of 93 authentication failures. Only the
    // threshold and window differ between the two rules, so only they should
    // differ in how they recognise a failed login.
    conditions: [
      { field: "event.outcome", operator: "equals", value: "failure" },
      { field: "category", operator: "contains", value: "auth" },
      // The same two negations as its 5-in-5 sibling, carried across for the
      // same reason the column change was: only the threshold and the window
      // should differ between these rules, so only they do. This one is the
      // reason the pair mattered — it is CRITICAL, and twenty Conditional Access
      // blocks from one office address inside ten minutes is a policy working,
      // not an attack. The argument for each code is written out above.
      { field: "message", operator: "not_regex", value: "(?i)(errorCode=|resultType[\"':\\s]{1,4}\"?)(50058|50072|50074|50076|50079|50097|50125|50129|50140|50143|50158|50173|50199|500121|53000|53001|53002|53003|53004)\\b" },
      { field: "message", operator: "not_regex", value: "(?i)Status[\"':=\\s]{1,4}0xC0000(?:072|071|193)\\b" },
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
      // NOT EVERY FAILED SIGN-IN IS A GUESS AT A PASSWORD, and this negation is
      // here because the release before this one made that visible. The Entra
      // parser now reads `resultType`, so records shipped through diagnostic
      // settings finally compose as `FAILED sign-in: …` — which is correct, and
      // which fed this rule a class of record it had never seen:
      //
      //   50058  the browser needs interaction — raised all day on silent token
      //          refresh, by every user, on every device
      //   53003  Conditional Access BLOCKED the sign-in: the policy working
      //   50074/50076/50079  a strong-authentication CHALLENGE was issued
      //   500121 MFA denied, which means the password was RIGHT — the MFA rules
      //          own that, and it is a different and worse finding
      //
      // Ten distinct users behind one office NAT hitting 50058 inside fifteen
      // minutes is a Tuesday, and this rule is CRITICAL. What remains is the
      // credential guess itself (50126, 50034) and the lockout it produces
      // (50053). A record carrying no Entra code at all — an SSH failure, a 4625
      // — is untouched, because the negation keys on the code being NAMED.
      //
      // BOTH SPELLINGS, because there are two ingest paths and they carry
      // different text. A syslog record is parsed and composes `errorCode=`; a
      // record POSTed to the ingest API keeps the vendor's own document, where
      // the same fact reads `"resultType": "50058"`. A negation written in only
      // the parser's spelling is inert for every customer using the other path —
      // measured here: 500121 was still counted as a spray attempt on the pushed
      // path while being correctly excluded on the parsed one.
      //
      // THREE MORE OF THE SAME CLASS, found by replaying Entra sign-ins written for
      // an unrelated probe. Each is an interrupt or a re-authentication demand, and
      // each was counted as an attempt to guess a password:
      //
      //   50199  CmsiInterrupt — additional confirmation required. This is also what
      //          the DEVICE CODE flow emits while it waits for the user to finish, so
      //          every device-code sign-in in the estate fed this rule.
      //   50173  FreshTokenNeeded — the grant was revoked or the password was changed,
      //          so the client must authenticate again. The password-change deadline
      //          case the paragraph above describes, in Entra's own vocabulary.
      //   50143  Session mismatch — reauthentication required.
      //
      // Measured on three benign records from one office address: all three were
      // counted, and ten distinct users is this rule's threshold, at CRITICAL.
      { field: "message", operator: "not_regex", value: "(?i)(errorCode=|resultType[\"':\\s]{1,4}\"?)(50058|50072|50074|50076|50079|50097|50125|50129|50140|50143|50158|50173|50199|500121|53000|53001|53002|53003|53004)\\b" },
      // THE SAME ARGUMENT, IN WINDOWS' VOCABULARY. Entra says it in a numeric
      // errorCode and was excluded above; Windows says it in the Status of a
      // 4625, and was not. Measured: a 4625 carrying `Status: 0xC0000193` — a
      // legitimate user whose PASSWORD HAS EXPIRED — was counted by this rule as
      // an attempt to guess that user's password, as was `0xC0000072`, an account
      // the administrator disabled. Neither is a guess: in both the credential
      // presented is beside the point, because the platform refused the ACCOUNT.
      // A password-change deadline that lands on a Monday morning therefore
      // produced ten distinct users failing from one office NAT — this rule's
      // exact threshold, at CRITICAL.
      //
      // A real spray is 0xC000006A (bad password) or 0xC0000064 (no such user),
      // and those are untouched. The retired-credential case now has a rule of
      // its own, `Disabled or Expired Account Still Being Used`, so excluding it
      // here loses no coverage — it moves the record to the rule that names it.
      { field: "message", operator: "not_regex", value: "(?i)Status[\"':=\\s]{1,4}0xC0000(?:072|071|193)\\b" },
    ],
    ruleLogic: { threshold: 10, groupBy: "sourceIp", uniqueField: "user" },
    timeWindowMinutes: 15,
    outputSeverity: "critical",
    outputCategory: "Credential Attack",
    alertTitle: "Password Spray Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.003"],
  },

  // ── Privilege Escalation ───────────────────────────────────────────────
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
    name: "Web Shell Code Constructs in a Served File",
    description: "Potential web shell access or upload detected",
    ruleType: "pattern_match",
    conditions: [
      // Renamed and narrowed. Two web-shell rules were firing on the same line because
      // they shared their request-side tokens -- c99, b374k, China Chopper, the
      // ?cmd= parameter. Those describe a REQUEST, and "Web Shell Upload or Access
      // Detected" already owns requests.
      //
      // What is left here is the one thing that rule cannot see: the SOURCE of the
      // shell itself -- eval on request input, shell_exec, passthru, proc_open --
      // which shows up when a file-integrity monitor or a code scanner reads a file
      // that was served, not when a request goes past. Different evidence, different
      // sensor, and now a name that says which.
      { field: "message", operator: "regex", value: "(?i)((\\bpassthru|shell_exec|proc_open|\\bpopen|\\bassert)\\s*\\(|eval\\s*\\([^\\n]{0,80}(\\$_(GET|POST|REQUEST|COOKIE)|base64_decode|\\bgzinflate|php://input)|(\\$_(GET|POST|REQUEST|COOKIE))[^\\n]{0,60}(\\beval|\\bsystem|\\bassert|\\bexec|\\bpassthru)\\s*\\(|\\.(php|asp|aspx|jsp)[^\\n]{0,80}(\\beval|\\bsystem|\\bcmd)\\s*\\(|Runtime\\.getRuntime\\(\\)\\.exec[^\\n]{0,60}request\\.getParameter)" },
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
      // Absorbs "Antivirus Process Tampering" -- it was the third rule firing on one
      // `sc stop CSFalconService`, alongside this and "EDR Agent Tampered or
      // Uninstalled". The split kept is by ACTION, because the remediation differs:
      // this rule covers protection STOPPED or disabled, the EDR rule covers the
      // agent REMOVED. taskkill / pskill / Stop-Process and seven sensor service
      // names come across from the retired rule.
      //
      // The PROXIMITY BOUND between the verb and the product name is load-bearing,
      // which is not obvious and cost a measurement to learn. Merging the two rules
      // took the pattern to 630 characters, past the seeder's 500-char shape gate,
      // and the obvious fix was to split verb and target into two AND-ed conditions.
      // That made `net stop spooler` -- what every helpdesk does -- raise a critical,
      // because the line came from SYSMON and `sysmon` is in the product list. With
      // the verb and the product in separate conditions, the reporting product reads
      // exactly like the targeted one.
      //
      // Fitting inside the cap therefore meant dropping vendors, and the candidates
      // were veeam / acronis / commvault. Stopping a backup service is ransomware
      // preparation and worth keeping -- except six other rules already own it
      // ("Backup Job Disabled or Deleted", "Backup System Destruction", "Backup
      // Schedule Modification", "Hive Ransomware Veeam Backup Targeting", "Shadow
      // Copy Deletion", "Ransomware Deployment Kill Switch"), which the efficacy
      // corpus now proves rather than assumes. Nothing was lost.
      { field: "message", operator: "regex", value: "(?i)((net|sc)[^\\n]{0,6}(stop|delete|config)|Stop-(Service|Process)|taskkill|pskill|(disabl|uninstall|unload|terminat|stopp)\\w{0,4})[^\\n]{0,50}\\b(windefend|ms(mpeng|sense)|defender|csfalcon|csagent|crowdstrike|falcon|cbdefense|carbonblack|sentinel(agent|one)|cylance|xagt|amsi|wdfilter|sysmon|savservice|sophos|mcshield|mcafee|symantec|kaspersky|ekrn|bitdefender|tmccsf|elastic-agent|osqueryd|wazuh)|Disable(Realtime|AntiSpy|Behavior)\\w{0,12}|TamperProtection[^\\n]{0,20}\\b0\\b|fltmc[^\\n]{0,20}unload" },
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
      // Survivor of a pair: "Credential Dumping Tool Signatures" was a strict
      // SUBSET — every tool it named was already here — so it could only ever
      // produce a second alert for the same event. Added the two LOLBin dump
      // paths neither rule read: comsvcs.dll MiniDump and procdump against lsass.
      // procdump against anything else is a developer taking a crash dump.
      // crackmapexec is deliberately NOT here: the lateral-movement and
      // pass-the-hash rules already own it, and a third alert helps nobody.
      { field: "message", operator: "regex", value: "(?i)(\\bmimikatz|\\bsekurlsa|\\blsadump|\\bhashdump|\\bpwdump|\\bgsecdump|\\bfgdump|\\bwce\\b|privilege::debug|secretsdump|\\blazagne|\\bsafetykatz|\\bpypykatz|\\bdumpert|\\bnanodump|comsvcs\\.dll[^\\n]{0,40}MiniDump|procdump[^\\n]{0,40}lsass)" },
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
      // Absorbs `Pass-the-Hash - NTLM Network Logon with Zero Key Length`,
      // which was this rule's own last branch written for JSON logs: an NTLM
      // network logon with a zero key length, spelled
      // AuthenticationPackageName/KeyLength rather than Windows Security-log
      // prose. Both fired on the same 4624, one critical and one high. Dropped:
      // NTLM followed by relay or forward -- that is `NTLM Relay Attack
      // Detected`, a different technique with its own rule, and it was pulling
      // relay alerts into a pass-the-hash title. The optional Logon-Type-3
      // prefix went too: NTLM beside a zero key length is the signal on its
      // own, and requiring the Windows prose first is what excluded the JSON
      // vendors. A bare `:<32 hex><space>` branch was dropped as well -- it is
      // the LM:NT pair, but equally every md5 that follows a colon. The second
      // condition is the report guard: a quarterly threat briefing naming
      // pass-the-hash as a top AD technique, with zero detections in the
      // estate, raised this rule in testing.
      { field: "message", operator: "regex", value: "(?i)(pass.the.hash|pth-winexe|sekurlsa::pth|invoke-thehash|\\bpth\\b[^\\n]{0,30}(\\bntlm|\\bhash|\\battack)|-H\\s+[a-f0-9]{32}|--hashes\\s|aad3b435b51404eeaad3b435b51404ee|Logon Type:?\\s*9\\b[^\\n]{0,200}seclogo|seclogo[^\\n]{0,200}Logon Type:?\\s*9\\b|Auth\\w{0,12}Package\\w{0,4}[\"'\\s:=]{1,4}NTLM[^\\n]{0,220}Key ?Length[\"'\\s:=]{1,4}\"?0\\b|\\bauth=NTLM\\b[^\\n]{0,120}\\bkeyLength=0\\b|\\bkeyLength=0\\b[^\\n]{0,120}\\bauth=NTLM\\b|Impacket[^\\n]{0,20}(\\bsmbexec|\\bwmiexec|\\batexec|\\bpsexec)|invoke-?(smbexec|wmiexec))" },
      { field: "message", operator: "not_regex", value: "(?i)(threat[\\s_-]?(briefing|bulletin|advisory|report|intel\\w{0,7}[\\s_-]?(report|brief))|\\bnewsletter\\b|\\bwebinar\\b|\\bdigest\\b|\\b(?:0|no)\\s+(?:detections?|matches|findings|results|hits)\\b|remain\\w{0,3}\\s+the\\s+top\\b|training\\s+(?:module|course|material)|security\\s+awareness)" },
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
      // The bare `\bransomware` token fired on "ransomware awareness module
      // completed" — a training record. Same class as the deepfake training line
      // two releases ago: a security-education log mentions the threat by name and
      // nothing else. The generic token now needs an event word within 60
      // characters; the FAMILY names stay unconditional, because nothing writes
      // "Ryuk" or "LockBit" for any other reason. Absorbed the generic ransom-note
      // filenames from the retired Hive rule so a note alone still fires.
      // The family names stayed unconditional here last release, on the reasoning
      // that "nothing writes Ryuk for any other reason". That was wrong, and a
      // decoy proved it: a THREAT FEED being loaded lists every family it carries.
      // The names stay bare — a feed line is not distinguishable by looking at the
      // family — and the not_regex below carries the exclusion instead.
      { field: "message", operator: "regex", value: "(?i)(ransomware[^\\n]{0,60}(detect|encrypt|note|deploy|execut|payload|infect|attack|activity|incident|extort)|(detect|encrypt|deploy|block|quarantin)\\w{0,4}[^\\n]{0,40}ransomware|\\bwannacry\\b|\\bpetya\\b|\\bryuk\\b|\\block ?bit\\b|\\bblackcat\\b|\\brevil\\b|ransom\\s*note|files\\s+encrypted|HOW[._-]?TO[._-]?DECRYPT|RECOVER-[A-Za-z0-9]{3,12}-FILES|\\b(conti|clop|hive|akira|play)\\b[^\\n]{0,40}(\\bransom|\\bencrypt|\\.onion|\\bextortion|leak\\s*site))" },
      // A catalogue, not a sighting. Negations read the parsed message alone,
      // which is the right scope here: the feed wording is in the message.
      { field: "message", operator: "not_regex", value: "(?i)((feed|indicator|\\bIOC\\b|signature|ruleset)[^\\n]{0,40}(updat|load|import|sync|refresh)|(updat|load|import|sync)\\w{0,3}[^\\n]{0,30}(indicator|\\bIOC\\b)s?\\b)" },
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
    name: "Ransomware Mass Encryption Reported",
    description: "One log line reports a bulk rename or encryption of files to a ransomware extension",
    ruleType: "pattern_match",
    conditions: [
      // THE AGGREGATE ALREADY IN THE LINE. A file server, EDR or backup agent
      // that notices the encryption does not emit one event per file — it emits
      // ONE line carrying the count:
      //   "Mass file rename detected: 1500 files renamed in 3 seconds, pattern *.locked"
      // "Ransomware File Extension Mass Rename" matches that text and cannot
      // alert on it: it needs 20 EVENTS grouped by host, and this is one event
      // that already did the counting. So the loudest ransomware line an estate
      // can produce raised nothing. tests/purple-team-coverage.test.ts caught it
      // on scenario impact-001 — a shipped scenario with no detection behind it
      // — and tests/detection-efficacy.scenarios.ts has carried two such lines
      // for releases while the efficacy measure counted them as covered, because
      // that measure asks whether conditions MATCH, not whether a rule FIRES.
      //
      // Its own rule rather than a branch on "Ransomware Indicator": that
      // pattern is 431 of the 500 characters isSafeRegexShape allows, and every
      // branch worth writing here overran it. A regex the shape gate refuses
      // does not fail loudly — the seeder drops the condition and the rule ships
      // enabled and inert, which is the DEAD class the verification ledger
      // exists to keep at zero.
      //
      // High-confidence by construction: a two-or-more-digit file count next to
      // renam/encrypt AND a known ransomware extension, in the same line, in
      // either order. "1500 files renamed" alone is a migration; ".locked" alone
      // is one file. Every span is bounded, so the shape stays linear.
      //
      // \\b BEFORE THE DIGITS, AND AN UPPER BOUND ON THEM, ARE NOT COSMETIC.
      // The first version was `\\d{2,}` unanchored, and the compile-time execution
      // budget measured it at 4.47ms — 18% of the 25ms budget, over the 16%
      // headroom the corpus is held to. On the probe's 2048-character run of
      // digits, an unanchored `\\d{2,}` restarts at EVERY position and backtracks
      // the whole run at each: quadratic, ~40x the cost of the same pattern with
      // a word boundary, which can only start where a non-word character precedes
      // the count (once, in "…, 1500 files renamed…"). Re-measured: 4.48ms →
      // 0.11ms, 0.4% of budget. That headroom is the difference between a rule
      // that compiles on a loaded production node and one condemned at boot —
      // this file's own history has five rules that went silently dead that way.
      { field: "message", operator: "regex", value: "(?i)(\\b\\d{2,9} ?(files?|objects?)[^\\n]{0,40}(renam|encrypt)|(renam|encrypt)\\w{0,4}[^\\n]{0,40}\\b\\d{2,9} ?(files?|objects?))[^\\n]{0,80}\\.(locked|encrypted|crypted|crypt|vault|ransom|onion|lockbit)\\b" },
      // Same exclusion the sibling rule carries, for the same reason: a feed or
      // ruleset being imported lists these strings, and a drill says so.
      { field: "message", operator: "not_regex", value: "(?i)((feed|indicator|signature|ruleset|sample|test)[^\\n]{0,40}(updat|load|import|sync|refresh)|\\btest(ing|ed)?\\b[^\\n]{0,30}(scenario|simulation|drill))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Ransomware Mass Encryption Reported",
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
      // THE RESIZE IS A DELETION WITHOUT THE WORD, and it was the one branch missing.
      // `vssadmin resize shadowstorage /for=C: /on=C: /maxsize=401MB` shrinks the
      // store below what the existing copies occupy, and Windows then discards every
      // one of them — the same outcome as `delete shadows`, with no `delete` verb for
      // a rule to match. Measured against the whole library: a real record of it
      // reached NOTHING, while the deletion beside it raised this rule immediately.
      //
      // A NUMERIC size is required, which is the discriminator rather than caution.
      // `/maxsize=unbounded` is what an administrator types to FIX a shadow store
      // that was too small, and it destroys nothing; a number is the shrink. A resize
      // with no `/maxsize` at all sets nothing and stays quiet too.
      //
      // AND THE WMI BRANCH WAS BEING BYPASSED BY SPELLING. It read
      // `Win32_ShadowCopy[^\n]{0,20}Delete`, which is the `wmic` form — but the
      // PowerShell form is `Get-WmiObject Win32_Shadowcopy | Remove-WmiObject`, and
      // `Get-CimInstance … | Remove-CimInstance` on anything modern. Measured, both
      // reached nothing while `wmic shadowcopy delete` beside them fired, so the rule
      // covered the intent for one of the two ways anybody writes it. `Remove-` now
      // satisfies the same branch, and enumerating the copies without removing them
      // (`| Select-Object ID,InstallDate`) still stays quiet.
      { field: "message", operator: "regex", value: "(?i)(vssadmin[^\\n]{0,40}delete[^\\n]{0,20}shadow|wmic[^\\n]{0,40}shadowcopy[^\\n]{0,20}delete|wbadmin[^\\n]{0,30}delete[^\\n]{0,30}(\\bcatalog|\\bbackup)|Windows[^\\n]{0,20}Backup[^\\n]{0,20}catalog[^\\n]{0,20}delet|Remove-VolumeShadowCopy|Win32_Shadowcopy[^\\n]{0,30}(Delete|Remove-)|diskshadow[^\\n]{0,20}delete|reagentc[^\\n]{0,10}/disable|diskpart[^\\n]{0,20}automount[^\\n]{0,10}disable|vssadmin[^\\n]{0,30}resize[^\\n]{0,20}shadowstorage[^\\n]{0,40}maxsize[=\\s]{1,3}\\d)" },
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
      //
      // WHAT WAS REMOVED, AND WHY IT MATTERED MORE THAN WHAT IS LEFT. This rule
      // used to carry a bare `qtype[= ]*(TXT|NULL)` branch and a bare
      // `IN\s+(TXT|NULL)\s` branch, at threshold 1 and severity HIGH. A TXT
      // lookup is not an anomaly - it is how mail authentication works. DMARC
      // (`_dmarc.example.com IN TXT`), SPF (`example.com IN TXT`) and DKIM
      // (`selector1._domainkey.corp.com IN TXT`) are TXT queries that every mail
      // server and every outbound message check makes continuously, and all
      // three were confirmed firing this rule through the live pipeline. A
      // high-severity alert on routine mail DNS is how a feed gets muted, and a
      // muted feed is why the iodine/dnscat evidence below - which is
      // unambiguous - would never have been read.
      //
      // The record type only means something ALONGSIDE a long encoded label,
      // and that conjunction is already a rule: 'DNS Tunneling over TXT/NULL
      // Records - Long Encoded Label' ANDs the two halves, so it fires on
      // chunked exfiltration and stays silent on `_dmarc`. The long-label
      // branches are removed here for the same reason - a 30+ character label
      // ALONE is every hashed CDN hostname. That rule now also reads BIND's
      // `query: <label>. ... IN TXT` spelling, so this removal costs no
      // coverage; it moves the coverage to the lane that qualifies it.
      //
      // `dnscat2?` and not `dnscat`: the tool everyone actually runs is named
      // dnscat2, and a trailing \\b after `dnscat` rejects the digit, so the
      // common spelling stopped matching. Caught by probing the pipeline, not
      // by reading the pattern.
      // What stays is evidence with no benign reading: the names of DNS
      // tunnelling tools, and DoH or DNS beside explicit tunnel/exfil/covert
      // wording - an IDS/NGFW signature relay, which is a legitimate source of
      // that phrasing because a resolver never volunteers it.
      { field: "message", operator: "regex", value: "(?i)(dns.{0,2}(\\btunnel|\\bexfil|\\bcovert)|\\bDoH\\b[^\\n]{0,24}(\\btunnel|\\bexfil|\\bcovert|\\bc2|\\bbeacon)|(\\btunnel|\\bexfil|\\bcovert|\\bc2)[^\\n]{0,24}\\bDoH\\b|\\biodine\\b|\\bdnscat2?\\b|\\bdns2tcp\\b)" },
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
      "A DNS query whose FIRST label is 30+ characters of encoded data, asked as TXT or NULL. Both halves are required and that is the point, and this rule is now the ONLY place the record type is read. 'DNS Tunneling Indicator' used to match a bare TXT/NULL query on its own, at threshold 1 and HIGH severity; DMARC, SPF and DKIM lookups are TXT queries, so every mail server fired it continuously. That rule keeps the unambiguous tool evidence (iodine, dnscat, dns2tcp) and this one took over the record type, qualified by the label. It reads all three spellings — BIND's `query: <label>. ... IN TXT`, key-value `query=`/`qtype=`, and the JSON form — because a JSON DNS line does not reach a rule as JSON: parseLogLine normalises it first, so a pattern written against the wire format matches in a fixture built from raw lines and never fires on a real event. Matching the long label ALONE was the obvious fix and is wrong: a CDN hostname like `d1234567890abcdef1234567890abcdef.cloudfront.net` is a 32-character label and entirely ordinary, which is how a DNS rule becomes a noise cannon that gets muted before it ever catches anything. Requiring TXT/NULL alongside it is what separates chunked exfiltration from a hashed CDN name, because a CDN lookup is an A or AAAA query.",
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
      //
      // BIND's own spelling was added here when the bare TXT/NULL branches were
      // taken OUT of 'DNS Tunneling Indicator'. Those branches fired that rule
      // at HIGH on every DMARC, SPF and DKIM lookup, because mail
      // authentication IS a TXT query — so the record type had to stop being
      // sufficient on its own. It is still real evidence when a 30+ character
      // encoded label is asked as TXT, which is exactly the conjunction this
      // rule enforces, so the coverage moved here rather than disappearing:
      // `query[=:]` now reads `query: <label>.` from named's query log as well
      // as `query=` from key-value exports, and the record-type half reads
      // `IN TXT` alongside `qtype=TXT` and the JSON form. `_dmarc.example.com
      // IN TXT` satisfies the second condition and fails the first — six
      // characters, not thirty — so it stays silent.
      { field: "message", operator: "regex", value: "(?i)(?:\"(?:dns_)?query\"\\s*:\\s*\"|\\b(?:dns_)?query[=:]\\s*)[a-z0-9+/=_-]{30,}\\." },
      { field: "message", operator: "regex", value: "(?i)(?:\"q(?:type|uery_type)\"\\s*:\\s*\"(?:TXT|NULL)\"|\\bq(?:type|uery_type)[=:]\\s*(?:TXT|NULL)\\b|\\bIN\\s+(?:TXT|NULL)\\b)" },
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
      // Absorbs "Pass-the-Ticket / Overpass-the-Hash", a prose chain for the
      // same technique. Five of its six branches were already here. The two
      // that were not are the ones its name promised and nothing in the library
      // actually held: overpass-the-hash spelled out, and `Rubeus asktgt`,
      // which is how it is done -- ask the KDC for a real TGT using a stolen
      // NTLM or AES key, so what comes back is a legitimate ticket rather than
      // a forged one. That is what makes it worth a rule of its own signal:
      // golden and silver ticket detection looks for forgery, and there is none
      // here.
      { field: "message", operator: "regex", value: "(?i)(pass.the.ticket|\\bPtT\\b|overpass[\\s_.-]?the[\\s_.-]?hash|\\bOPtH\\b|kerberos[^\\n]{0,24}ticket[^\\n]{0,24}(\\bstolen|\\breused|\\breplay|\\bimported|\\binjected)|klist[^\\n]{0,20}(\\bpurge|\\bexport)|\\.kirbi\\b|\\.ccache\\b|ticket[^\\n]{0,10}(\\bdump|\\bexport)[^\\n]{0,20}(\\bbase64|\\bkirbi)|Rubeus[^\\n]{0,24}(\\bptt|/ticket:|asktgt|/rc4:|/aes256:))" },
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
    name: "SMB Lateral Movement / Admin Share Access",
    description: "Unusual access to administrative SMB shares (C$, ADMIN$, IPC$) indicating lateral movement",
    ruleType: "threshold",
    conditions: [
            // Survivor of a name-collision pair found by `npm run rules:names`. The
      // union keeps every alternative both sides had; the twin is retired so one
      // event raises one alert.
      { field: "message", operator: "regex", value: "(?i)(smb[^\\n]{0,40}(ADMIN\\$|C\\$|IPC\\$)|\\\\\\\\[^\\n]{0,40}\\\\(ADMIN|C|IPC)\\$|net\\s{1,3}use[^\\n]{0,40}(ADMIN|IPC)|(^|\\D)5145\\D[^\\n]{0,120}(ADMIN\\$|C\\$))" },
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
      { field: "message", operator: "regex", value: "(?i)(cobalt\\s?strike|\\bbeacon\\.(dll|exe|x64|smb)\\b|\\bbeacon\\b[^\\n]{0,30}(watermark|sleep|jitter)|cobalt[^\\n]{0,24}teamserver|msf[^\\n]{0,20}beacon|malleable[^\\n]{0,20}c2|c2profile|c2\\.profile|\\\\\\\\\\.\\\\pipe\\\\(msagent|postex|status|mojo)_[0-9a-f]{2,}|jquery-3\\.3\\.[12]\\.min\\.js[^\\n]{0,40}(POST|/submit\\.php|/pixel)|(/pixel\\.gif|/submit\\.php|/updates\\.rss|/__utm\\.gif)[^\\n]{0,60}(MSIE|Mozilla/4)|\\bartifact(32|64)?\\.exe\\b|rundll32[^\\n]{0,40}\\.dll,?\\s?(StartW|ReflectiveLoader))" },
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
    name: "C2 Beaconing — Multiple Internal Hosts To One External Host",
    description:
      "Four or more DISTINCT internal hosts making outbound connections to the SAME external host on high-abuse or dynamic-DNS infrastructure within thirty minutes. This is the destination-pivoted half of C2 detection: 'C2 Beacon - Repeated Connections To Suspicious Host' groups by source and answers 'is this machine beaconing', which is the wrong question once more than one machine is. Counting DISTINCT sources per destination answers 'how far has this spread', and the count is the blast radius — four hosts on one dynamic-DNS name is a foothold that already moved, not a single infection.",
    ruleType: "threshold",
    conditions: [
      // WHAT THIS REPLACED. The rule shipped as one prose pattern —
      // `\bbeacon|c2.*callback|heartbeat.*external|periodic.*connection|check.in.*C2`
      // — against log.message. Every branch of it waits for a log line to
      // announce the verdict in English. A firewall, proxy or netflow record
      // never says "beacon"; the only producer of that word is a detection
      // product that already decided, so the rule could relay someone else's
      // alert and detect nothing on its own. Its NAME promised periodicity,
      // which the threshold engine cannot compute — realtimePipeline reads
      // threshold, groupBy and uniqueField and nothing else — so the name moved
      // to what this actually measures rather than the measurement being
      // faked.
      { field: "message", operator: "regex", value: "(?i)(\\bconnect|tcp_miss|\\btunnel|established|\\ballowed|\\baccept)" },
      { field: "message", operator: "regex", value: "(?i)(\\.top\\b|\\.xyz\\b|\\.tk\\b|\\.gq\\b|\\.ml\\b|\\.cf\\b|\\.ga\\b|\\.buzz\\b|\\.click\\b|duckdns\\.org|no-ip\\.|ddns\\.net|\\.onion\\b|\\b(?:dpt|dport|dst_port|port)[=: ]*(?:4444|50050)\\b|:(?:4444|50050)\\b)" },
      // The pivot has to EXIST or the pivot is a lie. resolveGroupKey returns ""
      // for an absent field, so every event without a destination IP — which is
      // most DNS and many proxy records — lands in one shared "" bucket, and
      // four unrelated hosts reaching four unrelated bad domains would be
      // counted as four hosts reaching ONE. Requiring the field to LOOK like an
      // address keeps the group key meaningful; the source-pivoted sibling
      // still covers the events this drops.
      //
      // `not_equals ""` and not a regex, after two attempts that each broke a
      // different audit. A bare `\\d` presence check is read by invariant 839
      // without regard to the FIELD it is scoped to, so it registered as a rule
      // firing on `svc-xesc81042-node7`; an anchored address shape fixed that
      // and then went UNKNOWN in the reachability audit, which builds a record
      // from a rule's own conditions and cannot reverse an anchored regex on a
      // non-message field — a rule nothing can demonstrate firing is exactly
      // what that audit exists to refuse. An absent field resolves to "" in the
      // evaluator, so this says "the pivot is present" directly, in the one
      // form both audits can read.
      { field: "destinationIp", operator: "not_equals", value: "" },
    ],
    // uniqueField, not a bare count: threshold 4 here means FOUR DISTINCT
    // SOURCE IPs, not four packets. Without it one chatty host retrying a dead
    // domain reaches any count you pick and reports itself as an outbreak.
    ruleLogic: { threshold: 4, groupBy: "destinationIp", uniqueField: "sourceIp" },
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
      { field: "message", operator: "regex", value: "(?i)(vpn.*(auth.*fail|login.*fail|\\brejected|\\bdenied)|ssl.*vpn.*fail|anyconnect.*fail|globalprotect.*fail|PulseSecure: [^\\n]{0,200}\\bLogin failed\\b)" },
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
      // The rule is named Clicked and its first branch was a bare
      // \bphish(ing|ed|er|es)?\b -- the word alone, no click anywhere in it. So
      // a security-awareness training module called Recognising Phishing raised
      // a high alert, and so would a quarterly briefing, or an Exchange policy
      // named Anti-Phishing. The verdict and the CLICK are now required
      // together, in either order, because gateways write both orders. The
      // report guard is the second condition: a rule that reads a NAME reads it
      // in the report ABOUT the name, which is how this one was caught.
      { field: "message", operator: "regex", value: "(?i)((?:\\bphish\\w{0,4}|\\bmalicious|\\bmalware|\\bcredential[\\s_-]?harvest)[^\\n]{0,70}(?:\\burl\\b|\\blink\\b|\\bsite\\b|\\bdomain\\b)[^\\n]{0,70}(?:\\bclick|\\bvisit|\\bopened|\\bfollowed|\\bnavigat|detonat|\\bbrowsed)|(?:\\bclick|\\bvisit|\\bopened|\\bfollowed|\\bnavigat|\\bbrowsed)\\w{0,4}[^\\n]{0,70}(?:\\bphish\\w{0,4}|\\bmalicious[^\\n]{0,14}(?:\\burl|\\blink)|blocked[^\\n]{0,14}\\burl)|safe[\\s_-]?links[^\\n]{0,40}(?:detonat|\\bblock|\\bclick)|\\burl\\b[^\\n]{0,24}reputation[^\\n]{0,24}malicious[^\\n]{0,50}(?:\\bclick|\\bvisit|\\ballow))" },
      // A BLOCKED CLICK IS THE CONTROL WORKING. This rule is HIGH and mapped to
      // Initial Access, and it was firing on `ActionType=ClickBlocked` — the
      // line Microsoft Defender writes when Safe Links STOPPED the user reaching
      // the page. There is no initial access in that event; the severity asserts
      // a compromise risk that did not occur, once per blocked click, in an
      // estate where blocking is the normal outcome.
      //
      // Blocked clicks are not thrown away: 'Phishing Link Clicked by Multiple
      // Users' still counts them, because three people clicking a phish that was
      // blocked is a campaign that reached three inboxes and is worth a
      // response. What changes is that a single blocked click no longer raises a
      // high-severity incident on its own.
      //
      // `safe[\s_-]?links` replaces `safelinks`: Microsoft writes "Safe Links"
      // with a space in its own log text, so the closed-up spelling missed the
      // product's dominant format.
      //
      // Nothing else was ADDED here, and that is deliberate. A first attempt
      // appended `UrlClickEvents` and `ClickAllowed` as extra branches and the
      // seeder disabled the whole rule: the pattern crossed the 500-character
      // shape limit, and a refused condition means a rule that can never match.
      // The branches were also unnecessary — probing showed the existing
      // click-then-verdict branch already matched Defender's UrlClickEvents
      // lines, because "ClickAllowed" and "ThreatTypes=Phish" sit within its
      // window of each other.
      { field: "message", operator: "not_regex", value: "(?i)(threat[\\s_-]?(briefing|bulletin|advisory|report|intel\\w{0,7}[\\s_-]?(report|brief))|\\bnewsletter\\b|\\bwebinar\\b|\\bdigest\\b|\\b(?:0|no)\\s+(?:detections?|matches|findings|results|hits)\\b|remain\\w{0,3}\\s+the\\s+top\\b|training\\s+(?:module|course|material|campaign)|security\\s+awareness|simulat\\w{0,3}[\\s_-]?phish|ClickBlocked|click[\\s_-]?(?:blocked|denied|prevented)|\\bblocked\\b[^\\n]{0,20}(?:the[\\s_-]?)?click)" },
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
      { field: "message", operator: "regex", value: "(?i)(AccessDenied.*Describe|Unauthori[sz]ed.*List|api.*rate.*exceeded|cloud.*api.*unusual)" },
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
      { field: "message", operator: "regex", value: "(?i)((?:\\bnetstat|ss\\s+-t|ss\\s+-u|lsof\\s+-i).{0,60}(?:\\btcp|\\budp|\\blisten)|a0=\\\"(?:ss|netstat)\\\" a1=\\\"-[a-z]{0,6}[tul][a-z]{0,6}\\\"|\\bss -[a-z]{0,6}[tu][a-z]{0,6}l[a-z]{0,6}\\b)" },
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
      //
      // (3) The NOUN had the same path problem and did not get the same guard.
      // `COPY customers FROM '/data/import.csv'` — a routine PostgreSQL bulk
      // import — satisfied the verb with `COPY` and the noun with the `data`
      // in `/data/`, so every CSV load counted toward a 50-per-user staging
      // window. Found by a decoy written for an unrelated rule, which is the
      // argument for decoys: the guard the verb got in (1) is now on both ends
      // of the noun too.
      { field: "message", operator: "regex", value: "(?i)((?<![\\\\/])\\b(?:download(?:ed|ing|s)?|export(?:ed|ing|s)?|archiv(?:e|ed|ing)|compress(?:ed|ing)?|stag(?:e|ed|ing)|cop(?:y|ied|ying))\\b(?![\\\\/])|\\.zip\\b)[^\\n]{0,50}(?<![\\\\/])\\b(file|data|document|record)s?\\b(?![\\\\/])" },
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
      // `FileName=` IS WHAT AN EDR CALLS THE FILE IT DETECTED, NOT AN UPLOAD.
      // The rule had already learned once that the extension has to sit on a
      // filename rather than in a URL; the half it had not learned is that the
      // EVENT still has to be a transfer. CrowdStrike, SentinelOne and Defender
      // all write `FileName=<something>.exe` on ordinary detections, so
      // `DetectionSummaryEvent … Technique="Credential Dumping"
      // FileName=lsass.exe` raised "Suspicious File Upload" at high severity —
      // an alert about an upload that never happened, on one of the most common
      // event shapes an endpoint product emits. Replayed through the live
      // pipeline; it fired.
      //
      // Kept as a second condition rather than folded into the first: the PUT
      // and multipart branches already carry their own transfer context and
      // satisfy this trivially, while the bare `filename=` branch — the one that
      // over-reached — is the one that now has to earn it.
      { field: "message", operator: "regex", value: "(?i)(\\bPOST\\b|\\bPUT\\b|multipart/form-data|content-disposition|\\bupload|\\bWebDAV\\b|\\bstored\\b|\\bsaved\\b|\\bMOVE\\b|\\bCOPY\\b)" },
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
      { field: "message", operator: "regex", value: "(?i)(mime=application/(x-dosexec|x-msdownload|vnd\\.microsoft\\.portable-executable|x-executable|x-elf|x-sharedlib|x-mach-binary|x-ms-shortcut)|magic=\"(\\bPE32|MS-DOS executable|ELF (32|64)-bit|Mach-O)|^Zeek \\[files\\][^\\n]{0,80}mime=application/(?:x-dosexec|x-msdownload|vnd\\.microsoft\\.portable-executable|x-executable|x-elf|x-sharedlib|x-mach-binary))" },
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
      // `endpoint-security` was listed beside `endpoint_protection` because the
      // category column carried both spellings of the same bucket. parseLogLine
      // now folds separators and case the way _houseCategory always has, so the
      // hyphenated form no longer exists and matching it literally lost four of
      // this rule's sixty firings. Written against the folded vocabulary — and
      // tolerant of either separator, so a rule is never again the place where
      // a spelling inconsistency has to be remembered.
      { field: "category", operator: "regex", value: "(?i)^(\\bmalware|\\bransomware|\\bedr|\\bendpoint|endpoint[_-]security|endpoint[_-]protection|\\bantivirus)$" },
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
      { field: "message", operator: "regex", value: "(?i)(?:(svc_|service.account|svc\\.|_svc)[^\\n]{0,80}(logon\\s*type\\s*[:=]?\\s*(2|10|11)\\b|interactive\\s+logon|console\\s+logon|rdp\\s+logon))|(?:(svc_|sa_|service.account)[^\\n]{0,80}(logon\\s*type\\s*[:=]?\\s*(2|10|11)\\b|interactive\\s+log(on|in)|console\\s+log(on|in)|rdp\\s+log(on|in)))|(?:(svc_|sa_|service.account)[^\\n]{0,80}logon\\s*type\\s*[:=]\\s*(?:remote|cached)?interactive\\b)" },
      // The last branch is the Windows logon parsers' own rendering. They turn
      // LogonType 2/10/11 into its name — "logonType=remoteInteractive(RDP)" —
      // so on a parsed 4624, which is what every forwarder delivers, the number
      // the first two branches look for is gone and an RDP logon by svc_backup
      // matched nothing. Network (3), batch (4) and service (5) logons are the
      // normal life of a service account and stay out: none renders as
      // `…interactive`.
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
    // `groupBy: "sourceIp"` RESOLVED TO "" ON EVERY ACCOUNT-CREATION RECORD, so
    // all of them shared one bucket: five accounts created anywhere in the
    // estate inside ten minutes raised a CRITICAL attributed to nobody. Account
    // creation carries no source address — a Windows 4720 is written by the
    // domain controller performing it, and `useradd` is local.
    //
    // The host is what the record does identify, and it is the useful bucket:
    // "five accounts created on DC01 in ten minutes" is a sentence a responder
    // can act on. Found by `npm run rules:pivots --rule "Multiple Account
    // Creations"`, which prints the lines behind a lead.
    //
    // KNOWN AND ACCEPTED: an administrator onboarding five new starters in one
    // morning trips this, and always did — the pivot change makes the alert
    // name the machine rather than nothing. Grouping by the CREATOR would be
    // better still, and cannot be done yet: for a 4720 the parser's `user` is
    // the account that was CREATED (TargetUserName), while the creator is the
    // Subject, which reaches no resolvable field.
    ruleLogic: { threshold: 5, groupBy: "hostname" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Bulk Account Creation Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136"],
  },

  // ── Exfiltration ────────────────────────────────────────────────────────
  // WITHDRAWN: "Suspicious Email Forwarding Rule" — the third rule firing on one
  // forwarding event, and the one carrying `@(?!company)`: a hardcoded guess at
  // the customer's own domain, wrong for every customer not literally called
  // "company", and the same defect that was removed from `Email Forwarding Rule
  // Created to External Domain` and then left standing here. It meant CRITICAL
  // on any forward whose destination domain was not the word "company" — which
  // is all of them, including forwarding to a colleague.
  //
  // It did catch one thing the survivor did not: Google Workspace's
  // `email_forwarding_out_of_domain`, where Google performs the externality test
  // itself. That branch is folded into the survivor, which now compares the
  // actor's domain with the destination's instead of guessing either.
  {
    name: "High-Volume Email Sending",
    description: "Single account sending unusually high volume of emails (spam/exfiltration indicator)",
    ruleType: "threshold",
    conditions: [
      // A PER-SENDER COUNT HAS TO COUNT AN EVENT THAT NAMES THE SENDER, and
      // `smtp.*250.ok` is not one. Postfix splits a message across three records
      // correlated only by queue id: smtpd carries the authenticated submitter,
      // qmgr carries the envelope sender and the size, and smtp carries the
      // RECIPIENT and the `status=sent`. This rule matched the third, so on postfix
      // it counted per recipient — five hundred messages to five hundred people made
      // five hundred buckets of one, and the rule could never fire. A regex cannot
      // join the three lines, so the rule counts the records that name the actor:
      // the authenticated submission, the queue entry, and the equivalent single
      // record that platforms with one log line per message write (Microsoft 365's
      // `Operation: Send`, a generic `message sent` from an application mailer).
      //
      // A `sendmail … stat=Sent` branch was written here and then removed: the
      // program name is stripped into `source` before a rule sees the message, and
      // on the raw surface the two tokens sit 150 characters apart, so it could not
      // match anything. It was also unnecessary — sendmail's own `from=<…>, size=…`
      // record is the same per-sender fact and the branch above reads it, measured.
      //
      // `status=sent` is deliberately NOT here. Dropping it loses nothing — every
      // message that reaches a delivery has a submission or a queue entry — and
      // keeping it would mean counting each recipient of one message separately,
      // which is how the original rule double-counted a mailing list and
      // under-counted a spray.
      { field: "message", operator: "regex", value: "(?i)(sasl_username=|\\bfrom=<[^>]{3,}@[^>]{2,}>[^\\n]{0,60}(?:size=\\d|nrcpt=\\d)|\\bOperation[\"':=\\s]{1,4}\"?Send\\b|(?:email|message)[\\s_-]?sent\\b)" },
      // A refused or bounced submission is not a message sent.
      { field: "message", operator: "not_regex", value: "(?i)(NOQUEUE:\\s*reject|\\breject:|status=(?:bounced|deferred)|\\b5\\d\\d\\s+5\\.\\d\\.\\d)" },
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
      { field: "message", operator: "regex", value: "(?i)(\\bSELECT\\b[^\\n]{0,200}\\bFROM\\b|rows.returned|query.result).{0,200}(\\d{5,}\\s*rows|large.result)" },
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
      // THE METADATA BRANCH NEEDED A CREDENTIAL PATH, and did not have one. It read the
      // metadata address followed by `latest/meta-data` — ANY metadata path — so an
      // instance asking its own `instance-id`, which every cloud instance does at boot
      // and in every monitoring cycle, was reported as a forged server-side request.
      // Nothing in that shape says a request was forged: branch one does, because it
      // reads the address inside a `?url=`/`?target=` PARAMETER, which is what SSRF
      // looks like. Measured on the clean corpus at 100/100, found by the same decoy
      // that found the matching over-breadth in `Cloud Instance Metadata Service (IMDS)
      // Abuse` — two rules, one shape, same release.
      //
      // Now reads the paths that carry credentials: `security-credentials`,
      // `latest/api/token`, GCP's `instance/service-accounts`. `latest/meta-data/iam`
      // was dropped as redundant, since the IAM path contains `security-credentials`.
      { field: "message", operator: "regex", value: "(?i)([?&][a-z_]{0,16}(url|uri|target|dest|redirect|src|feed|proxy|callback|host)\\s{0,2}=\\s{0,2}[^\\n\"&\\s]{0,20}(169\\.254\\.169\\.254|metadata\\.google\\.internal|127\\.0\\.0\\.1|\\blocalhost|\\[::1\\]|0\\.0\\.0\\.0|file:|dict:|gopher:|ldap:)|(169\\.254\\.169\\.254|metadata\\.google\\.internal)[^\\n]{0,60}(security-credentials|latest/api/token|instance/service-acc)|\\bSSRF\\b[^\\n]{0,24}(attempt|block|detect|payload|attack)|(block|deny|alert|waf)[^\\n]{0,24}\\bSSRF\\b|server[\\s_-]side[\\s_-]request[\\s_-]forger)" },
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
      // The first branch was a bare \.\./ at THRESHOLD 1 and HIGH severity, so
      // any relative path anywhere in any log raised an alert: a webpack
      // module-not-found error, a node stack trace naming '../lib/config', and
      // npm reporting a patched ../node_modules path all fired in testing.
      // Meanwhile the classic PHP wrapper technique --
      // php://filter/convert.base64-encode/resource= -- MISSED entirely. A rule
      // firing on every build log and missing the textbook exploit is worse
      // than absent. Bare traversal sequences belong to `Path Traversal
      // Attack`, which counts five in sixty seconds; what stays here is
      // unambiguous at one: a traversal or system path inside a request
      // PARAMETER, and the stream wrappers that exist for nothing else.
      { field: "message", operator: "regex", value: "(?i)([?&][a-z0-9_]{1,32}=[^&\\s\\n]{0,60}(?:\\.\\./|\\.\\.%2[fF]|%2e%2e[%/]|\\.\\.\\\\|%252e%252e|\\.\\.%5[cC])|[?&][a-z0-9_]{1,32}=[^&\\s\\n]{0,60}(?:/etc/(?:passwd|shadow)|/proc/self|boot\\.ini|win\\.ini)|(?:php|data|expect|zip|phar|glob)://[^\\s\\n&]{1,60}|[?&](?:file|page|template|include|path|doc|document|folder|root|view|lang)=(?:\\.\\.|%2e|%2f|/[a-z]))" },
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
    description: "A cloud SECRET printed into log output — a Google API key, an OAuth refresh token, or an AWS secret access key named beside the key id it belongs to. An AWS key id on its own (AKIA…/ASIA…) is NOT a secret and does not fire this: it is the public half of the pair, and AWS itself writes it into every CloudTrail record.",
    ruleType: "pattern_match",
    conditions: [
      // AN AWS ACCESS KEY ID IS NOT A SECRET, AND THIS RULE TREATED IT AS ONE.
      // `AKIA[0-9A-Z]{16}` on its own fired on the single most ordinary record AWS
      // emits: `userIdentity.accessKeyId` is present on EVERY CloudTrail event made
      // with a long-term key, and `ASIA…` on every event made with a temporary one.
      // Measured, a plain `DescribeInstances` and a plain `ListBuckets` each raised
      // this rule AND "Cloud API Key Exposed in Public Repository" — two CRITICALS,
      // on a customer's ordinary cloud traffic, telling them their key was in a
      // public repository. GuardDuty findings name the key id too, so every IAM
      // finding raised the pair as well.
      //
      // The key id is the username half of the credential; the SECRET is the 40-char
      // secret access key, and AWS never logs that. So the id fires only when a
      // secret is named beside it — which is what a leaked config, an env dump or a
      // committed `credentials` file looks like. The genuinely-secret prefixes keep
      // firing on their own, because Google's `AIza…` key and a `ya29.` refresh
      // token ARE the credential.
      // Case classes rather than a `(?i)` prefix, deliberately: the key-id prefixes
      // and Google's `AIza` are FIXED CASE, and lower-casing them would turn a
      // four-letter prefix plus thirty-five word characters into something ordinary
      // prose can satisfy. Only the secret's NAME varies in case, because it is
      // written four ways — `aws_secret_access_key`, `AWS_SECRET_ACCESS_KEY`,
      // `secretAccessKey`, `SecretKey` — and all four are covered here.
      { field: "message", operator: "regex", value: "(AIza[0-9A-Za-z_-]{35}|ya29\\.[0-9A-Za-z_-]{68}|(?:AKIA|ASIA)[0-9A-Z]{16}[^\\n]{0,160}[Ss][Ee][Cc][Rr][Ee][Tt][_\\s-]?(?:[Aa][Cc][Cc][Ee][Ss][Ss][_\\s-]?)?[Kk][Ee][Yy]|[Ss][Ee][Cc][Rr][Ee][Tt][_\\s-]?(?:[Aa][Cc][Cc][Ee][Ss][Ss][_\\s-]?)?[Kk][Ee][Yy][^\\n]{0,160}(?:AKIA|ASIA)[0-9A-Z]{16})" },
      // A masked secret is the masking working. Every pipeline in this product
      // redacts before storage, and the redaction marker must not read as a leak.
      { field: "message", operator: "not_regex", value: "(?i)(REDACTED|\\*{4,}|secretAccessKey\"?\\s*[:=]\\s*\"?\\*|<masked>|\\[redacted\\])" },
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
      // A PUBLIC WEBSITE IS SERVED EXACTLY LIKE THIS, and the false-positive bench
      // said so: a security group opening 443 to 0.0.0.0/0 fired this rule 100
      // times out of 100 on the clean corpus. The rule's name is its claim — one
      // web port reachable from any source is not "all traffic", it is how HTTPS
      // works, and an alert on every web deployment is an alert nobody reads.
      //
      // The negation is narrow on purpose. It applies only when the record names a
      // SINGLE port and that port is 80 or 443: the lookahead refuses any record
      // with a second `fromPort`, so a call that opens 443 AND 22 in one go still
      // fires, as does `ipProtocol: -1`, an 0-65535 range, or anything on an
      // administrative port. CIS flags 0.0.0.0/0 on 22 and 3389 for this reason and
      // does not flag it on the web ports.
      { field: "message", operator: "not_regex", value: "(?i)^(?!(?:[^\\n]*fromPort){2})[^\\n]*fromPort[\"'\\s:=]{1,4}(?:80|443)\\b[^\\n]{0,60}toPort[\"'\\s:=]{1,4}(?:80|443)\\b" },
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
      // One branch tightened after a benign decoy caught it. `\bdrsuapi`
      // matched on sight, and DRSUAPI is simply the RPC interface domain
      // controllers replicate over -- a network sensor or ETW trace that
      // decodes it names it on every routine sync between two DCs, which on a
      // healthy domain is constant. The interface name now has to arrive with
      // the operation that makes it an attack, or with the word that says the
      // peer had no business asking. Everything that made this rule PROVEN is
      // untouched: the control-access-right GUID
      // 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 is the fact of the matter and
      // still matches bare.
      { field: "message", operator: "regex", value: "(?i)(DS-Replication-Get-Changes(-All)?|Replicating Directory Changes|GetNCChanges|replicateSingleObject|drsuapi[^\\n]{0,40}(GetNCChanges|CrackNames|unexpected|unauthori[sz]|rogue|non-?DC)|\\b4662\\b[^\\n]{0,400}1131f6a[ad]|1131f6a[ad][^\\n]{0,200}(\\breplicat|4662)|(\\bmimikatz|\\blsadump)[^\\n]{0,20}::?dcsync|\\bdcsync\\b|impacket[^\\n]{0,20}secretsdump)" },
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
      // The location may come BEFORE the script name, and on a real command line it
      // always does: `wscript.exe "C:\Users\x\AppData\Local\Temp\Invoice.js"`.
      // The first form required extension-then-location, which only a URL argument
      // after the script satisfies; measured against a Sysmon process-create for a
      // .js run from Temp out of Outlook, the rule raised nothing. Both orders now.
      { field: "message", operator: "regex", value: "(?i)\\b[wc]script\\b[^\\n]{0,300}(\\\\temp\\\\|\\\\appdata\\\\|\\\\c\\$|https?:|ftp:)[^\\n]{0,200}\\.(vbs|vbe|js|jse|wsf|hta)\\b|\\b[wc]script\\b[^\\n]{0,300}\\.(vbs|vbe|js|jse|wsf|hta)\\b[^\\n]{0,200}(\\btemp|\\bappdata|\\\\c\\$|https?:|ftp:)" },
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
      // …and one more path: an IPS, WAF or NGFW that has ALREADY identified the
      // attempt and reports its own signature name rather than the payload. A
      // PAN-OS THREAT record normalises to "vulnerability: Apache Log4j Remote
      // Code Execution Vulnerability" — the payload is gone by the time the
      // record is stored, so every payload branch above missed the one source
      // that had already done the detecting. This will also match a scanner
      // finding that names the same RCE; for the most exploited vulnerability
      // of the decade that is the side to err on, and the record's own category
      // distinguishes a detection from a scan result.
      { field: "message", operator: "regex", value: "(?i)(\\$\\{jndi:|%24%7bjndi|\\$\\{\\s{0,2}\\$\\{|\\$\\{lower:j|\\$\\{upper:j|jndi[\\s_-]{0,4}(ldaps?|\\brmi|\\bdns|\\bcorba|\\biiop|\\bnis)[\\s_-]{0,4}:|CVE-2021-(44228|45046|45105)|\\blog4shell\\b|log4j[^\\n]{0,60}remote[\\s_-]{0,3}code[\\s_-]{0,3}execution)" },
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
      // Unchanged detection; the exclusion is extended. This rule counts five
      // traversal sequences in sixty seconds, which is the right bar for bare
      // ../ -- but a failing build emits module-resolution errors in bursts,
      // and five of those inside a minute is an ordinary CI run rather than a
      // scan. The auditd guard was already here for the same reason: a PATH
      // record is not a request. Module-resolution vocabulary joins it.
      { field: "message", operator: "regex", value: "(?i)(\\.\\./\\.\\./|\\.\\.\\\\\\.\\.|%2e%2e%2f|%2e%2e/|\\.\\.%2[Ff]|%252e%252e|\\.\\.%5[Cc]|/etc/(\\bpasswd|\\bshadow)|\\bwin\\.ini\\b|boot\\.ini|directory.*traversal|path.*traversal|dotdot.*path|\\.\\.%252f)" },
      { field: "message", operator: "not_regex", value: "(?i)(type=(?:SYSCALL|EXECVE|PATH|AVC|USER_[A-Z]+)\\b|Cannot find module|Module not found|node_modules|\\bwebpack\\b|\\brollup\\b|\\bvite\\b|tsconfig|Traceback\\s+\\(most recent|\\bimport\\b[^\\n]{0,40}\\bfrom\\b)" },
    ],
    // `timeWindowSeconds: 60` was removed from here: the engine reads the
    // top-level timeWindowMinutes and nothing in ruleLogic, so the key set no
    // window while CONTRADICTING the one that applies — anyone reading this
    // rule to tune it would have believed the window was 60 seconds when it
    // has always been 120.
    ruleLogic: { threshold: 5 },
    timeWindowMinutes: 2,
    outputSeverity: "high",
    outputCategory: "Web Attack",
    alertTitle: "Path Traversal Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Secret File Served by a Web Server",
    description: "A request for a credential-bearing file or a framework debug endpoint that the server ANSWERED — .env, .git/config, /actuator/env, .aws/credentials. The 2xx is the whole point: these paths are scanned continuously, and only a success means the secret actually left the building.",
    ruleType: "pattern_match",
    conditions: [
      // Nothing in the library read this. `Sensitive File Access or Modification`
      // and the 4663 rule are host-side audit events; MySQL's is about LOAD_FILE.
      // None of them see a web server handing `/.env` to the internet, which is
      // the single most exploited misconfiguration there is — mass scanners
      // harvest live AWS keys and database passwords from exposed .env files
      // continuously. Replayed `GET /.env HTTP/1.1" 200 1204` through the live
      // pipeline: MISS, and the same for /.git/config and /actuator/env.
      //
      // Two renderings have to work, because the ingest path decides which one
      // you get: a syslog-framed nginx line keeps the quoted request
      // (`"GET /.env HTTP/1.1" 200 1204`) while a bare combined log is parsed to
      // `GET /.aws/credentials 200 289`. Hence a short gap between the path and
      // the status rather than an assumption about what sits between them.
      // `.env.example` IS NOT A SECRET. It is the placeholder template committed
      // to the repository on purpose, with `DB_PASSWORD=changeme` in it, and
      // serving it is both harmless and common. A bare `\.env\b` matches it,
      // because the dot that follows is itself a word boundary — so the
      // documentation file has to be excluded by name rather than by anchoring.
      // Caught on the first probe of this rule, at 200.
      { field: "message", operator: "regex", value: "(?i)/(\\.env(?!\\.(example|sample|template|dist|defaults|md))(\\.[a-z]{1,12})?\\b|\\.git/(config|HEAD|index)\\b|\\.svn/entries\\b|\\.aws/credentials\\b|\\.ssh/id_(rsa|dsa|ecdsa|ed25519)\\b|actuator/(env|heapdump|configprops|threaddump)\\b|debug/pprof\\b|(wp-)?config\\.php[.~](bak|old|save|swp|orig)\\b)" },
      // THE STATUS IS THE CLAIM. Every web server on the internet is asked for
      // /.env many times a day; a 404 is the correct answer and alerting on it
      // would bury the one time the answer was 200. A 2xx within a short distance
      // of the path is what says the file was actually served.
      { field: "message", operator: "regex", value: "(?i)(\\bHTTP/[\\d.]{1,3}\"?\\s{0,3}2\\d\\d\\b|\\s2\\d\\d\\s+\\d{1,12}\\b|status[\"'\\s:=]{1,4}2\\d\\d\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Secret File Served by a Web Server",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1552.001"],
  },

  // ── Identity and Access ───────────────────────────────────────────────────────
  {
    name: "MFA Bypass or OTP Fatigue Attack",
    description: "Repeated MFA push/OTP failures suggesting MFA fatigue bombing or bypass attempt",
    ruleType: "threshold",
    conditions: [
      // The push clause read ONE word order — `push … rejected` — and Okta writes the
      // other one. Measured on a real record, `{"eventType":
      // "user.authentication.auth_via_mfa","outcome":{"result":"FAILURE","reason":
      // "User rejected Duo push"}}` reached NOTHING anywhere in the library: not this
      // rule, because `rejected` precedes `push`, and not the fraud rule, because a
      // rejected prompt is not a report of fraud. So on Okta — the provider a small
      // business is most likely to have in front of Microsoft 365 — a push-bombing
      // campaign was invisible, which is the exact attack this rule exists to count.
      // Both orders are read now, plus `auth_via_mfa` beside a FAILURE outcome, which
      // is how Okta names the event whatever reason it gives.
      { field: "message", operator: "regex", value: "(?i)(mfa[^\\n]{0,24}(\\bdenied|\\bdeny|\\bbypass)|push[^\\n]{0,16}(rejected|denied|fatigue)|(reject|deni)\\w{0,3}[^\\n]{0,20}\\bpush\\b|otp[^\\n]{0,16}(failed|reuse|replay)|authenticator[^\\n]{0,16}rejected|duo[^\\n]{0,16}denied|resultType\\D{0,4}(500121|50074|50076|50158)\\b|strong.?authentication[^\\n]{0,24}(\\bdenied|\\brequired)|user[^\\n]{0,12}declined[^\\n]{0,24}(\\bmfa|verification)|auth_via_mfa[^\\n]{0,80}FAILURE|mfa[^\\n]{0,24}(\\bchallenge|verification)[^\\n]{0,24}(\\bfail|\\bdeny|\\bdenied))" },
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
    name: "ICMP Tunneling / Covert Channel",
    description: "Unusually large or frequent ICMP packets suggesting data exfiltration via ICMP tunnel",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(icmp.*size [89][0-9]{2,}|icmp.*(1[0-9]{3,}|[2-9][0-9]{3,}) bytes|ping.*-l (?:[5-9][0-9]{2}|[1-9][0-9]{3,})\\b|\\bptunnel|\\bicmptunnel)" },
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
      // Four bare API names removed: WriteProcessMemory, VirtualAllocEx, SetThreadContext
      // and QueueUserAPC. Each was matched ALONE, and each is called by software that
      // is not injecting anything -- a debugger allocating in the process it is
      // attached to fired this at CRITICAL on 100 of 100 samples, which is what a
      // decoy demonstrated.
      //
      // Those four are meaningful in SEQUENCE, and the sequences are now read by two
      // rules that were rewritten in this release: allocate-write-thread by
      // "Virtualalloc/WriteProcessMemory Injection", and suspend-setcontext-resume by
      // "Thread Hijacking Code Injection". What stays here is the set that is rarely
      // benign on its own -- starting a thread in another process, a global hook,
      // hollowing, and reflective loading.
      { field: "message", operator: "regex", value: "(?i)(CreateRemoteThread|NtCreateThreadEx|RtlCreateUserThread|SetWindowsHookEx|NtMapViewOfSection|reflective[^\\n]{0,10}(\\bdll|\\bload|\\binject))" },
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
      // One branch qualified after a benign line caught it. `aws s3 cp` or
      // `sync` to any bucket fired this at high severity on sight -- and
      // copying a build artifact to a bucket is what every
      // continuous-integration pipeline on earth does, thousands of times a
      // day. That is not a detection, it is the AWS CLI working. rclone and
      // megacmd stay bare because they are genuinely rare on a corporate
      // endpoint and their whole purpose is moving bulk data to a personal
      // remote; the AWS CLI is the sanctioned tool and cannot be read the same
      // way. What makes an aws s3 copy suspicious is the SOURCE: a user
      // profile, a home directory, /etc or /var is not where a build artifact
      // lives, and a pipeline copying from build/ or dist/ no longer matches.
      // Both scenarios that make this rule PROVEN use rclone, so the proof is
      // untouched.
      // The gaps here were already bounded; the unbounded run was `[\w.-]*`
      // ahead of the `:` of a remote spec, which is what made this 500 ms.
      { field: "message", operator: "regex", value: "(?i)(rclone(\\.exe)?\\b[^\\n]{0,30}\\b(copy|sync|move|mount)\\b(?=[^\\n]{0,73}:)[^\\n]{0,40}\\w[\\w.-]{0,32}:|mega(cmd|sync|-put)\\b|aws\\s+s3\\s+(\\bcp|\\bsync)\\b(?=[^\\n]{0,200}s3:)[^\\n]{0,70}(/home/|/root/|/etc/|/var/(lib|log)|\\\\Users\\\\|[A-Z]:\\\\Users)[^\\n]{0,90}s3:)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Cloud Storage Exfiltration - Bulk Upload Tooling Executed",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.002"],
  },
];
