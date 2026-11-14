/**
 * ExSIEM Out-of-Box Rules — pack 12 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK12: SeedRule[] = [
  // ── Insider Threat Advanced ───────────────────────────────────────────────────
  {
    name: "Departing Employee Data Staging",
    description: "Detects data staging behavior from employees who have submitted resignation or are on notice period.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs `Data Staging Before Departure` -- the same six words
      // reordered, same technique, same severity, and both all-prose. Between
      // them they wanted departing, resignation, offboarding, notice period,
      // terminating, ex-employee, resign, leaving and termination to appear
      // beside a copy verb in one free-text line. A file server does not know
      // somebody resigned. What DOES carry that fact is the DLP or UEBA product
      // that was told: Code42 puts its watchlist type in the event type field,
      // and every product in this space has a departing-employee or flight-risk
      // list. So the rule reads a product's own departure tag beside a
      // data-movement event, in either order, rather than an English sentence
      // correlating HR with the filesystem.
      //
      // THE UNDERSCORE WAS THE WHOLE BUG, and it survived the rewrite above.
      // Code42 names the event `eventType=FILE_UPLOAD`, and this rule could read
      // neither half of that:
      //
      //   `\bfile=`  wanted an EQUALS sign, and the field spelling has `FILE_`
      //   `\bupload` wanted a word boundary before `UPLOAD`, and the character
      //              there is an underscore, which is a word character
      //
      // So the one record this rule was rewritten to read —
      // `eventType=FILE_UPLOAD watchlist=DEPARTING_EMPLOYEE user=…
      // destination=dropbox.com` — raised NOTHING anywhere in the library. Both
      // halves are widened: `file[=_]` (and `files=`, which is how Varonis counts
      // them) and a verb boundary of `(?:\b|[_-])`. Either carries the Code42
      // record now; removing BOTH turns the gate red, which is how it is pinned.
      //
      // This is the third time in this repo a `\b` has failed against a
      // SCREAMING_SNAKE_CASE field — `\bfailed\b` could not match
      // `AUTHENTICATION_FAILED` either. And the boundary has to be an
      // ALTERNATION: `[\b_-]` puts a literal BACKSPACE in a character class and
      // asserts nothing at all, which is the shape this first went in as.
      //
      // `high[_-]risk` and `at[_-]risk` are here too, folded in from
      // "Disgruntled Employee Access Pattern", withdrawn in this release. That
      // rule wanted `grievance.*filed`, `disciplinary.*action` and `HR.*flag` in
      // a security log — a SIEM receives no HR case records, and nothing in this
      // product ingests any. What DOES exist is the same watchlist mechanism:
      // Code42 writes `watchlist=HIGH_RISK_EMPLOYEE`, Varonis an at-risk list.
      // One rule reads both kinds of tag; the prose one read neither.
      { field: "message", operator: "regex", value: "(?i)((?:departing|resigning|offboard\\w{0,4}|terminat\\w{0,4}|notice[\\s_-]?period|(?:flight|high|at)[\\s_-]?risk|leaver)[\\s_-]{0,3}(?:employee|user|watchlist|list)?[^\\n]{0,130}(?:(?:\\b|[_-])(?:upload|download|exfil|copie|archiv|sync)|\\bcopy\\b|removable|\\bUSB\\b|\\bzip\\b|\\bfiles?[=_])|(?:(?:\\b|[_-])(?:upload|download|exfil|copie)|removable|\\bUSB\\b|\\bfiles?[=_])[^\\n]{0,130}(?:departing|resigning|offboard\\w{0,4}|notice[\\s_-]?period|(?:flight|high|at)[\\s_-]?risk|leaver)[\\s_-]{0,3}(?:employee|user|watchlist))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Insider Threat",
    alertTitle: "Departing Employee Data Staging Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1074"],
  },
  {
    name: "Privileged User Accessing HR Systems for Targeting",
    description: "Detects IT administrators or privileged users accessing HR systems for employee data beyond their job function.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(IT.*admin.*HR.*system.*access|sysadmin.*employee.*record.*access|privileged.*user.*HR.*database|admin.*payroll.*system.*unauthori[sz]ed.*access|IT.*personnel.*HR.*data.*anomaly|admin.*access.*HR.*beyond.*role)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Insider Threat",
    alertTitle: "Privileged User Accessing HR System Anomaly",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Employee Transferring Files to Personal Accounts",
    description: "Detects employees uploading corporate data to personal cloud accounts or email addresses.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: six prose chains — `work.*data.*gmail.*personal`,
      // `corporate.*upload.*personal.*dropbox` — which require a proxy to know that
      // the account is the employee's own and to say so in that word order. It says
      // neither; it says which TENANT the app was used against, and that is a field.
      //
      // MEASURED, against the whole library: a 2 MB customer spreadsheet uploaded to
      // a personal Gmail tenant (`app="Gmail" instance_id=personal`) raised NOTHING,
      // and so did the Zscaler record naming the destination identity outright
      // (`login=jdoe@gmail.com`). The one record that raised anything was an 8 MB
      // attachment mailed to the employee's own gmail.com address, and what it
      // raised was a branch of `High-Volume Email Sending` — a threshold rule
      // counting a hundred messages, which is a different finding entirely.
      //
      // Netskope and Zscaler both tag the app instance, which is the whole point of
      // that field: the same app, used against the company's tenant or somebody's
      // own. `instance_id=corp.example` stays quiet; `personal` does not. The mail
      // branch requires a CORPORATE sender and a consumer recipient, so an ordinary
      // message to a supplier is untouched.
      { field: "message", operator: "regex", value: "(?i)((?:instance(?:_id|_name)?|tenant)[\"':=\\s]{1,4}\"?personal\\b|(?:login|dest_user|recipient)[\"':=\\s]{1,4}\"?[^\\s@\"']{1,64}@(?:gmail|yahoo|hotmail|outlook|proton(?:mail)?|aol|gmx|icloud|mail)\\.(?:com|me|ru|co\\.uk)|to[=:<\\s]{1,3}[^\\s@\"'<]{1,64}@(?:gmail|yahoo|hotmail|outlook|proton(?:mail)?|aol|icloud)\\.(?:com|me)[^\\n]{0,200}(?:ctladdr=<[^>]{3,}@|(?:size|numbytes|bytes)[=:\\s]{1,3}\\d{6,}))" },
      // A CORRECTION TO THE PREVIOUS RELEASE, found by using a real postfix line
      // instead of a plausible one. The mail branch required a consumer recipient
      // and a payload size ON ONE LINE, and postfix never writes that: `size=` is on
      // the qmgr record with the SENDER, `to=` is on the smtp record with the
      // recipient, and the two are joined only by a queue id a regex cannot follow.
      // The branch therefore matched a shape that does not exist.
      //
      // Sendmail does carry both halves, and better than a size: its delivery line
      // names the recipient in `to=` and the SENDER in `ctladdr=`, so a corporate
      // sender beside a consumer recipient is a single-line fact. That is read now,
      // alongside the size form for the gateways (Proofpoint, Mimecast and the like)
      // that log one record per message.
      //
      // POSTFIX REMAINS UNCOVERED BY THIS RULE, deliberately and on the record: with
      // one line per fact there is nothing for a pattern to compare. The browser
      // path — which is how most of this happens — is covered by the two proxy
      // branches above, and a postfix estate's outbound volume is `High-Volume Email
      // Sending`'s business, which this release taught to count senders.
      //
      // Data coming IN is not data going out, and a personal mailbox read at lunch
      // is not an exfiltration.
      { field: "message", operator: "not_regex", value: "(?i)(activity[\"':=\\s]{1,4}\"?Download|\\bDownload\\b[^\\n]{0,20}app|status[=:\\s]{1,3}(?:bounced|deferred|rejected))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Insider Threat",
    alertTitle: "Corporate Files Transferred to Personal Account",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.002"],
  },
  {
    name: "Abnormal Working Hours Pattern",
    description: "Detects significant deviation from an employee's normal working hours pattern suggesting account compromise or insider threat.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(working.*hours.*anomaly.*user|user.*access.*outside.*normal.*hours|employee.*activity.*unusual.*time|access.*pattern.*time.*anomaly|UEBA.*working.*hours.*deviation|user.*behavior.*time.*anomaly)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Insider Threat",
    alertTitle: "Abnormal Working Hours Access Pattern",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Nation-State Advanced Persistent Threat ───────────────────────────────────
  // "Midnight Blizzard Russia-Nexus Credential Attack" stood here until
  // 2.1062.0. An earlier fix had stripped its OAuth/credential conditions —
  // techniques every OAuth-abusing actor uses — leaving a pattern that did
  // nothing but name the actor: SUNBURST, TEARDROP, NOBELIUM, APT29, Cozy Bear,
  // Midnight Blizzard. That is the job "APT29 Cozy Bear TTPs Detected" already
  // held, so one SUNBURST detection raised two threshold-one criticals for one
  // group under two of its names (B52-DET-001) — the very duplication the
  // alias-consolidation map exists to prevent, arriving from a rule the map
  // predated. Retired into that survivor via RETIRED_RULE_NAMES, with its six
  // unique indicators (UNC2452, Dark Halo, MagicWeb, FOGGYWEB, GoldMax,
  // GoldFinder) folded into the survivor's pattern first. Narrowing it back to
  // behaviour instead would have restored exactly the OAuth conditions the
  // earlier fix removed for firing on routine single-tenant app consent.
  {
    name: "Salt Typhoon Telecom Espionage Activity",
    description: "Detects Salt Typhoon (Earth Estries/FamousSparrow) China-nexus APT targeting telecom carriers.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The campaign is known by its tooling -- Demodex,
      // JumbledPath -- and by what it went after: the lawful-intercept plane, where
      // an unauthorised configuration change is both the finding and, in most
      // jurisdictions, a reportable event on its own.
      { field: "message", operator: "regex", value: "(?i)(\\bSalt[\\s_-]?Typhoon\\b|\\bGhostEmperor\\b|\\bDemodex\\b|\\bJumbledPath\\b|\\bFamousSparrow\\b|(lawful[\\s_-]?intercept|\\bCALEA\\b)[^\\n]{0,60}(unauthori[sz]ed|export|configuration[\\s_-]?chang|tap[\\s_-]?add)|(telecom|carrier)[^\\n]{0,40}(core|signalling)[^\\n]{0,40}(espionage|implant|persistent[\\s_-]?access))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "APT",
    alertTitle: "Salt Typhoon Telecom Espionage Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1119"],
  },
  {
    name: "Iranian APT MuddyWater Activity",
    description: "Detects MuddyWater (MERCURY/Static Kitten) Iran-nexus APT targeting government and telecom sectors.",
    ruleType: "pattern_match",
    conditions: [
      // Tool names first -- POWERSTATS, MORIAGENT, SmallSieve, PhonyC2, MuddyC2Go are MuddyWater's and nobody else's. The actor aliases only count next to evidence of a sighting, because a threat bulletin naming MERCURY is not an intrusion. The RMM branch is the group's signature move: a legitimate remote-access agent installed from a lure, which is why it needs the delivery context to fire.
      { field: "message", operator: "regex", value: "(?i)(\\b(?:POWERSTATS|MORIAGENT|SmallSieve|PhonyC2|MuddyC2Go|CANDYKING|SLOWPOUR)\\b|(?:MuddyWater|MERCURY|Static[\\s_-]?Kitten|Mango[\\s_-]?Sandstorm|Seedworm|Earth[\\s_-]?Vetala)[^\\n]{0,60}(?:\\bC2\\b|beacon|implant|backdoor|payload|infrastructure|indicator)|(?:AteraAgent|ScreenConnect\\.ClientService|RemoteUtilities|SimpleHelp|\\bSyncro\\b)[^\\n]{0,70}(?:onehub|storage\\.googleapis|lure|phish|unapproved|unauthori[sz]ed))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "APT",
    alertTitle: "MuddyWater Iranian APT Activity Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },

  // ── Security Operations Center (SOC) Health Monitoring ────────────────────────
  {
    name: "SIEM Query Performance Degradation",
    description: "Detects significant SIEM query performance degradation that may impact security monitoring effectiveness.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SIEM.*query.*timeout|security.*platform.*performance.*degraded|correlation.*engine.*slow|SIEM.*search.*performance.*alert|security.*analytics.*latency.*high|SIEM.*ingestion.*lag)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "medium",
    outputCategory: "SOC Operations",
    alertTitle: "SIEM Performance Degradation Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499"],
  },
  {
    name: "Alert Fatigue Detection - Analyst Workload Spike",
    description: "Detects alert volume spikes that may overwhelm SOC analysts leading to missed detections.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(alert.*volume.*spike.*SOC|analyst.*workload.*exceed|SOC.*alert.*queue.*overflow|security.*alert.*backlog.*high|analyst.*unhandled.*alert.*spike|SOC.*alert.*fatigue.*detect)" },
    ],
    ruleLogic: { threshold: 1000 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "SOC Operations",
    alertTitle: "Alert Volume Spike - SOC Analyst Overload Risk",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498"],
  },
  {
    name: "Threat Intelligence Feed Health Check Failure",
    description: "Detects when threat intelligence feeds fail to update, reducing detection quality.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(threat.*intel.*feed.*fail|TI.*feed.*update.*error|IOC.*feed.*stale|threat.*intelligence.*sync.*fail|TIP.*feed.*down|threat.*feed.*last.*update.*stale)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "SOC Operations",
    alertTitle: "Threat Intelligence Feed Update Failure",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499"],
  },

  // ── Extended MITRE Techniques Coverage ────────────────────────────────────────
  {
    name: "T1218.009 Regsvcs/Regasm Execution",
    description: "Detects abuse of Regsvcs.exe or Regasm.exe to execute COM components bypassing application control.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(regsvcs\\.exe.*execute|regasm\\.exe.*exec|regsvcs.*COM.*bypass|regasm.*applocker.*bypass|regsvcs.*malicious.*dll|regasm.*unsigned.*dll.*exec|\\\\reg(?:asm|svcs)\\.exe[^\\n]{0,400}cmd=[^\\n]{0,300}\\\\(?:users|programdata|temp|windows\\\\temp)\\\\)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Regsvcs/Regasm Application Control Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218.009"],
  },
  {
    name: "T1134.002 Create Process with Token",
    description: "runas was used with /netonly: the new process runs as the signed-in user locally but presents ANOTHER account's credentials to the network. It is how stolen domain credentials are used from a machine that is not joined to, or not trusted by, the domain — nothing is validated until the first network connection, so a wrong password raises no local logon failure.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\\brunas(?:\\.exe)?\\\"?\\s[^\\n]{0,120}/netonly\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "CreateProcessWithToken Token Manipulation Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1134.002"],
  },
  {
    name: "T1036.003 Binary Renamed to Masquerade",
    description: "A Windows system tool ran under another name. Sysmon records the name the binary was BUILT with (OriginalFileName, from its version resource) beside the path it ran from; when the original name is PowerShell, cmd, rundll32, mshta, certutil, regsvr32, wscript or cscript and the image on disk is called something else, the tool was copied and renamed to get past rules that match on the file name.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)OriginalFileName: (?:PowerShell\\.EXE|pwsh\\.dll|Cmd\\.Exe|RUNDLL32\\.EXE|MSHTA\\.EXE|CertUtil\\.exe|REGSVR32\\.EXE|wscript\\.exe|cscript\\.exe)" },
      { field: "message", operator: "not_regex", value: "(?i)\\sImage: \\S{0,200}\\\\(?:powershell|pwsh|cmd|rundll32|mshta|certutil|regsvr32|wscript|cscript)\\.exe\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Binary Renamed to Masquerade as System Process",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1036.003"],
  },
  {
    name: "T1070.003 Clear Command History",
    description: "Detects clearing of command history to remove forensic evidence of attacker activity.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(history.*clear.*shell|Set-PSReadLineOption.*HistorySaveStyle.*SaveNothing|Clear-History.*powershell|bash.*history.*clear|unset.*HISTFILE|HISTSIZE.*0.*clear|history.*-c.*bash|/dev/null.*HISTFILE|cmd=[^\\n]{0,200}(?:remove-item|\\bdel\\b|\\berase\\b|\\brm\\b)[^\\n]{0,120}(?:historysavepath|consolehost_history\\.txt))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Command History Cleared to Evade Detection",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.003"],
  },
  {
    name: "T1070.004 File Deletion After Execution",
    description: "Detects malware deleting itself or payloads after execution to remove evidence.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. The self-delete is `timeout 5 && del /f /q <own path>`; the rule wanted the words exec cleanup. AND THE DELETED PATH MUST BE THE
      // EXECUTABLE: `/q [^\n]{0,60}\.exe` matched every Sysmon `del` of anything, because
      // `ParentImage: ...exe` is 40 characters further along the same line.
      { field: "message", operator: "regex", value: "(?i)(self[^\\n]{0,20}delete[^\\n]{0,20}malware|payload[^\\n]{0,20}delete[^\\n]{0,20}after[^\\n]{0,20}exec|dropper[^\\n]{0,20}delete[^\\n]{0,20}after[^\\n]{0,20}run|payload[^\\n]{0,20}self[^\\n]{0,20}destruct|(?:timeout|ping)[^\\n]{0,40}&&[^\\n]{0,30}\\bdel\\b[^\\n]{0,40}\\.exe|\\bdel\\b[^\\n]{0,10}/f[^\\n]{0,10}/q[\\s\\\"]{0,2}[^\\s\\n]{0,70}\\.exe)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Malware Self-Deletion After Execution",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.004"],
  },
  {
    name: "T1560.001 Archive via Utility (7zip/WinRAR)",
    description: "Detects data archiving using 7zip or WinRAR as part of data staging for exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(7z\\.exe.*a.*staging|winrar.*compress.*sensitive|7zip.*archive.*collect|rar\\.exe.*collect.*exfil|7z.*password.*encrypt.*stage|winrar.*data.*stage.*exfil|\\\\(?:7z|7za|7zr|rar|winrar)\\.exe[^\\n]{0,400}cmd=[^\\n]{0,60} a [^\\n]{0,200}(?:-p\\S|-hp\\S|-mhe))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Data Archiving for Exfiltration Staging (7zip/WinRAR)",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1560.001"],
  },
  {
    name: "T1074.002 Remote Data Staging",
    description: "Detects data being staged on remote systems before exfiltration to avoid detection on source systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(remote.*data.*stage.*exfil|data.*collect.*intermediate.*host|staging.*server.*data.*collect|lateral.*collect.*stage.*exfil|remote.*file.*stage.*before.*exfil|pivot.*host.*data.*staging)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Remote Data Staging Before Exfiltration",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1074.002"],
  },
  {
    name: "T1119 Automated Collection via Scripts",
    description: "Detects automated data collection scripts gathering sensitive files, documents, or data for exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(automated.*collect.*script.*sensitive|script.*bulk.*file.*collect|powershell.*collect.*documents.*script|python.*script.*data.*collect.*automated|bash.*collect.*sensitive.*files.*script|automated.*recon.*data.*collect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Automated Data Collection Script Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1119"],
  },

  // ── Specific Windows Lateral Movement Techniques ──────────────────────────────
  {
    name: "WMI Lateral Movement via Remote Process Creation",
    description: "Detects WMI-based lateral movement using remote process creation, a common attacker technique.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a five-way family. tools/bench-alert-multiplicity.ts measured ONE
      // wmic remote-exec line raising SEVEN alerts, four of which were this same
      // detection under four names. Widened to the proven union of the three
      // retired patterns first — /computername:, /command:, -ComputerName and a
      // bare wmiexec were each unique to one of them — and every retired
      // alternative was re-checked against this pattern before retiring it.
      //
      // "WMI Lateral Movement" is deliberately NOT folded in: it also covers
      // `wmic os get` (local inventory) and WMI persistence, which are different
      // evidence and must not inherit a critical remote-execution severity.
      // Survivor of the WMI pair. The absorbed rule carried the tool names
      // (wmiexec, Invoke-WmiMethod) that this one lacked; this one carried the
      // /node: precision that the other lacked, and fired at a higher severity on
      // the same line. Union, and `wmic os get caption` still stays quiet.
      { field: "message", operator: "regex", value: "(?i)(wmic[^\\n]{0,120}/(\\bnode|computername):[^\\n]{0,200}(process[^\\n]{0,20}call[^\\n]{0,20}create|/command:|\\bcmd)|wmic[^\\n]{0,40}process[^\\n]{0,20}call[^\\n]{0,20}create|Win32_Process[^\\n]{0,40}Create|\\bwmiexec|\\bwmipersist|Invoke-WmiMethod[^\\n]{0,120}(-ComputerName|Win32_Process)|Invoke-CimMethod[^\\n]{0,120}Win32_Process)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "WMI Remote Process Creation Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1047"],
  },
  {
    name: "WinRM Remote Command Execution",
    description: "Detects lateral movement using Windows Remote Management (WinRM) for remote command execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(winrm.*remote.*exec|Invoke-Command.*ComputerName.*exec|Enter-PSSession.*remote.*cmd|wsmprovhost.*spawn.*cmd|winrm.*lateral.*movement|winrm.*command.*exec.*remote|New-PSSession.*exec|parent=wsmprovhost\\.exe[^\\n]{0,200}cmd=[^\\n]{0,80}(?:powershell|pwsh|cmd)(?:\\.exe)?\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "WinRM Remote Command Execution Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.006"],
  },
  {
    name: "At.exe Scheduled Task for Lateral Movement",
    description: "Detects use of at.exe (legacy Windows task scheduler) for remote code execution.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs `At.exe Job Creation for Lateral Movement` -- same technique
      // T1053.002, same severity, same threshold, and both entirely prose:
      // between them they wanted at.exe beside remote and exec, or lateral and
      // movement, or move and lateral, as separate words in one command line. A
      // command line is not a sentence. The at command has one syntax worth
      // detecting and it is unmistakable: a UNC target. `at \\host 13:00 cmd`
      // is the technique, and the double backslash immediately after the verb
      // is also what keeps the two-letter token from matching the English word
      // at.
      { field: "message", operator: "regex", value: "(?i)(\\bat(?:\\.exe)?\\s+\\\\\\\\[^\\s\\n]{1,60}\\s+\\d{1,2}:\\d{2}|\\bat(?:\\.exe)?\\s+\\\\\\\\[^\\s\\n]{1,60}[^\\n]{0,60}(?:cmd(?:\\.exe)?|powershell|\\.bat\\b|\\.exe\\b|/interactive)|(?:^|\\D)4698\\D[^\\n]{0,180}\\bat\\.exe\\b|schtasks[^\\n]{0,40}/s\\s+\\\\\\\\[^\\s\\n]{1,60})" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "at.exe Remote Scheduled Task Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1053.002"],
  },

  // ── Specific Persistence Techniques ──────────────────────────────────────────
  {
    name: "Windows NetSh Helper DLL Persistence",
    description: "Detects netsh helper DLL additions used for persistence in the Windows network shell.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(netsh.*add.*helper.*dll|netsh.*advfirewall.*helper.*persist|netsh.*helper.*dll.*persistence|HKLM.*NetSh.*dll.*persist|netsh.*helper.*malicious.*dll)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "NetSh Helper DLL Persistence Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1546.007"],
  },

  // ── Advanced Discovery Techniques ─────────────────────────────────────────────
  {
    name: "Cloud Infrastructure Discovery via AWS/Azure/GCP APIs",
    description: "Detects bulk enumeration of cloud infrastructure resources via API calls.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(aws.*describe.*instances.*bulk|azure.*list.*resources.*enumerate|GCP.*list.*compute.*bulk|cloud.*infrastructure.*enum.*API|aws.*ec2.*describe.*all.*regions|azure.*subscription.*resource.*list.*bulk)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Cloud Infrastructure Bulk Enumeration Detected",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1580"],
  },
  {
    name: "Container/Pod Environment Variable Discovery",
    description: "Detects enumeration of container environment variables which may contain secrets and credentials.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(container.*env.*variable.*dump|kubectl.*exec.*printenv|docker.*inspect.*env.*variable|pod.*env.*secret.*discover|printenv.*container.*credential|k8s.*secret.*env.*discover|^create pods/exec/[^\\n]{0,300}command=\\\"(?:printenv|env)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Container Environment Variable Discovery",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1083"],
  },
  {
    name: "Network Configuration Discovery Commands",
    description: "Detects enumeration of network configuration using multiple system commands for attack planning.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ipconfig.*\\/all|netstat.*-ano|arp.*-a.*discovery|route.*print.*discovery|netsh.*interface.*ip.*show|\\bip\\b.*\\baddr\\b.*show.*enum|ifconfig.*-a.*discovery)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Discovery",
    alertTitle: "Network Configuration Enumeration Commands",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1016"],
  },

  // ── Advanced Evasion Techniques ───────────────────────────────────────────────
  {
    name: "Heaven's Gate WoW64 Evasion",
    description: "Detects Heaven's Gate technique where 32-bit code directly calls 64-bit system calls to evade EDR hooks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(heaven[^\\n]{0,100}gate[^\\n]{0,100}wow64|WoW64[^\\n]{0,100}direct[^\\n]{0,100}syscall|32bit[^\\n]{0,100}64bit[^\\n]{0,100}syscall[^\\n]{0,100}bypass|WoW64[^\\n]{0,100}evasion[^\\n]{0,100}detect|heaven[^\\n]{0,100}gate[^\\n]{0,100}evasion[^\\n]{0,100}EDR|wow64[^\\n]{0,100}jmp[^\\n]{0,100}64bit[^\\n]{0,100}direct)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Heaven's Gate WoW64 EDR Evasion Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055"],
  },
  {
    name: "Indirect Syscall EDR Bypass",
    description: "Detects indirect syscall techniques used to bypass EDR userland hooks by jumping to syscall instructions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(indirect.*syscall.*bypass|direct.*syscall.*EDR.*evade|syscall.*stub.*EDR.*bypass|unhook.*EDR.*syscall|syscall.*native.*API.*direct|EDR.*hook.*bypass.*syscall)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Indirect Syscall EDR Bypass Technique",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Binary Padding Anti-Analysis",
    description: "Detects malware using binary padding with null bytes or junk data to avoid signature matching and increase file size.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(binary.*padding.*detect|file.*null.*byte.*pad.*anomaly|PE.*file.*padding.*anti.*detect|malware.*file.*size.*inflate|binary.*junk.*data.*append|PE.*overlay.*padding.*anomaly)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Binary Padding Anti-Analysis Technique",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027.001"],
  },
  {
    name: "Virtualization/Sandbox Detection by Malware",
    description: "Detects malware performing virtual machine or sandbox environment checks to avoid analysis.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(VM.*detect.*malware|sandbox.*detect.*malware|virtual.*machine.*check.*malware|CPUID.*VM.*detect|RDTSC.*timing.*VM.*check|registry.*VBOX.*check.*malware|malware.*VM.*aware.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Malware VM/Sandbox Environment Detection Attempt",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1497"],
  },
  {
    name: "Sleep Obfuscation / Ekko Technique",
    description: "Detects Ekko and similar sleep obfuscation techniques used by C2 implants to evade memory scanning during idle periods.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sleep.*obfuscat.*Ekko|memory.*encrypt.*sleep|C2.*implant.*sleep.*obfuscat|Ekko.*sleep.*technique|FOLIAGE.*sleep.*obfuscat|APC.*sleep.*encrypt.*implant)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Sleep Obfuscation (Ekko) Evasion Technique",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1497.003"],
  },

  // ── Web Application Firewall Evasion ──────────────────────────────────────────
  {
    name: "WAF Bypass via Unicode Encoding",
    description: "Detects WAF evasion attempts using Unicode encoding, homoglyph attacks, or overlong UTF-8 sequences.",
    ruleType: "pattern_match",
    conditions: [
      // Encodings, not adjectives. %c0%ae is an overlong UTF-8 dot, %252e is a
      // double-encoded one, %u002e is the IIS form, and %ef%bc is the fullwidth
      // block homoglyph attacks use. A WAF that normalises once and inspects
      // once sees none of them; a server that normalises twice sees a
      // traversal. Merged with 'Cloud WAF Bypass via Encoding', which read
      // `cloudflare.*bypass.*encoding` and was the same rule with a vendor in
      // front of it.
      { field: "message", operator: "regex", value: "(?i)(%c0%(?:ae|af|8[0-9a-f])|%e0%80%a[ef]|%25(?:2[e2f7]|3[cd]|5c)\\b|%u00(?:27|2e|3c|5c)|%ef%bc%[89][0-9a-f]|\\\\u00(?:27|2e|3c)|(?:overlong|double)[\\s_-]?(?:utf-?8|encod\\w{0,3})[^\\n]{0,40}(?:bypass|evad|waf)|unicode[\\s_-]?normali[sz]ation[^\\n]{0,30}bypass)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "WAF Bypass via Unicode Encoding Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027"],
  },

  // ── Specific Industry: Banking & Financial Services Advanced ──────────────────
  {
    name: "SWIFT Transaction Manipulation",
    description: "Detects unauthorized modification of SWIFT financial messaging transactions.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Alliance Access states the message type and that it was amended after authorisation, and names the field that changed. It does not say 'transaction tamper'.
      { field: "message", operator: "regex", value: "(?i)(SWIFT.*transaction.*tamper|SWIFT.*message.*modify.*unauthori[sz]ed|SWIFT.*payment.*message.*inject|SWIFT.*interbank.*fraud|SWIFT.*network.*unauthori[sz]ed.*send|\\bMT\\d{3}\\b[^\\n]{0,90}(?:amended|modified|altered)[^\\n]{0,50}after[\\s_-]?authoris|field[\\s_-]?59\\b[^\\n]{0,70}(?:beneficiary|account)[^\\n]{0,40}chang|\\bRMA\\b[^\\n]{0,50}(?:bypass|unauthoris|disabled))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Financial Crime",
    alertTitle: "SWIFT Transaction Manipulation Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },
  {
    name: "ATM Jackpotting Attack",
    description: "Detects ATM jackpotting attacks using Ploutus, Tyupkin, or other ATM malware for physical cash dispensing.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      //
      // ── AND READING IT, IT FIRED ON ORDINARY MALWARE ──────────────────────
      //
      // `atm.*malware`, unanchored, at CRITICAL. The letters a-t-m sit inside
      // words every estate writes, and the second half of the chain is the most
      // common word in endpoint logging, so the two halves arrived from unrelated
      // places in one line. Measured on this tree, four of six ROUTINE malware
      // detections raised "ATM Jackpotting Attack":
      //
      //   host BATMAN01 … Defender has detected malware
      //   /srv/share/treatment-plans/scan.doc: … malware quarantined
      //   proofpoint: message blocked for user katmai@corp.example … verdict malware
      //   host KATMANDU-PC … has taken action … from malware
      //
      // Not one of them is an ATM. `\bATM\b` everywhere, and the family names get
      // the same treatment -- `Ploutus.*ATM.*malware` also demanded the words ATM
      // and malware AFTER the family name, which no AV product writes: Defender
      // says `Backdoor:Win32/Ploutus.A` and stops. The family name alone IS the
      // finding, so it stands by itself now.
      //
      // THE EVIDENCE THE RULE WAS MISSING. Probed with real records, the actual
      // jackpotting telemetry reached nothing in the library: the XFS call that
      // pushes the cash out (`WFS_CMD_CDM_DISPENSE`) and the CEN/XFS middleware
      // being loaded by a process that is not the ATM application. That is the
      // attack itself rather than a word for it, so it is read here -- dispensing
      // under a caller the vendor stack never uses, and MSXFS.dll in an unsigned
      // or temp-path process. A supervisor-mode cash-out by a technician does not
      // carry either shape.
      //
      // THE DISPENSE CALL NEEDS ITS CALLER, and the probe is what said so. A bare
      // `WFS_CMD_CDM_DISPENSE` is EVERY CUSTOMER WITHDRAWAL the machine has ever
      // made — the first draft of this branch fired on a legitimate supervisor
      // cash-out by the signed NCR APTRA binary, which on a live ATM estate is
      // every transaction, at CRITICAL. What distinguishes jackpotting is not the
      // call, it is who makes it: a process the vendor stack does not ship, which
      // is also exactly how the MSXFS branch below reads. A dispense by
      // `C:\Program Files\NCR\APTRA\aptra.exe` stays quiet.
      { field: "message", operator: "regex", value: "(?i)(\\bATM\\b[^\\n]{0,40}(jackpot|black[\\s_-]?box)|jackpotting\\b|\\bPloutus\\b|\\bTyupkin\\b|\\bCutlet[\\s_-]?Maker\\b|\\bWinPot\\b|\\bATM\\b[^\\n]{0,40}unauthori[sz]ed[^\\n]{0,20}dispens|\\bATM\\b[^\\n]{0,40}dispens\\w{0,4}[^\\n]{0,20}unauthori[sz]ed|(WFS_CMD_CDM_DISPENSE|WFS_INF_CDM_CASH_UNIT_INFO|MSXFS\\.dll)[^\\n]{0,80}(unsigned|not[\\s_-]signed|\\\\Temp\\\\|\\\\Users\\\\Public\\\\|/tmp/|session=none))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Financial Crime",
    alertTitle: "ATM Jackpotting Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657","T1486"],
  },
  {
    name: "Trading System Algorithm Manipulation",
    description: "Detects unauthorized modifications to algorithmic trading systems that could cause market manipulation.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed "unauthorized" or "tamper". A trading platform writes
      // that a strategy or model was MODIFIED, and that a risk limit or kill
      // switch was disabled; it does not editorialise. Orders and startups stay
      // quiet.
      { field: "message", operator: "regex", value: "(?i)((\\btrading|\\balgo|\\bquant|\\bhft|market[\\s_-]?making|\\bexecution)[\\s_-]{0,3}(algorithm|model|strateg|engine|bot|param)[^\\n]{0,60}(\\bmodif|\\bchang|\\bupdat|\\bdeploy|\\boverrid|\\brollback|\\bedit|\\bwrit)|(\\bmodif|\\bchang|\\bupdat|\\bdeploy|\\boverrid|\\bedit)\\w{0,4}[^\\n]{0,60}(\\btrading|\\balgo|\\bquant|\\bhft)[\\s_-]{0,3}(algorithm|model|strateg|engine|bot|param)|(risk[\\s_-]?limit|position[\\s_-]?limit|kill[\\s_-]?switch|circuit[\\s_-]?breaker)[^\\n]{0,40}(\\bdisabl|\\brais|\\bremov|\\boverrid|\\bbypass|\\boff))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Financial Crime",
    alertTitle: "Trading Algorithm Unauthorized Modification",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },
  {
    name: "Money Laundering via Structured Transactions",
    description: "Detects potential money laundering through structured transactions (smurfing) below reporting thresholds.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(structured.*transaction.*detect|smurfing.*detect|below.*threshold.*transaction.*pattern|transaction.*just.*below.*reporting|CTR.*avoidance.*structure|9000.*transaction.*pattern.*avoid)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 1440,
    outputSeverity: "high",
    outputCategory: "Financial Crime",
    alertTitle: "Structured Transaction (Smurfing) Pattern Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },

  // ── Specific Industry: Healthcare Advanced ────────────────────────────────────
  {
    name: "Medical Device Network Communication Anomaly",
    description: "Detects anomalous network communications from medical devices that could indicate compromise or tampering.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed the log to state a CONCLUSION, so the rule could not
      // fire on a real estate however the attack went. The verdict branches stay
      // — a product that genuinely says this is real evidence — and what the
      // system actually records is added alongside.
      // 2.1142.0: the device CLASSES arrived from "Medical Device Network
      // Attack", retired in the same release. That rule was prose, but naming an
      // infusion pump or a pacemaker is not prose -- those are what a biomedical
      // inventory calls the device, and the protocol branches above cannot see
      // a device that speaks something other than DICOM or HL7.
      { field: "message", operator: "regex", value: "(?i)(\\bDICOM\\b|\\bC-?STORE\\b|\\bC-?FIND\\b|AE[\\s_-]?title|\\bHL7\\b|\\bMLLP\\b|\\bADT\\^A\\d\\d)[^\\n]{0,60}(anomal|unauthori[sz]|unexpected|reject|unknown[\\s_-]?(peer|AE)|denied)|\\b(104|11112|2575)\\b[^\\n]{0,40}(dicom|hl7|mllp)[^\\n]{0,30}(unknown|unexpected|reject)|medical[\\s_-]?device[^\\n]{0,30}(network|comm)[^\\n]{0,20}(anomal|unexpected)|(infusion[\\s_-]?pump|pacemaker|ventilator|insulin[\\s_-]?pump|patient[\\s_-]?monitor)[^\\n]{0,50}(unauthori[sz]|tamper|compromis|hijack)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "Medical Device Network Communication Anomaly",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },

  // ── Emerging Threats 2025 ─────────────────────────────────────────────────────
  {
    name: "AI-Generated Deepfake for Fraud",
    description: "Detects indicators of AI-generated deepfake audio or video used for CEO fraud or identity verification bypass.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of THREE rules — "DeepFake Audio/Video Used in Social
      // Engineering" and "Voice Cloning / Deepfake Audio Attack" described the
      // same event in the same vocabulary. Union of all three, plus the two
      // things none of them read: an identity-verification liveness failure and
      // the detection vendors by name. A deepfake AWARENESS TRAINING record stays
      // quiet, which the bare `deepfake` token could not manage — a fraud,
      // attack, impersonation or spoof word has to be within 60 characters.
      { field: "message", operator: "regex", value: "(?i)((deep[\\s_-]?fake|synthetic[\\s_-]?(voice|media|audio|video)|voice[\\s_-]?clon\\w{0,3}|face[\\s_-]?swap)[^\\n]{0,60}(fraud|attack|attempt|impersonat|scam|suspect|detect|bypass|spoof)|(liveness|voice[\\s_-]?biometric)[^\\n]{0,40}(fail|spoof|mismatch|reject|presentation[\\s_-]?attack)|(reality[\\s_-]?defender|pindrop|sensity)[^\\n]{0,40}(detect|flag|score))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Fraud",
    alertTitle: "AI Deepfake Used for Identity Fraud",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },
  {
    name: "GenAI Coding Tool Secret Leakage",
    description: "Detects potential leakage of corporate secrets or credentials through developer AI coding assistant interactions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(copilot.*secret.*leak|ChatGPT.*credential.*paste|AI.*coding.*assistant.*secret.*share|LLM.*code.*secret.*input|Copilot.*API.*key.*paste|AI.*assistant.*proprietary.*code.*share)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Data Exfiltration",
    alertTitle: "GenAI Tool Secret/Credential Leakage Risk",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1552"],
  },
  {
    name: "MFA Bypass via OTP Bot",
    description: "Detects OTP interception bot attacks that real-time relay stolen OTPs to bypass MFA.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The bot is an interactive relay: it phones the
      // victim, reads out a script, and types the code the victim reads back into a
      // real login. What the identity provider records is the SHAPE around that --
      // a burst of denied push prompts followed by an approval, a code redeemed from
      // an address that never asked for it, or the reverse-proxy toolkits by name.
      { field: "message", operator: "regex", value: "(?i)((MFA|2FA|OTP|multi-?factor)[^\\n]{0,50}(fatigue|bombing|spam|push[\\s_-]?(spam|flood))|(MFA|2FA|push)[^\\n]{0,40}(denied|rejected)[^\\n]{0,60}(then|followed[\\s_-]?by)[^\\n]{0,40}(approv|accept)|OTP[^\\n]{0,40}(\\bbot\\b|relay|phish|intercept)|(one[\\s_-]?time[\\s_-]?(code|password)|\\bOTP\\b)[^\\n]{0,50}(entered|used|redeem)[^\\n]{0,50}(different|new|unexpected)[^\\n]{0,20}(IP|device|location)|adversary-in-the-middle|\\bAiTM\\b|evilginx|modlishka|muraena)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "MFA OTP Bot Interception Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557"],
  },
  {
    name: "Browser-in-the-Browser (BitB) Attack",
    description: "Detects Browser-in-the-Browser attacks that create fake browser windows to steal credentials from users.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. The proxy writes the threat name as one word, `threatname=BrowserInTheBrowser`, and describes a spoofed address bar. The rule additionally demanded the word `attack`, which no product writes.
      { field: "message", operator: "regex", value: "(?i)(BrowserInTheBrowser|browser[\\s_-]?in[\\s_-]?the[\\s_-]?browser|\\bBitB\\b|fake[^\\n]{0,30}browser[^\\n]{0,20}window|address[\\s_]bar[^\\n]{0,20}spoof|spoof[^\\n]{0,30}address[\\s_]bar|window[^\\n]{0,20}spoof[^\\n]{0,40}login\\.microsoftonline)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Browser-in-the-Browser (BitB) Phishing Attack",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1056.003"],
  },
  {
    name: "SIM Swapping Attack Indicator",
    description: "Detects indicators of SIM swapping attacks targeting corporate executives or privileged users.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "Mobile Device SIM Swap Attack" -- two
      // prose chains for one fraud. What a carrier or an MDM actually emits is an
      // IMSI or ICCID change, a port-out request, or an MFA enrolment landing on a
      // device that was not there yesterday. None of them say "SIM swap detect".
      { field: "message", operator: "regex", value: "(?i)((SIM|IMSI|ICCID)[^\\n]{0,40}(swap|chang|replac|reassign|port(ed|ing)?[\\s_-]?out)|(port[\\s_-]?out|number[\\s_-]?port(ing)?)[^\\n]{0,50}(request|complet|unauthori[sz]ed|fraud)|(MSISDN|mobile[\\s_-]?number)[^\\n]{0,40}(reassign|transfer)[^\\n]{0,40}(unauthori[sz]ed|fraud|unexpected)|(SMS|OTP)[\\s_-]?(MFA|2FA)[^\\n]{0,40}(new[\\s_-]?device|different[\\s_-]?SIM|re-?enrol))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "SIM Swapping Attack Indicator Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1449"],
  },

  // ── Threat Hunting Hypotheses Rules ──────────────────────────────────────────
  {
    name: "Hypothesis: Kerberos Ticket Anomaly Hunt",
    description: "Threat hunting rule detecting anomalous Kerberos ticket patterns including unusual encryption types and lifetimes.",
    ruleType: "pattern_match",
    conditions: [
      // All six branches needed the log to contain the word anomaly, unusual or
      // modern -- a KDC writes none of them, so this hunting rule could not
      // fire on anything. The anomaly it is named for has a concrete form: DES.
      // Windows has shipped with DES disabled since 7 and Server 2008 R2, so a
      // ticket issued with encryption type 0x1 or 0x3 in a live domain is
      // either a deliberately downgraded account or somebody forcing a weaker
      // ticket to crack offline. RC4 is deliberately NOT here -- it is common
      // enough to be `Kerberoasting Attack Detected`'s volume problem, and
      // duplicating it at medium would raise a second alert on the same event.
      { field: "message", operator: "regex", value: "(?i)((?:^|\\D)476[89]\\D[^\\n]{0,240}(?:Ticket[\\s_-]?Encryption[\\s_-]?Type[\\s:=\"']{1,4}0x0?[13]\\b|enc(?:ryption)?[\\s_-]?type[\\s:=\"']{1,4}\"?(?:0x0?[13]\\b|DES))|Ticket[\\s_-]?Encryption[\\s_-]?Type[\\s:=\"']{1,4}0x0?[13]\\b[^\\n]{0,200}(?:^|\\D)476[89]\\D|\\bDES-CBC-(?:MD5|CRC)\\b|msDS-SupportedEncryptionTypes[^\\n]{0,40}[\\s:=]\\s*\"?(?:1|2|3)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "medium",
    outputCategory: "Threat Hunting",
    alertTitle: "Hunt: Kerberos Ticket Anomaly Pattern",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1558"],
  },
  {
    name: "Hypothesis: Unusual PowerShell Execution Context",
    description: "Threat hunting rule detecting PowerShell executing from unusual parent processes or with unusual characteristics.",
    ruleType: "pattern_match",
    conditions: [
      // All six branches were prose ending in unusual, bypass or a product name
      // joined by .* -- powershell.*from.*word.*excel needed those four tokens
      // in that order. The context this rule is named for is the PARENT, and it
      // is readable directly. Office parents are deliberately absent: `Office
      // VBA Macro Runs External Command` owns that lane at critical, and
      // repeating it here at high would double-alert one macro. What is left is
      // the parents nothing else claims -- a browser, a mail client, a PDF
      // reader, a Java runtime, an archiver -- plus the language-mode escape,
      // which is the actual bypass rather than the word.
      { field: "message", operator: "regex", value: "(?i)((?:chrome|msedge|iexplore|firefox|brave|outlook|acrord32|acrobat|javaw?|winrar|7zfm|winzip)\\.exe[^\\n]{0,150}(?:powershell|pwsh)(?:\\.exe)?\\b|(?:powershell|pwsh)\\.exe[^\\n]{0,150}(?:Parent\\w{0,8}|parent[\\s_-]?process)[\\s:=\"']{1,4}[^\\n]{0,70}(?:chrome|msedge|iexplore|firefox|outlook|acrord32|acrobat|javaw?|winrar)\\.exe|ConstrainedLanguage[^\\n]{0,70}(?:bypass|FullLanguage)|LanguageMode[\\s:=]{1,4}\\s*[\"']?FullLanguage)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Threat Hunting",
    alertTitle: "Hunt: Unusual PowerShell Execution Context",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.001"],
  },
  {
    name: "Hypothesis: Lateral Movement via Trusted Binary",
    description: "Threat hunting hypothesis detecting trusted Windows binaries used for lateral movement.",
    ruleType: "pattern_match",
    conditions: [
      // Seven LOLBAS binaries, each requiring the word "lateral" next to it. What
      // a command line actually shows is the remote target: msiexec pointed at an
      // https URL, msdeploy with computerName=, bitsadmin downloading.
      { field: "message", operator: "regex", value: "(?i)(msiexec[^\\n]{0,60}/(i|\\bpackage)\\s*https?:|msdeploy[^\\n]{0,120}-dest:[^\\n]{0,60}computerName=|diskshadow[^\\n]{0,20}/s\\b|SyncAppvPublishingServer[^\\n]{0,20}[\"']|dfsvc\\.exe[^\\n]{0,80}https?:|presentationhost[^\\n]{0,60}https?:|(\\bexpand|\\bextrac32)[^\\n]{0,40}\\\\\\\\[^\\n]{0,60}\\\\|bitsadmin[^\\n]{0,60}(/transfer|/create)[^\\n]{0,80}https?:)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Threat Hunting",
    alertTitle: "Hunt: Lateral Movement via Trusted Binary",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1218"],
  },
  {
    name: "Hypothesis: Cross-Process Memory Reads",
    description: "Threat hunting hypothesis for cross-process memory reads that could indicate credential dumping or code injection.",
    ruleType: "pattern_match",
    conditions: [
      // Two branches were real and four were prose ending in anomaly, sensitive
      // or hunt. Both real ones named lsass -- which `LSASS Process Memory
      // Accessed` already owns at critical, so this rule was a lower-severity
      // echo of it. Rewritten to the cross-process reads that rule does NOT
      // cover: a browser or password manager being read by another process.
      // Chrome's cookie and login-data decryption keys live in its own memory,
      // and a KeePass or ssh-agent process holds the vault unlocked, so a
      // foreign handle asking for VM_READ against one of them is the same
      // technique aimed somewhere no other rule looks.
      { field: "message", operator: "regex", value: "(?i)((?:ReadProcessMemory|VirtualQueryEx|PROCESS_VM_READ|GrantedAccess[\\s:=\"']{1,4}0x1[04]1[08])[^\\n]{0,200}(?:chrome|msedge|firefox|brave|opera|keepass\\w{0,4}|1password|bitwarden|dashlane|lastpass|ssh-agent|pageant|putty)\\.exe|(?:chrome|msedge|firefox|brave|keepass\\w{0,4}|1password|bitwarden|ssh-agent|pageant)\\.exe[^\\n]{0,200}(?:ReadProcessMemory|VirtualQueryEx|PROCESS_VM_READ|GrantedAccess[\\s:=\"']{1,4}0x1[04]1[08]))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Threat Hunting",
    alertTitle: "Hunt: Cross-Process Memory Read Anomaly",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003"],
  },

  // ── Cloud Identity & Access Advanced ─────────────────────────────────────────
  {
    name: "Federated Identity Provider Hijacking",
    description: "Detects unauthorized changes to federated identity provider configurations that could enable account takeover.",
    ruleType: "pattern_match",
    conditions: [
      // Most branches waited for a product to state a conclusion, so the rule's
      // real coverage was a fraction of its name. Rewritten on what the system
      // records; the verdict branches stay, because a product that genuinely
      // does say it is real evidence.
      //
      // EVERY BRANCH NAMED THE ATTACKER'S TOOLING AND NONE NAMED THE CLOUD'S
      // OWN AUDIT RECORD. Set-MsolDomainFederationSettings and AADInternals are
      // how this is done from a PowerShell prompt — but the same backdoor is
      // installed from the Entra portal or the Graph API, and then the only
      // trace is the tenant's audit log, which writes `Update domain` with
      // AuthenticationType moving Managed → Federated. Replayed through the
      // live pipeline: MISS. That is the whole attack (T1484.002 — add your own
      // federation trust, then mint a token for any user in the tenant) going
      // unreported for every attacker who did not choose PowerShell.
      //
      // THE DIRECTION HAS TO BE ENFORCED, NOT ASSERTED. A first attempt used
      // `AuthenticationType[^\n]{0,60}Federated`, which matches
      // `"oldValue":"Federated","newValue":"Managed"` just as happily — that is
      // the REMEDIATION, converting a domain back to Managed, and the FP bench
      // caught it firing critical on the fix at 100/100. Alerting on the repair
      // is how a rule teaches people to ignore it.
      //
      // Two surfaces have to be handled because a positive `message` test is
      // widened to the raw line as well as the parsed message, and they render
      // this differently:
      //   · the parsed message flattens modifiedProperties to the NEW value only
      //     — `AuthenticationType=Federated` — so an adjacency test is exact there
      //   · the raw Entra record carries both values, so Federated has to be
      //     pinned to `newValue` to tell an attack from its undo
      // `ConvertTo-MgDomainManaged` was dropped from the cmdlet list for the same
      // reason.
      //
      // TWO MORE TRIMS TO GET BACK UNDER 500. The first attempt at the pair
      // above came to 507 characters, which isSafeRegexShape rejects — and a
      // rejected pattern does not degrade, it DISABLES the rule, so the fix
      // made the detection worse than the defect. Dropped: a
      // `domain[\s_-]?authentication` alternative that could never sit adjacent
      // to `Federated` in either rendering (the `Set domain authentication`
      // operation is caught by the AuthenticationType branch on the same line),
      // and `PassiveLogOnUri`, which is a federation property but not one an
      // attacker has to touch — SigningCertificate and IssuerUri are.
      // Trimmed to fit the 500-character shape cap, and two of the trims are
      // corrections rather than savings. The cmdlet spellings shared prefixes
      // that did not need repeating (Set-Msol…/Set-Mg… and Update-/Add-Adfs…),
      // and `ConvertTo-MgDomainManaged` was DROPPED on purpose: converting a
      // domain back to Managed is how this attack is remediated, so alerting on
      // it is alerting on the fix. The federation-config nouns are now one
      // branch rather than being repeated inside a `(Update|Set) domain` prefix.
      { field: "message", operator: "regex", value: "(?i)(Set-M(sol|g)DomainFederation(Settings|Configuration)|(Update|Add)-AdfsRelyingPartyTrust|ConvertTo-Mg?DomainFederated|\\bAADInternals\\b|AuthenticationType[\\s_=\"':]{1,4}Federated|AuthenticationType[^\\n]{0,60}newValue[^\\n]{0,12}Federated|(federat\\w{0,4})[^\\n]{0,40}(trust|domain|realm)[^\\n]{0,40}(add|modif|chang|convert)|(SigningCertificate|IssuerUri)[^\\n]{0,40}(chang|set|new|replac)|token[\\s_-]?signing[^\\n]{0,30}cert\\w{0,7}[^\\n]{0,30}(new|chang|replac|export))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Federated Identity Provider Configuration Tampered",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1484.002"],
  },
  // "OAuth Application with Excessive Permissions Granted" was WITHDRAWN here. Six
  // wildcard chains, every one of which needed the record to render a JUDGEMENT in
  // English: `OAuth.*app.*excessive.*permission`, `OAuth.*dangerous.*scope.*grant`,
  // `OAuth.*full.*access.*grant.*anomaly`. Entra ID writes `Consent to application`
  // with the scopes in `ConsentAction.Permissions`, and never the words "excessive",
  // "dangerous" or "anomaly" — deciding a scope is excessive is the SIEM's job, which
  // is the job `Azure AD OAuth Application Consent Granted` does by reading the scope
  // list. Measured on four real consent records (a user consent to Mail.Read +
  // Mail.Send + Files.ReadWrite.All, a delegated grant for AllPrincipals, an
  // application permission assignment, and a benign User.Read sign-in app), this rule
  // fired on none of them while two other rules fired on the first.
  // Declared in RETIRED_RULE_NAMES.
  {
    name: "Cross-Tenant Application Abuse",
    description: "Detects multi-tenant OAuth/SAML application abuse for credential bypass or unauthorized cross-tenant access.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed the log to state a CONCLUSION, so the rule could not
      // fire on a real estate however the attack went. The verdict branches stay
      // — a product that genuinely says this is real evidence — and what the
      // system actually records is added alongside.
      { field: "message", operator: "regex", value: "(?i)(cross[\\s_-]?tenant[^\\n]{0,40}(abuse|unauthori[sz]|bypass|access[\\s_-]?settings?|inbound|outbound)|homeTenantId[^\\n]{0,80}resourceTenantId|(Consent to application|Add service principal|Add delegated permission grant)[^\\n]{0,80}(multi[\\s_-]?tenant|foreign|external[\\s_-]?tenant)|tenant[\\s_-]?(confusion|isolation)[^\\n]{0,20}(attack|bypass)|multi[\\s_-]?tenant[^\\n]{0,30}app[^\\n]{0,30}(unauthori[sz]|consent))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Cross-Tenant Application Abuse Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1550.001"],
  },

  // ── Specific Cloud Service Attacks ────────────────────────────────────────────
  {
    name: "Azure Management Group Policy Modification",
    description: "Detects unauthorized modification of Azure Management Group policies used as guardrails.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. Azure's equivalent of a service control policy is a policy
      // assignment or a deny assignment at the management-group scope, and the
      // Activity Log writes the ARM operation name rather than a sentence about
      // it. So the operation names are the rule. A deny assignment is the
      // strongest control Azure has -- it overrides an Owner role -- and its
      // removal is the one to read first. Exemptions are the quieter version of
      // the same move: the policy stays, the resource stops being subject to
      // it, and the compliance dashboard goes green.
      { field: "message", operator: "regex", value: "(?i)(Microsoft\\.Authorization/(policyAssignments|policyDefinitions|policySetDefinitions|denyAssignments|policyExemptions)/(delete|write)|Microsoft\\.Management/managementGroups/(delete|write|subscriptions/delete)|(deny[\\s_-]?assignment|policy[\\s_-]?(assignment|initiative|exemption))[^\\n]{0,50}(remov|delet|disabl|excluded)|management[\\s_-]?group[^\\n]{0,50}(polic|assignment)[^\\n]{0,40}(remov|delet|modif|bypass))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Azure Management Group Policy Tampered",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "GCP Organization Policy Constraint Bypass",
    description: "Detects disabling of GCP Organization Policy constraints that enforce security guardrails.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. GCP's organization policy service is where the constraints
      // live that a project owner cannot talk their way past -- no external IP,
      // no service-account key creation, domain-restricted sharing. Cloud Audit
      // Logs write the method name, so the method name is the rule. The
      // constraint identifiers are matched by name too, because those three are
      // the ones whose removal actually opens a door: disableSerialPortAccess
      // off is a console into every VM, allowedIngressSettings widened puts a
      // private function on the internet, and a policy set to allow-all is the
      // constraint being kept for appearances.
      { field: "message", operator: "regex", value: "(?i)((SetOrgPolicy|ClearOrgPolicy|DeletePolicy|orgpolicy\\.googleapis)[^\\n]{0,80}(constraint|organization|delete|clear)|constraints/(compute\\.(vmExternalIpAccess|disableSerialPortAccess|requireShieldedVm)|iam\\.(disableServiceAccountKeyCreation|allowedPolicyMemberDomains)|storage\\.(uniformBucketLevelAccess|publicAccessPrevention))|(org(anization)?[\\s_-]?polic|constraint)[^\\n]{0,50}(delet|remov|disabl|bypass|allow[\\s_-]?all|set[\\s_-]?to[\\s_-]?allow))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "GCP Organization Policy Constraint Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "Cloud Account Hijacking via Exposed Credentials",
    description: "Detects cloud account access using credentials found in public repositories or data breaches.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten, and absorbs "Cloud Account Credential Compromise via
      // Phishing" -- two critical prose rules for the same outcome, differing
      // only in how the attacker got the credential, which the log that reports
      // the compromise does not know. What the log does carry is the provider
      // raising its own hand. AWS opens a support case titled
      // AWS_RISK_CREDENTIALS_EXPOSED when it finds a key of yours on GitHub,
      // and GuardDuty names the exfiltration and the anomalous-use findings
      // directly. Those are verdicts, and verdicts are usually a poor thing to
      // build a rule on -- here they are the exception, because no customer
      // telemetry can see a key posted to a public repository, only the
      // provider can.
      { field: "message", operator: "regex", value: "(?i)(AWS_RISK_CREDENTIALS_EXPOSED|ExposedCredentials|UnauthorizedAccess:IAMUser/(InstanceCredentialExfiltration|MaliciousIPCaller|ConsoleLoginSuccess)|CredentialAccess:IAMUser|Impact:IAMUser|(access[\\s_-]?key|service[\\s_-]?account[\\s_-]?key|credential)[^\\n]{0,50}(found|exposed|leaked|posted|committed)[^\\n]{0,40}(github|gitlab|public|paste|repo)|(compromis|hijack|takeover)\\w{0,4}[^\\n]{0,40}(cloud|AWS|Azure|GCP)[^\\n]{0,30}account)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Account Takeover",
    alertTitle: "Cloud Account Hijacked via Exposed Credentials",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.004"],
  },

  // ── Data Loss Prevention (DLP) Advanced ──────────────────────────────────────
  {
    name: "Payment Card Data Matched by DLP",
    description: "A data-loss-prevention product matched a payment-card policy on data in motion. It may have stopped the transfer — blocked, held, quarantined, refused — or it may have been in monitor mode and only recorded it, in which case the cards LEFT; the record says which, and that is the first thing to read. Mail gateways, endpoint DLP, web proxies and the cloud suites all write this verdict, and the channel is in the event. A scan that matched nothing, a transfer the product allowed under no policy, a quarantine's own lifecycle records and an administrator editing the policy are all excluded.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, as three conditions. A DLP engine names the policy
      // it matched and, separately, the transport it matched on -- it does not write
      // "credit card number email unencrypt" in that order. The card-number shapes
      // are included because a mail gateway without DLP still logs the body it
      // rejected, and an IIN prefix plus length is what a PAN looks like.
      //
      // The not_regex is carried across from the PHI rule next door, which had the
      // identical hole and was caught by a decoy: DLP inspects every outbound
      // message and logs each scan, so a scan that matched NOTHING must not read as
      // a finding. Fixed here on the same evidence rather than waiting for it to be
      // demonstrated twice.
      // WIDENED to the field names the DLP products use for their own verdict, not
      // just the English words. Measured: of six real DLP records naming a card
      // policy, this rule read ONE (Mimecast's). Microsoft 365 writes
      // `SensitiveInformationTypeName: "Credit Card Number"`, Trellix
      // `ViolatedRuleName`, Google a `rule_name` parameter, Proofpoint `dlp rule=`.
      // Each of those is the product having found card data and said so, which is
      // stronger evidence than any phrase a rule could hope for — and the records
      // that carried them were being reported as Slack sharing.
      // `polic\\w{0,2}["'=:\\s]` added to the lead-in for the same reason: Forcepoint
      // writes `policy="PCI - Credit Card Numbers"`, where the product word comes
      // BEFORE the card words and the reversed clause below could not reach it.
      { field: "message", operator: "regex", value: "(?i)((\\bDLP\\b|data[\\s_-]?loss|content[\\s_-]?filter|SensitiveInformationTypeName|ViolatedRuleName|rule_name|DlpRuleMatch|polic\\w{0,2}[\"'=:\\s])[^\\n]{0,80}(\\bPAN\\b|\\bPCI\\b|credit[\\s_-]?card|cardholder)|(\\bPAN\\b|\\bPCI\\b|credit[\\s_-]?card|cardholder)[^\\n]{0,80}(\\bDLP\\b|polic|violation|match|ViolatedRuleName|SensitiveInformationType)|\\b(4[0-9]{3}|5[1-5][0-9]{2})[\\s-]?[0-9]{4}[\\s-]?[0-9]{4}[\\s-]?[0-9]{4}\\b)" },
      // WAS a mail-context condition — `smtp|email|mail|recipient|sender|…`. Two
      // things were measured wrong with it, in opposite directions:
      //
      //   Trellix DLP  {"ViolatedRuleName":"Credit Card Numbers","Action":"Block"}
      //     — a card policy enforced, with no mail word anywhere, so it MISSED. An
      //       endpoint DLP block is not a lesser finding than a mail one.
      //   Google Drive DRIVE_DLP_RULE_TRIGGERED rule_name="Credit cards"
      //     — matched the mail condition on the four letters in `"actor":{"email":`
      //       and was reported to the responder as data in an EMAIL. It is a Drive
      //       external-sharing block.
      //
      // So the second condition now asks the question that actually distinguishes a
      // finding from a log line: did the product STOP it. Every vendor says so in a
      // word — BlockAccess (M365), Action=Block (Trellix), BLOCK_EXTERNAL_SHARING
      // (Google), action=blocked (Forcepoint), action=hold (Mimecast),
      // disposition=quarantine (Proofpoint) — and the two records that must stay
      // quiet, `action=permitted` and `action=none result=no policy match`, carry
      // none of them. The rule was renamed to match what it now detects; the
      // channel is in the event, not in the alert title.
      //
      // AND THEN A BLOCK-ONLY LIST TURNED OUT TO BE TOO NARROW, which the efficacy
      // corpus caught rather than a guess: a real Symantec record reads `DLP policy
      // PCI cardholder data MATCHED on outbound smtp message id 9f2b to gmail.com,
      // TLS=none, attachment cards.csv`. The product matched and did not stop it —
      // monitor mode — so the cards LEFT, in cleartext, to a consumer mailbox. That
      // is a larger finding than a block, and a rule scoped to blocks had just
      // dropped it. `match`, `triggered`, `violat` and `incident` are therefore read
      // too, and the title no longer promises which of the two happened.
      //
      // What this condition still carries, and the gate pins: the records where a
      // card policy is NAMED and nothing was in motion. An administrator running
      // `Set-DlpCompliancePolicy -Identity "PCI DSS"` names the policy and the card
      // words and sent nothing at all.
      { field: "message", operator: "regex", value: "(?i)(\\bblock|\\bquarantin|\\bhold\\b|\\bprevent|\\bden(?:y|ied|ies)\\b|\\breject|\\bdiscard|\\bremediat|force[\\s_-]?encrypt|\\bstripp?ed\\b|\\bmatch\\w{0,2}\\b|\\btriggered\\b|\\bviolat|\\bincident)" },
      // Last clause added with the action condition: a DLP BLOCK that a human then
      // waved through is not this finding, it is the control being bypassed, and it
      // belongs to `DLP Block Overridden by a User`. Without this, one incident
      // would raise both alerts and the responder would read the override as a
      // second block. Scoped to the override HAVING HAPPENED — `DlpRuleUndo`,
      // `Action=Override` — and not to the word appearing: `override=denied` is a
      // block that held, and this rule is still the right alert for it, while
      // `override=accepted` beside `action=blocked` — the shape a proxy writes when a
      // user clicks through its own block page — is the bypass, and only the second
      // clause separates those two. The first mutation pass showed that: deleting the
      // override clauses left the gate GREEN, because the record it was tested on
      // (`DlpRuleUndo`, carrying no action word at all) was being stopped by the
      // action condition instead, and the real both-words-present shape went untested.
      //
      // The last four clauses were added after the decoys were probed, not guessed:
      // `\bquarantin` in the action condition is satisfied by every record in a
      // quarantine's LIFECYCLE, so the daily `quarantine digest`, a message
      // `quarantine expired … action=auto-delete` and a pending release request all
      // raised this CRITICAL a second and third time for one block that had already
      // alerted. None of them is a new transfer being stopped.
      { field: "message", operator: "not_regex", value: "(?i)(no[\\s_-]polic\\w{0,4}[\\s_-]?match|no[\\s_-]violation|nothing[\\s_-]?match|scan[\\s_-]?complet\\w{0,3}[^\\n]{0,40}\\bno\\b|permitted and delivered|\\bdelivered\\b[^\\n]{0,20}\\bclean\\b|DlpRuleUndo|\\boverr(?:idden|ode)\\b|action[\"':=\\s]{1,4}\"?overr|overr\\w{0,4}[\\s_=:\"'-]{0,3}(?:accept|allow|approv|grant|success)|\\bdigest\\b|\\bexpire[sd]?\\b|auto[\\s_-]?delet|releas\\w{0,2}[\\s_=:\"'-]{0,3}(?:request|pending))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Compliance",
    alertTitle: "Payment Card Data Caught Leaving by DLP",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Source Code Repository Intellectual Property Theft",
    description: "Detects bulk cloning or download of source code repositories containing proprietary code.",
    ruleType: "pattern_match",
    conditions: [
      // Most branches waited for a product to state a conclusion, so the rule's
      // real coverage was a fraction of its name. Rewritten on what the system
      // records; the verdict branches stay, because a product that genuinely
      // does say it is real evidence.
      { field: "message", operator: "regex", value: "(?i)((repo|repository)[\\s_.-]?(clone|download_zip|archive|export)[^\\n]{0,60}(\\d{2,10}|bulk|mass)|(git[\\s_-]?clone|git[\\s_-]?fetch)[^\\n]{0,40}(\\d{2,10}\\s*(repos|repositories)|bulk)|(GitHub|GitLab|Bitbucket)[^\\n]{0,40}audit[^\\n]{0,40}(repo\\.(clone|download)|project_export)|(\\d{2,10})\\s*(repos|repositories)[^\\n]{0,30}(clon|download|export)[^\\n]{0,30}(one|single|same)[^\\n]{0,20}(user|actor|token))" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Data Exfiltration",
    alertTitle: "Bulk Source Code Repository Exfiltration",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Database Column-Level Encryption Bypass",
    description: "Detects attempts to bypass column-level database encryption controls to access plaintext sensitive data.",
    ruleType: "pattern_match",
    conditions: [
      // Was `column.*encrypt.*bypass`. Column encryption is bypassed with
      // specific SQL: OPEN SYMMETRIC KEY and DECRYPTBYKEY, a read of the column
      // master/encryption key metadata, ALTER DATABASE SET ENCRYPTION OFF,
      // pgp_sym_decrypt. TDE being enabled stays quiet.
      { field: "message", operator: "regex", value: "(?i)(DECRYPTBYKEY|OPEN\\s{1,3}SYMMETRIC\\s{1,3}KEY|column_master_key|column_encryption_key|ALTER\\s{1,3}DATABASE[^\\n]{0,60}SET\\s{1,3}ENCRYPTION\\s{1,3}OFF|ALTER\\s{1,3}TABLE[^\\n]{0,60}DROP\\s{1,3}ENCRYPTED|pgp_sym_decrypt|always[\\s_-]?encrypted[^\\n]{0,40}(disabl|bypass|plaintext))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Database Column-Level Encryption Bypass",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "USB Mass Storage Device Data Transfer",
    description: "Detects large data transfers to USB mass storage devices on sensitive systems.",
    ruleType: "threshold",
    conditions: [
      // WHAT THIS REPLACED: six prose chains wanting the endpoint to have drawn
      // the conclusion — `USB.*drive.*data.*exfil`,
      // `external.*USB.*file.*copy.*anomaly`, `USB.*storage.*DLP.*alert`. A DLP
      // agent writes what it saw: a source path, a destination path and a size.
      //
      // Measured MISS against the whole library on a real endpoint-DLP copy to
      // removable media, which instead raised `High Volume File Download Before
      // Resignation` through its `file…copy` branch — a rule about a departing
      // employee, on a USB stick event, because nothing else would take it.
      //
      // The DEVICE ARRIVING is deliberately not here: `USB Mass Storage Device
      // Connected` owns the 6416 and the kernel's `Attached SCSI removable
      // disk`, and at that moment no file has moved. This rule is about files
      // moving, which is why it counts them.
      { field: "message", operator: "regex", value: "(?i)((cop(y|ied)|writ\\w{0,3}|transferr?\\w{0,2}|mov\\w{0,2})[^\\n]{0,40}(removable|\\bUSB\\b)[^\\n]{0,24}(media|storage|drive|device|disk)|FileCopiedToRemovableMedia|removable[\\s_-]?(media|storage|disk)[^\\n]{0,40}(cop(y|ied)|written|transferred))" },
    ],
    // IT HAD NO groupBy AT ALL, so a hundred file copies anywhere in the
    // company inside half an hour counted as one transfer. Per user: the alert
    // names somebody, and one person moving a hundred files onto a stick is the
    // claim this rule's title makes.
    ruleLogic: { threshold: 100, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Large Data Transfer to USB Storage Device",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1052.001"],
  },

  // ── Specific Application Attacks ──────────────────────────────────────────────
  {
    name: "WordPress/CMS Plugin Exploitation",
    description: "Detects exploitation of vulnerable WordPress plugins or other CMS components.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: seven chains, every one of which needed the web server to
      // name the exploit — `wordpress.*plugin.*exploit`, `WP.*RCE.*plugin`,
      // `wordpress.*plugin.*SQLi`. nginx and Apache log a request line, a status and a
      // user agent. They do not classify. Measured on two real access-log lines:
      //
      //   GET /wp-content/plugins/file-manager/lib/php/connector.minimal.php?cmd=upload
      //     200 ua="python-requests/2.31"
      //   POST /wp-admin/admin-ajax.php?action=duplicator_download&file=../../../../wp-config.php
      //     200 ua="curl/8.4"
      //
      // Both were read by the generic web rules — web shell, LFI, path traversal — and
      // NEITHER by the rule named for this, which matters because the generic alert
      // does not say "your WordPress plugin is being exploited" and that is the
      // sentence a small business can act on: the fix is to update or remove a plugin.
      //
      // The rule reads the two WordPress attack surfaces (a path under
      // `/wp-content/plugins/` and the `admin-ajax.php` action endpoint, which is how
      // most plugin vulnerabilities are reached) beside an exploitation marker.
      { field: "message", operator: "regex", value: "(?i)(/wp-content/(?:plugins|mu-plugins)/|/wp-admin/admin-ajax\\.php|/wp-json/[^\\n\\s]{0,40}/v\\d|/wp-content/uploads/[^\\n\\s]{0,60}\\.(?:php|phtml|php5|phar))" },
      //
      // `\.(?:php|phtml|phar)\?[^\n]{0,10}=` WAS REMOVED FROM THIS LIST, and it was a
      // false-positive cannon that the benign corpus caught before release: it matches
      // any PHP endpoint with a query parameter, which is every WordPress AJAX call
      // ever made. Measured on `POST /wp-admin/admin-ajax.php?action=
      // woocommerce_get_refreshed_fragments 200` — the commonest request on any
      // WooCommerce site, triggered by every shopper on every page — the rule fired.
      // A PHP file under /wp-content/uploads/ replaces it as a marker instead, which
      // is narrow and is a finding on its own: WordPress never puts executable PHP
      // there, so anything that answers from that path was put there by somebody.
      { field: "message", operator: "regex", value: "(?i)(\\.\\./\\.\\./|%2e%2e[%2f/]|\\bcmd=|\\bexec=|\\bshell_exec|\\bsystem\\(|\\bfile=[^\\n&]{0,40}(?:wp-config|passwd|\\.php)|\\bphpinfo|\\bbase64_decode|UNION[\\s/*]+SELECT|\\bSLEEP\\(\\d|\\bconnector[^\\n]{0,20}\\.php|/wp-content/uploads/[^\\n\\s]{0,60}\\.(?:php|phtml|php5|phar)|\\bupload[^\\n]{0,10}=[^\\n]{0,30}\\.(?:php|phtml))" },
      // STATIC ASSETS ARE NOT EXPLOITS. Every plugin ships CSS, JavaScript, fonts and
      // images under exactly the path above, and a WooCommerce shop serves thousands
      // of them an hour — measured, `GET /wp-content/plugins/woocommerce/assets/css/
      // woocommerce.css 200` is the single commonest line in a WordPress access log.
      // A 404 is also excluded: a scan that found nothing is a scan, and the
      // reconnaissance rules own it.
      { field: "message", operator: "not_regex", value: "(?i)(\\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|woff2?|ttf|eot|ico)\\b(?:\\?|\"| |$)|\\b(?:404|403|301|302)\\b[^\\n]{0,12}\\d{1,7}\\s|/wp-content/plugins/[^\\n\\s?]{0,40}/(?:assets|css|js|img|images|fonts|dist)/)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exploitation",
    alertTitle: "WordPress/CMS Plugin Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Magento/E-commerce Platform Attack",
    description: "Detects attacks against Magento or other e-commerce platforms including admin panel brute force and code injection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(magento.*admin.*brute|magento.*RCE.*exploit|magento.*file.*include.*exploit|magento.*admin.*unauthori[sz]ed.*access|OpenCart.*exploit|PrestaShop.*attack|e-commerce.*admin.*brute.*force)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exploitation",
    alertTitle: "E-commerce Platform (Magento) Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Jenkins/CI Server Remote Code Execution",
    description: "Detects exploitation of Jenkins or other CI servers for remote code execution.",
    ruleType: "pattern_match",
    conditions: [
      // Jenkins hands out remote code execution through documented endpoints, so the endpoints are the evidence: /scriptText and /script are the Groovy console, /securityRealm/user/.../descriptorByName is the 2018 pre-auth path, and jenkins-cli reading @/etc/passwd is CVE-2024-23897. GroovyShell and hudson.model.Hudson appear in the stack trace when one of them succeeds.
      { field: "message", operator: "regex", value: "(?i)((?:POST|GET)[^\\n]{0,70}/(?:scriptText|script)\\b[^\\n]{0,70}(?:jenkins|hudson)|(?:jenkins|hudson)[^\\n]{0,70}(?:POST|GET)[^\\n]{0,40}/scriptText\\b|/securityRealm/user/[^\\s]{1,30}/descriptorByName/|jenkins-cli[^\\n]{0,70}@/(?:etc|proc|root|var)/|\\bGroovyShell\\b|groovy\\.lang\\.Groovy[^\\n]{0,40}(?:evaluate|Shell)|hudson\\.model\\.Hudson[^\\n]{0,60}(?:exec|Runtime))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Jenkins CI Server Remote Code Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Confluence/Jira Exploitation",
    description: "Detects exploitation of Atlassian Confluence or Jira vulnerabilities for unauthorized access or code execution.",
    ruleType: "pattern_match",
    conditions: [
      // Was `confluence.*RCE.*exploit` and six more phrasings of a verdict. Every
      // Confluence and Jira RCE of the last five years arrives as a REQUEST to a
      // specific endpoint — /json/setup-restore.action, setupadministrator.action,
      // doenterpagevariables.action, the bootstrapStatusProvider query — so the
      // web log already holds the evidence. A page being edited stays quiet.
      { field: "message", operator: "regex", value: "(?i)(CVE-2022-26134|CVE-2023-2251[58]|CVE-2021-26084|CVE-2019-11581|CVE-2022-0540|setupadministrator\\.action|setup-restore(-local)?\\.action|doenterpagevariables\\.action|bootstrapStatusProvider|ContactAdministrators!default\\.jspa|(confluence|jira)[^\\n]{0,60}(\\bognl\\b|template[\\s_-]?inject|unauthenticated[\\s_-]?admin))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Atlassian Confluence/Jira Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Apache ActiveMQ/RocketMQ Deserialization RCE",
    description: "Detects deserialization exploitation of Apache ActiveMQ or RocketMQ for remote code execution.",
    ruleType: "pattern_match",
    conditions: [
      // Was `activemq.*deserializ.*exploit` and `ActiveMQ.*ClassInfo.*exploit`.
      // Now reads the two CVE ids, the Spring class the OpenWire gadget loads,
      // the RocketMQ updateBrokerConfig/rocketmqHome injection, and an OpenWire
      // unmarshal failure. A broker starting up on 61616 stays quiet.
      { field: "message", operator: "regex", value: "(?i)(CVE-2023-46604|CVE-2023-33246|ClassPathXmlApplicationContext|activemq[^\\n]{0,50}(deserializ|\\bRCE\\b|remote[\\s_-]?code[\\s_-]?exec)|rocketmq[^\\n]{0,50}(updateBrokerConfig|rocketmqHome)|openwire[^\\n]{0,40}unmarshal[^\\n]{0,40}(fail|error|exception))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Apache ActiveMQ Deserialization RCE Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Elasticsearch/OpenSearch Unauthorized Data Access",
    description: "Detects unauthorized access to Elasticsearch or OpenSearch clusters exposing sensitive indexed data.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The recurring incident is not a clever exploit -- it
      // is a cluster listening on every interface with security switched off, which
      // the node itself announces at startup. The other half is the security
      // exception the cluster logs when a request arrives with no credentials.
      { field: "message", operator: "regex", value: "(?i)((elasticsearch|opensearch)[^\\n]{0,70}(security_exception|authentication[\\s_-]?(failed|missing)|unauthenticated|anonymous[\\s_-]?access)|(_search|_msearch|_cat\\/indices)[^\\n]{0,70}(unauthori[sz]ed|anonymous|no[\\s_-]?credential|\\b40[13]\\b)|(elasticsearch|opensearch|kibana)[^\\n]{0,60}(cluster|index|node)[^\\n]{0,50}(exposed|public|0\\.0\\.0\\.0)[^\\n]{0,50}(no[\\s_-]?auth|xpack[^\\n]{0,20}disabled|security[^\\n]{0,14}disabled))" },
      // THE DENIAL IS THE CONTROL WORKING. Measured: `"event.action":
      // "anonymous_access_denied"` on `GET /customers/_search` raised this rule AND
      // its sibling in pack13, two CRITICALs at threshold 1, for a cluster that had
      // just refused an anonymous request correctly — while the record where the
      // cluster GRANTED access to `_anonymous` raised nothing anywhere. An analyst
      // learns to ignore this rule on the properly configured cluster and is then
      // not listening when the open one answers.
      //
      // `Data Store Answered an Unauthenticated Request` takes the grant. The audit
      // actions that name a refusal are excluded here. A BURST of denials is an
      // attacker probing and is worth its own threshold rule; that is not covered
      // today, and is written down rather than approximated by alerting on one.
      { field: "message", operator: "not_regex", value: "(?i)(anonymous_access_denied|authentication_failed|access_denied|run_as_denied)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Unauthorized Access",
    alertTitle: "Elasticsearch Unauthorized Data Access",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Container Registry Security ───────────────────────────────────────────────
  {
    name: "Malicious Container Image Pushed to Registry",
    description: "Amazon ECR finished scanning a pushed image and found critical-severity vulnerabilities. The image is now in the registry and can be deployed; the record names the repository, the tag and the digest. Read from the 'ECR Image Scan' event ECR sends to EventBridge.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "\\\"detail-type\\\"\\s*:\\s*\\\"ECR Image Scan\\\"" },
      { field: "message", operator: "regex", value: "\\\"CRITICAL\\\"\\s*:\\s*[1-9]" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Supply Chain",
    alertTitle: "Malicious Container Image Pushed to Registry",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195"],
  },
  {
    name: "Container Image Tampering in Transit",
    description: "Detects container image integrity violations where images are modified between pull and run.",
    ruleType: "pattern_match",
    conditions: [
      // Was `container.*image.*tamper.*in.*transit`. The supply chain reports this
      // itself: cosign or notation failing to verify, a digest or checksum
      // mismatch, an admission controller rejecting an unsigned image. A
      // successful verify stays quiet.
      { field: "message", operator: "regex", value: "(?i)(cosign[^\\n]{0,40}(verify[^\\n]{0,20}fail|no matching signatures)|notation[^\\n]{0,40}verify[^\\n]{0,20}fail|(image|manifest|content)[^\\n]{0,40}(digest|hash|checksum)[^\\n]{0,20}mismatch|image[^\\n]{0,40}signature[^\\n]{0,30}(fail|invalid|unverified|missing)|manifest[^\\n]{0,20}(unknown|invalid)[^\\n]{0,40}(verif|pull))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Supply Chain",
    alertTitle: "Container Image Integrity Violation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.003"],
  },

  // ── Extended SOAR Integration Triggers ───────────────────────────────────────
  {
    name: "Actively Exploited Critical Vulnerability",
    description: "Triggers SOAR emergency patching playbook when critical vulnerabilities are actively exploited in production.",
    ruleType: "pattern_match",
    conditions: [
      // `exploit attempt` removed from the last branch. The rule is named for a
      // vulnerability being EXPLOITED and fired on an attempt that an IPS had blocked
      // against a host that was not vulnerable to it -- an attempt is not an
      // exploitation, and "CVE Exploit Attempt" already owns attempts.
      //
      // What remains says something about the VULNERABILITY rather than about one
      // packet: on CISA's KEV list, actively exploited in the wild, weaponised, or
      // carrying an EPSS score that says the same thing numerically. Those are the
      // facts that make a CVE worth waking someone for.
      { field: "message", operator: "regex", value: "(?i)((CISA[\\s_-]?)?\\bKEV\\b|known[\\s_-]?exploited[\\s_-]?vulnerabilit)[^\\n]{0,80}CVE-\\d{4}-\\d{4,7}|CVE-\\d{4}-\\d{4,7}[^\\n]{0,60}((CISA[\\s_-]?)?\\bKEV\\b|known[\\s_-]?exploited)|EPSS[^\\n]{0,20}(0\\.[89]|score[^\\n]{0,10}high)|CVSS[^\\n]{0,20}(9\\.\\d|10(\\.0)?)[^\\n]{0,60}(exploit|active|weaponiz)|CVE-\\d{4}-\\d{4,7}[^\\n]{0,60}(actively[\\s_-]?exploit|in[\\s_-]?the[\\s_-]?wild|weaponiz)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Vulnerability",
    alertTitle: "SOAR: Critical CVE Actively Exploited in Production",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Security Control Failure - Compensating Control Required",
    description: "Detects failure of primary security controls requiring SOAR to activate compensating controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(primary.*security.*control.*fail|compensating.*control.*activate|security.*tool.*unavailable.*compensate|EDR.*offline.*compensate|firewall.*policy.*fail.*alternate|security.*control.*failure.*alert)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "SOC Operations",
    alertTitle: "SOAR: Security Control Failure - Activate Compensating Control",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499"],
  },
  // "Third-Party Vendor Access Anomaly" was WITHDRAWN here. Six wildcard prose chains
  // whose subject was an ANOMALY — `vendor.*access.*anomaly`,
  // `third.*party.*account.*unusual`, `third.*party.*user.*anomalous.*activity` — which
  // is a conclusion something else has to reach first. This product computes no
  // per-vendor baseline and ingests no vendor register, and its description said the
  // rule exists to "trigger SOAR vendor access review", so it was a workflow hook
  // bolted to a detection that could not fire.
  //
  // The observable half is the same one `External or Guest Account Took Company Data`
  // now reads, measured in this release: Microsoft writes `#EXT#` into a guest's own
  // UPN and `UserType: 2` on the event, and a contractor pulling the customer master
  // list out of the finance site reached nothing at all before. One rule on that
  // evidence is worth more than two on the word "anomaly".
  // Declared in RETIRED_RULE_NAMES.

  // ── Specific Windows Registry Attacks ─────────────────────────────────────────
  {
    name: "Registry Modification to Disable Windows Defender",
    // The Exclusions branch: adding a path/process/extension under
    // HKLM\...\Windows Defender\Exclusions\* is the quiet form of the same
    // tampering — Defender stays "on" but no longer looks where the attacker
    // works. A Sysmon "Registry value set" on that tree carried no
    // disable/tamper token, so the efficacy scenario for it (T1112, Defender
    // exclusion added) fired no rule at all. `.{0,4}` bridges the backslash
    // between "Defender" and "Exclusions" without regex-escaping games.
    description: "Detects registry modifications to disable Windows Defender or quietly blind it by adding exclusions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DisableAntiSpyware.*1.*registry|DisableRealtimeMonitoring.*1.*registry|windows.*defender.*registry.*disable|HKLM.*Windows.*Defender.*disable.*registry|DisableRoutinelyTakingAction.*1|defender.*registry.*tamper|windows.?defender.{0,4}exclusions)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Windows Defender Disabled via Registry",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001", "T1112"],
  },

  // ── Network Security Monitoring ───────────────────────────────────────────────
  {
    name: "ARP Spoofing / ARP Cache Poisoning",
    description: "Detects ARP spoofing attacks that can enable man-in-the-middle attacks on local networks.",
    ruleType: "pattern_match",
    conditions: [
      // Deliberately kept beside 'ARP Spoofing / ARP Poisoning Detected' rather than folded into it, and the split is the point. That rule counts GENERIC ARP anomalies -- an address that changed, a duplicate, a conflict -- at a threshold of ten, because one ARP change is Tuesday. This one reads a SENSOR'S VERDICT and fires on the first: a Cisco Dynamic ARP Inspection deny, arpwatch reporting a flip flop, an IDS naming the technique, or an attack tool by name. None of those match the counting rule -- INVALID_ARP and 'flip flop' are not in its vocabulary -- so this is added coverage, not a second opinion.
      { field: "message", operator: "regex", value: "(?i)(%SW_DAI-\\d-(?:DHCP_SNOOPING_DENY|INVALID_ARP|ACL_DENY|SPECIAL_LOG_ENTRY)|arpwatch[^\\n]{0,70}(?:flip flop|changed ethernet address|bogon)|\\bflip flop\\b[^\\n]{0,40}(?:[0-9a-f]{2}:){2}|received packet[^\\n]{0,60}own address as source|\\b(?:arpspoof|ettercap|bettercap)\\b|ARP[^\\n]{0,30}(?:spoof|cache[\\s_-]?poison)[^\\n]{0,40}(?:detect|alert|attack|block|deny)|gratuitous ARP[^\\n]{0,40}(?:flood|storm|unsolicited))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Network Attack",
    alertTitle: "ARP Spoofing/Cache Poisoning Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1557.002"],
  },
  // A second "DHCP Starvation Attack" lived here — same name, same technique, but
  // conclusion-shaped conditions ("DHCP.*starvation.*attack") that no server ever
  // emits, gated behind a 1000-event threshold that made it doubly unreachable.
  // Its whole strategy is now covered, and covered on real wire evidence, by the
  // distinct-MAC counter and the pool-exhausted rule in the network section
  // above, so it is removed rather than left as a dead duplicate for the name
  // resolver to rename and ship.
  {
    name: "NetBIOS/LLMNR Poisoning Attack",
    description: "Detects NetBIOS and LLMNR poisoning attacks used to capture credentials via Responder tool.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(LLMNR.*poison|NetBIOS.*poison|Responder.*tool.*detect|NBT-NS.*spoof|LLMNR.*credential.*capture|NetBIOS.*name.*poison|mDNS.*poison.*responder)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "LLMNR/NetBIOS Poisoning Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557.001"],
  },
  {
    name: "IEEE 802.1X Authentication Bypass",
    description: "Detects attempts to bypass IEEE 802.1X network access control authentication.",
    ruleType: "pattern_match",
    conditions: [
      // Switches log 802.1X in their own facility codes and nothing else.
      // %DOT1X-5-FAIL and %AUTHMGR-5-FAIL are the supplicant failing; the
      // BYPASS is what happens next, and it has a name in the configuration --
      // the port drops into the guest or auth-fail VLAN, or MAC Authentication
      // Bypass admits a device that never spoke EAP at all. MAB is the
      // technique, not the mitigation: a printer's MAC is printed on the
      // printer.
      // The mnemonic, not the facility. The first draft matched any %DOT1X or
      // %AUTHMGR message id, and %DOT1X-5-SUCCESS is every laptop that
      // authenticated this morning — 100 of 100 benign samples. A switch says
      // what happened in the mnemonic (FAIL, ERR, VIOLATION), never in the
      // facility name.
      { field: "message", operator: "regex", value: "(?i)(%(?:DOT1X|AUTHMGR|MAB|EPM)\\w{0,12}-\\d-[A-Z_]{0,12}(?:FAIL|ERR|VIOLATION|UNAUTH|DENY)[A-Z_]{0,16}|\\b(?:guest|auth[\\s_-]?fail|critical|restricted)[\\s_-]?vlan\\b[^\\n]{0,60}(?:assign|authoriz|fallback|move)|\\bMAB\\b[^\\n]{0,60}(?:success|authoriz|permit)[^\\n]{0,40}(?:no\\b[^\\n]{0,20}(?:eap|supplicant)|unknown)|dot1x[^\\n]{0,50}(?:bypass|circumvent|disabled)|802\\.1[Xx][^\\n]{0,50}(?:bypass|circumvent)|Access-Accept[^\\n]{0,80}(?:mac[\\s_-]?auth|MAB)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "IEEE 802.1X Network Access Control Bypass",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Specialized Windows Credential Attacks ────────────────────────────────────
  {
    name: "NTDS.dit Active Directory Database Theft",
    description: "Detects attempts to copy or extract the NTDS.dit file containing all Active Directory password hashes.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the NTDS pair. One ntdsutil IFM raised three criticals (this,
      // its twin, and the SAM/NTDS rule); the twin is folded in here and the
      // SAM rule keeps its own scope.
      // A BARE `ntds.dit` WAS THE WHOLE PROBLEM. The file is named in ordinary
      // domain-controller logging every single day, and the rule is CRITICAL at
      // threshold 1. Probed through the live pipeline, three routine lines fired
      // it: a Veeam job reporting `backing up C:\Windows\NTDS\ntds.dit`,
      // ntbackup listing the file in a system-state backup, and a perfmon record
      // stating the database size. Every DC with a backup schedule produced a
      // critical alert nightly — and a critical that arrives nightly is one
      // nobody reads by the time it is real.
      //
      // The file being MENTIONED is not the event; the file being COPIED is. So
      // the bare branch is replaced by ntds.dit beside a copy/extract verb, or
      // beside a shadow-copy device path (`GLOBALROOT`, `HarddiskVolumeShadowCopy1`)
      // which is how the file is taken while the OS holds it locked. All three
      // dominant real techniques still fire: `ntdsutil ... ifm`, `esentutl /y /vss
      // ... ntds.dit`, and a copy out of a shadow-copy path.
      //
      // `cop(y|i)` and not `copy`: the past tense is "copied", whose stem is
      // COPI — `\bcopy` does not match it. A decoy written as `Windows Server
      // Backup copied ...ntds.dit` slipped past the positive branch entirely,
      // which meant an attacker line reading `copied ntds.dit` would have been
      // missed too. Found by debugging why a gate would not go red, not by
      // reading the pattern.
      { field: "message", operator: "regex", value: "(?i)((\\bcop(y|i)|xcopy|robocopy|esentutl|\\bextract|\\bexfil|\\bsteal|\\bdump|GLOBALROOT|ShadowCopy\\d)[^\\n]{0,70}ntds\\.dit|ntds\\.dit[^\\n]{0,40}(\\bcop(y|i)|\\bextract|\\bexfil|\\bsteal|\\bdump)|ntdsa\\.dll[^\\n]{0,20}copy|ntdsutil[^\\n]{0,60}(\\bifm|\\bsnapshot)|(\\bvss|\\bdiskshadow|volume shadow|shadow copy)[^\\n]{0,60}ntds|secretsdump|Active[^\\n]{0,10}Directory[^\\n]{0,10}database[^\\n]{0,20}(\\bsteal|\\btheft|\\bcopy|\\bextract)|domain[^\\n]{0,10}hashes[^\\n]{0,20}(\\bdump|\\bextract))" },
      // The verb alone is not enough, because a backup product legitimately
      // COPIES this file and says so. Naming the backup vocabulary is what keeps
      // `Windows Server Backup copied ...ntds.dit to \\bkp01` quiet while
      // `esentutl /y /vss ...ntds.dit` still fires.
      { field: "message", operator: "not_regex", value: "(?i)(\\bveeam|ntbackup|system[\\s_-]?state[\\s_-]?backup|backup[^\\n]{0,20}(job|set|completed|successful)|commvault|netbackup|windows[\\s_-]?server[\\s_-]?backup|checkpoint[\\s_-]?depth|\\bdefrag)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "NTDS.dit Active Directory Database Theft Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.003"],
  },
  {
    name: "LSASS Memory Dump via Comsvcs.dll",
    description: "Detects LSASS memory dumping via comsvcs.dll MiniDump method, a living-off-the-land credential theft technique.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(comsvcs.*dll.*MiniDump.*lsass|rundll32.*comsvcs.*mini.*dump|MiniDump.*lsass.*pid|comsvcs.*lsass.*credential.*dump|MiniDump.*lsass.*comsvcs)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "LSASS Memory Dump via comsvcs.dll Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.001"],
  },
  {
    name: "Active Directory Recycle Bin Credential Recovery",
    description: "Detects unauthorized use of AD Recycle Bin to recover deleted privileged accounts or credentials.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Windows states the tombstone DN — `CN=svc_backup\0ADEL:...,CN=Deleted Objects` — and the isDeleted attribute being cleared. Nothing writes `AD recycle bin recover account`.
      // DET-22: listing CN=Deleted Objects (isDeleted=TRUE) is a read. Recovery is the isDeleted value being
      // cleared (5136 Value Deleted) or Restore-ADObject; the bare DN/DEL: enumeration branches were removed.
      { field: "message", operator: "regex", value: "(?i)(Restore-ADObject|isDeleted[^\\n]{0,80}(?:Value[\\s_]Deleted|deleted[\\s_]value)|msDS-DeletedObjectLifetime|AD[^\\n]{0,20}Recycle[^\\n]{0,20}Bin[^\\n]{0,40}restor|(?:5136|object[\\s_]was[\\s_]modified|restor)[^\\n]{0,240}CN=Deleted[\\s_]Objects[^\\n]{0,120}isDeleted)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "AD Recycle Bin Used for Credential Recovery",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078.002"],
  },

  // ── Extended Linux/Unix Attacks ───────────────────────────────────────────────
  {
    name: "Sudo Rights Abuse for Privilege Escalation",
    description: "Detects abuse of sudo privileges to run commands as root beyond authorized scope.",
    ruleType: "pattern_match",
    conditions: [
      // Was seven `sudo.*<verdict>` phrasings. Sudo abuse is visible in the
      // command line: `sudo -l` enumeration, a NOPASSWD ALL entry appearing in
      // sudoers, or one of the GTFOBins shells — find -exec, awk BEGIN{system(),
      // vim -c, less, env, nice, tee. `sudo apt-get update` stays quiet.
      { field: "message", operator: "regex", value: "(?i)(sudo[^\\n]{0,20}-l\\b|NOPASSWD[\\s:]{0,3}ALL|\\bGTFOBins\\b|sudo[^\\n]{0,20}(find|vim?|less|more|awk|nmap|perl|python[0-9]?|ruby|env|nice|tee|man)\\b[^\\n]{0,60}(-exec|BEGIN\\{|!\\/bin\\/|-c\\s|system\\()|(visudo|sudoers)[^\\n]{0,60}(ALL[\\s:=)]{0,3}ALL|NOPASSWD))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Sudo Rights Abuse for Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.003"],
  },
  {
    name: "Linux Kernel Exploit Detected",
    description: "Detects kernel exploitation attempts on Linux systems including dirty cow, dirty pipe, and similar local privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      // Nearly every branch waited for a product to state a conclusion, so the
      // rule's real coverage was a sliver of what its name promised. What the
      // system actually records is added; the verdict branches stay, because a
      // product that genuinely does say it is real evidence.
      //
      // 2.1122.0 folded in the RAW evidence for the two exploits this rule
      // previously knew only by name, and the gap was real: a PwnKit run writes
      // "SHELL variable was not found" to auth.log and never writes the word
      // PwnKit, and Looney Tunables travels as a GLIBC_TUNABLES environment
      // string on an suid execve. Both were measured missing before the fold.
      // io_uring and ksmbd join nf_tables as the modules a 2023-2025 LPE lands
      // in. The material came from "Kernel Exploit for Local Privilege
      // Escalation", retired into this rule rather than shipped beside it.
      { field: "message", operator: "regex", value: "(?i)(dirty[\\s_-]?(cow|pipe|cred)|\\bPwnKit\\b|Looney[\\s_-]?Tunables|baron[\\s_-]?samedit|pkexec[^\\n]{0,130}(SHELL variable was not found|GCONV_PATH=)|GLIBC_TUNABLES=[^\\n]{0,60}glibc\\.malloc\\.(tcache|mxfast)|CVE-201[6-9]-\\d{4,5}[^\\n]{0,20}kernel|CVE-202[0-9]-(5195|0847|4034|4911|1086|3269|32233|2588)|\\b(nf_tables|io_uring|ksmbd)\\b[^\\n]{0,30}(exploit|UAF|use-after-free)|kernel[^\\n]{0,20}(BUG:|Oops:|general protection fault)|(setuid|commit_creds|prepare_kernel_cred)[^\\n]{0,30}(exploit|shell|root))" },
      // The CVE branches are the reason this exclusion exists. A vulnerability
      // scanner reporting CVE-2021-4034 writes the same number as an intrusion
      // does, and calling a REMEDIATED host compromised costs an analyst more
      // than a missed alert on a patched box would have. Nothing a kernel oops
      // or an execve record contains is affected.
      { field: "message", operator: "not_regex", value: "(?i)(remediat|\\bpatched\\b|not vulnerable|no longer vulnerable|vulnerability (?:report|assessment|scan)|compliance (?:report|scan)|false positive)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Linux Kernel Privilege Escalation Exploit",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1068"],
  },
  {
    name: "SSH Daemon Configuration Modification",
    description: "Detects unauthorized modifications to SSH daemon configuration that could weaken authentication.",
    ruleType: "pattern_match",
    conditions: [
      // Was seven prose chains, five of which needed the log to say the word
      // unauthorised, tamper or weakened. The evidence is the directive itself.
      // PermitRootLogin yes, PermitEmptyPasswords yes and StrictModes no are
      // dangerous enough to alert on beside the config file;
      // PasswordAuthentication yes is the shipped default on several
      // distributions, so it only counts next to an explicit write. Kept out of
      // a two-condition AND deliberately: an auditd FIM record names the file
      // and never the directive, so an AND would have been unreachable on the
      // commonest source.
      { field: "message", operator: "regex", value: "(?i)((?:>>|\\btee\\s+-a|\\bsed\\s+-i|\\becho\\b|\\bprintf\\b)[^\\n]{0,140}(?:PermitRootLogin\\s+yes|PasswordAuthentication\\s+yes|PermitEmptyPasswords\\s+yes|StrictModes\\s+no|UsePAM\\s+no|PermitTunnel\\s+yes)|(?:PermitRootLogin\\s+yes|PermitEmptyPasswords\\s+yes|StrictModes\\s+no|UsePAM\\s+no)[^\\n]{0,140}sshd_config|sshd_config[^\\n]{0,140}(?:PermitRootLogin\\s+yes|PermitEmptyPasswords\\s+yes|StrictModes\\s+no|UsePAM\\s+no|AuthorizedKeysCommand\\s+/tmp))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "SSH Daemon Configuration Weakened",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1556.001"],
  },

  // ── Advanced C2 Communication Techniques ──────────────────────────────────────
  {
    name: "C2 via GitHub Issues/Gists",
    description: "Detects malware using GitHub Issues, Gists, or repositories as C2 dead drop command channels.",
    ruleType: "pattern_match",
    conditions: [
      // A dead-drop resolver leaves a request to a raw gist or the GitHub API from
      // something that is not a browser. "github … C2" is the analyst's summary
      // written after the fact. A developer browsing github.com over CONNECT, and
      // a git clone, both stay quiet.
      { field: "message", operator: "regex", value: "(?i)(gist\\.githubusercontent\\.com|gist\\.github\\.com/[^\\n]{0,60}/raw|raw\\.githubusercontent\\.com[^\\n]{0,120}(python-requests|curl/|Go-http-client|\\bpowershell|\\bWinHttp)|api\\.github\\.com/(\\bgists|repos/[^\\n]{0,40}/issues)[^\\n]{0,120}(python-requests|curl/|Go-http-client|\\bpowershell)|github[^\\n]{0,20}(\\bgist|\\bissue|\\brepo)[^\\n]{0,20}(dead[\\s-]?drop|\\bc2|\\bbeacon))" },
    ],
    ruleLogic: { threshold: 5 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "C2 Dead Drop via GitHub Gist/Issues Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1102.001"],
  },

  // ── Multi-Cloud Security ──────────────────────────────────────────────────────
  {
    name: "Cross-Cloud Lateral Movement",
    description: "Detects lateral movement between cloud environments (AWS to Azure, Azure to GCP) using shared credentials or misconfigurations.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "Multi-Cloud Privilege Escalation
      // Chain" -- two prose chains for one technique. The pivot between clouds runs
      // over federation, and CloudTrail records exactly which: AssumeRoleWithWebIdentity
      // carrying an issuer that belongs to another provider. That issuer URL is the
      // detection, and it is in the event.
      // GITHUB ACTIONS OIDC IS NOT CROSS-CLOUD LATERAL MOVEMENT. This branch matched
      // AssumeRoleWithWebIdentity together with token.actions.githubusercontent and
      // asked for nothing else, at CRITICAL with a threshold of 1 — so EVERY ordinary
      // GitHub Actions deploy raised a critical alert, one per CI run. Federating from
      // Actions into AWS is the designed deployment path; another CLOUD's identity
      // plane assuming an AWS role is what this rule is about, and Azure, Entra and
      // Google are still read. The Actions provider is owned by "Cloud Workload
      // Federation Token Abuse", which reads the :pull_request context — a fork's
      // workflow holding a deploy role.
      { field: "message", operator: "regex", value: "(?i)((AssumeRoleWithWebIdentity|AssumeRoleWithSAML)[^\\n]{0,220}(sts\\.windows\\.net|login\\.microsoftonline|accounts\\.google\\.com)|(workload[\\s_-]?identity[\\s_-]?federation|OIDC[\\s_-]?federat\\w{0,3})[^\\n]{0,70}(assume|token[\\s_-]?exchange|impersonat)|cross[\\s_-]?cloud[^\\n]{0,50}(lateral|pivot|credential[\\s_-]?reuse)|(AWS|Azure|GCP)[^\\n]{0,30}(credential|token)[^\\n]{0,40}(used|replay)[^\\n]{0,40}(Azure|AWS|GCP))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Cross-Cloud Lateral Movement Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1550"],
  },
  {
    name: "Terraform/IaC Code Injection Attack",
    description: "Detects malicious code injection into Infrastructure-as-Code pipelines (Terraform, CloudFormation, Pulumi).",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. Infrastructure-as-code is code, and Terraform has
      // two features that run it: a local-exec provisioner and an external data
      // source. Both appear verbatim in a plan or an apply log, and a module sourced
      // from an arbitrary GitHub account is how someone else's code gets in.
      { field: "message", operator: "regex", value: "(?i)((terraform|opentofu)[^\\n]{0,70}(provisioner[^\\n]{0,10}local-exec|remote-exec|external[\\s_-]?data[\\s_-]?source)|provisioner[^\\n]{0,14}local-exec[^\\n]{0,80}(curl|wget|\\bbash\\b|sh\\s-c|powershell|base64)|(data[\\s_.]external|external[\\s_-]?program)[^\\n]{0,60}(curl|\\bbash\\b|python|\\bsh\\b)|module[^\\n]{0,14}source[^\\n]{0,60}(github\\.com\\/[^\\n\\/]{1,30}\\/|http:\\/\\/)|(pulumi|cloudformation|\\bARM\\b[\\s_-]?template)[^\\n]{0,60}(inject|arbitrary[\\s_-]?command))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Supply Chain",
    alertTitle: "IaC Pipeline Code Injection Attack",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195"],
  },

  // ── Advanced Persistence Mechanisms ───────────────────────────────────────────
  {
    name: "Scheduled Task with Encoded Command",
    description: "Detects scheduled tasks running encoded PowerShell or other obfuscated commands.",
    ruleType: "pattern_match",
    conditions: [
      // Was six prose chains, three of which needed the log to volunteer the
      // words anomaly, obfuscated or payload. An encoded command is
      // self-evidencing: the flag and a base64 run of real length. Deliberately
      // narrower than `Suspicious Scheduled Task Created`, which already covers
      // an ordinary schtasks /create into a writable path; this fires only when
      // the task action itself carries a blob, which is the higher-confidence
      // half.
      { field: "message", operator: "regex", value: "(?i)((?:schtasks|Register-ScheduledTask|New-ScheduledTask(?:Action)?|ITaskService|RegisterTaskDefinition|Task\\s?Scheduler|\\b4698\\b)[^\\n]{0,220}(?:-(?:e|ec|enc|encodedcommand)\\s+[A-Za-z0-9+/=]{40,400}|EncodedCommand[\\s:=]{1,3}[A-Za-z0-9+/=]{40,400}|FromBase64String)|(?:-(?:enc|encodedcommand)\\s+[A-Za-z0-9+/=]{40,400})[^\\n]{0,220}(?:schtasks|ScheduledTask|Task\\s?Scheduler))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Scheduled Task with Encoded/Obfuscated Command",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.005"],
  },
  {
    name: "Group Policy Object Modification for Persistence",
    description: "Detects unauthorized GPO modifications used to push malicious configurations or scripts across a domain.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs TWO rules. `Group Policy Object Modified by Non-Admin` promised
      // a principal check nothing in it performed, and its whole pattern was
      // already read here at critical rather than high; its one uncovered
      // branch, Set-GPOPermission, is not a cmdlet -- the real name is
      // Set-GPPermission, so it had never matched anything, and the correct
      // spelling is here now. `AD Group Policy Object Hijacking` was a plain
      // duplicate: same technique, same critical severity, same threshold, and
      // six of its branches were already in this one word for word. Its GPP
      // filenames -- ScheduledTasks.xml, Groups.xml, psscripts.ini -- were the
      // part worth keeping, and are carried across. Group Policy is edited
      // through the DIRECTORY: Windows logs 5136 against the GPO's own object,
      // and the policy lands in SYSVOL as scripts and Registry.pol.
      // THE SYSVOL BRANCH NOW REQUIRES A WRITE. It used to match the policy file PATH
      // alone, so READING `\\corp.example\SYSVOL\...\Preferences\Groups\Groups.xml` —
      // which is GPP credential THEFT, not persistence — raised this CRITICAL rule and
      // left `Group Policy Preferences Password Exposure` silent. A read and a write of
      // the same file are different findings owned by different rules.
      { field: "message", operator: "regex", value: "(?i)((?:^|[^\\d])5136\\b[^\\n]{0,200}(groupPolicyContainer|gPCFileSysPath|gPCMachineExtensionNames)|(?:File creat|FileCreat|File modif|File writ|overwritt|Set-Content|Out-File|Copy-Item)[^\\n]{0,200}SYSVOL[^\\n]{0,200}Policies\\\\|gPCFileSysPath|Registry\\.pol\\b|(New-GPO|Set-GPRegistryValue|New-GPLink|Set-GPLink|Set-GPPrefRegistryValue|Set-GPPermission|Backup-GPO)\\b|(?:^|[^\\d])(4739|5137|5141)\\b[^\\n]{0,160}(groupPolicyContainer|Group Policy))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Group Policy Object Modified for Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1484.001"],
  },
  {
    name: "IIS Module/Handler Backdoor",
    description: "Detects installation of malicious IIS modules or handlers for web server persistence and credential theft.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A native IIS module runs inside w3wp for every
      // request and survives reboots, which is why it is a favourite web-server
      // backdoor. Installing one is an appcmd invocation or an edit to
      // applicationHost.config's globalModules section, and both are logged.
      { field: "message", operator: "regex", value: "(?i)(appcmd(\\.exe)?[^\\n]{0,60}(install|add)[^\\n]{0,30}module|applicationHost\\.config[^\\n]{0,80}(globalModules|<modules)[^\\n]{0,60}(add|image)|(gacutil|regsvr32)[^\\n]{0,60}inetsrv|IIS[^\\n]{0,40}(native[\\s_-]?module|handler)[^\\n]{0,50}(unsigned|unexpected|unknown|backdoor)|web\\.config[^\\n]{0,60}(httpHandler|add[^\\n]{0,20}verb)[^\\n]{0,60}(\\.asmx|\\.ashx|assembly))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Malicious IIS Module/Handler Installed",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1505.004"],
  },
  {
    name: "Office Template Macro Persistence",
    description: "Detects Office template files modified to contain macros for user-triggered persistence.",
    ruleType: "pattern_match",
    conditions: [
      // Was six prose chains ending in persist, backdoor, malicious or modify.
      // Word rewrites Normal.dotm on nearly every clean exit, so the template
      // path alone is not evidence -- what makes it persistence is a script
      // host or LOLBin on the same record. Both directions are covered because
      // process-creation logs put the writer first and file-write logs put the
      // path first. The bare \XLSTART\ directory was removed after `Office
      // Application Startup Add-in` was rewritten to own it: the two rules
      // double-alerted on one .xll dropped there. This rule keeps the TEMPLATE
      // files -- Normal.dotm and PERSONAL.XLSB -- which are what T1137.001 is
      // about.
      { field: "message", operator: "regex", value: "(?i)((?:powershell|pwsh\\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil|curl\\b|wget\\b|cmd\\.exe|python\\w{0,3}\\.exe)[^\\n]{0,140}(?:Normal\\.dotm|PERSONAL\\.XLSB|\\\\STARTUP\\\\[^\\n]{0,30}\\.dotm)|(?:Normal\\.dotm|PERSONAL\\.XLSB)[^\\n]{0,140}(?:powershell|wscript|cscript|mshta|rundll32|certutil|FromBase64String|\\bdropped\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Office Template Macro Persistence Established",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1137.001"],
  },

  // ── Extended Impact Techniques ────────────────────────────────────────────────
  {
    name: "Website Defacement Attempt",
    description: "Detects attempts to deface web content by modifying web server files or injecting content.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(website.*defacement|web.*shell.*deface|web.*content.*unauthori[sz]ed.*replace|index\\.html.*overwrite.*detect|web.*defacement.*hacked|webserver.*content.*modify.*unauthori[sz]ed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Website Defacement Attempt Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1491.002"],
  },
  {
    name: "Backup System Destruction",
    description: "Detects destruction or corruption of backup systems to maximize ransomware impact.",
    ruleType: "pattern_match",
    conditions: [
      // Was `backup.*system.*destroy` and five more phrasings of the same verdict.
      // Destroying backups is the step before encryption, and it is loud: the
      // shadow-copy and catalog deletions, the vendor CLIs that unregister a job
      // (Veeam, Commvault, NetBackup, Rubrik, Cohesity), an expiry forced to
      // zero, and immutability being switched off on a hardened repository.
      //
      // SWITCHED OFF WAS THE ONLY WAY IT COULD BE WEAKENED, AND IT IS NOT THE
      // ONE AN OPERATOR USES. The existing branch wanted `disabl|remov|turned
      // off` beside `immutab`, but nobody deletes an immutability policy — they
      // shorten it. `Repository "Immutable-S3" immutability period changed from
      // 30 days to 0` and `Snapshot retention policy for share finance set to 0`
      // both replayed as a MISS, and both are the same move: the last defence
      // against ransomware is a retention window, and a window of zero is a
      // deleted backup that has not been deleted yet. It is quieter than
      // destruction precisely because nothing is destroyed.
      //
      // The noun is required (`retention polic/period/days`, not bare
      // `retention`) so that a line reporting "retention: 0 errors" is not this,
      // and S3's BypassGovernanceRetention is named because that is how Object
      // Lock is stepped around rather than reduced. A
      // backup completing, or retention ageing points out, stays quiet.
      // Was `backup.*system.*destroy` and five more phrasings of the same
      // verdict. Now reads the backup PRODUCT being attacked: a Veeam/Commvault/
      // NetBackup/Rubrik/Cohesity job or repository deleted, Remove-VBRBackup,
      // an expiry forced to zero, immutability switched off on a hardened
      // repository. vssadmin and wbadmin are deliberately NOT here — "Shadow
      // Copy Deletion" owns Windows local recovery, and carrying both meant one
      // ransomware precursor raised two criticals.
      { field: "message", operator: "regex", value: "(?i)(Remove-VBR\\w{0,12}|bpexpdate[^\\n]{0,30}-d\\s{0,2}0\\b|(veeam|commvault|networker|netbackup|rubrik|cohesity|acronis|datto)[^\\n]{0,60}(backup|repositor|job)[^\\n]{0,40}(delet|destroy|purg|wipe|unregister)|immutab\\w{0,6}[^\\n]{0,30}(disabl|remov|turned?[\\s_-]?off)|backup[^\\n]{0,30}(repositor|catalog)[^\\n]{0,30}(delet|format|wipe)|(immutab\\w{0,8}|retention[\\s_-]?(polic\\w{0,3}|period|days?))[^\\n]{0,44}(\\bto\\b|[=:])\\s{0,2}0\\b|BypassGovernanceRetention[\\s:=\"']{1,4}true)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Backup System Destruction Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490"],
  },
  {
    name: "Database Encryption by Ransomware",
    description: "Detects ransomware encrypting database files including MDF, LDF, MYD, IBD file types.",
    ruleType: "pattern_match",
    conditions: [
      // Was `.mdf.*encrypt.*ransomware` — the log has to volunteer the word
      // "ransomware". A database being encrypted looks like a rename: the data
      // files (.mdf, .ldf, .ibd, .myd) gaining an extension, or a ransom note
      // dropped in the data directory. A backup of the same .mdf stays quiet.
      { field: "message", operator: "regex", value: "(?i)((\\.mdf|\\.ldf|\\.ndf|\\.ibd|\\.frm|\\.myd|\\.dbf)[^\\n]{0,40}(renamed|encrypted|\\.locked|\\.crypt)|(renam|encrypt)\\w{0,4}[^\\n]{0,40}(\\.mdf|\\.ldf|\\.ibd|\\.myd)|ransom[\\s_-]?note[^\\n]{0,60}(MSSQL|data[\\s_-]?director|PGDATA|mysql)|mass[\\s_-]?(rename|encrypt)[^\\n]{0,40}database)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Database Files Encrypted by Ransomware",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  // NOT A RULE: "NAS/File Server Ransomware Encryption" was WITHDRAWN in
  // 2.1300.0, and this note is here so the gap is not re-filled by somebody
  // reading the rule list and noticing a NAS is missing from it. Its six
  // branches each required the file server to narrate the conclusion
  // (`CIFS.*share.*mass.*encrypt`), which no product does, and at threshold 500
  // in five minutes it had never fired. It was not replaced because the event
  // is covered three times over: a Windows 5145 naming `payroll.xlsx.lockbit`,
  // a 4663 writing `HOW_TO_DECRYPT.txt`, an smbd_audit `renameat` to `.locked`
  // and a Synology rename event were all probed, and each raised
  // `Ransomware Indicator`, `Ransomware Note File Dropped` or
  // `Ransomware File Extension Mass Rename`. See RETIRED_RULE_NAMES.

  // ── Security Tool Integration ─────────────────────────────────────────────────
  {
    name: "CrowdStrike Falcon Critical Prevention",
    description: "Detects critical prevention actions by CrowdStrike Falcon EDR requiring SOC investigation.",
    ruleType: "pattern_match",
    conditions: [
      // PatternDisposition is what a Falcon detection actually carries -- the field that says whether the sensor blocked, killed or merely watched. FalconHostLink and the CrowdStrike|FalconHost CEF header are unique to this product. The severity branch requires a detection field beside it so a stray `Severity: High` from another product cannot claim to be a Falcon prevention.
      { field: "message", operator: "regex", value: "(?i)(PatternDispositionDescription[^\\n]{0,80}(?:blocked|terminated|quarantined|prevented|killed)|\\bPatternDispositionValue\\b|CrowdStrike\\|FalconHost|\\bFalconHostLink\\b|(?:SeverityName|Severity)[\"'\\s:=]{1,4}\"?(?:Critical|High|[45])\\b[^\\n]{0,90}(?:DetectName|DetectDescription|Technique|Objective)|DetectName[\"'\\s:=]{1,4}\"?[^\\n]{0,60}(?:Credential|Ransom|Exploit|Malware|Injection))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "CrowdStrike Falcon Critical Prevention Alert",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },
  {
    name: "Microsoft Defender for Endpoint Critical Alert",
    description: "Detects Microsoft Defender for Endpoint critical severity alerts requiring SOC response.",
    ruleType: "pattern_match",
    conditions: [
      // ServiceSource and DetectionSource are the Defender XDR schema columns that name the sensor; ThreatFamilyName is the malware name it assigns. Event IDs 1116 and 1117 are the on-box Windows Defender Operational log, which is what a small estate forwards when it has no XDR licence at all -- that half of the estate had no coverage here before. AlertSeverity alone is not enough and has to sit near the word Defender, because Sentinel writes that column for every connected product.
      { field: "message", operator: "regex", value: "(?i)(ServiceSource[\"'\\s:=]{1,4}\"?Microsoft Defender for Endpoint|DetectionSource[\"'\\s:=]{1,4}\"?(?:WindowsDefenderAtp|WindowsDefenderAv|AntivirusDetection|CustomDetection|SmartScreen|EDR)\\b|\\bThreatFamilyName\\b|Defender[^\\n]{0,80}AlertSeverity[\"'\\s:=]{1,4}\"?(?:High|Critical)\\b|AlertSeverity[\"'\\s:=]{1,4}\"?(?:High|Critical)\\b[^\\n]{0,80}Defender|\\b111[67]\\b[^\\n]{0,70}(?:malware|unwanted software|Defender)[^\\n]{0,40}(?:detect|action))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "Microsoft Defender for Endpoint Critical Alert",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },
  {
    name: "Palo Alto Cortex XDR High Severity Incident",
    description: "Detects high severity incidents from Palo Alto Cortex XDR requiring analyst investigation.",
    ruleType: "pattern_match",
    conditions: [
      // Cortex writes its severity as an enum, not an adjective: SEV_040_HIGH and SEV_050_CRITICAL are literal strings in the alert payload and in the syslog forwarder's output. xdr_url and action_pretty are equally unique to this product. Every branch here is a token no other vendor emits, which is what the prose it replaces was reaching for and never got.
      { field: "message", operator: "regex", value: "(?i)(Palo Alto Networks\\|Cortex XDR|\\bSEV_0[45]0?_?(?:HIGH|CRITICAL)\\b|severity[\"'\\s:=]{1,4}\"?SEV_0[45]|\\bxdr_url\\b|action_pretty[\"'\\s:=]{1,4}\"?[^\\n]{0,30}(?:Blocked|Prevented|Partially Blocked)|Cortex XDR[^\\n]{0,70}(?:alert_name|alert_category|mitre_tactic|agent_hostname))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "Palo Alto Cortex XDR High Severity Incident",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },
  {
    name: "Splunk SIEM Correlation Rule Alert",
    description: "Detects critical Splunk SIEM correlation rule alerts being forwarded to ExSIEM for correlation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Splunk.*correlation.*rule.*critical|Splunk.*notable.*event.*critical|Splunk.*ES.*critical.*alert|Splunk.*Enterprise.*Security.*alert|Splunk.*risk.*score.*high.*critical)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Correlation",
    alertTitle: "Splunk SIEM Critical Correlation Rule Alert",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },

  // ── Operational Technology / ICS Extended ────────────────────────────────────
  {
    name: "Engineering Workstation Compromise",
    description: "Detects compromise of OT/ICS engineering workstations used to configure industrial control systems.",
    ruleType: "pattern_match",
    conditions: [
      // Was `engineering.*workstation.*malware`. An EWS is identifiable by what
      // runs on it — TIA Portal, Step 7, RSLogix, Studio 5000, CODESYS, WinCC —
      // so the rule reads one of those spawning a shell or being injected into.
      // An engineer saving a project stays quiet.
      { field: "message", operator: "regex", value: "(?i)((TIA[\\s_-]?Portal|Step[\\s_-]?7|RSLogix|Studio[\\s_-]?5000|Unity[\\s_-]?Pro|CODESYS|WinCC|SIMATIC)[^\\n]{0,60}(cmd\\.exe|powershell|spawn|inject|unauthori[sz]|malware|beacon)|engineering[\\s_-]?workstation[^\\n]{0,60}(malware|compromis|beacon|\\bc2\\b|unauthori[sz]|ransomware)|\\bEWS\\b[^\\n]{0,40}(malware|compromis|beacon|unauthori[sz]))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "OT Engineering Workstation Compromised",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1199"],
  },
  {
    name: "OPC-UA Protocol Exploitation",
    description: "Detects exploitation of OPC-UA (Unified Architecture) protocol vulnerabilities in industrial environments.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs the OPC half of the first draft of PLC Programming Interface
      // Abuse, which was written as though this rule did not exist. It does, it
      // is PROVEN, and it already held nearly all of it. Two things it did not:
      // OPC DA and OPC Classic, the pre-2008 DCOM-based protocol that a very
      // large number of plants still run underneath a UA wrapper, and AddNodes,
      // the service that writes new nodes into a server's address space rather
      // than writing a value to an existing one.
      { field: "message", operator: "regex", value: "(?i)(opc[\\s_-]?(ua|da|xml|classic)[^\\n]{0,40}(exploit|unauthori[sz]|anonymous|WriteRequest|AddNodes|CreateSession|ActivateSession|SecurityPolicy[^\\n]{0,10}None)|opc\\.tcp://|\\b4840\\b[^\\n]{0,40}(opc|session|write)|(ActivateSession|CreateSession|AddNodes)[^\\n]{0,40}(Anonymous|None\\b|denied)|OPCUA[^\\n]{0,30}(certificate[^\\n]{0,20}(reject|invalid)|BadUserAccessDenied))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "OPC-UA Protocol Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
];
