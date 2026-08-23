/**
 * ExSIEM Out-of-Box Rules — pack 08 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK08: SeedRule[] = [
  // ── Data Discovery & Classification ──────────────────────────────────────
  {
    name: "Sensitive Data Discovered in Non-Approved Location",
    description: "Detects sensitive/classified data discovered by DLP scan in non-approved storage locations.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DLP.*sensitive.*data.*wrong.*location|PII.*discovered.*unapproved.*share|classified.*data.*non.*approved.*store|data.*classification.*violation.*location|sensitive.*file.*wrong.*repository)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Sensitive Data Found in Non-Approved Storage Location",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "PII Data Access by Third-Party Vendor",
    description: "Detects third-party vendor accessing personally identifiable information beyond their scope.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(third.*party.*PII.*access.*scope|vendor.*account.*PII.*violation|supplier.*access.*customer.*data.*unauth|third-party.*sensitive.*data.*access.*flag|vendor.*PII.*beyond.*contract)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Third-Party Vendor Accessing PII Beyond Authorized Scope",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Advanced Authentication Attacks ──────────────────────────────────────
  {
    name: "OTP/TOTP Brute Force Attempt",
    description: "Detects brute forcing of time-based one-time password codes.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(TOTP.*brute.*force|OTP.*invalid.*rapid|MFA.*code.*wrong.*multiple|TOTP.*guess.*rapid|one-time.*password.*brute.*force)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "TOTP/OTP Brute Force Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
  {
    name: "Authentication Bypass via HTTP Parameter Pollution",
    description: "Detects HTTP parameter pollution attacks targeting authentication endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HPP.*auth.*bypass|HTTP.*parameter.*pollution.*login|duplicate.*param.*auth.*bypass|HPP.*authentication.*exploit|parameter.*pollution.*token.*bypass)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "HTTP Parameter Pollution Authentication Bypass",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Incident Response Triggers ────────────────────────────────────────────
  {
    name: "Multiple High-Severity Alerts Same Host",
    description: "Detects when multiple high-severity alerts fire against the same host within a short window.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(high.*severity.*alert.*same.*host|critical.*alert.*cluster.*host|multiple.*security.*event.*same.*machine|alert.*correlation.*same.*host|host.*multiple.*critical.*alert)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "host" },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Alert Cluster on Single Host - Possible Active Compromise",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Application Logging & Audit ───────────────────────────────────────────
  {
    name: "Application Audit Log Tampering",
    description: "Detects modifications or deletions of application-level audit logs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(application.*audit.*log.*delete|app.*log.*tamper|application.*audit.*trail.*modify|business.*app.*log.*clear|app.*audit.*record.*delete)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Application Audit Log Tampering Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.002"],
  },
  {
    name: "Database Audit Log Disabled",
    description: "Detects disabling of database-level audit logging (SQL Audit, Oracle Audit).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SQL.*Server.*audit.*disable|Oracle.*audit.*trail.*stop|db.*audit.*log.*off|database.*logging.*disable.*suspicious|pg_audit.*disable.*postgres)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Database Audit Logging Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.006"],
  },
  {
    name: "Network Device Syslog Stopped",
    description: "Detects network devices stopping syslog transmission to SIEM/logging infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(network.*device.*syslog.*stop|router.*syslog.*disable|switch.*logging.*stop|no.*logging.*syslog.*config|syslog.*host.*remove.*network.*device)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Network Device Syslog Logging Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.006"],
  },

  // ── Cloud Cryptographic Attacks ────────────────────────────────────────────
  {
    name: "AWS KMS Key Compromise Indicator",
    description: "Detects indicators of AWS KMS key compromise including unusual decrypt patterns.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(KMS.*key.*decrypt.*unusual.*volume|AWS.*KMS.*unusual.*caller|KMS.*decrypt.*external.*region|KMS.*key.*policy.*change.*unauth|KMS.*key.*compromise.*indicator)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "AWS KMS Key Compromise Indicators Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.004"],
  },
  {
    name: "Azure Key Vault Certificate Export",
    description: "Detects export of certificates from Azure Key Vault indicating credential theft.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Key.*Vault.*certificate.*export|Azure.*KeyVault.*cert.*backup|AKV.*certificate.*download.*unauth|Key.*Vault.*secret.*bulk.*export|azure.*keyvault.*cert.*steal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Azure Key Vault Certificate Exported",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.004"],
  },

  // ── Threat Detection - Network Behavior ───────────────────────────────────
  {
    name: "Inbound Connection to Internal Service from Internet",
    description: "Detects unexpected inbound connections from internet to internal services not meant to be public.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(internet.*inbound.*internal.*service|external.*connection.*internal.*server.*unexpected|public.*IP.*internal.*service.*connect|inbound.*internet.*internal.*port.*unexpected|external.*to.*internal.*unexpected.*service)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "dst_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Unexpected Internet Connection to Internal Service",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "High Volume of HTTPS POST to Single External IP",
    description: "Detects unusually high volume of HTTPS POST requests to a single external IP, possible exfil.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HTTPS.*POST.*high.*volume.*external|HTTP.*POST.*exfil.*external.*IP|high.*volume.*POST.*same.*external|HTTPS.*data.*upload.*single.*IP|POST.*request.*volume.*external.*spike)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "dst_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "High Volume HTTPS POST to Single External IP - Possible Exfiltration",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048.002"],
  },

  // ── Cloud Storage Security ─────────────────────────────────────────────────
  {
    name: "Azure Blob Storage Made Publicly Accessible",
    description: "Detects Azure Blob containers changed to allow public access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Azure.*Blob.*public.*access.*enable|Azure.*storage.*container.*public|blob.*container.*anonymous.*read|Azure.*storage.*public.*blob.*expose|storage.*account.*public.*blob.*allow)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "Azure Blob Storage Container Made Publicly Accessible",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },
  {
    name: "GCS Bucket Public Access Granted",
    description: "Detects GCP Cloud Storage buckets with public allUsers or allAuthenticatedUsers access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(GCS.*bucket.*allUsers.*public|Google.*Cloud.*Storage.*public.*access|GCP.*bucket.*ACL.*allUsers|Cloud.*Storage.*public.*readable|GCS.*bucket.*expose.*internet)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "GCP Cloud Storage Bucket Made Publicly Accessible",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },

  // ── Privileged Command Execution ──────────────────────────────────────────
  {
    name: "Sudo Command Abuse on Linux",
    description: "Detects suspicious use of sudo for unauthorized privilege escalation on Linux.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sudo.*-l.*enumerate|sudo.*abuse.*gtfobins|sudo.*env.*escape|sudo.*ALL.*privesc|sudo.*NOPASSWD.*suspicious.*use)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Linux Sudo Privilege Escalation Abuse",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.003"],
  },
  {
    name: "At.exe Job Creation for Lateral Movement",
    description: "Detects use of at.exe Windows Task Scheduler for lateral movement.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(at\\.exe.*remote.*job|at.*\\\\\\\\.*schedule.*remote|windows.*at.*command.*lateral|scheduled.*at.*remote.*exec|at.*command.*move.*lateral)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "at.exe Remote Job Scheduling for Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1053.002"],
  },
  {
    name: "PsExec Remote Execution Detected",
    description: "Detects use of PsExec for remote command execution on network hosts.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(psexec.*remote.*exec|PsExec.*service.*install|PSEXESVC.*service.*create|PsExec.*lateral.*move|psexec\\.exe.*\\\\\\\\.*remote))|(?:(psexec.*remote.*exec|PSEXESVC.*service.*install|psexec.*\\\\\\\\.*cmd|PsExec.*lateral.*move|psexec.*service.*create.*remote|psexecsvc.*network.*exec|PsExec.*named.*pipe))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "PsExec Remote Execution Tool Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1569.002","T1021.002"],
  },
  {
    name: "PowerShell Remoting Used for Lateral Movement",
    description: "Detects PowerShell Remoting (WinRM) connections used for lateral movement.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Enter-PSSession.*remote.*host|Invoke-Command.*computername.*lateral|WinRM.*powershell.*remote.*exec|PSRemoting.*lateral.*move|winrm.*pwsh.*remote.*exec)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user", uniqueField: "dst_host" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "PowerShell Remoting Lateral Movement Pattern",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.006"],
  },

  // ── Container Runtime Security ─────────────────────────────────────────────
  {
    name: "Falco Security Alert - Container Drift",
    description: "Detects Falco alerts indicating container drift (new binary written during runtime).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(falco.*container.*drift|falco.*write.*binary.*container|container.*binary.*new.*runtime|container.*runtime.*new.*executable|falco.*drift.*detected)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Container Runtime Drift Detected (Falco Alert)",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1525"],
  },

  // ── Healthcare & Life Sciences ─────────────────────────────────────────────
  {
    name: "DICOM Medical Imaging System Access",
    description: "Detects unauthorized access to DICOM medical imaging systems containing sensitive health data.",
    ruleType: "pattern_match",
    conditions: [
            // Survivor of a name-collision pair found by `npm run rules:names`. The
      // union keeps every alternative both sides had; the twin is retired so one
      // event raises one alert.
      { field: "message", operator: "regex", value: "(?i)((DICOM|PACS|radiology)[^\\n]{0,60}(unauthori[sz]|unauth\\b|breach|exfil)|(DICOM|PACS)[^\\n]{0,40}(study|patient|image)[^\\n]{0,40}(download|export|copied)[^\\n]{0,40}(bulk|unauthori[sz]|external)|DICOM[^\\n]{0,30}port[^\\n]{0,10}104[^\\n]{0,30}external|PACS[^\\n]{0,40}access[^\\n]{0,30}unusual)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Unauthorized DICOM Medical Imaging System Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Lab Information System Unauthorized Access",
    description: "Detects unauthorized access to Laboratory Information Systems containing patient test results.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(LIS.*unauthori[sz]ed.*access|lab.*information.*system.*unauth|laboratory.*test.*results.*unauth|LIS.*patient.*data.*unusual|clinical.*lab.*system.*access.*alert))|(?:(LIMS.*unauthori[sz]ed.*access|lab.*information.*system.*breach|laboratory.*data.*exfil|research.*database.*unauthori[sz]ed|biorepository.*system.*access.*anomaly|sample.*tracking.*system.*tamper))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Lab Information System Unauthorized Data Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Government & Defense ───────────────────────────────────────────────────
  {
    name: "Classified System Unauthorized Login Attempt",
    description: "Detects unauthorized login attempts against classified information systems.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(classified.*system.*login.*fail|SECRET.*system.*auth.*fail|TOP.*SECRET.*access.*denied|clearance.*level.*mismatch.*access|classified.*network.*unauth.*attempt)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Unauthorized Access Attempt to Classified System",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Data Transfer Between Classification Levels",
    description: "Detects unauthorized transfer of data between different classification levels (e.g., SECRET to UNCLASS).",
    ruleType: "pattern_match",
    conditions: [
      // Was `SECRET.*to.*UNCLASS.*transfer` and four more verdicts. Now reads the
      // vocabulary the systems use: spillage, a cross-domain guard rejecting a
      // transfer, a classification label downgraded or stripped. A label being
      // APPLIED is the control working.
      { field: "message", operator: "regex", value: "(?i)(data[\\s_-]?spillage|cross[\\s_-]?domain[^\\n]{0,30}(solution|guard)[^\\n]{0,40}(reject|violat|bypass|deny)|(SECRET|CONFIDENTIAL)[^\\n]{0,40}(to|->)[^\\n]{0,20}(UNCLASS|PUBLIC|INTERNAL)|classification[^\\n]{0,30}(downgrade|violation|mismatch)|(label|marking)[^\\n]{0,30}(removed|downgraded|stripped))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "Data Spillage - Transfer Between Classification Levels",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },

  // ── Telecom & SS7 Attacks ──────────────────────────────────────────────────
  {
    name: "SS7 Protocol Attack Indicators",
    description: "Detects SS7 signaling protocol abuse for SMS interception or location tracking.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The SS7/MAP operations an attacker abuses have
      // names, and a signalling firewall logs them: SendRoutingInfoForSM to locate a
      // subscriber, AnyTimeInterrogation for their position, UpdateLocation to
      // redirect their SMS to an attacker-controlled node. Each is qualified,
      // because all of them are also how the network legitimately works.
      { field: "message", operator: "regex", value: "(?i)((SendRoutingInfo(ForSM)?|SRI[-_]?SM|AnyTimeInterrogation|ProvideSubscriberInfo|UpdateLocation|InsertSubscriberData|SendIdentification|RestoreData)[^\\n]{0,70}(unauthori[sz]ed|foreign|unexpected|anomal|reject|block|spoof|external[\\s_-]?GT)|(SS7|Diameter|SIGTRAN)[^\\n]{0,50}(firewall|filter)[^\\n]{0,40}(block|reject|drop)|global[\\s_-]?title[^\\n]{0,40}(spoof|unexpected|not[\\s_-]?in)|(SS7|Diameter)[^\\n]{0,40}(location[\\s_-]?track|SMS[\\s_-]?intercept|subscriber[\\s_-]?enumerat))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Collection",
    alertTitle: "SS7 Protocol Attack - Telecom Signaling Abuse",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1557"],
  },

  // ── Advanced Supply Chain ──────────────────────────────────────────────────
  {
    name: "Compromised Vendor Remote Access Tool",
    description: "Detects indicators of compromised vendor remote access tools (similar to SolarWinds attack).",
    ruleType: "pattern_match",
    conditions: [
      // Was `SolarWinds.*style.*supply.*chain` — a phrase that exists only in
      // incident write-ups. The realistic form of this threat is an RMM tool being
      // abused, so the rule now names the tools (ScreenConnect, AnyDesk,
      // TeamViewer, Atera, Kaseya, NinjaRMM and the rest) and fires when one
      // spawns a shell, or when a remote-access agent is installed outside the
      // change window. A support session started by a named user stays quiet.
      { field: "message", operator: "regex", value: "(?i)((ScreenConnect|ConnectWise|AnyDesk|TeamViewer|Atera|Splashtop|LogMeIn|GoToAssist|SimpleHelp|Action1|NinjaRMM|Kaseya|Syncro|Pulseway)[^\\n]{0,60}(spawn|launch|child[\\s_-]?process|cmd\\.exe|powershell|\\bpsexec)|(unauthori[sz]ed|unapproved|unexpected|rogue)[^\\n]{0,40}(remote[\\s_-]?(access|support|management)|\\bRMM\\b)|(\\bRMM\\b|remote[\\s_-]?management)[^\\n]{0,60}(tool|agent)[^\\n]{0,40}(install|deploy)[^\\n]{0,40}(unapprov|unauthori|outside))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Compromised Vendor Remote Access Tool (Supply Chain Style)",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.002"],
  },
  {
    name: "Signed Software Update with Malicious Payload",
    description: "Detects legitimate software update signed with valid certificate but delivering malicious payload.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A signature proves who BUILT a package, not that the
      // package is safe -- which is the whole lesson of the supply-chain compromises
      // named here, every one of which shipped correctly signed.
      //
      // The hash-mismatch branch is order-independent on purpose. A first draft
      // required the noun before the verb -- package ... signed -- and the release
      // pipeline writes "signed package acme-agent-7.1.2.msi has unexpected hash",
      // which is the same words the other way round. The efficacy corpus caught it.
      //
      // The incident names are kept to four. They are catalogue entries, the sort of
      // thing a threat-intel feed lists rather than something a customer's own
      // pipeline writes, and the hash-mismatch and stolen-certificate branches beside
      // them are what fires on a compromise happening here.
      { field: "message", operator: "regex", value: "(?i)((sign\\w{0,3}|software|firmware|package|update)[^\\n]{0,60}(backdoor|trojani[sz]ed|tamper|unexpected[\\s_-]?(hash|payload|artifact))|(hash|checksum|digest)[^\\n]{0,50}(differ|mismatch|does not match)[^\\n]{0,60}(artifact|build|pipeline)|code[\\s_-]?signing[\\s_-]?cert\\w{0,7}[^\\n]{0,50}(stolen|compromis|revok|abuse)|(SolarWinds|SUNBURST|\\b3CX\\b|xz-utils)[^\\n]{0,50}(supply[\\s_-]?chain|backdoor|compromis|trojani[sz]ed)|(update[\\s_-]?server|build[\\s_-]?pipeline)[^\\n]{0,50}(compromis|poison))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Signed Software Update Delivering Malicious Payload",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.002"],
  },

  // ── Threat Detection - Windows Event IDs ──────────────────────────────────
  {
    name: "Windows Event 4720 - User Account Created",
    description: "Detects creation of new user accounts (EventID 4720) outside provisioning workflows.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "New User Account Created" — three rules fired on one 4720, so
      // creating a single account raised three alerts. This is the survivor and
      // carries the union: the raw event ID, the ECS-ish field spelling, and the
      // command-line forms. `net user X Passw0rd /add` has TWO tokens before
      // /add, which the old \S+ could not span, and `useradd[912]:` has no space
      // after the binary name — both were missed.
      // Dropped the bare `\buseradd\b` branch. useradd is a Linux binary, and a
      // rule named for a Windows event id was raising a second alert on every
      // Linux account creation that the /etc/passwd rule already covers. `net
      // user /add` stays: that one really is Windows.
      { field: "message", operator: "regex", value: "(?i)((^|Event\\s?ID\\D{0,4})4720\\b|EventID=4720|TargetUserName[^\\n]{0,120}SamAccountName[^\\n]{0,120}4720|(\\buser|\\baccount) account was created|net\\s{1,3}user\\s{1,3}[^\\n]{0,60}/add|new account name)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "EventID 4720 - New User Account Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136.001"],
  },
  {
    name: "Windows Event 7045 - New Service Installed",
    description: "Detects installation of new Windows services which may indicate malware persistence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})7045\\b.*new.*service|event.*7045.*service.*install|windows.*service.*install.*7045|7045.*service.*suspicious.*path|new.*service.*installed.*7045)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "EventID 7045 - Suspicious New Windows Service Installed",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1543.003"],
  },
  {
    name: "Windows Event 4672 - Special Privileges Assigned",
    description: "Detects EventID 4672 (special privileges assigned to new logon) which indicates privileged or administrative sessions.",
    ruleType: "pattern_match",
    conditions: [
      // Two problems, both fixed here. `\b4672\b` was a BARE NUMBER — it matched any
      // log containing 4672 as a port, byte count or session id (the same defect as
      // `\b1102\b` in Log Clearing Detected). And 4672 fires for EVERY admin and
      // service logon on every domain controller, so alerting on its mere presence
      // is pure fatigue. Mature use of 4672 keys on the SENSITIVE privileges in the
      // assignment — SeDebug (process memory access), SeTcb (act as OS), SeBackup /
      // SeRestore (bypass ACLs), SeLoadDriver — which is what actually distinguishes
      // a notable privilege grant from routine administration.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4672\\b|special\\s+privileges\\s+assigned)[^\\n]{0,200}(SeDebugPrivilege|SeTcbPrivilege|SeBackupPrivilege|SeRestorePrivilege|SeLoadDriverPrivilege|SeTakeOwnershipPrivilege)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Privilege Escalation",
    alertTitle: "EventID 4672 - Privileged Logon Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078.002"],
  },
  {
    name: "Sudo Escalation to Root Shell Detected",
    description: "Detects sudo command execution that elevates to root user (USER=root in sudo logs), especially to interactive shells.",
    ruleType: "pattern_match",
    conditions: [
      // `sudo.*USER=root` matched EVERY sudo command ever run, which is what sudo
      // is FOR. Three of the clean corpus's sudo records were filed under the
      // POLICY bucket -- excluded from the false-positive rate by convention --
      // which is how a HIGH alert on `sudo systemctl restart nginx` stayed
      // invisible for so long. The rule is named for a root SHELL, so a shell is
      // what it reads: an interpreter or `su` as the command, `sudo -i`/`-s`, or
      // an interpreter one-liner. Restarting a service, running apt and tailing a
      // log are all quiet now.
      { field: "message", operator: "regex", value: "(?i)((\\bUSER|TARGET_USER)=root[^\\n]{0,90}COMMAND=[^\\n]{0,50}(/(\\bbin|\\bsbin|usr/bin)/(\\bbash|\\bsh|\\bzsh|\\bksh|\\bcsh|\\bdash|\\bfish|\\bsu|\\bscreen|\\btmux|\\bnc|\\bncat|\\bsocat|\\bperl|python[\\d.]{0,4}|\\bruby|\\benv)\\b|-i\\b|-s\\b)|COMMAND=[^\\n]{0,50}/(\\bbin|usr/bin)/(\\bbash|\\bsh|\\bzsh|\\bdash|\\bsu)\\b[^\\n]{0,90}(\\bUSER|TARGET_USER)=root|sudo\\s{1,3}-[is]\\b|sudo\\s{1,3}su\\b|sudo[^\\n]{0,30}\\b(bash|sh|zsh)\\s{1,3}-[ic]\\b|sudo[^\\n]{0,40}(\\bnsenter|\\bunshare)[^\\n]{0,30}(\\bbash|\\bsh)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Sudo Escalation to Root Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.003"],
  },
  {
    name: "Network Device Admin Login Failure",
    description: "Detects failed administrative login attempts to network devices or firewalls (Fortinet, Cisco, Juniper, etc.) via SSH, console, or web.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(admin.*login.*(?:\\bfail|\\bdenied)|login.*(?:\\bfailed|\\bdenied).*(?:\\bssh|\\badmin)|authentication.*fail.*admin|admin.*auth.*fail|failed.*login.*from.*ssh|login.*fail.*from.*(?:\\bssh|\\bconsole|\\bweb|\\btelnet)|incorrect.*(?:\\busername|\\bpassword).*admin|Administrator.*login.*denied|auth_failure.*user=admin|Authentication.*failed.*Invalid)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Network Device Admin Login Failure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.001"],
  },
  {
    name: "Firewall Admin Login Failure",
    description: "Detects failed administrative login to a firewall or security appliance, which may indicate credential attack against critical infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(admin.*login.*(?:\\bfail|\\bdenied)|login.*(?:\\bfailed|\\bdenied).*admin|firewall.*auth.*fail|security.*device.*login.*fail|failed.*to.*auth.*admin|admin.*credential.*fail|login.*denied.*incorrect|Administrator.*login.*denied|incorrect.*username.*or.*password|auth_failure.*user=admin|Authentication.*failed.*Invalid)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Firewall Admin Login Failure Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.001"],
  },
  {
    name: "Windows Event 4663 - Sensitive File Access Audit",
    description: "Detects access to sensitive files where SACL auditing is enabled (EventID 4663).",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\b4663\\b.*sensitive|event.*4663.*object.*access|4663.*file.*access.*audit|windows.*file.*access.*4663)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user", uniqueField: "object_name" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "EventID 4663 - Sensitive File Audit Mass Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1005"],
  },

  // ── Linux Auditd Rules ────────────────────────────────────────────────────
  {
    name: "Linux Auditd - Setuid/Setgid Binary Executed",
    description: "Detects execution of setuid/setgid binaries via auditd logs for privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(auditd.*setuid.*exec|audit.*SETUID.*binary.*run|auditd.*priv.*exec.*setuid|linux.*audit.*setgid.*exec|auditd.*execve.*suid)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Privilege Escalation",
    alertTitle: "Linux Auditd - SUID/SGID Binary Execution Pattern",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.001"],
  },
  {
    name: "Linux Auditd - Outbound Network Connection from Unexpected Process",
    description: "Detects processes making unexpected outbound network connections via auditd socket logs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(auditd.*connect.*syscall.*unexpected.*process|audit.*CONNECT.*unusual.*binary|auditd.*outbound.*non-network.*process|audit.*socket.*connect.*anomaly)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "process_name" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Command and Control",
    alertTitle: "Linux Unexpected Process Making Outbound Network Connection",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "Linux - Suspicious /tmp Execution",
    description: "Detects binaries executed from /tmp directory, often used to store malware.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(exec.*\\/tmp\\/.*binary|process.*exec.*from.*tmp|/tmp/.*malware.*exec|binary.*executed.*tmp.*dir|auditd.*execve.*\\/tmp\\/)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Binary Executed from /tmp Directory - Possible Malware",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Linux Ptrace Anti-Debug Detection Attempt",
    description: "Detects malware using ptrace system calls for anti-debugging or process injection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ptrace.*anti-debug|PTRACE_ATTACH.*suspicious|ptrace.*process.*inject|auditd.*ptrace.*unexpected|ptrace.*syscall.*malware)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Linux Ptrace Syscall - Possible Anti-Debug or Injection",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055"],
  },

  // ── Cloud-Specific Application Threats ────────────────────────────────────
  {
    name: "AWS EC2 Snapshot Copied to Another Account",
    description: "Detects EC2 EBS snapshot copies to external AWS accounts indicating data theft.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(EC2.*snapshot.*copy.*external.*account|EBS.*snapshot.*share.*another.*account|CopySnapshot.*external.*AWS|snapshot.*cross.*account.*copy|AWS.*snapshot.*exfil.*account)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "AWS EC2 Snapshot Copied to External Account - Data Theft",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
  },
  {
    name: "AWS S3 Glacier Vault Restoration Anomaly",
    description: "Detects unusual S3 Glacier vault restoration requests that could indicate ransomware preparation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Glacier.*vault.*restore.*unusual|S3.*glacier.*bulk.*restore|AWS.*Glacier.*archive.*restore.*anomaly|Glacier.*retrieval.*unusual.*volume|Glacier.*restore.*pre-ransomware)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "AWS Glacier Unusual Vault Restoration Activity",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1530"],
  },
  {
    name: "Azure Function App Code Injection",
    description: "Detects code injection or deployment to Azure Function Apps by unauthorized users.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Azure.*Function.*App.*code.*inject|Azure.*Functions.*deploy.*unauth|Microsoft\\.Web.*functionApp.*update.*unauth|Azure.*function.*app.*code.*change|Function.*App.*deployment.*unauthori[sz]ed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Azure Function App Unauthorized Code Deployment",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1525"],
  },

  // ── Telemetry & Monitoring Bypass ─────────────────────────────────────────
  {
    name: "Sysmon Configuration Tampered",
    description: "Detects modifications to Sysmon configuration that would reduce detection coverage.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sysmon.*config.*modify|sysmon.*-c.*new.*config|Sysmon.*configuration.*change.*detection|sysmon.*uninstall|sysmon.*config.*replace.*minimal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Sysmon Configuration Tampered - Detection Coverage Reduced",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Carbon Black/CrowdStrike Sensor Disabled",
    description: "Detects disabling of Carbon Black or CrowdStrike Falcon sensors on endpoints.",
    ruleType: "pattern_match",
    conditions: [
      // Two branches removed, not added. The rule is named for two specific vendors,
      // but its last two alternatives matched "tamper protection disabled" and
      // "real-time protection disabled" from ANY product -- so a Microsoft Defender
      // 5001 raised an alert headed "Carbon Black/CrowdStrike Sensor Disabled" and
      // sent the analyst to a console with nothing in it. Defender's own events are
      // already covered by "Windows Defender Real-Time Protection Disabled" and
      // "Security Tool Disabled"; this rule now only speaks about the vendors it names.
      { field: "message", operator: "regex", value: "(?i)((stop|delet|disabl|uninstall|kill|terminat|unload)\\w{0,4}[^\\n]{0,40}(CSFalconService|\\bcsagent\\b|cbdefense|cbsensor)|(CSFalconService|\\bcsagent\\b|cbdefense|cbsensor)[^\\n]{0,40}(stopp|delet|disabl|uninstall|kill|terminat|unload)|falcon[\\s_-]?sensor[^\\n]{0,40}(uninstall|stopp|disabl|reduced[\\s_-]?functionality)|carbon[\\s_-]?black[^\\n]{0,40}(service[^\\n]{0,20}stop|uninstall|disabl)|(crowdstrike|carbon[\\s_-]?black)[^\\n]{0,40}tamper[\\s_-]?protection[^\\n]{0,30}(\\boff\\b|disabl|bypass))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "EDR Sensor Disabled (CrowdStrike/Carbon Black)",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Velociraptor Hunt Agent Killed",
    description: "Detects killing or stopping of Velociraptor DFIR agent on endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(velociraptor.*agent.*killed|velociraptor.*service.*stop|Velociraptor.*client.*disconnect.*forced|DFIR.*velociraptor.*stop|velociraptor.*kill.*process)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Velociraptor DFIR Agent Killed or Stopped",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── DevOps & Code Pipeline Security ──────────────────────────────────────
  {
    name: "Kubernetes Helm Chart with Malicious Values",
    description: "Detects Helm chart deployments with suspicious values overrides that indicate exploitation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(helm.*install.*suspicious.*values|helm.*chart.*malicious.*override|helm.*deploy.*privileged.*inject|helm.*values.*hostPID.*true|helm.*chart.*security.*violation)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Helm Chart Deployment with Suspicious Security Values",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1610"],
  },
  {
    name: "ArgoCD GitOps Deployment from Untrusted Repository",
    description: "Detects ArgoCD deploying applications from unauthorized Git repositories.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ArgoCD.*untrusted.*repo|ArgoCD.*deploy.*unauth.*source|Argo.*CD.*unknown.*repository|ArgoCD.*source.*repo.*violation|GitOps.*ArgoCD.*unauth.*deploy)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "ArgoCD GitOps Deployment from Unauthorized Repository",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1195"],
  },
  {
    name: "Terraform Cloud API Token Used from Unexpected Location",
    description: "Detects Terraform Cloud API token usage from unexpected geographic locations.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Terraform.*Cloud.*token.*geo.*unusual|TFC.*API.*access.*unexpected.*location|terraform.*token.*new.*country|Terraform.*Cloud.*auth.*unusual.*IP|TFC.*token.*suspicious.*location)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Terraform Cloud API Token Used from Unexpected Location",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.004"],
  },

  // ── Critical Infrastructure ────────────────────────────────────────────────
  {
    name: "Power Grid SCADA Unauthorized Command",
    description: "Detects unauthorized commands to power grid SCADA systems (substations, generators).",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, as two conditions -- the same shape the Modbus rule
      // needed and for the same reason. A breaker being opened is what the protocol
      // is FOR: a control room does it deliberately, on schedule, during switching.
      // Firing on the command alone would alarm on ordinary grid operation, so the
      // protocol vocabulary is condition one and the monitor's own verdict about the
      // SOURCE is condition two.
      { field: "message", operator: "regex", value: "(?i)((IEC[\\s_-]?(104|60870|61850)|DNP3|\\bICCP\\b|TASE\\.?2)[^\\n]{0,60}(C_SC_NA|C_DC_NA|C_RC_NA|direct[\\s_-]?operate|select[\\s_-]?before[\\s_-]?operate|\\btrip\\b|breaker)|(breaker|recloser|tap[\\s_-]?changer|\\bRTU\\b|\\bIED\\b)[^\\n]{0,40}(open|close|trip|operate)[^\\n]{0,40}command)" },
      { field: "message", operator: "regex", value: "(?i)(unauthori[sz]ed|unapproved|unexpected[\\s_-]?(source|host|master|client)|not[\\s_-]in[\\s_-](the[\\s_-])?(baseline|allow[\\s_-]?list|whitelist|approved)|outside[\\s_-](the[\\s_-])?(baseline|approved)|rogue|policy[\\s_-]?violation|\\banomal|no[\\s_-]?work[\\s_-]?order)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Power Grid SCADA Unauthorized Control Command",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0855"],
  },
  {
    name: "Water Treatment SCADA Anomaly",
    description: "Detects anomalous commands to water treatment SCADA systems (Oldsmar-style attack).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(water.*treatment.*SCADA.*anomaly|chlorine.*level.*command.*unauth|water.*pump.*SCADA.*unauth|treatment.*plant.*control.*attack|water.*utility.*SCADA.*tamper)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Water Treatment SCADA System Unauthorized Command",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0855"],
  },
  {
    name: "Nuclear Facility Safety System Alert",
    description: "Detects any unauthorized access or command to nuclear facility safety systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(nuclear.*safety.*system.*unauth|reactor.*control.*unauth.*command|nuclear.*facility.*SCADA.*attack|reactor.*protection.*system.*tamper|nuclear.*ICS.*anomaly.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "CRITICAL: Nuclear Facility Safety System Anomaly",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0838"],
  },

  // ── Multi-Cloud Security ────────────────────────────────────────────────────
  {
    name: "Cloud-to-On-Premise Lateral Movement",
    description: "Detects lateral movement from cloud workloads into on-premise network via VPN or ExpressRoute.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and the opposite direction from "On-Premise to Cloud
      // Pivot via Hybrid Identity" -- kept separate because the remediation differs:
      // one revokes a sync account, the other severs a network path. The observables
      // are the private links themselves, and the cloud management agents that can
      // run a command on a machine sitting in a data centre.
      //
      // The Arc branch does NOT also require a verb after the target noun. A first
      // draft did, and Azure writes "Run Command invoked script on hybrid server" --
      // verb first, noun second. Arc or SSM naming an on-premises target is specific
      // enough on its own; demanding the words in one order was the whole reason the
      // prose chains this release is replacing could never fire.
      { field: "message", operator: "regex", value: "(?i)((ExpressRoute|Direct[\\s_-]?Connect|site-to-site[\\s_-]?VPN|Cloud[\\s_-]?Interconnect)[^\\n]{0,70}(lateral|pivot|unexpected|unauthori[sz]ed|scan)|(Azure[\\s_-]?Arc|Systems[\\s_-]?Manager|\\bSSM\\b|Run[\\s_-]?Command)[^\\n]{0,90}(on-?prem|hybrid[\\s_-]?(server|machine)|non-?cloud)|(cloud[\\s_-]?workload|\\bEC2\\b|Lambda)[^\\n]{0,60}(connect|session)[^\\n]{0,50}(on-?prem|corporate|internal[\\s_-]?subnet)[^\\n]{0,40}(unexpected|first[\\s_-]?time|unauthori[sz]ed))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Cloud-to-On-Premise Lateral Movement via Network Bridge",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021"],
  },

  // ── Compliance & Regulatory ───────────────────────────────────────────────
  {
    name: "Unencrypted PHI Transmission",
    description: "Detects PHI or sensitive health data transmitted over unencrypted channels.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and scoped so it does not restate the mail rule.
      // "HIPAA PHI Unauthorized Email Disclosure" owns SMTP; this one owns every
      // other transport -- an HL7 feed over plain TCP, a FHIR call over http, an
      // FTP export -- which is where most PHI actually moves inside a hospital. The
      // not_regex keeps the two apart, and the second half of it is the same
      // exclusion both DLP rules carry: a scan that matched nothing is the system
      // working, not a finding.
      { field: "message", operator: "regex", value: "(?i)((\\bPHI\\b|\\bePHI\\b|HIPAA|patient[\\s_-]?(record|data)|medical[\\s_-]?record|\\bHL7\\b|\\bFHIR\\b)[^\\n]{0,70}(unencrypt|plain[\\s_-]?text|cleartext|http:\\/\\/|ftp:\\/\\/|TLS[\\s:=]{1,3}(none|off|disabled)|no[\\s_-]?TLS)|(unencrypt|cleartext|plain[\\s_-]?text)[^\\n]{0,60}(\\bPHI\\b|\\bePHI\\b|patient|medical[\\s_-]?record|\\bHL7\\b))" },
      { field: "message", operator: "not_regex", value: "(?i)(\\bsmtp\\b|\\bemail\\b|outbound[\\s_-]?mail|message[\\s_-]?id|no[\\s_-]polic\\w{0,4}[\\s_-]?match|no[\\s_-]violation|scan[\\s_-]?complet\\w{0,3}[^\\n]{0,40}\\bno\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Policy Violation",
    alertTitle: "HIPAA - PHI Transmitted Without Encryption",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "FedRAMP Boundary Violation",
    description: "Detects data flows that violate FedRAMP authorization boundary requirements.",
    ruleType: "pattern_match",
    conditions: [
      // Was `FedRAMP.*boundary.*violation`. The observable event is a CASB or
      // proxy watching federal data leave for a service that is not FedRAMP
      // authorised. An ATO being RENEWED mentions the same words and stays quiet,
      // because a violation verb has to be within 40 characters.
      { field: "message", operator: "regex", value: "(?i)(FedRAMP[^\\n]{0,60}(boundary|\\bATO\\b|authoriz\\w{0,4})[^\\n]{0,40}(violat|breach|exceed|outside)|(federal|government|\\bCUI\\b)[^\\n]{0,40}data[^\\n]{0,60}(non-?FedRAMP|unapproved[\\s_-]?(cloud|service)|unauthori[sz]\\w{0,4}[\\s_-]?(cloud|region))|(unapproved|unsanctioned|shadow)[\\s_-]?(cloud|SaaS|service)[^\\n]{0,40}(upload|transfer|federal|government))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Policy Violation",
    alertTitle: "FedRAMP Authorization Boundary Violation",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
  },
  {
    name: "NIS2 Directive Security Incident Report Required",
    description: "Detects security incidents that trigger NIS2 mandatory 24-hour reporting obligation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(NIS2.*incident.*reporting.*threshold|significant.*incident.*NIS2.*trigger|EU.*NIS2.*mandatory.*report|critical.*infrastructure.*NIS2.*alert|NIS2.*24hr.*reporting.*trigger)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "NIS2 Directive - Security Incident Requiring 24hr Notification",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },

  // ── Automotive & Connected Vehicle Security ───────────────────────────────
  {
    name: "Connected Vehicle OBD-II Port Unauthorized Access",
    description: "Detects unauthorized access to vehicle OBD-II diagnostic ports connected to corporate networks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(OBD.*II.*unauth.*access|vehicle.*diagnostic.*port.*attack|CAN.*bus.*unauth.*inject|automotive.*OBD.*hack|connected.*vehicle.*port.*exploit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Connected Vehicle OBD-II Unauthorized Access",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0855"],
  },
  {
    name: "V2X Communication Anomaly",
    description: "Detects anomalous Vehicle-to-Everything (V2X) communication patterns.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed the log to state a CONCLUSION, so the rule could not
      // fire on a real estate however the attack went. The verdict branches stay
      // — a product that genuinely says this is real evidence — and what the
      // system actually records is added alongside.
      { field: "message", operator: "regex", value: "(?i)(\\bV2X\\b|\\bDSRC\\b|\\bC-?V2X\\b|\\bBSM\\b|\\bSPaT\\b|\\bRSU\\b)[^\\n]{0,40}(anomal|spoof|replay|tamper|attack|invalid[\\s_-]?signature|cert(ificate)?[\\s_-]?(fail|revok|invalid)|misbehav)|(1609\\.2|J2735)[^\\n]{0,40}(verif|signature|reject)|misbehaviou?r[\\s_-]?report[^\\n]{0,30}(V2X|BSM|RSU)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "V2X Connected Vehicle Communication Anomaly",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0855"],
  },

  // ── Emerging Technology Threats ───────────────────────────────────────────
  {
    name: "Web3/Blockchain Smart Contract Exploit",
    description: "Detects smart contract exploitation patterns (reentrancy, flash loan attacks).",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "Smart Contract Reentrancy Attack" --
      // the evidence-overlap audit found the pair before either was touched, which
      // is the whole reason that tool exists. Both were prose chains.
      //
      // On-chain monitoring names the mechanism: reentrancy, an oracle price
      // manipulated, a delegatecall into attacker-controlled code, or an unlimited
      // ERC-20 approval, which is what a drainer asks a victim to sign.
      { field: "message", operator: "regex", value: "(?i)(\\breentran\\w{2,4}\\b|flash[\\s_-]?loan[^\\n]{0,40}(attack|exploit|drain|manipulat)|(price[\\s_-]?)?oracle[^\\n]{0,30}manipulat|(smart[\\s_-]?contract|DeFi|protocol)[^\\n]{0,50}(drain|exploit|rug[\\s_-]?pull|unauthori[sz]ed[\\s_-]?withdraw)|\\bselfdestruct\\b[^\\n]{0,40}(call|invok)|\\bdelegatecall\\b[^\\n]{0,40}(untrusted|attacker|arbitrary)|(unlimited|infinite)[\\s_-]?(token[\\s_-]?)?approval)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Web3 Smart Contract Exploit Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },
  {
    name: "Quantum-Safe Migration Policy Violation",
    description: "Detects use of quantum-vulnerable cryptography (RSA-2048, ECC-256) scheduled for migration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(RSA-2048.*post-quantum.*violation|quantum.*vulnerable.*cipher.*use|NIST.*PQC.*migration.*violation|non-quantum-safe.*algorithm.*detect|quantum.*migration.*deadline.*pass)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "host" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Quantum-Vulnerable Cryptography Policy Violation",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1600"],
  },
  {
    name: "Extended Reality (XR) Sensor Data Exfiltration",
    description: "Detects corporate AR/VR headset sensor data (biometric, spatial) transmitted externally.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(XR.*biometric.*data.*exfil|AR.*VR.*sensor.*data.*external|headset.*spatial.*data.*transmit|Meta.*Quest.*corporate.*data.*exfil|XR.*device.*data.*unauthori[sz]ed.*send)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "XR/AR/VR Device Sensor Data Unauthorized Exfiltration",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1005"],
  },
  {
    name: "5G Network Slicing Security Violation",
    description: "Detects unauthorized access to 5G network slices or cross-slice data leakage.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(5G.*network.*slice.*violation|network.*slicing.*unauth.*access|5G.*slice.*cross.*contamination|NSSAI.*unauth.*access|5G.*core.*slice.*attack)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "5G Network Slicing Security Violation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1599"],
  },

  // ── Satellite & Space Systems ─────────────────────────────────────────────
  {
    name: "Satellite Ground Station Unauthorized Access",
    description: "Detects unauthorized access to satellite ground station control systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(satellite.*ground.*station.*unauth|LEO.*satellite.*command.*unauth|Starlink.*ground.*station.*attack|satellite.*telemetry.*tamper|SATCOM.*unauth.*control)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Satellite Ground Station Unauthorized Access",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0879"],
  },

  // ── Enterprise Communication Security ────────────────────────────────────
  {
    name: "VoIP PBX Toll Fraud Detected",
    description: "Detects toll fraud attacks on VoIP PBX systems generating fraudulent call charges.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(VoIP.*toll.*fraud|PBX.*unauthori[sz]ed.*international.*call|SIP.*brute.*force.*extension|VoIP.*call.*spike.*international|PBX.*fraud.*expensive.*destination)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "VoIP PBX Toll Fraud Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1496"],
  },
  {
    name: "SIP Protocol Brute Force Attack",
    description: "Detects SIP authentication brute force attacks targeting VoIP infrastructure.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SIP.*auth.*brute.*force|SIP.*401.*rapid.*retry|VoIP.*SIP.*password.*guess|SIP.*REGISTER.*fail.*rapid|SIP.*brute.*force.*extension)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "SIP VoIP Authentication Brute Force",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
  {
    name: "Conference Bridge Hijacking Attempt",
    description: "Detects unauthorized access to conference call bridges or collaboration meeting IDs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(conference.*bridge.*hijack|meeting.*ID.*brute.*force|Zoom.*bomb.*detect|WebEx.*meeting.*ID.*guess|Teams.*meeting.*unauth.*join)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "Conference Bridge/Meeting ID Brute Force Attempt",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Print & Document Security ─────────────────────────────────────────────
  {
    name: "Sensitive Document Printed by Unauthorized User",
    description: "Detects printing of sensitive or classified documents by users without clearance.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sensitive.*document.*print.*unauth|classified.*file.*print.*violation|DLP.*print.*sensitive.*block|confidential.*document.*printer.*unauth|print.*job.*sensitive.*unauthori[sz]ed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Sensitive Document Printed by Unauthorized User",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Mass Print Job Submission",
    description: "Detects mass printing of documents possibly for physical exfiltration.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(print.*job.*mass.*submit|printer.*bulk.*print.*user|print.*queue.*mass.*document|user.*print.*large.*volume|printing.*exfil.*physical)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "Mass Print Job Submission - Possible Physical Exfiltration",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1011.001"],
  },

  // ── Backup & Recovery Security ────────────────────────────────────────────
  {
    name: "Backup Schedule Modification",
    description: "Detects changes to backup schedules that could affect disaster recovery capabilities.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(backup.*schedule.*modify.*unauth|backup.*job.*disable.*suspicious|disaster.*recovery.*schedule.*change|backup.*window.*remove.*unauthori[sz]ed|backup.*config.*change.*suspicious)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Backup Schedule Unauthorized Modification",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490"],
  },
  {
    name: "Immutable Backup Storage Deletion Attempt",
    description: "Detects attempts to delete or modify immutable/WORM backup storage.",
    ruleType: "pattern_match",
    conditions: [
      // `\bWORM\b` matched the word "worm" in a posture line reading "a worm such
      // as EternalBlue could spread laterally". WORM here means write-once storage;
      // case-insensitively it is also the malware sense, and nothing separated the
      // two. Every storage term now needs a weakening verb near it — and that fixed
      // a second defect the decoy exposed: `WORM retention ENABLED` is the hardened
      // state, and the old pattern alerted on it as a deletion attempt.
      { field: "message", operator: "regex", value: "(?i)(DeleteObjectVersion|DeleteObjectLock|BypassGovernanceRetention|PutObjectLockConfiguration[^\\n]{0,60}(GOVERNANCE|\\boff\\b|remov|disab)|(object[\\s_.-]?lock|\\bWORM\\b|immutab\\w{0,6})[^\\n]{0,24}(delete|remov|disabl|bypass|shorten|reduc)|(delete|remov|disabl|bypass)[^\\n]{0,24}(object[\\s_.-]?lock|\\bWORM\\b|immutab\\w{0,6}))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Immutable Backup Storage Deletion Attempt",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490"],
  },

  // ── Zero Trust Network Access (ZTNA) ──────────────────────────────────────
  {
    name: "ZTNA Policy Bypass via Legacy Protocol",
    description: "Detects bypass of Zero Trust Network Access controls using legacy protocols.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ZTNA.*bypass.*legacy.*protocol|zero.*trust.*bypass.*VPN.*legacy|ZTNA.*policy.*legacy.*workaround|zero-trust.*evade.*old.*protocol|ZTNA.*policy.*circumvent)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "ZTNA Policy Bypassed via Legacy Protocol",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "Conditional Access Policy Evaluation Failure",
    description: "Detects access attempts where Conditional Access policies fail to evaluate (potential bypass).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(conditional.*access.*eval.*fail|CA.*policy.*not.*evaluated|conditional.*access.*error.*bypass|CAP.*evaluation.*skip|conditional.*access.*timeout.*fail)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Conditional Access Policy Evaluation Failure - Possible Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1556"],
  },

  // ── Threat Intelligence Platform (TIP) Integration ───────────────────────
  {
    name: "STIX/TAXII Indicator Match - IP",
    description: "Detects network connections to IP addresses matching STIX threat intelligence indicators.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(STIX.*IP.*indicator.*match|TAXII.*IP.*IOC.*hit|TIP.*IP.*match.*connection|threat.*intel.*IP.*STIX.*hit|MISP.*IP.*indicator.*match)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "STIX/TAXII Threat Intelligence IP Indicator Match",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "STIX/TAXII Indicator Match - File Hash",
    description: "Detects execution of files matching STIX threat intelligence file hash indicators.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(STIX.*hash.*indicator.*match|TIP.*file.*hash.*hit|TAXII.*file.*hash.*IOC|MISP.*hash.*indicator.*exec|threat.*intel.*hash.*match.*execute)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Threat Intelligence File Hash IOC Match - Malware Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },
  {
    name: "STIX/TAXII Indicator Match - Domain",
    description: "Detects DNS queries to domains matching STIX threat intelligence domain indicators.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(STIX.*domain.*indicator.*match|TAXII.*domain.*IOC.*hit|TIP.*domain.*threat.*intel.*match|MISP.*domain.*indicator.*DNS|threat.*feed.*domain.*match)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "STIX/TAXII Threat Intelligence Domain Indicator Match",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071.004"],
  },

  // ── Adversarial Machine Learning ──────────────────────────────────────────
  {
    name: "Model Extraction Attack on AI API",
    description: "Detects model extraction attacks querying AI APIs to reconstruct the model.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AI.*API.*model.*extract|ML.*model.*clone.*API.*query|systematic.*AI.*API.*probe|model.*extraction.*attack|machine.*learning.*model.*steal.*API)" },
    ],
    ruleLogic: { threshold: 500, groupBy: "src_ip" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "AI Model Extraction Attack via API Probing",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Adversarial Input Attack on ML Model",
    description: "Detects adversarial inputs crafted to fool machine learning classification models.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(adversarial.*input.*ML.*detect|adversarial.*example.*attack|perturbation.*bypass.*ML|adversarial.*image.*misclassify|ML.*evasion.*attack.*input)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Adversarial Input Attack on ML Classifier",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "Federated Learning Gradient Poisoning",
    description: "Detects gradient poisoning attacks targeting federated learning model training.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(federated.*learning.*poison|gradient.*poison.*FL.*attack|federated.*model.*backdoor.*inject|FL.*participant.*malicious.*update|federated.*training.*poison)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Federated Learning Gradient Poisoning Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },

  // ── SaaS Application Security ──────────────────────────────────────────────
  {
    name: "Workday HR Data Mass Export",
    description: "Detects mass export of HR employee data from Workday.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Workday.*HR.*data.*bulk.*export|Workday.*employee.*mass.*download|Workday.*SOAP.*API.*bulk.*extract|Workday.*payroll.*data.*export.*unusual|Workday.*workforce.*data.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Workday HR Data Mass Export Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },
  {
    name: "ServiceNow Workflow Script Injection",
    description: "Detects injection of malicious scripts into ServiceNow workflow automation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ServiceNow.*script.*inject|SNOW.*workflow.*malicious.*script|ServiceNow.*business.*rule.*inject|ITSM.*ServiceNow.*code.*inject|ServiceNow.*server-side.*script.*unauth)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "ServiceNow Workflow Malicious Script Injection",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Confluence/Jira Admin Privilege Abuse",
    description: "Detects abuse of admin privileges in Confluence or Jira for data collection or persistence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Confluence.*admin.*bulk.*space.*access|Jira.*admin.*data.*export.*unusual|Atlassian.*admin.*unusual.*action|Confluence.*space.*bulk.*export|Jira.*project.*data.*admin.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Confluence/Jira Admin Unusual Bulk Data Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "HubSpot CRM Contact Data Export",
    description: "Detects large-scale export of CRM contacts from HubSpot.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HubSpot.*contact.*bulk.*export|HubSpot.*API.*mass.*contact.*download|HubSpot.*CRM.*data.*exfil|HubSpot.*export.*all.*contacts.*unauth|CRM.*HubSpot.*bulk.*contact.*download)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "HubSpot CRM Bulk Contact Data Export",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },

  // ── Security Architecture - Network Segmentation ──────────────────────────
  {
    name: "DMZ Breach - Internal Network from DMZ",
    description: "Detects connections from DMZ hosts to internal network segments bypassing firewall.",
    ruleType: "pattern_match",
    conditions: [
      // Was `DMZ.*to.*internal.*unauthorized`. A firewall states this in fields,
      // not prose: srczone=DMZ with dstzone=Trust is the whole event. Direction
      // matters and is enforced — Trust to DMZ is normal, DMZ to Untrust is
      // normal, DMZ to Trust is the breach.
      { field: "message", operator: "regex", value: "(?i)((srczone|src[\\s_-]?zone|from[\\s_-]?zone)[\\s:=\"']{1,4}\\w{0,4}dmz[^\\n]{0,80}(dstzone|dst[\\s_-]?zone|to[\\s_-]?zone)[\\s:=\"']{1,4}(trust|internal|lan|corp)|dmz[^\\n]{0,40}(host|server|jump)[^\\n]{0,40}(internal|trust|corporate)[^\\n]{0,30}(lan|network|segment|access)|(lateral|pivot)[^\\n]{0,40}\\bdmz\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "DMZ Breach - Unauthorized DMZ to Internal Network Traffic",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1599"],
  },
  {
    name: "Firewall Zone Bypass via Tunneling",
    description: "Detects tunneling techniques used to bypass firewall zone controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(firewall.*zone.*bypass.*tunnel|tunnel.*through.*firewall.*zone|HTTP.*tunnel.*firewall.*evade|SOCKS.*proxy.*firewall.*bypass.*zone|zone.*policy.*bypass.*tunnel)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Firewall Zone Bypass via Network Tunneling",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1572"],
  },

  // ── Shadow IT & Unauthorized Assets ──────────────────────────────────────
  {
    name: "Shadow IT - Unapproved SaaS Application Usage",
    description: "Detects corporate users accessing unapproved SaaS applications.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(shadow.*IT.*SaaS.*detect|unapproved.*application.*access|unsanctioned.*cloud.*app.*use|CASB.*shadow.*IT.*detect|unauthori[sz]ed.*SaaS.*corp.*usage)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "low",
    outputCategory: "Policy Violation",
    alertTitle: "Shadow IT - Unapproved SaaS Application Access",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Unauthorized Network Tap Detected",
    description: "Detects unauthorized network tap devices connected to corporate infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A tap is either a MIRROR SESSION someone configured
      // -- which the switch logs, with the session number -- or an interface that has
      // entered promiscuous mode, which the kernel announces by name. Neither writes
      // the sentence "unauthorized network tap".
      { field: "message", operator: "regex", value: "(?i)((monitor[\\s_-]?session|port[\\s_-]?mirror|\\bSPAN\\b|RSPAN|ERSPAN)[^\\n]{0,60}(add|creat|configur|enabl|modif)\\w{0,4}[^\\n]{0,70}(unauthori[sz]ed|unapproved|unexpected|no[\\s_-]?change[\\s_-]?(record|ticket)|out[\\s_-]of[\\s_-]band)|(promiscuous[\\s_-]?mode|\\bPROMISC\\b)[^\\n]{0,50}(enter|enabl|\\bset\\b)|entered[^\\n]{0,20}promiscuous|(mirror|span)[\\s_-]?(destination|session)[^\\n]{0,50}(unknown|rogue|unexpected))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Collection",
    alertTitle: "Unauthorized Network Tap Device Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1557"],
  },

  // ── Post-Compromise Indicators ────────────────────────────────────────────
  {
    name: "LOLBAS Binary Chain with Network Access",
    description: "Detects LOLBin execution chains that subsequently make network connections.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(regsvr32.*scrobj.*exec|mshta.*vbscript.*exec|wscript.*url.*exec|certutil.*download.*exec)" },
      { field: "message", operator: "regex", value: "(?i)(network.*connection.*C2|external.*connect.*suspicious|outbound.*new.*connection)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "LOLBAS Chain with C2 Network Connection",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1218"],
  },
  {
    name: "Lateral Movement Followed by Privilege Escalation",
    description: "Detects lateral movement immediately followed by privilege escalation on destination host.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(lateral.*move.*success|RDP.*new.*host.*access|SMB.*exec.*lateral|remote.*login.*new.*host)" },
      { field: "message", operator: "regex", value: "(?i)(privilege.*escalation.*same.*host|privesc.*after.*lateral|admin.*shell.*after.*lateral)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Lateral Movement Followed by Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1068"],
  },
  {
    name: "Data Staging Before Exfiltration",
    description: "Detects data collection and staging patterns preceding exfiltration.",
    ruleType: "sequence",
    conditions: [
      // Rewritten on real evidence. "archive.*compress.*large" is a description of the
      // behaviour; a process-create event writes the command line. Staging is an
      // archiver invoked with a PASSWORD or SPLIT-VOLUME flag -- rar a -hp, 7z -p,
      // -v100m -- which is what separates an attacker packing data for egress from
      // the backup job that compresses the same directory every night. The second
      // condition keeps it to the scratch locations staging actually uses.
      { field: "message", operator: "regex", value: "(?i)((\\brar(\\.exe)?\\b|\\b7z[agr]?(\\.exe)?\\b|\\bwinrar\\b|Compress-Archive|\\bzip(\\.exe)?\\b|\\btar\\b)[^\\n]{0,120}(-hp\\S{0,40}|-p\\S{4,40}|-v\\d{2,}[kmgKMG]\\b|--password)|makecab[^\\n]{0,60}\\/[dD]|\\besentutl\\b[^\\n]{0,40}\\/y)" },
      { field: "message", operator: "regex", value: "(?i)(\\\\Temp\\\\|\\/tmp\\/|%temp%|\\bappdata\\b|programdata|\\\\Users\\\\Public|\\\\Windows\\\\Tasks|\\/dev\\/shm|\\bstaging\\b|\\\\\\\\[^\\n]{0,40}\\\\[a-z0-9_$-]{1,20}\\$)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "Data Staging and Exfiltration Sequence Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1074.001"],
  },

  // ── Threat Intelligence - Emerging Campaigns ──────────────────────────────
  {
    name: "GenAI-Assisted Phishing Content Detected",
    description: "Detects phishing emails with characteristics of AI-generated content (flawless grammar, no typos).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AI.*generated.*phishing|LLM.*phish.*email.*detect|GenAI.*phishing.*no.*typo|AI.*assisted.*phish.*campaign|machine.*generated.*phishing.*email)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "source" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "AI-Generated Phishing Email Campaign Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },
  {
    name: "Living-Off-the-Cloud Attack Technique",
    description: "Detects attackers abusing legitimate cloud services as C2 to blend with normal traffic.",
    ruleType: "pattern_match",
    conditions: [
            // "Living off the cloud" means using the provider's OWN tooling to execute
      // on hosts — SSM SendCommand, Azure RunCommand — not a phrase about blending
      // in. The pattern now requires that tooling AND a payload shape (curl, bash,
      // -enc), so routine patching through the same API stays quiet.
      { field: "message", operator: "regex", value: "(?i)((ssm[^\\n]{0,60}SendCommand|AWS-RunShellScript|AWS-RunPowerShellScript|\\bRunCommand|Invoke-AzVMRunCommand|gcloud compute ssh)[^\\n]{0,300}(\\bcurl|\\bwget|\\bbash|\\bpowershell|\\bIEX|\\bbase64|-enc)|(\\bOneDrive|Google Docs|\\bDropbox|\\bSharePoint)[^\\n]{0,20}C2)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Living-Off-the-Cloud C2 via Legitimate Service",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1102"],
  },
  {
    name: "Cyber-Physical Attack Integration Pattern",
    description: "Detects cyber attack patterns timed with physical events indicating coordinated cyber-physical attack.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cyber.*physical.*coordinated|cyber.*attack.*physical.*event.*coincide|ICS.*attack.*physical.*disruption|digital.*physical.*attack.*sync|cyber.*physical.*attack.*pattern)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Coordinated Cyber-Physical Attack Pattern Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0879"],
  },

  // ── Network Access Control (NAC) ─────────────────────────────────────────
  {
    name: "802.1X Authentication Bypass Attempt",
    description: "Detects attempts to bypass 802.1X port-based Network Access Control.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(802\\.1X.*bypass.*attempt|EAP.*bypass.*NAC|802\\.1X.*fail.*direct.*access|NAC.*bypass.*port.*auth|dot1x.*bypass.*detect)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_mac" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "802.1X Network Access Control Bypass Attempt",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1200"],
  },
  {
    name: "RADIUS Server Authentication Anomaly",
    description: "Detects anomalous RADIUS authentication patterns indicating attack or misconfiguration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(RADIUS.*auth.*anomaly|RADIUS.*access.*reject.*spike|RADIUS.*server.*attack.*detect|RADIUS.*shared.*secret.*mismatch.*multiple|FreeRADIUS.*attack.*detect)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "RADIUS Server Authentication Anomaly Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "MAC Address Spoofing Detected",
    description: "Detects MAC address spoofing used to bypass MAC-based access control.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(MAC.*address.*spoof.*detect|MAC.*clone.*bypass.*NAC|MAC.*address.*change.*rapid|duplicate.*MAC.*different.*port|MAC.*flood.*CAM.*table)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "MAC Address Spoofing for Access Control Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1036"],
  },

  // ── Threat Detection - Cloud Native ──────────────────────────────────────
  {
    name: "AWS GuardDuty Finding - Cryptocurrency Mining",
    description: "Detects AWS GuardDuty findings related to cryptocurrency mining activity.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(GuardDuty.*CryptoCurrency.*Mining|AWS.*GuardDuty.*bitcoin.*mine|GuardDuty.*finding.*mining.*pool|AWS.*GuardDuty.*Unauthori[sz]edAccess.*cryptominer|GuardDuty.*CryptoCurrency)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "AWS GuardDuty - Cryptocurrency Mining Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1496"],
  },
  {
    name: "GCP Security Command Center Critical Finding",
    description: "Detects critical findings from GCP Security Command Center.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Security.*Command.*Center.*critical|GCP.*SCC.*high.*severity|Google.*SCC.*finding.*critical|GCP.*Security.*Command.*Center.*alert|SCC.*threat.*critical)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "GCP Security Command Center Critical Finding",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Application Performance & Availability ───────────────────────────────
  {
    name: "Application Layer DDoS - HTTP Flood",
    description: "Detects Layer 7 HTTP flood DDoS attacks targeting web applications.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HTTP.*flood.*DDoS|Layer.*7.*HTTP.*attack|application.*DDoS.*flood|web.*request.*flood.*rate|HTTP.*GET.*flood.*rate.*high)" },
    ],
    ruleLogic: { threshold: 1000, groupBy: "dst_host" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Layer 7 HTTP Flood DDoS Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499.003"],
  },
  {
    // T1499.004 had no rule at all, and the surrounding DoS rules all wait for a
    // security device to say "DDoS" or "flood". The host says it first and says
    // it plainly: systemd counts the restarts itself. One SEGV is a bug; a
    // restart counter in double figures, or start-limit-hit, is a service being
    // driven into the ground — which is what an exploit that half-works looks
    // like from the outside. The counter is the detection, so the threshold sits
    // in the pattern (>= 5) and a single post-deploy restart stays quiet.
    name: "Service Crash Loop Under systemd Start Limit",
    description: "Detects a service repeatedly crashing and being restarted — systemd's own restart counter in double figures, start-limit-hit, or 'Start request repeated too quickly'.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(restart\\s+counter\\s+is\\s+at\\s+([5-9]|[1-9][0-9]+)\\b|start-limit-hit|Start\\s+request\\s+repeated\\s+too\\s+quickly|(signal=(\\bSEGV|\\bABRT|\\bBUS|\\bILL)|code=dumped)[^\\n]{0,120}restart\\s+counter|Faulting\\s+application\\s+name[^\\n]{0,200}(\\bcrash|\\bfault)[^\\n]{0,60}(\\brepeat|\\bloop)|EventID=100[01][^\\n]{0,200}Faulting[^\\n]{0,200}(\\brepeated|\\bloop|[5-9]\\d*\\s*times))" },
    ],
    ruleLogic: { threshold: 1, groupBy: "hostname" },
    timeWindowMinutes: 15,
    outputSeverity: "medium",
    outputCategory: "Impact",
    alertTitle: "Service Crash Loop Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499.004"],
  },
  {
    name: "Slowloris/Slow HTTP Attack",
    description: "Detects slow HTTP denial-of-service attacks keeping connections open with partial requests.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(slowloris.*attack.*detect|slow.*HTTP.*DDoS|partial.*request.*hold.*connection|slow.*POST.*flood|HTTP.*connection.*exhaust.*slow)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Impact",
    alertTitle: "Slowloris/Slow HTTP Connection Exhaustion Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499"],
  },
  {
    name: "NTP Amplification DDoS Attack",
    description: "Detects NTP amplification attacks exploiting monlist command for DDoS.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(NTP.*amplification.*attack|NTP.*monlist.*DDoS|NTP.*reflection.*amplify|NTP.*flood.*amplification|ntpdc.*monlist.*exploit)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "NTP Amplification DDoS Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498.002"],
  },

  // ── Hardware Security Module (HSM) ────────────────────────────────────────
  {
    name: "HSM Key Extraction Attempt",
    description: "Detects attempts to extract cryptographic keys from Hardware Security Modules.",
    ruleType: "pattern_match",
    conditions: [
      // Was `HSM.*key.*extraction.*attempt`. Reads PKCS#11 directly: C_WrapKey,
      // and the two attribute flags that make a key exportable. Note they are not
      // symmetrical — CKA_EXTRACTABLE=false is the SAFE setting and
      // CKA_SENSITIVE=false is the weakening, so each needs its own value test.
      // The first draft matched a bare CKA_EXTRACTABLE and alerted on a key
      // generated correctly.
      { field: "message", operator: "regex", value: "(?i)(C_WrapKey|CKA_EXTRACTABLE[^\\n]{0,20}(true|\\b1\\b)|CKA_SENSITIVE[^\\n]{0,20}(false|\\b0\\b)|(HSM|Luna|nShield|CloudHSM|Thales)[^\\n]{0,60}(key[\\s_-]?(export|extract|wrap|clone)|tamper)|key[\\s_-]?(export|extract|clone)[^\\n]{0,40}(HSM|Luna|nShield|CloudHSM))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Hardware Security Module Key Extraction Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.004"],
  },
  {
    name: "HSM Unauthorized Admin Session",
    description: "Detects unauthorized administrative sessions to HSM devices.",
    ruleType: "pattern_match",
    conditions: [
      // Was `HSM.*admin.*session.*unauth`. An HSM names its own roles — security
      // officer, crypto officer, partition login — and those next to a session
      // are the event. An application authenticating to a partition is normal
      // operation and stays quiet.
      { field: "message", operator: "regex", value: "(?i)((HSM|Luna|nShield|CloudHSM|Thales)[^\\n]{0,60}((security[\\s_-]?officer|\\bSO\\b|crypto[\\s_-]?officer|admin)[^\\n]{0,30}(login|logon|session|auth)|partition[^\\n]{0,20}login)|(security[\\s_-]?officer|crypto[\\s_-]?officer)[^\\n]{0,40}(HSM|Luna|nShield))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Hardware Security Module Unauthorized Admin Session",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Robotic Process Automation (RPA) Security ─────────────────────────────
  {
    name: "RPA Bot Credential Theft",
    description: "Detects theft of credentials stored in RPA platforms (UiPath, Automation Anywhere).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(UiPath.*credential.*steal|RPA.*bot.*credential.*unauth|Automation.*Anywhere.*vault.*unauth|RPA.*credential.*store.*access|Blue.*Prism.*credential.*theft)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "RPA Platform Credential Theft Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555"],
  },
  {
    name: "RPA Bot Unauthorized Process Execution",
    description: "Detects RPA bots executing unauthorized processes outside their defined workflow.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(RPA.*bot.*unauth.*process|UiPath.*bot.*execute.*unauth|RPA.*workflow.*malicious.*step|automation.*bot.*unauthori[sz]ed.*exec|RPA.*hijack.*process)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "RPA Bot Unauthorized Process Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },

  // ── Smart Building & Facilities ───────────────────────────────────────────
  {
    name: "Building Management System Unauthorized Access",
    description: "Detects unauthorized access to Building Management Systems (BMS/BAS).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(BMS.*unauthori[sz]ed.*access|Building.*Management.*System.*unauth|BAS.*HVAC.*unauth.*command|smart.*building.*control.*attack|BACnet.*unauthori[sz]ed.*command)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Building Management System Unauthorized Access",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0855"],
  },
  {
    name: "Smart Lock Physical Access Bypass",
    description: "Detects attempts to bypass smart lock systems on corporate facilities.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(smart.*lock.*bypass.*attempt|IoT.*lock.*exploit|electronic.*door.*lock.*attack|smart.*lock.*credential.*replay|connected.*lock.*attack.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Smart Lock Physical Access Bypass Attempt",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Edge Computing & CDN Security ─────────────────────────────────────────
  {
    name: "CDN Cache Poisoning Attack",
    description: "Detects CDN cache poisoning attacks injecting malicious content into cached responses.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CDN.*cache.*poison|web.*cache.*poison.*attack|Cloudflare.*cache.*poison|cache.*deception.*attack|CDN.*cache.*inject.*malicious)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "CDN Cache Poisoning Attack Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Edge Node Compromise Indicator",
    description: "Detects indicators of edge computing node compromise.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(edge.*node.*compromise|edge.*computing.*unauth.*exec|CDN.*edge.*function.*tamper|edge.*worker.*malicious.*exec|edge.*node.*backdoor.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Edge Computing Node Compromise Indicators",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1584"],
  },
];
