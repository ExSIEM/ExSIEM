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
    name: "External or Guest Account Took Company Data",
    description: "An account the record itself marks as external — a Microsoft guest UPN carrying #EXT#, UserType 2, a contractor or partner address — downloading, exporting, syncing or anonymously sharing company data. It does NOT claim the access was beyond the vendor's contract: nothing in a log says what a vendor was contracted to do. Whether a given external account is entitled to that data is the customer's tuning decision.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: five chains, every one of which needed the log to state
      // that the access was BEYOND THE VENDOR'S SCOPE or beyond their contract. No
      // system knows what a vendor was contracted to do; a contract is a document in
      // somebody's drawer, not a field in an audit record, and this product ingests no
      // vendor register. The premise did not exist on either side, so the rule was
      // unfirable by construction.
      //
      // What IS in the record is WHO: an external identity is marked as one. Microsoft
      // writes `#EXT#` into the guest's own UPN and `UserType: 2` on the event, Okta
      // names an actor in a domain that is not the tenant's. Measured on three real
      // records, all three reached nothing:
      //
      //   SignInLogs  userPrincipalName="contractor_acme.com#EXT#@corp.onmicrosoft.com"
      //                 userType="Guest" app="SharePoint Online"
      //   FileDownloaded  UserId="contractor_acme.com#EXT#@…" UserType=2
      //                 SourceFileName="customer-master-list.xlsx" SiteUrl="/sites/Finance"
      //   Okta  user.authentication.sso actor="vendor@partner-example.net" app="NetSuite"
      //
      // The second one is a contractor pulling the customer master list out of the
      // finance site, and nothing in the library said a word about it.
      //
      // RENAMED, because the old name promised a judgement the rule cannot make. It
      // reports what it can see: an external account took data. Whether that account
      // was entitled to is the customer's tuning decision, which is what the policy
      // bucket in the false-positive corpus is for.
      { field: "message", operator: "regex", value: "(?i)(#EXT#|userType[\"\\x27=:\\s]{1,4}\"?(?:guest|2)\\b|\\bisGuest[\"\\x27=:\\s]{1,4}\"?true|\\bB2B\\b|\\bguest[\\s_-]?(?:user|account|invit)|external[\\s_-]?(?:user|collaborat|identit)|\\bcontractor[\\s_-]?\\w{0,12}@|\\bvendor@|\\bpartner@)" },
      // A SIGN-IN ALONE IS NOT THE FINDING, and saying so is the honest boundary: a
      // guest authenticating is how a guest works, and a rule that alerts on it is a
      // rule that alerts on every shared document in the estate. The finding is the
      // external identity taking or spreading DATA — a download, an export, a sync, an
      // anonymous link — which is the record above that nobody read.
      { field: "message", operator: "regex", value: "(?i)(FileDownloaded|FileSyncDownloaded|\\bdownload|\\bexport|FileAccessed|\\bGetObject\\b|\\bcopied?\\b|\\bshared\\b|AnonymousLinkCreated|FileUploaded|\\bsync\\w{0,3}\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "An External Account Downloaded Company Data",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Advanced Authentication Attacks ──────────────────────────────────────
  {
    name: "OTP/TOTP Brute Force Attempt",
    description: "Detects brute forcing of time-based one-time password codes.",
    ruleType: "threshold",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Okta writes `user.mfa.factor.verify` with `INVALID_OTP_CODE` and the factor type. The threshold of 10 per user still gates the alert; the generic brute-force rules read passwords, not MFA factors.
      { field: "message", operator: "regex", value: "(?i)(INVALID_OTP_CODE|OTP[\\s_]?(?:code)?[\\s_]?(?:invalid|incorrect|mismatch)|factor[\\s:=\\\"]{1,4}[^\\n]{0,30}TOTP[^\\n]{0,80}(?:FAILURE|invalid|denied)|mfa[^\\n]{0,30}(?:factor[\\s_])?verify[^\\n]{0,40}FAILURE|totp[^\\n]{0,30}(?:fail|invalid|reject)|one[\\s_-]time[\\s_]password[^\\n]{0,30}(?:invalid|incorrect))" },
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
      // HPP is visible in the request itself, and a BACKREFERENCE is the only
      // way to say so: the same parameter name appearing twice in one query
      // string is the whole technique, and no list of literals can express it.
      // Merged with 'WAF Bypass via HTTP Parameter Pollution' because auth
      // bypass and WAF bypass are two consequences of one input, not two
      // detections -- the log line is identical either way. The gap between the
      // two occurrences is a FLAT bounded run, not a repeated group: the first
      // draft wrote `(?:[^&\s"]{0,50}&){0,4}`, which is a nested quantifier,
      // and isSafeRegexShape drops a condition it rejects SILENTLY -- the rule
      // shipped enabled with nothing to match on, and only a scenario found it.
      { field: "message", operator: "regex", value: "(?i)(\\b(\\w{2,20})=[^&\\s\"]{0,40}&[^\\s\"]{0,140}\\2=|(?:id|rule_?id|ruleId)[\\s:=\"\\']{1,4}921(?:1[238]0)\\b|ModSecurity[^\\n]{0,80}(?:Parameter Pollution|Multiple[\\s_-]?[Uu]rl[\\s_-]?[Ee]ncod)|HTTP[\\s_-]?Parameter[\\s_-]?Pollution)" },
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
    description: "Detects three or more high-severity endpoint-security verdicts against one host inside 30 minutes. The condition matches a single vendor alert; the threshold is what turns a stream of them into the finding.",
    ruleType: "threshold",
    conditions: [
      // A meta-rule: it must match ONE vendor alert so the threshold of 3 per host has something to count. The old pattern described the cluster instead of the member, so nothing ever reached the counter. Bounded to detection/prevention verdicts rather than any 'severity: high' line, because a vulnerability scan report would otherwise trip the threshold on its own.
      { field: "message", operator: "regex", value: "(?i)((?:AlertSeverity|SeverityName|ThreatSeverity|threat_severity)[\"'\\s:=]{1,4}\"?(?:critical|high|severe)\\b|\\b(?:Defender|CrowdStrike|SentinelOne|Cortex XDR|Carbon Black|Falcon|Trellix|Sophos)\\b[^\\n]{0,70}\\b(?:critical|high)[\\s_-]?severity\\b[^\\n]{0,60}(?:detect|prevent|block|quarantin|alert)|CEF:[^\\n]{0,140}\\|(?:9|10)\\|)" },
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
    description: "Microsoft 365's audit logging was switched off — the unified audit log for the whole tenant, a single mailbox's auditing, or the retention that keeps either. An intruder who turns this off first has no history to hide afterwards, and on a small business running M365 it is the only record of what happened.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: five prose chains about "application-level audit
      // logs" in the abstract — `app.*log.*tamper`,
      // `business.*app.*log.*clear`, `application.*audit.*trail.*modify`. No
      // application writes any of it, and the rule stood UNTESTED.
      //
      // RETARGETED to the application whose audit log a small business actually
      // has. Probed against real M365 audit records, all three of these were
      // MISS against the whole library:
      //
      //   Set-AdminAuditLogConfig  UnifiedAuditLogIngestionEnabled=False
      //   Set-Mailbox  Identity=ceo@corp.com  AuditEnabled=False
      //   Set-OrganizationConfig  AuditDisabled=$true
      //
      // The database and cloud audit surfaces are deliberately absent: they
      // belong to `Database Audit Log Disabled`, `Cloud Logging Disabled or
      // Deleted`, `AWS CloudTrail StopLogging`, `GCP Audit Log Disabled` and
      // `Azure Audit Log Cleared`, all of which already read them.
      { field: "message", operator: "regex", value: "(?i)(Set-AdminAuditLogConfig|UnifiedAuditLogIngestionEnabled|Set-OrganizationConfig[^\\n]{0,80}AuditDisabled|AuditEnabled[\"'\\s:=]{1,4}(False|\\$false)|AuditLogAgeLimit[\"'\\s:=]{1,4}0\\b|Remove-MailboxAuditLog)" },
      // Every one of those settings is also how it gets turned back ON, and the
      // remediation record names the setting it is fixing. Without this, fixing
      // the problem raises the alert for the problem.
      { field: "message", operator: "not_regex", value: "(?i)(UnifiedAuditLogIngestionEnabled[\"'\\s:=]{1,4}True|AuditDisabled[\"'\\s:=]{1,4}(False|\\$false)|AuditEnabled[\"'\\s:=]{1,4}(True|\\$true))" },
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
      // WHAT THIS REPLACED: five prose chains, one of which
      // (`database.*logging.*disable.*suspicious`) required the database to call
      // its own configuration change suspicious. Probed against the real
      // statements for MySQL, Oracle and PostgreSQL, it matched NONE of them.
      //
      // Read the STATEMENTS. Each is the product's own syntax for switching its
      // audit off, and every one was measured MISS against the whole library
      // before this rewrite.
      { field: "message", operator: "regex", value: "(?i)(general_log\\s*=\\s*['\"]?\\s*(OFF|0)\\b|audit_log_policy\\s*=\\s*['\"]?\\s*NONE|audit_trail\\s*=\\s*['\"]?\\s*(NONE|FALSE)\\b|\\bNOAUDIT\\s+\\w|ALTER\\s+SERVER\\s+AUDIT[^\\n]{0,60}STATE\\s*=\\s*OFF|pgaudit\\.log\\s*=\\s*['\"]?\\s*none|log_statement\\s*=\\s*['\"]?\\s*none|(TRUNCATE|DROP)\\s+TABLE\\s+[\\w.\"]{0,30}audit)" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Cisco writes the negated command — `no logging host 10.0.0.5` — and nothing else.
      // DET-28: `no logging console` / `no logging buffered` change only the device's LOCAL sinks; the
      // remote syslog keeps flowing. Only host / trap / on (all logging) stop forwarding.
      { field: "message", operator: "regex", value: "(?i)(network[^\\n]{0,20}device[^\\n]{0,20}syslog[^\\n]{0,20}stop|router[^\\n]{0,20}syslog[^\\n]{0,20}disabl|switch[^\\n]{0,20}logging[^\\n]{0,20}stop|\\bno[\\s_]logging[\\s_](?:host|trap|on)\\b|\\bno[\\s_]logging\\b[^\\n]{0,20}\\d{1,3}\\.\\d{1,3})" },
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
      // WHAT THIS REPLACED: five prose chains, every one asking CloudTrail to
      // describe the situation — `KMS.*key.*compromise.*indicator`,
      // `AWS.*KMS.*unusual.*caller`, `KMS.*key.*decrypt.*unusual.*volume`.
      // CloudTrail writes an eventName and request parameters. It has no
      // opinion about whether a caller is unusual.
      //
      // RETARGETED FROM DECRYPT VOLUME TO THE CONTROL PLANE, and that is the
      // substantive change. A busy application decrypts thousands of times a
      // day, so counting decrypts is a measure of business hours; what a
      // compromise actually looks like on a key is somebody changing who may
      // use it or switching it off. `PutKeyPolicy` can hand the key to every
      // principal on the internet in one call; `DisableKey` makes everything it
      // ever encrypted unreadable.
      //
      // `ScheduleKeyDeletion` is deliberately absent — `AWS KMS Key Deletion
      // Scheduled` and `AWS KMS Key Deleted` already read it, and both are
      // PROVEN. Measured in the same probe run rather than assumed.
      { field: "message", operator: "regex", value: "(?i)(\"?eventName\"?[\"'\\s:=]{1,4}(PutKeyPolicy|DisableKey|DisableKeyRotation|CancelKeyDeletion)\\b|\\bPutKeyPolicy\\b|\\bDisableKeyRotation\\b)" },
      // THERE IS DELIBERATELY NO SECOND CONDITION, and one was written before
      // it was removed. `(kms\.amazonaws\.com|\bkeyId\b|\bKMS\b)` sat here
      // to stop an IAM or S3 record naming a key becoming a KMS finding — and
      // the mutation that deleted it left the suite GREEN, because every branch
      // above is an AWS KMS API name. `PutKeyPolicy`, `DisableKeyRotation` and
      // `CancelKeyDeletion` exist in no other service, and no real line could
      // be found that passes condition 1 and would need rejecting here.
      //
      // Rather than prop it up with an invented line, it is gone. This is the
      // same call made for the hypervisor and appliance-admin negations: a
      // condition that cannot be exercised reads as protection and is not.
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
      // WHAT THIS REPLACED: five prose chains needing the log to name the
      // product AND the intent — `azure.*keyvault.*cert.*steal`,
      // `AKV.*certificate.*download.*unauth`. A Key Vault audit record is an
      // `operationName` and a `resultSignature`, and it does not spell "Azure
      // Key Vault" at all: the vault is in the resource id.
      //
      // Measured MISS against the whole library on all three real export
      // operations — CertificateGet, CertificateBackup and KeyExport — while
      // `Azure Key Vault Key Deleted` covers only the destruction case.
      //
      // `CertificateGet` is in here because for a Key Vault certificate the
      // GET returns the private key: reading it out IS the export.
      { field: "message", operator: "regex", value: "(?i)(operationName[\"'\\s:=]{1,4}(Certificate(Get|Backup|Download)|Secret(Get|Backup)|Key(Export|Backup))\\b|\\b(CertificateBackup|CertificateGet|SecretBackup|KeyExport|KeyBackup)\\b)" },
      // A vault that CREATES or updates material is doing its job, and a read
      // the vault REFUSED took nothing with it. Both carry the same operation
      // vocabulary as the export.
      { field: "message", operator: "not_regex", value: "(?i)(operationName[\"'\\s:=]{1,4}(Certificate|Secret|Key)(Create|Update|Import|Set|Delete|Recover)|resultSignature[\"'\\s:=]{1,4}(Forbidden|Unauthorized|BadRequest))" },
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
      // THE SAME DEFECT AS THE PER-USER VOLUME RULE, in a different pack: a threshold
      // of 100 per destination, in front of a pattern that required the proxy to have
      // already called the volume high, a spike, or an exfiltration. A proxy writes
      // ONE LINE PER REQUEST. Measured, both real records reached nothing:
      //
      //   squid    TCP_TUNNEL/200 8421 POST https://cdn-telemetry.example:443/upload
      //              HIER_DIRECT/203.0.113.50
      //   zscaler  action=Allowed url="https://files.example/upload" method=POST
      //              reqsize=2097152 dstip=198.51.100.44
      //
      // The pattern now matches one POST, which is what the counter needs a hundred
      // of, and the alert fires on the shape that matters: a hundred uploads to one
      // destination inside the window, grouped by that destination.
      //
      // THE BARE ACCESS-LOG BRANCH WAS REMOVED AFTER THE PROBE. A first version also
      // read `"POST /path HTTP/1.1"`, which is the shape a WEB SERVER writes for a
      // request arriving AT us — and measured, that made an inbound WordPress exploit
      // attempt (`"POST /wp-admin/admin-ajax.php?action=duplicator_download&file=
      // ../../../../wp-config.php" 200`) count toward an EGRESS rule. Somebody
      // attacking the website is not the website uploading data. What distinguishes an
      // egress record is that it names a destination the request is going TO: a URL
      // with a scheme, or an explicit method field beside one. The W3C/IIS proxy
      // spelling `cs-method POST` stays, because that is a forward-proxy log.
      { field: "message", operator: "regex", value: "(?i)(\\bPOST\\b[^\\n]{0,80}https?://|method[\"'=:\\s]{1,4}\"?POST\\b|cs-method[\\s=]{1,3}POST|\\bPUT\\b[^\\n]{0,80}https?://)" },
      // Not a POST to our own estate, and not the browser noise that is a POST in
      // name only. An internal destination is not an egress, and a telemetry or
      // update endpoint posting all day is a tuning decision rather than a finding —
      // which is what the policy bucket in the false-positive corpus is for.
      { field: "message", operator: "not_regex", value: "(?i)(https?://(?:10\\.|127\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.|localhost|[^\\n/]{0,40}\\.internal\\b|[^\\n/]{0,40}\\.local\\b)|\\b(?:ocsp|crl|safebrowsing|telemetry\\.microsoft|windowsupdate|login\\.microsoftonline)\\b|\\bbeacon\\.gif\\b|/csp-report\\b)" },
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

  // ── Privileged Command Execution ──────────────────────────────────────────
  {
    name: "Sudo Command Abuse on Linux",
    description: "Detects suspicious use of sudo for unauthorized privilege escalation on Linux.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sudo.*-l.*enumerate|sudo.*abuse.*gtfobins|sudo.*env.*escape|sudo.*ALL.*privesc|sudo.*NOPASSWD.*suspicious.*use|^[\\w.@-]{1,64} : [^\\n]{0,200}USER=root ; COMMAND=list(?:\\s|$))" },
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
    name: "PowerShell Remoting Used for Lateral Movement",
    description: "Detects PowerShell Remoting (WinRM) connections used for lateral movement.",
    ruleType: "threshold",
    conditions: [
      // `Enter-PSSession.*remote.*host`, `WinRM.*powershell.*remote.*exec` — five
      // prose chains asking PowerShell to explain that a session is lateral
      // movement. It writes the cmdlet. This reads the cmdlets and the WinRM
      // session event instead; `Get-Process` stays quiet, and counting distinct
      // destination hosts per user is left to the threshold, where it belongs.
      { field: "message", operator: "regex", value: "(?i)(New-PSSession|Enter-PSSession|Invoke-Command[^\\n]{0,60}-ComputerName|winrm[\\s_-]?session[\\s_-]?opened|wsman[^\\n]{0,30}(connect|shell)|PSRemoting)" },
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
      // Modelled on 'Legal Case Management System Unauthorized Access', which
      // is PROVEN and works because it names the PRODUCTS -- Clio, iManage,
      // NetDocuments. A vertical rule that says 'laboratory information system'
      // detects nothing, because no laboratory information system writes that
      // phrase about itself. Sunquest, Epic Beaker, STARLIMS and LabWare do
      // write their own names, and HL7 message types (ORU for a result, OML for
      // an order) are the wire format underneath all of them.
      { field: "message", operator: "regex", value: "(?i)((?:Sunquest|Epic[\\s_-]?Beaker|LabWare|STARLIMS|SoftLab|Orchard[\\s_-]?Harvest|Clinisys|LabVantage|SampleManager|\\bLIMS\\b)[^\\n]{0,70}(?:unauthori[sz]|access denied|\\bdenied\\b|bulk[\\s_-]?(?:export|download)|mass[\\s_-]?(?:export|download)|breach)|(?:lab(?:oratory)?[\\s_-]?(?:result|order|specimen)|biorepositor\\w{1,3})[^\\n]{0,50}(?:bulk|mass)[^\\n]{0,20}(?:export|download|extract)|\\bHL7\\b[^\\n]{0,40}\\b(?:ORU|OML)\\b[^\\n]{0,50}(?:unauthori[sz]|bulk|external))" },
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
    description:
      "Repeated authentication failures on a system that carries a classification marking — a SIPRNet or JWICS host, a banner line such as //SECRET//NOFORN or TS//SCI, or an access denial citing clearance level. The marking is the whole point: an ordinary failed password is already covered by the brute-force rules, and what raises this to critical is WHERE it happened.",
    ruleType: "threshold",
    conditions: [
      // WHAT THIS REPLACED, and why nothing could ever satisfy it. Five prose
      // chains — `classified.*system.*login.*fail`, `TOP.*SECRET.*access.*
      // denied` — each demanding that an authentication daemon describe its own
      // host's classification in a sentence. sshd writes "Failed password for
      // jdoe"; it does not add "on a classified system". Probed against two real
      // classified auth failures, this rule matched neither, and both raised only
      // the generic brute-force rules — the same alerts an ordinary workstation
      // failure raises, so the classified context was invisible at every stage.
      //
      // Two conditions, describing ONE event from two angles: the failure, and
      // the marking that says where it happened. That is the satisfiable shape;
      // a rule pairing two moments in time is the one that cannot fire.
      { field: "message", operator: "regex", value: "(?i)(fail\\w{0,3}[^\\n]{0,24}(password|login|logon|auth)|auth\\w{0,12}[\\s_-]?fail|access[\\s_-]?denied|invalid[\\s_-]?(user|credential)|clearance[^\\n]{0,24}mismatch|EventID[=: ]4625)" },
      // The marking. Real DoD and IC systems put these in the log: the network
      // names, the banner portion markings, and the clearance-mismatch denial
      // reason. A successful login on the same host stays quiet because the
      // first condition is not satisfied.
      { field: "message", operator: "regex", value: "(?i)(\\bSIPRN\\w{0,3}|\\bNIPRN\\w{0,3}|\\bJWICS\\b|//\\s?(TOP[\\s_-]?SECRET|SECRET|CONFIDENTIAL)\\s?//|\\bTS\\s?//\\s?SCI\\b|\\bNOFORN\\b|clearance[\\s_-]?level|classified[\\s_-]?(system|network|enclave|terminal))" },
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
      // Absorbed 'Classified System Network Boundary Violation', which covered the
      // same technique (T1048) at the same severity with prose chains. Two of
      // its branches did work and are carried over as bounded forms — high-side
      // to low-side, and an air-gap bridge — and the third fixes a real gap
      // rather than a duplicate: its `SIPRNet.*to.*NIPRNet.*transfer` demanded
      // the word "transfer" AFTER the network names, so the most recognisable
      // classified-boundary violation there is, `SIPRNet to NIPRNet file
      // movement blocked by cross domain guard`, matched NOTHING in the entire
      // library. Naming the two networks either side of a gap is the evidence;
      // what the sentence calls the movement is not.
      //
      // The two names must DIFFER, and be in the spilling direction. A first
      // draft matched any two of the three network names, which the same probe
      // caught firing on `authentication failure ... on JWICS terminal
      // jwics-ws-07` — one network named twice, an auth event, not a transfer.
      // High side to low side is the spill; writing up is not.
      { field: "message", operator: "regex", value: "(?i)(data[\\s_-]?spillage|cross[\\s_-]?domain[^\\n]{0,30}(solution|guard)[^\\n]{0,40}(reject|violat|bypass|deny)|(SECRET|CONFIDENTIAL)[^\\n]{0,40}(to|->)[^\\n]{0,20}(UNCLASS|PUBLIC|INTERNAL)|classification[^\\n]{0,30}(downgrade|violation|mismatch)|(label|marking)[^\\n]{0,30}(removed|downgraded|stripped)|(SIPRN|JWICS)\\w{0,3}[^\\n]{0,40}NIPRN|JWICS[^\\n]{0,40}SIPRN|high[\\s_-]?side[^\\n]{0,30}low[\\s_-]?side|air[\\s_-]?gap[^\\n]{0,24}(bridg|cross|jump)|\\bCDS\\b[^\\n]{0,24}bypass)" },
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
      // `software` AND `backdoor` ARE BOTH UBIQUITOUS. The first branch paired
      // them across 60 characters, and `SOFTWARE` is a Windows registry hive and
      // a path segment in half the estate while `Backdoor:` prefixes a large
      // share of every AV vendor's threat names. So
      // `Defender scanned C:\Program Files\Common Files\SOFTWARE\updater.exe and
      // found Backdoor:Win32/Emotet` — an ordinary endpoint detection — was
      // reported as a SIGNED UPDATE DELIVERING A SUPPLY-CHAIN PAYLOAD, at
      // critical. Replayed through the live pipeline; it fired.
      //
      // The trigger now has to name the artefact, not just the industry:
      // `signed <package|update|installer>`, or `software/firmware/driver
      // update` as adjacent words. A backslash is not in the separator class, so
      // a `…\SOFTWARE\updater.exe` path no longer reads as "software update".
      // Trims elsewhere pay for it — three verb lists lost their least
      // load-bearing alternative — because the pattern was 486 of 500 characters
      // and a rejected pattern disables the rule outright.
      { field: "message", operator: "regex", value: "(?i)((sign\\w{0,3}[^\\n]{0,20}(packag|updat|install)|(software|firmware|driver)[\\s_-]updat)[^\\n]{0,60}(backdoor|trojani[sz]ed|tamper|unexpected[\\s_-]?(hash|payload|artifac))|(hash|checksum|digest)[^\\n]{0,50}(differ|mismatch|not match)[^\\n]{0,60}(artifac|build|pipelin)|code[\\s_-]?signing[\\s_-]?cert\\w{0,7}[^\\n]{0,50}(stolen|compromis|revok)|(SolarWinds|SUNBURST|3CX|xz-utils)[^\\n]{0,50}(supply[\\s_-]?chain|backdoor|compromis)|(update[\\s_-]?server|build[\\s_-]?pipeline)[^\\n]{0,50}(compromis|poison))" },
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
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})7045\\b[^\\n]{0,100}\\bnew\\b[^\\n]{0,100}service|event[^\\n]{0,100}7045[^\\n]{0,100}service[^\\n]{0,100}install|windows[^\\n]{0,100}service[^\\n]{0,100}install[^\\n]{0,100}7045|7045[^\\n]{0,100}service[^\\n]{0,100}suspicious[^\\n]{0,100}path|\\bnew\\b[^\\n]{0,100}service[^\\n]{0,100}installed[^\\n]{0,100}7045)" },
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
      // sudo logs the REQUESTED command whether it runs or not, so a denial
      // carries `USER=root ... COMMAND=/bin/bash` word for word — and this rule
      // was reporting "Sudo Escalation to Root Shell" on attempts sudo refused.
      // Found in 2.1128.0 by a scenario written for the FAILURE rule next door:
      // both fired on one denied line, at high, saying opposite things. The
      // outcome is only ever in these words, never in the command.
      { field: "message", operator: "not_regex", value: "(?i)(user NOT in sudoers|is not allowed to execute|command not allowed|incorrect password attempts?|authentication failure|a password is required|no tty present)" },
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
    description: "Repeated failed administrator logins to an appliance's management plane — a firewall, router, switch or NAS console. These devices should see no failed admin login from outside at all, which is why three from one source in five minutes is enough. Read as three separate facts: an ADMIN subject, a FAILED authentication, and a DEVICE or management-plane marker.",
    ruleType: "threshold",
    conditions: [
      // WHAT THIS REPLACED, and it was close to inverted. Eleven prose branches
      // shared five of them verbatim with `Firewall Admin Login Failure`
      // directly below — same severity, same technique, same category — and
      // between them they FIRED on:
      //
      //   · a web application:  `Authentication failed: Invalid credentials for
      //     user jdoe` — via `Authentication.*failed.*Invalid`, an ordinary
      //     login typo raising a HIGH named for a firewall;
      //   · a printer:  `login denied - incorrect username or password for user
      //     guest` — via `incorrect.*username.*or.*password`;
      //   · vCenter SSO — via `failed.*to.*auth.*admin`, which
      //     `vSphere/ESXi Unauthorized Management API Access` already owns.
      //
      // and MISSED the two largest firewall vendors: Cisco ASA writes
      // `AAA user authentication Rejected : … user = admin` and PAN-OS writes
      // `auth-fail … failed authentication for user 'admin'`, neither of which
      // says "login". A rule named for firewalls that fires on a printer and
      // misses ASA is not a scoping problem, it is the wrong pattern.
      //
      // Condition 1: the subject is an ADMIN. This is what rejects the web app
      // and the printer — `user jdoe` and `user guest` are not administrators,
      // and no amount of failure vocabulary should make them one.
      { field: "message", operator: "regex", value: "(?i)((admin\\w{0,10}|\\broot\\b|superuser|privilege\\s+1[0-5]|\\benable\\b)[^\\n]{0,60}(login[\\s_-]?fail|fail\\w{0,2}[^\\n]{0,12}(login|sign[\\s_-]?in|authenticat)|login[^\\n]{0,10}denied|auth\\w{0,10}[\\s_-]?(fail|reject|denied)|denied[^\\n]{0,20}credential)|(login[\\s_-]?fail|authentication[\\s_-]?(failed|rejected)|auth[\\s_-]?fail)[^\\n]{0,60}(admin\\w{0,10}|\\broot\\b|superuser))" },
      // Condition 2: it happened on a DEVICE, named by the device. Vendor tokens
      // plus the management planes an appliance exposes — FortiOS writes
      // `ui="https(1.2.3.4)"`, Cisco writes `vty0`, Synology names `DSM`. This
      // is the condition the old rule did not have at all.
      //
      // Hypervisor markers are deliberately absent: hostd, vpxd and vSphere
      // belong to `vSphere/ESXi Unauthorized Management API Access`, and adding
      // them here would raise two highs for one rejected login.
      { field: "message", operator: "regex", value: "(?i)(devname=|logdesc=\"admin|%ASA-|%AAA-|%SEC_LOGIN|auth-fail|id=firewall|sonicwall|fortigate|fortios|pan-os|panorama|\\bmgd\\[|junos|pfsense|opnsense|mikrotik|routeros|unifi|\\bDSM\\b|\\bQTS\\b|truenas|\\bvty\\d|ui=\"?(https|ssh|telnet|console|jsconsole)|web[\\s_-]?ui|\\bconsole\\b|\\btelnet\\b)" },
      // THERE IS DELIBERATELY NO NEGATION, and it was written before it was
      // removed. `(?i)(\bsuccess|\blogged\s+in\b|\baccepted\b|status="?success)`
      // sat here against the same device accepting the administrator —
      // FortiOS writes the pair through one `status=` field, `success` against
      // `failed` — and checking which condition actually held those lines
      // showed all three were already rejected by condition 1: `Administrator
      // admin logged in successfully` carries no failure verb beside the admin
      // token, so nothing reached the negation. Eighth such guard this session,
      // and the first caught before it shipped rather than by a mutation.
      //
      // Each positive is exercised by a line the OTHER one accepts, which is
      // what makes both load-bearing: the web app and the printer are rejected
      // by condition 1 (`user jdoe`, `user guest` — not administrators) while
      // carrying failure vocabulary, and vCenter SSO is rejected by condition 2
      // while carrying `administrator` and a failure.
    ],
    ruleLogic: { threshold: 3, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Network Device Admin Login Failure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.001"],
  },
  // NOT A RULE: "Firewall Admin Login Failure" was WITHDRAWN in 2.1302.0. It sat
  // directly above this comment, immediately after
  // `Network Device Admin Login Failure`, and shared FIVE of its eleven
  // branches verbatim with it — same severity, same technique T1110.001, same
  // category. The difference was that this one ran at threshold 1, so a single
  // mistyped password raised a HIGH named for a firewall.
  //
  // Measured, it fired on a web application (`Authentication failed: Invalid
  // credentials for user jdoe`), on a printer (`login denied - incorrect
  // username or password for user guest`) and on vCenter SSO — and missed Cisco
  // ASA and PAN-OS, the two vendors whose name it carried. The surviving rule
  // was rewritten to require an ADMIN subject and a DEVICE marker, and now
  // matches all four firewall vendors and none of those three.
  // See RETIRED_RULE_NAMES.
  {
    name: "Windows Event 4663 - Sensitive File Access Audit",
    description: "Detects access to sensitive files where SACL auditing is enabled (EventID 4663).",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\b4663\\b[^\\n]{0,150}sensitive|event[^\\n]{0,150}4663[^\\n]{0,150}object[^\\n]{0,150}access|4663[^\\n]{0,150}file[^\\n]{0,150}access[^\\n]{0,150}audit|windows[^\\n]{0,150}file[^\\n]{0,150}access[^\\n]{0,150}4663)" },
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
    name: "Linux Ptrace Anti-Debug Detection Attempt",
    description: "Detects malware using ptrace system calls for anti-debugging or process injection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ptrace.*anti-debug|PTRACE_ATTACH.*suspicious|ptrace.*process.*inject|auditd.*ptrace.*unexpected|ptrace.*syscall.*malware|type=SYSCALL[^\\n]{0,60}arch=c000003e syscall=101 success=yes)" },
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
  // "AWS EC2 Snapshot Copied to Another Account" was WITHDRAWN here: the same finding
  // as `A Disk Image Was Shared Outside This AWS Account`, written a second time and
  // unable to fire. All five chains wanted the record to SAY the destination was
  // external — `copy.*external.*account`, `share.*another.*account`,
  // `cross.*account.*copy`, `exfil.*account` — and CloudTrail says no such thing. It
  // writes `ModifySnapshotAttribute` with the grantee's twelve-digit account id, or
  // `CopySnapshot` with a destination REGION; the judgement "external" is arithmetic
  // on the account id, which the surviving rule now does through the parser's
  // `grantee=`/`granteeSelf` markers. Two names for one finding is two chances to
  // argue about which alert is real while the copy is already gone.
  // Declared in RETIRED_RULE_NAMES.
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

  // ── Telemetry & Monitoring Bypass ─────────────────────────────────────────
  {
    name: "Sysmon Configuration Tampered",
    description: "Detects modifications to Sysmon configuration that would reduce detection coverage.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Sysmon's own event 16 says 'Sysmon config state changed' — the rule required the word modify.
      // DET-27: Sysmon event 16 fires on EVERY configuration change, including the approved deployment of a
      // stronger one. The rule now needs a weakening: uninstall, reset (-c --), a config loaded from a
      // user-writable path or an empty one, or the driver/service stopped.
      { field: "message", operator: "regex", value: "(?i)(sysmon[^\\n]{0,20}-u\\b|sysmon[^\\n]{0,20}uninstall|sysmon[^\\n]{0,20}-c\\s{1,4}--|sysmon[^\\n]{0,20}-c\\b[^\\n]{0,80}(?:\\\\Users\\\\Public\\\\|\\\\AppData\\\\|\\\\Temp\\\\|\\\\Downloads\\\\|/tmp/)|Sysmon[^\\n]{0,60}config[^\\n]{0,160}(?:\\\\Users\\\\Public\\\\|\\\\AppData\\\\|\\\\Temp\\\\|\\\\Downloads\\\\|/tmp/|empty|unauthori[sz]|reverted[\\s_]to[\\s_]default)|Sysmon[^\\n]{0,40}(?:driver|service)[^\\n]{0,30}(?:stop|unload))" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. `taskkill /F /IM velociraptor.exe` names the tool AFTER the verb; the rule required it before.
      { field: "message", operator: "regex", value: "(?i)(velociraptor[^\\n]{0,40}(?:kill|stop|disconnect|terminat)|(?:taskkill|kill|pkill|sc[\\s_]stop|systemctl[\\s_]stop)[^\\n]{0,40}velociraptor|DFIR[^\\n]{0,20}velociraptor[^\\n]{0,20}stop)" },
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
      // 2.1138.0 absorbed "Smart Contract Exploit Attempt" and "NFT Marketplace
      // Smart Contract Exploit". Both were duplicates of this rule, but between
      // them they named four things it did not read: integer overflow, an
      // unprotected initializer or upgrade path, and — from the NFT side — the
      // two primitives that actually drain a wallet. setApprovalForAll is the
      // approval an NFT phishing site asks for, and a replayed permit signature
      // is how an approval granted once is used again.
      { field: "message", operator: "regex", value: "(?i)(\\breentran\\w{2,4}\\b|flash[ _-]?loan[^\\n]{0,40}(attack|exploit|drain|manipulat)|oracle[^\\n]{0,30}manipulat|(smart[ _-]?contract|DeFi)[^\\n]{0,50}(drain|exploit|rug.?pull|unauthori[sz]ed)|\\bselfdestruct\\b[^\\n]{0,40}(call|invok)|\\bdelegatecall\\b[^\\n]{0,40}(untrusted|attacker|arbitrary)|(unlimited|infinite)[^\\n]{0,10}approval|integer[ _-]?(over|under)flow[^\\n]{0,30}contract|setApprovalForAll[^\\n]{0,90}(drain|attacker|phish|unauthori|unknown operator)|signature[ _-]?(replay|reuse))" },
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

  // ── Enterprise Communication Security ────────────────────────────────────
  {
    name: "VoIP PBX Toll Fraud Detected",
    description: "Detects toll fraud attacks on VoIP PBX systems generating fraudulent call charges.",
    ruleType: "threshold",
    conditions: [
      // Toll fraud starts as a registration attack and ends as a call bill, so
      // the rule reads both ends. Asterisk emits structured SecurityEvent
      // records -- InvalidAccountID, ChallengeResponseFailed -- and a 401 or
      // 403 on a REGISTER is the same event from the SIP trace. The
      // premium-prefix branch is deliberately narrow: satellite (88x) and the
      // West African ranges are where the money goes, and a longer list would
      // be a tariff table rather than a detection. The prefix branch was
      // rewritten once already: `\+?00?` beside a digit class is two optional
      // overlapping quantifiers, which isSafeRegexShape rejects as a ReDoS
      // shape -- and a rejected condition is dropped silently. The apply
      // tooling now asks the real predicate, so this was refused at write time
      // rather than discovered in a database three steps later.
      { field: "message", operator: "regex", value: "(?i)(SecurityEvent[\\s:=\"']{1,4}(?:InvalidAccountID|ChallengeResponseFailed|InvalidPassword|FailedACL|UnexpectedAddress)|(?:asterisk|freeswitch|freepbx|kamailio|opensips)[^\\n]{0,70}(?:failed to authenticate|no matching peer|wrong password|registration[^\\n]{0,30}fail)|SIP/2\\.0 (?:401|403|407)[^\\n]{0,60}REGISTER|\\bREGISTER\\b[^\\n]{0,60}SIP/2\\.0 (?:401|403)|(?:dialed|destination|dst)[^\\n]{0,30}(?:\\+|00)(?:88|2[1345])[0-9]{7,12}\\b)" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Asterisk writes `chan_sip.c: Registration from \"<sip:1001@...>\" failed ... - Wrong password`. The threshold of 20 per source still gates the alert; this only makes the pattern able to see a real failure.
      { field: "message", operator: "regex", value: "(?i)(chan_sip[^\\n]{0,80}(?:Wrong[\\s_]password|No[\\s_]matching[\\s_]peer|failed[\\s_]for)|Registration[^\\n]{0,80}failed[^\\n]{0,60}Wrong[\\s_]password|SIP/2\\.0[\\s_]40[13]\\b[^\\n]{0,60}(?:REGISTER|INVITE)|sip[^\\n]{0,40}REGISTER[^\\n]{0,40}(?:fail|unauthori[sz]|reject)|SIP[^\\n]{0,30}brute[\\s_-]?force|asterisk[^\\n]{0,60}SECURITY[^\\n]{0,40}(?:InvalidPassword|ChallengeResponseFailed))" },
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
    name: "Backup or Snapshot Protection Removed",
    description: "A snapshot, replication or retention schedule was switched off, deleted or set to keep nothing. This is the step that makes ransomware pay: the copies are not destroyed, the mechanism that CREATES them is, and by the time anyone looks for a restore point there is nothing to find. For a small business the backup is usually a NAS snapshot schedule — and Synology, QNAP and TrueNAS appeared nowhere in this library, whose backup rules name twelve enterprise products by hand.",
    ruleType: "pattern_match",
    conditions: [
      // The rule this replaces was five prose chains, every one of which
      // required the LOG to say the quiet part: `backup.*schedule.*modify.*
      // unauth`, `backup.*job.*disable.*suspicious`, `backup.*config.*change.*
      // suspicious`. A NAS disabling a snapshot schedule says none of those
      // words, and nothing in a 1,298-scenario corpus reached this rule — it
      // stood UNTESTED.
      //
      // Vendor-agnostic on purpose. The three backup rules beside this one name
      // veeam, acronis, commvault, networker, netbackup, rubrik, cohesity,
      // datto, backupexec, bacula, arcserve and shadowprotect by hand, and a
      // hard-coded vendor list is how coverage stops quietly — the lesson the
      // AI pack's header already records. This reads the CONCEPT, so a NAS
      // nobody thought of is covered on the day it ships.
      { field: "message", operator: "regex", value: "(?i)(snapshot|replicat\\w{0,4}|retention|version\\w{0,4}[\\s_-]?histor|recycle[\\s_-]?bin|previous[\\s_-]?version)" },
      // `backup` is deliberately NOT in the list above. "backup schedule
      // disabled" is already read by "Backup Service or Job Disabled or
      // Deleted" in pack02, and putting it here too would raise two alerts for
      // one event.
      //
      // `task` is QUALIFIED rather than bare, and gate 839 is why. That gate
      // takes a handful of short vendor tokens — ESC8, zmap, xmrig — buries
      // each inside a longer word in the carrier sentence "svc-xzmap1042-node7
      // completed a routine task", and asserts that no shipped regex fires on
      // it. A bare `\btask\b` fires on the carrier, so all seven assertions
      // went red at once on a branch that had nothing to do with any of those
      // tokens. It reads `replication task` and `snapshot job` now, which is
      // the only form the NAS logs use anyway.
      { field: "message", operator: "regex", value: "(?i)(schedul|polic\\w{0,3}|\\bplan\\b|\\bjob\\b|\\brule\\b|\\bsetting|(replicat\\w{0,4}|snapshot|sync|copy|protect\\w{0,3})[\\s_-]?task\\b)" },
      { field: "message", operator: "regex", value: "(?i)(disabl\\w{0,3}|delet\\w{0,3}|remov\\w{0,3}|suspend\\w{0,2}|purg\\w{0,3}|turn\\w{0,3}[\\s_-]?off|set[\\s_-]?to[\\s_-]?0\\b|\\b0\\s?(day|copies|version|snapshot))" },
      // The opposite direction, which uses all the same nouns: a schedule being
      // created, enabled or lengthened is somebody improving the recovery
      // position, and a completed run is the schedule working.
      // AND A DELETION ATTRIBUTED TO THE POLICY IS THE POLICY WORKING. This rule means
      // "the retention policy was deleted"; `Snapshot [daily-2026-10-01] of shared folder
      // [data] was deleted by [system] due to retention policy` reads the same to it —
      // snapshot noun, policy noun, delete verb — and that is a NAS doing what it was
      // configured to do, continuously, forever. Measured at 100/100 on the clean corpus,
      // found by a decoy written for a different rule in the same release.
      //
      // The separation is the construction, not the vocabulary: a deletion that names the
      // policy as its REASON ("due to", "as per", "according to") is expiry, while a
      // policy that is itself the OBJECT of the verb is the finding. Both scenarios this
      // rule is proven on — a schedule disabled, and retention wound down to zero — say
      // the latter and are untouched.
      { field: "message", operator: "not_regex", value: "(?i)(\\benabl\\w{0,3}|\\bcreated\\b|\\bre-?enabl|\\brestored\\b|\\bincreas\\w{0,3}|\\bextend\\w{0,2}|\\bcompleted\\b|\\bsucceeded\\b|\\bfailed\\b|\\bexpired\\s+normally|(?:due[\\s_-]to|as[\\s_-]per|according[\\s_-]to|\\bper)[\\s_-]{0,2}(?:the[\\s_-])?(?:retention|snapshot|backup|lifecycle|rotation)[\\s_-]?(?:polic\\w{0,3}|schedul\\w{0,2}|rule|window)|\\bexpir\\w{0,4}|aged[\\s_-]?out)" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. The broker states that the application segment was not matched and the user connected over a legacy protocol anyway.
      // DET-36: an unmatched application segment that the policy DENIED is ZTNA working. The unmatched
      // segment now counts only when the connection was allowed, connected or bypassed anyway.
      // DET-36: an unmatched application segment that the policy DENIED is ZTNA working. The unmatched
      // segment now counts only when the connection was allowed, connected or bypassed anyway.
      { field: "message", operator: "regex", value: "(?i)(ZTNA[^\\n]{0,30}bypass[^\\n]{0,30}legacy|zero[^\\n]{0,10}trust[^\\n]{0,20}bypass[^\\n]{0,20}legacy|ZTNA[^\\n]{0,20}policy[^\\n]{0,20}legacy|zero-trust[^\\n]{0,20}evade|ZTNA[^\\n]{0,20}policy[^\\n]{0,20}circumvent|bypassed[^\\n]{0,30}ZTNA[^\\n]{0,40}polic|application[\\s_]segment[^\\n]{0,20}not[\\s_]matched[^\\n]{0,80}\\b(?:allowed|permitted|connected|forwarded|bypass)|\\b(?:allowed|permitted|connected|bypass)[^\\n]{0,120}application[\\s_]segment[^\\n]{0,20}not[\\s_]matched)" },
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
    description: "A Conditional Access policy that would have blocked this sign-in is in report-only mode, so it did not. The estate believes the control is enforcing and it is not.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN TWICE. The first rewrite read `conditionalAccessStatus: failure`, and the
      // benign corpus refused it: error 53003, a non-compliant laptop blocked by Conditional
      // Access, is the control WORKING and happens all day. `notApplied` is just as ordinary —
      // it means no policy targeted that sign-in. Neither is a finding, and a single sign-in
      // record cannot tell an attacker's blocked attempt from a user's.
      //
      // What IS a finding is a policy that WOULD have blocked and did not, because it sits in
      // report-only: the estate believes it is protected and the sign-in went through. That is
      // `reportOnlyFailure` / `reportOnlyInterrupted`, and nothing else in the library reads it
      // — rule 940 reads the policy being DEMOTED to report-only, which is a different event.
      { field: "message", operator: "regex", value: "(?i)(conditional[^\\n]{0,20}access[^\\n]{0,30}(?:eval|evaluat)[^\\n]{0,20}fail|result[\\s:=\\\"]{1,4}reportOnly(?:Failure|Interrupted)|appliedConditionalAccessPolicies[^\\n]{0,160}reportOnly(?:Failure|Interrupted)|conditionalAccessStatus[\\s:=\\\"]{1,4}(?:unknownFutureValue|error)|CAP[^\\n]{0,20}evaluation[^\\n]{0,20}skip)" },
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
      // WHAT THIS REPLACED: five chains asking Atlassian to describe an administrator's
      // own actions as "unusual" or an "exfil". It does not; it records the permission
      // change. And this rule was one of THREE for the same finding on different
      // platforms — `Zendesk/ServiceNow Admin Privilege Abuse` and `Git Repository
      // Admin Access` — all three prose, all three firing on nothing. Measured against
      // five real records of somebody being made an administrator:
      //
      //   confluence  action=admin_permission_granted … values=["SYSTEM_ADMIN"]
      //   jira        action="User granted global permission" changedValues="[] -> [SYSTEM_ADMIN]"
      //   zendesk     change_description="Role changed from End user to Administrator"
      //   github      action=org.update_member user=bnorm permission=admin
      //   gitlab      action="change_access_level" from=Developer to=Owner
      //
      // NONE of the five reached any rule anywhere in the library. For a business that
      // runs on SaaS this is the privilege escalation that matters — an attacker with
      // one session does not need a domain controller, they need the admin tick-box in
      // the tool that holds the customer data — and nothing was watching it.
      //
      // The survivor is platform-neutral because the finding is. The other two are
      // withdrawn, declared in RETIRED_RULE_NAMES.
      { field: "message", operator: "regex", value: "(?i)(SYSTEM_ADMIN|SITE_ADMIN|\\badmin_permission_granted\\b|granted[\\s_-]+global[\\s_-]+permission|org\\.update_member|change_access_level|\\brole[\\s_-]?(?:chang|updat|set)\\w{0,3}[^\\n]{0,40}(?:admin|owner|maintainer|super)|(?:permission|access[\\s_-]?level|role)[\"'=:\\s]{1,4}\"?(?:admin|owner|maintainer|site[\\s_-]?admin|global[\\s_-]?admin)\\b|add(?:ed)?[\\s_-]+(?:to|as)[\\s_-]+(?:site[\\s_-]?admins?|org(?:anization)?[\\s_-]?admins?|administrators?)\\b)" },
      // Being made an administrator, not merely having been one. A record where an
      // existing admin does ordinary work names the role too — every Atlassian audit
      // line carries the actor's permissions — so the grant verb is required, and a
      // role being REMOVED is the opposite finding.
      //
      // THE BOUNDARIES ARE `(?:\b|_)` AND NOT `\b`, which cost one of the five records.
      // Confluence writes the action as `admin_permission_granted`, and `_` is a word
      // character — so `\bgrant` has no boundary to match on and the grant verb was
      // invisible in the one vendor spelling that puts it last. Measured: the Jira,
      // Zendesk, GitHub and GitLab records all fired and the Confluence one did not.
      // THE VERB HAS TO BE ATTACHED TO THE ROLE, which two of this batch's own decoys
      // proved: a bare verb list matched `action="Page updated" … actorPermissions=
      // "SYSTEM_ADMIN"` — an existing administrator editing a page, where the role is a
      // property of the ACTOR and not the thing that changed. Every Atlassian audit line
      // carries the actor's own permissions, so that shape is not rare, it is all of them.
      // Both orders are read because the vendors differ: Jira writes "granted global
      // permission", Confluence writes `admin_permission_granted`. The three action names
      // are self-sufficient, because `org.update_member` and `change_access_level` ARE
      // permission changes and need no verb beside them.
      { field: "message", operator: "regex", value: "(?i)((?:grant|chang|updat|promot|assign|\\badd(?:ed)?\\b|\\bset\\b|creat)\\w{0,4}[^\\n]{0,60}(?:SYSTEM_ADMIN|SITE_ADMIN|permission|access[\\s_-]?level|\\brole\\b)|(?:SYSTEM_ADMIN|SITE_ADMIN|permission|access[\\s_-]?level|\\brole\\b)[^\\n]{0,60}(?:grant|chang|updat|assign|promot|->)|org\\.update_member|change_access_level|admin_permission_granted)" },
      // `actorPermission` is excluded by name: it is Atlassian's key for WHO DID IT, not
      // for what changed. And the demotion separator is `[\s_=:-]` rather than `[\s_-]`,
      // which cost the other decoy — GitLab writes `to=Developer`, with an equals sign,
      // so a lowered access level read as a grant.
      { field: "message", operator: "not_regex", value: "(?i)(\\brevok|\\bremov|\\bdemot|\\bdowngrad|\\bdelet|->\\s*\\[?\\]|\\bto[\\s_=:-]+(?:End[\\s_-]?user|Guest|Viewer|Reporter|Developer|member|user)\\b|permission[\\s_=:\"\\']{1,4}(?:read|write|pull|push|triage)\\b|actorPermission)" },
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
  // "Firewall Zone Bypass via Tunneling" was WITHDRAWN here. Five wildcard prose
  // chains — `firewall.*zone.*bypass.*tunnel`, `tunnel.*through.*firewall.*zone`,
  // `zone.*policy.*bypass.*tunnel` — each requiring a firewall to report that its own
  // zone policy had been circumvented. A firewall logs what it permitted or denied;
  // the word "bypass" appears in its vocabulary only as a feature name.
  //
  // And every tunnelling technique a SIEM can actually see already has a rule that
  // reads the evidence rather than the conclusion: `DNS Tunneling Indicator`,
  // `DNS Tunneling over TXT/NULL Records`, `ICMP Tunneling / Covert Channel`,
  // `SSH Tunneling for Internal Pivoting`, `GRE Tunnel to Unexpected Destination`,
  // `IPv6 Tunneling over IPv4` and `Protocol Running on Non-Standard Port`. This rule
  // added a seventh name for the category and no evidence of its own.
  // Declared in RETIRED_RULE_NAMES.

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
      //
      // AND THE MIRROR HALF STILL COULD NOT FIRE, because it kept asking the switch to
      // agree that the change was wrong. Every mirror branch required one of
      // `unauthorised`, `unapproved`, `unexpected`, `no change ticket` or
      // `out-of-band` within seventy characters. No switch writes any of those about
      // its own configuration. Measured on the real records:
      //
      //   %SPANSESSION-5-CONFIGURED: monitor session 1 source interface Gi1/0/1 both
      //     destination interface Gi1/0/24 configured by admin from 10.0.0.31   → NOTHING
      //   erspan-id 101 source interface Gi1/0/5 destination ip 10.0.0.99 by netadmin → NOTHING
      //
      // so the promiscuous branch was carrying the whole rule, and somebody copying
      // every packet on a switch port — including the remote case, where ERSPAN sends
      // the copy to an address off the box — reached no rule at all.
      //
      // The qualifier is gone. A mirror session being CREATED is the finding; whether
      // it was approved is the customer's tuning decision, and that is what the policy
      // bucket in the false-positive corpus is for. What stays excluded is everything
      // that is not a new mirror: removing one, showing one, and a configuration
      // ARCHIVE or backup that merely contains the word.
      { field: "message", operator: "regex", value: "(?i)((monitor[\\s_-]?session|port[\\s_-]?mirror|mirroring|\\bSPAN\\b|RSPAN|ERSPAN|erspan-id)[^\\n]{0,80}(add|creat|configur|enabl|modif|\\bsource\\b|destination)|(promiscuous[\\s_-]?mode|\\bPROMISC\\b)[^\\n]{0,50}(enter|enabl|\\bset\\b)|entered[^\\n]{0,20}promiscuous|(mirror|span)[\\s_-]?(destination|session)[^\\n]{0,50}(unknown|rogue|unexpected))" },
      // The records that are not a tap being created. `no monitor session`, Cisco's
      // own removal spelling, is the REMEDIATION — alerting on somebody taking the
      // mirror away would report the fix as the attack.
      // The windows are 80 characters and BOTH word orders are read, which the
      // mutation pass forced. A switch's real removal event is
      // `%SPANSESSION-5-REMOVED: monitor session 1 source interface Gi1/0/1
      // destination interface Gi1/0/24 removed by admin` — the verb appears once
      // before the session and once at the very end, and a 40-character window
      // reached neither, so the first version of this clause did nothing and the
      // record was kept quiet only by the positive, which the gate then proved by
      // deleting this line and staying green.
      { field: "message", operator: "not_regex", value: "(?i)(\\bno[\\s_-]monitor[\\s_-]?session|(?:monitor[\\s_-]?session|port[\\s_-]?mirror|erspan)[^\\n]{0,80}(remov|delet|disabl|shutdown|torn[\\s_-]?down)|(remov|delet|disabl|teardown|torn)\\w{0,4}[^\\n]{0,60}(monitor[\\s_-]?session|port[\\s_-]?mirror|mirror[\\s_-]?session|erspan)|\\bshow[\\s_-]monitor|running-config|startup-config|config[\\s_-]?(backup|archive|saved)|left[^\\n]{0,20}promiscuous)" },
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
      // Absorbs `Living-off-the-Land Binary (LOLBin) Abuse`, retired into this
      // rule: same technique, threshold 1 on both, and every network branch it
      // had was already covered here at critical rather than high, so the pair
      // raised two alerts about one command line. Its two branches that were
      // NOT covered are carried across -- rundll32 driving a javascript: URI,
      // and wmic process call create, which is execution without any URL at
      // all.
      { field: "message", operator: "regex", value: "(?i)((regsvr32|mshta|rundll32|certutil|bitsadmin|msiexec|installutil|msbuild|cmstp|odbcconf|wmic|expand|forfiles|hh|ieexec|presentationhost|xwizard)(\\.exe)?[^\\n]{0,90}(https?://|\\\\\\\\[a-z0-9._-]{3,}\\\\|ftp://)|regsvr32[^\\n]{0,60}(/i:|scrobj\\.dll)|certutil[^\\n]{0,40}-(urlcache|decode|encode)\\b|bitsadmin[^\\n]{0,40}/transfer\\b|(mshta|rundll32)[^\\n]{0,40}(vbscript:|javascript:)|wmic[^\\n]{0,30}process[^\\n]{0,20}call[^\\n]{0,20}create)" },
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
  // "GenAI-Assisted Phishing Content Detected" was WITHDRAWN here. Five wildcard
  // prose chains asking a log to state that a message was WRITTEN BY A MODEL:
  // `AI.*generated.*phishing`, `GenAI.*phishing.*no.*typo`,
  // `machine.*generated.*phishing.*email`. No mail gateway publishes that verdict,
  // because none can — detecting machine-authored prose is an unsolved problem, and
  // the one heuristic the rule actually named ("no typos") describes most legitimate
  // business mail. The finding underneath is just phishing, which several rules read
  // on evidence the gateway does publish: the authentication result, the gateway's
  // own disposition, the attachment type, the subject claiming a thread the recipient
  // is already in. Whether a model helped write it changes nothing a responder does.
  // Declared in RETIRED_RULE_NAMES.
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

  // ── Network Access Control (NAC) ─────────────────────────────────────────
  {
    name: "RADIUS Server Authentication Anomaly",
    description: "Detects anomalous RADIUS authentication patterns indicating attack or misconfiguration.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. NPS writes event 6273 with a Reason Code; 16 is a credentials mismatch. The threshold of 10 per source still gates the alert.
      { field: "message", operator: "regex", value: "(?i)(\\b627[34]\\b[^\\n]{0,160}Network[\\s_]Policy[\\s_]Server|Reason[\\s_]Code[\\s:=\\\"]{1,4}(?:16|65|66|49)\\b|credentials[\\s_]mismatch|RADIUS[^\\n]{0,40}(?:Access-Reject|reject)|shared[\\s_]secret[^\\n]{0,30}(?:mismatch|invalid)|FreeRADIUS[^\\n]{0,60}(?:Login[\\s_]incorrect|Access-Reject)|radiusd[^\\n]{0,60}Login[\\s_]incorrect)" },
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
    name: "Cloud Provider Cryptomining Finding",
    description: "Detects AWS GuardDuty findings related to cryptocurrency mining activity.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed and rewritten. Every branch was prose needing GuardDuty and
      // CryptoCurrency and Mining as separate words in one line; GuardDuty does
      // not write English, it writes a finding TYPE --
      // CryptoCurrency:EC2/BitcoinTool.B!DNS -- and that string is the whole
      // detection. Broadened to the other two providers at the same time,
      // because the lane this rule occupies is a PROVIDER'S OWN VERDICT about
      // mining, and Defender and Security Command Center both emit one. The
      // miner itself, wherever it runs including inside a cloud VM, belongs to
      // `Cryptomining Activity`.
      { field: "message", operator: "regex", value: "(?i)(CryptoCurrency:(?:EC2|Lambda|ECS|EKS|Runtime|Kubernetes|S3)/[A-Za-z]{0,20}(?:BitcoinTool|CryptoMiner)|\\bBitcoinTool\\.[A-Z]\\b|Digital\\s+currency\\s+mining|(?:Malware|Execution)[\\s:_-]{1,4}(?:Cryptomining|Crypto[\\s_-]?mining)[^\\n]{0,40}(?:bad\\s+domain|detect|finding)|GuardDuty[^\\n]{0,60}CryptoCurrency)" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. UiPath writes `asset credential \"SAP_PROD_SVC\" retrieved by process ... outside its scheduled window`. The retrieval and the window are the finding; the rule wanted `credential steal`.
      // DET-16: a scheduled robot reading its own asset credential is how RPA works. Retrieval alone no
      // longer reads as theft; it needs the anomaly: unauthorised, outside the schedule, unusual, bulk, denied.
      { field: "message", operator: "regex", value: "(?i)((?:UiPath|Automation[\\s_]Anywhere|Blue[\\s_]Prism|Power[\\s_]Automate|\\bRobot\\b|\\bRPA\\b)[^\\n]{0,200}credential[^\\n]{0,120}(?:unauthori[sz]|outside[^\\n]{0,20}schedul|unusual|unexpected|anomal|bulk|denied)|credential[^\\n]{0,60}outside[^\\n]{0,30}(?:its[\\s_])?schedul|RPA[^\\n]{0,40}credential[^\\n]{0,30}(?:store|vault)[^\\n]{0,30}access[^\\n]{0,60}(?:unauthori[sz]|unusual|unexpected|denied))" },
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
