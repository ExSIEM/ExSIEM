/**
 * ExSIEM Out-of-Box Rules — pack 05 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK05: SeedRule[] = [
  // ── SaaS & Cloud Application Security ─────────────────────────────────────
  {
    name: "Salesforce Data Export by Non-Admin User",
    description: "Detects bulk data exports from Salesforce by users not authorized for data export operations.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Salesforce[^\\n]{0,100}bulk[^\\n]{0,100}export[^\\n]{0,100}non-admin|Salesforce[^\\n]{0,100}report[^\\n]{0,100}download[^\\n]{0,100}large|SFDC[^\\n]{0,100}data[^\\n]{0,100}export[^\\n]{0,100}unauthori[sz]ed|Salesforce[^\\n]{0,100}API[^\\n]{0,100}bulk[^\\n]{0,100}query[^\\n]{0,100}suspicious|EventType[\\s:=\\\"]{1,4}(?:ReportExport|BulkApi|MassDataExport)[^\\n]{0,200}NumberOfRecords[\\s:=\\\"]{1,4}\\d{4,})" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Salesforce Bulk Data Export by Unauthorized User",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },
  {
    name: "C2 or Exfiltration over a Chat Service Webhook",
    description: "Detects use of collaboration platform webhooks (Slack, Teams) to exfiltrate data out of the organization.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed to what it covers and made the survivor of the chat-carrier
      // family. It was called Slack / Teams while already reading Discord,
      // Telegram and Zapier, and it absorbs "C2 via Discord Webhook" and "C2
      // via Slack/Teams API", both prose. A draft went the other way round --
      // rewriting the Discord rule as the survivor -- and running it showed
      // THIS rule firing on the same three lines, PROVEN and with the better
      // pattern. Two tokens came across: Discord's channels API, which is the
      // same dead drop without the word webhook in the URL, and the office365
      // spelling of the Teams connector. A webhook endpoint exists so a MACHINE
      // can post into a channel with no user session, which is why commodity
      // stealers reach for it ahead of FTP and ahead of a hard-coded IP: TLS to
      // a domain no proxy blocks and no analyst questions. The webhook id is a
      // long number and the client is not a browser -- those two facts are the
      // rule.
      //
      // The pattern is written for BUDGET HEADROOM, not just correctness: the
      // previous 425-char version spent 17-22 of the 25ms ReDoS execution
      // budget on this machine and was REJECTED outright on the slower v86
      // validation host — an enabled rule that silently could not fire
      // (V86-001..004 external audit, finding V86-003). Two changes bought a
      // ~145x speedup with strictly wider detection: the quadratic
      // `[a-z0-9-]+\.webhook\.office\.com` prefix scan became the bare domain
      // literal (the domain IS the indicator; the subdomain proved nothing),
      // and the duplicated domain alternation of the id-branch and the
      // client-branch merged into one scan over `(id|client)` — every line the
      // old pattern matched still matches, and a Teams/Zapier webhook paired
      // with a scripted client now (correctly) matches too.
      // tests/correlation-regex-execution-budget.test.ts pins the margin.
      { field: "message", operator: "regex", value: "(?i)((hooks\\.slack\\.com|discord(app)?\\.com/api/(webhooks|v\\d{1,2}/channels)|outlook\\.office(365)?\\.com/webhook|webhook\\.office\\.com|api\\.telegram\\.org/bot|hooks\\.zapier\\.com)[^\\n]{0,200}(\\b\\d{6,}\\b|python-requests|curl/|Go-http-client|\\bpowershell|\\bWinHttp)|webhook[^\\n]{0,20}(\\bexfil|bulk[^\\n]{0,10}post))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Data Exfiltrated via Collaboration Webhook",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567"],
  },
  {
    name: "ServiceNow / JIRA Sensitive Ticket Viewed by Unauthorized User",
    description: "Detects access to high-sensitivity tickets (incident, security, HR) in ITSM platforms by users outside the expected group.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ServiceNow[^\\n]{0,100}sensitive[^\\n]{0,100}ticket[^\\n]{0,100}unauthori[sz]ed|JIRA[^\\n]{0,100}security[^\\n]{0,100}issue[^\\n]{0,100}unauthori[sz]ed[^\\n]{0,100}access|ITSM[^\\n]{0,100}ticket[^\\n]{0,100}classification[^\\n]{0,100}sensitive[^\\n]{0,100}wrong[^\\n]{0,100}user)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Sensitive ITSM Ticket Accessed by Unauthorized User",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Vulnerability Scanning & Patching ─────────────────────────────────────
  {
    name: "Vulnerability Scanner Running from Production Host",
    description: "Detects vulnerability scanning tools executing from production servers, which is abnormal and may indicate attacker reconnaissance.",
    ruleType: "pattern_match",
    conditions: [
      // UNSERVICEABLE AS NAMED, and measured rather than asserted. Every branch asks
      // the record to say the host was "production", which is a question about an asset
      // inventory this product does not hold — the same missing capability already named
      // for the home-country and asset/domain reference sets. A branch reading the
      // scanning BINARY executing was written and then REVERTED: the mutation pass showed
      // it changed nothing, because `Network Enumeration - nmap / Masscan` already owns
      // that event, and a second alert for one nmap run is the duplication the
      // multiplicity bench exists to prevent. What is left here is unreachable by design
      // until an inventory can say which host a scanner belongs on. Withdrawal candidate.
      { field: "message", operator: "regex", value: "(?i)(nessus.*prod.*server|openvas.*production.*host|tenable.*exec.*prod|qualys.*scanner.*unexpected.*host|nmap.*production.*server.*exec)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "Vulnerability Scanner Executed from Production Host",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595"],
  },

  // ── Zero Trust Network Access ──────────────────────────────────────────────
  {
    name: "ZTNA Micro-Segment Bypass Attempt",
    description: "Detects attempts to access resources across micro-segmentation boundaries without proper ZTNA authorization.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(micro.*segment.*bypass|ZTNA.*unauthori[sz]ed.*segment|east.*west.*traffic.*policy.*violation|lateral.*movement.*ztna.*block|zero.*trust.*segment.*access.*denied)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "source_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "ZTNA Micro-Segmentation Bypass Attempt",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021"],
  },
  {
    name: "Non-Compliant Device Allowed to Sign In",
    description:
      "A sign-in SUCCEEDED from a device the management platform has answered as non-compliant — unmanaged, unpatched, unencrypted or jailbroken. The point is not the device's score, which nothing logs; it is that the door opened anyway, which means either no Conditional Access policy requires compliance or the one that does is in report-only mode. Entra states it as `deviceDetail.isCompliant: false`, Intune as `complianceState: noncompliant`, Jamf and Workspace ONE in their own words.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED, and why the rename. Five prose chains —
      // `device.*trust.*score.*low`, `ZTA.*device.*score.*critical` — waiting for a
      // numeric trust score to appear in a log with the word "low" beside it.
      // NOTHING publishes that: Entra, Intune, Jamf and Workspace ONE all publish a
      // BOOLEAN, and this product computes no score of its own, so the rule's
      // premise did not exist on either side.
      //
      // MEASURED against the whole library: an Entra sign-in that succeeded with
      // `deviceDetail.isCompliant: false` raised NOTHING. Not this rule, not the
      // risky-sign-in rules (the risk level was `none` — an unmanaged laptop with
      // the right password is not a risky sign-in), not Conditional Access (the
      // sign-in was allowed). A machine nobody manages had just read the mail.
      //
      // The parser had to carry the flag first: it lived only in the raw document,
      // so the fact resolved for a customer POSTing JSON and not for one shipping
      // the same sign-ins by syslog.
      //
      // IT MUST HAVE SUCCEEDED. A non-compliant device that Conditional Access
      // BLOCKED is the control working, and that is the commonest shape of this
      // record by far — alerting on it would bury the one that got through.
      { field: "message", operator: "regex", value: "(?i)(deviceCompliant[\"':=\\s]{1,4}\"?false|isCompliant[\"':=\\s]{1,4}\"?false|complianceState[\"':=\\s]{1,4}\"?(?:noncompliant|non_compliant|not_?compliant)|device[\\s_-]?(?:compliance|posture)[\"':=\\s]{1,4}\"?(?:fail|failed|noncompliant)|\\bjailbroken[\"':=\\s]{1,4}\"?true|\\brooted[\"':=\\s]{1,4}\"?true)" },
      { field: "message", operator: "regex", value: "(?i)(^OK sign-in|sign[\\s_-]?in[\\s_-]?success|\\bsucceeded\\b|\\bSUCCESS\\b|logged[\\s_-]?in|\\bgranted\\b|conditionalAccessStatus[\"':=\\s]{1,4}\"?success)" },
      { field: "message", operator: "not_regex", value: "(?i)(^FAILED sign-in|\\bblocked\\b|\\bdenied\\b|errorCode[\"':=\\s]{1,4}\"?53003|conditionalAccessStatus[\"':=\\s]{1,4}\"?failure|\\bremediat|\\bquarantin)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Non-Compliant Device Signed In Successfully",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Windows Kernel & Driver Threats ───────────────────────────────────────
  {
    name: "Windows Kernel Exploit Attempt",
    description: "Detects known Windows kernel privilege escalation exploits including EternalBlue derivatives and common local privilege escalation CVEs.",
    ruleType: "pattern_match",
    conditions: [
      // Dropped EternalBlue and MS17-010. They belong to the SMB rule named for
      // them — EternalBlue is a remote SMB exploit, not a local kernel privilege
      // escalation, and the description's claim about "EternalBlue derivatives"
      // was doing the work the pattern could not. What is left is the local
      // privesc set: HiveNightmare, SpoolFool, PrintNightmare, win32k, ntoskrnl.
      { field: "message", operator: "regex", value: "(?i)(CVE-2021-36934|HiveNightmare|SeriousSAM|CVE-2022-21999|SpoolFool|PrintNightmare|CVE-2021-34527|win32k[^\\n]{0,40}(privilege|escalat|exploit)|ntoskrnl[^\\n]{0,40}exploit|kernel[^\\n]{0,30}exploit[^\\n]{0,30}(privilege|escalat)|\\bKASLR\\b[^\\n]{0,30}bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Windows Kernel Exploit Attempt Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1068"],
  },
  {
    name: "Windows Kernel Callback Manipulation",
    description: "Detects rootkits or security bypass tools manipulating Windows kernel callbacks (PsSetCreateProcessNotifyRoutine) to evade security software.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. Not a duplicate of Windows Kernel Exploit Attempt, which
      // reads named CVEs -- this is EDR blinding, and the two go together in
      // that order. The old chain wanted "kernel .* callback .* remove" on one
      // line. What actually happens is a signed but vulnerable driver being
      // loaded so its arbitrary kernel write can strip the notification
      // callbacks an EDR registered. The first draft matched those API names on
      // sight, and a benign decoy caught it immediately: a healthy sensor logs
      // PsSetCreateProcessNotifyRoutine when it REGISTERS its callback at boot,
      // which is the opposite event. The API name now has to arrive with a
      // removal verb on one side or the other. PsRemoveLoadImageNotifyRoutine
      // stays bare because removal is the whole of its name. The driver list is
      // the bring-your-own-vulnerable-driver set actually used for this --
      // RTCore64 from MSI Afterburner, DBUtil_2_3 from a Dell update utility,
      // gdrv from Gigabyte, mhyprot2 from an anti-cheat -- each legitimately
      // signed, which is the point of choosing them. The phrase "blinded EDR"
      // and one driver name, viragt64, were dropped to fit the shape gate's
      // 500-character cap; the kernel-callback-removed branch below already
      // reads that event in the words a sensor uses for it.
      { field: "message", operator: "regex", value: "(?i)((Ps(Set(Create(Process|Thread)|LoadImage))NotifyRoutine|ObRegisterCallbacks|CmRegisterCallback)[^\\n]{0,40}(remov|unregist|strip|patch|zero|tamper|disabl)|(remov|unregist|strip|patch|disabl)\\w{0,3}[^\\n]{0,40}(Ps(Set|Remove)\\w{0,26}NotifyRoutine|ObRegisterCallbacks|CmRegisterCallback)|PsRemoveLoadImageNotifyRoutine|\\b(RTCore64|DBUtil_2_3|gdrv|mhyprot2|iqvw64e|WinRing0x64|truesight|aswArPot)\\.sys\\b|(kernel|EDR|driver)[^\\n]{0,30}callback[^\\n]{0,30}(remov|unregist|strip|patch|zero)|\\bBYOVD\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Windows Kernel Callback Manipulation Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1014"],
  },
  {
    name: "Driver Signature Enforcement Disabled",
    description: "Detects disabling of Windows Driver Signature Enforcement (DSE) which allows loading of unsigned or malicious kernel drivers.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(bcdedit.*nointegritychecks.*yes|bcdedit.*testsigning.*on|DSE.*disabled|driver.*signature.*enforcement.*off|ci\\.dll.*tamper|\\bDSEFix)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Driver Signature Enforcement Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1553.006"],
  },
  {
    name: "Windows ETW (Event Tracing) Patched or Disabled",
    description: "Detects patching of ETW (Event Tracing for Windows) to blind logging infrastructure and evade detection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bETW\\b.*patch|EtwpNotificationThread.*tamper|NtTraceControl.*bypass|\\bETW\\b.*tracing.*disabled.*process|EventWrite.*patch|ntdll.*\\betw\\b.*null)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "ETW Event Tracing Patched to Blind Logging",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.006"],
  },

  // ── Windows Security Feature Bypass ───────────────────────────────────────
  {
    name: "PPL (Protected Process Light) Bypass",
    description: "Detects attempts to bypass Windows Protected Process Light protections to access LSASS or security software processes.",
    ruleType: "pattern_match",
    conditions: [
      // Kept the three real tokens it already had (PPLdump, PPLKiller, mimidrv.sys) and
      // replaced the prose branches with the vulnerable drivers actually loaded to
      // strip PPL. Bring-your-own-vulnerable-driver is how this is done in practice:
      // the signed driver is loaded legitimately and then used to clear the
      // protection bit, so the driver NAME is the observable, not the phrase
      // "PPL bypass".
      // `RunAsPPL` set to zero was absent, and it is the one-line way LSA
      // protection is turned off — `reg add … /v RunAsPPL /t REG_DWORD /d 0`,
      // the documented step before an LSASS dump. Everything here read either a
      // vulnerable DRIVER by name or a product's own verdict that protection
      // had been "stripped"; the registry write that does it leaves neither.
      // The value must be zero for the same reason as above: setting it to 1 is
      // the hardening.
      { field: "message", operator: "regex", value: "(?i)(\\bPPLdump\\b|\\bPPLKiller\\b|\\bPPLBlade\\b|\\bmimidrv\\.sys|\\bRTCore64\\.sys|\\bDBUtil_2_3\\.sys|\\bdbutildrv2\\.sys|\\bgdrv\\.sys|\\bPROCEXP15[0-9]\\.sys|\\bkprocesshacker\\.sys|_PS_PROTECTED_SIGNER|Protected[\\s_-]?Process[\\s_-]?Light[^\\n]{0,40}(bypass|disabl|strip|unprotect|remov)|(lsass|PPL)[^\\n]{0,40}protection[^\\n]{0,30}(removed|stripped|disabled|cleared)|RunAsPPL[^\\n]{0,40}(0x0{1,8}\\b|\\bDWORD\\s*\\(0\\)|=\\s*0\\b|\\s0$))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Protected Process Light (PPL) Bypass Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.001"],
  },
  {
    name: "Credential Guard Bypass Attempt",
    description: "Detects attempts to bypass Windows Credential Guard which protects NTLM hashes and Kerberos tickets.",
    ruleType: "pattern_match",
    conditions: [
      // `LsaCfgFlags` is the registry value that actually controls Credential
      // Guard, and the rule named for it could not see it. The WDigest key
      // (`UseLogonCredential`) was here; the one belonging to the feature in the
      // rule's own title was not, so the branch that was left had to wait for a
      // product to say "Credential Guard disabled" — which a registry write
      // does not. Measured MISS on `LsaCfgFlags` set to 0 by reg.exe.
      //
      // The VALUE is required, and required to be zero. LsaCfgFlags is 1
      // (enabled with UEFI lock) or 2 (enabled without) when the feature is on;
      // 0 is the only setting that turns it off. Alerting on the key alone would
      // fire on the hardening that switches it ON, which is the direction this
      // rule exists to protect.
      { field: "message", operator: "regex", value: "(?i)(Credential.*Guard.*bypass|WDigest.*authentication.*enabled|UseLogonCredential.*1|CredentialGuard.*disabled|wdigest.*cleartext.*enable|LsaCfgFlags[^\\n]{0,40}(0x0{1,8}\\b|\\bDWORD\\s*\\(0\\)|=\\s*0\\b|\\s0$))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Windows Credential Guard Bypass Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1556.002"],
  },
  {
    name: "Windows Defender Application Control (WDAC) Bypass",
    description: "Detects techniques used to bypass Windows Defender Application Control (WDAC/Device Guard) policies.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. CodeIntegrity 3077 states the violation and that the policy is in audit mode, which is the control not enforcing.
      // DET-11: a Code Integrity policy violation that ENFORCEMENT blocked is the control working, not a bypass.
      // The bare `Code Integrity ... violated ... policy` branch now requires audit mode or an allowed load.
      { field: "message", operator: "regex", value: "(?i)(WDAC[^\\n]{0,30}bypass|Device[^\\n]{0,10}Guard[^\\n]{0,20}bypass|regsvr32[^\\n]{0,20}wdac[^\\n]{0,20}bypass|msbuild[^\\n]{0,20}WDAC[^\\n]{0,20}bypass|WDAC[^\\n]{0,20}policy[^\\n]{0,20}circumvent|WDAC[^\\n]{0,30}audit[\\s_-]?mode|Code[\\s_]Integrity[^\\n]{0,160}violated[^\\n]{0,40}polic[^\\n]{0,80}(?:audit[\\s_-]?mode|allowed[\\s_]to[\\s_](?:run|load)|would[\\s_]have[\\s_]been[\\s_]blocked))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Windows Defender Application Control Bypassed",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1553.001"],
  },

  // ── Scripting Language Abuse ───────────────────────────────────────────────
  {
    name: "Malicious JScript / VBScript Execution",
    description: "Detects execution of JScript or VBScript files from suspicious locations or spawning unusual child processes.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wscript.*AppData.*\\.js|wscript.*Temp.*\\.vbs|cscript.*Downloads.*\\.jse|wscript.*http|cscript.*\\.wsf.*download|WScript\\.Shell.*Run.*hidden)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Malicious JScript/VBScript Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.007"],
  },
  {
    name: "Python / Perl Used as Attack Tool on Windows",
    description: "Detects Python or Perl interpreters executing network operations, downloads, or privilege escalation on Windows endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((\\bpython|\\bpython3|python\\.exe|perl\\.exe)[^\\n]{0,100}(socket\\.connect|urllib[^\\n]{0,100}open[^\\n]{0,100}http|subprocess[^\\n]{0,100}shell|os\\.system[^\\n]{0,100}cmd|pty\\.spawn|reverse[^\\n]{0,100}shell))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Scripting Interpreter Used for Attack on Windows",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.006"],
  },
  {
    name: "Node.js / npm Script Used for Malicious Execution",
    description: "Detects Node.js execution of network reverse shells, credential scrapers, or privilege escalation scripts.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(node.*-e.*require.*net.*connect|node.*reverse.*shell|npm.*preinstall.*malicious|package\\.json.*preinstall.*exec|node.*child_process.*exec.*suspicious)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Node.js Used for Malicious Script Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.007"],
  },

  // ── Cloud Native Attack Paths ──────────────────────────────────────────────
  {
    name: "AWS STS Assume Role Chaining",
    description: "Detects excessive AssumeRole calls chaining through multiple roles, a technique for privilege escalation in AWS.",
    ruleType: "threshold",
    conditions: [
      { field: "source", operator: "contains", value: "amazonaws.com" },
      // `assumerole` with no trailing boundary also matches the PARAMETER NAME
      // `assumeRolePolicyDocument`, which CreateRole carries. A CI runner is
      // itself an assumed role, so it satisfied the other half of this pattern
      // on every role it created, and a Terraform apply counted each one toward
      // the window. Same defect and same fix in
      // `AWS IAM Role Chaining for Privilege Escalation`; both were found from a
      // benign decoy written for the root-ARN work.
      { field: "message", operator: "regex", value: "(?i)(assumerole\\b[^\\n]{0,400}type[^\\n]{0,8}assumedrole|type[^\\n]{0,8}assumedrole[^\\n]{0,400}assumerole\\b)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "AWS AssumeRole Chain Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
  },
  {
    name: "AWS KMS Key Deletion Scheduled",
    description: "Detects scheduling of AWS KMS key deletion which would render encrypted data permanently inaccessible.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "amazonaws.com" },
      { field: "message", operator: "regex", value: "(?i)(ScheduleKeyDeletion|kms.*key.*deletion.*scheduled|KMS.*PendingDeletion|DeleteAlias.*kms)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "AWS KMS Encryption Key Deletion Scheduled",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
  },
  {
    name: "AWS Organizations SCP Removed",
    description: "Detects removal of Service Control Policies (SCPs) from AWS Organizations which removes guardrails across all accounts.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten, and absorbs "AWS Organizations Service Control Policy
      // Bypass" -- two critical rules for one event, one of them pure prose and
      // this one already half-right. A service control policy is the only thing
      // in AWS an account administrator cannot override; detaching one is how a
      // compromised member account gets permission to do what the organisation
      // forbade. CloudTrail names the call, so the call is the rule:
      // DetachPolicy, DeletePolicy and UpdatePolicy against
      // organizations.amazonaws.com, plus DisablePolicyType, which turns SCP
      // enforcement off for the whole root at once and is the loudest of the
      // four. LeaveOrganization is here because leaving IS the bypass -- an
      // account outside the organisation has no SCP above it at all.
      { field: "message", operator: "regex", value: "(?i)((DetachPolicy|DeletePolicy|UpdatePolicy|DisablePolicyType|LeaveOrganization|RemoveAccountFromOrganization)[^\\n]{0,120}organizations\\.amazonaws|organizations\\.amazonaws[^\\n]{0,120}(DetachPolicy|DeletePolicy|UpdatePolicy|DisablePolicyType|LeaveOrganization)|SERVICE_CONTROL_POLICY[^\\n]{0,60}(detach|delete|disabl|remov)|(service[\\s_-]?control[\\s_-]?polic|\\bSCP\\b)[^\\n]{0,50}(detach|delet|remov|disabl|bypass|no longer)|guardrail[^\\n]{0,30}(remov|disabl|bypass))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "AWS Organizations SCP Guardrail Removed",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "GCP Service Account Impersonation",
    description: "Detects GCP service account impersonation via iamcredentials.generateAccessToken used to escalate privileges.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "regex", value: "(?i)(googleapis\\.com|^gcp$|google.?cloud)" },
      { field: "message", operator: "regex", value: "(?i)(generateAccessToken.*service.*account|iamcredentials.*impersonat|service.*account.*key.*impersonate|gcloud.*impersonate.*service-account)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "GCP Service Account Impersonation Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
  },
  {
    name: "Cloud Secrets Manager Bulk Retrieval",
    description: "Detects bulk retrieval of secrets from AWS Secrets Manager, Azure Key Vault, or GCP Secret Manager indicating a compromised identity.",
    ruleType: "threshold",
    conditions: [
      // NAMED "Cloud", READ ONLY AWS. GCP writes
      // `SecretManagerService.AccessSecretVersion` and Azure writes a Key Vault
      // secret read; neither contains `GetSecretValue`, so a GCP Secret Manager
      // retrieval reached nothing at all. 2.1402.0 withdrew the AWS-only duplicate
      // ("AWS Secrets Manager Mass Retrieval") into this rule, which makes covering
      // the other two providers this rule's job rather than a nicety.
      // DET-25: the service name (secretmanager.googleapis.com, vault.azure.net) and GCP's GetSecret are
      // METADATA, and CreateSecret/ListSecrets/SecretPurge are not retrieval — ten of them counted as a bulk
      // read. Only provider methods that return a secret VALUE count now: AWS GetSecretValue /
      // BatchGetSecretValue, GCP AccessSecretVersion, Azure SecretGet — and only when they succeeded.
      { field: "message", operator: "regex", value: "(?i)(\\bGetSecretValue\\b|\\bBatchGetSecretValue\\b|SecretManagerService\\.AccessSecretVersion|\\bAccessSecretVersion\\b|operationName[\\\"'\\s:=]{1,4}SecretGet\\b|Microsoft\\.KeyVault/vaults/secrets/(?:read|getSecret)/action|keyvault[^\\n]{0,40}secret[^\\n]{0,30}(?:\\bget\\b|\\bread\\b|retriev)|secretsmanager[^\\n]{0,40}(?:bulk|mass)|SecretManager[^\\n]{0,40}access[^\\n]{0,40}multiple)" },
      { field: "message", operator: "not_regex", value: "(?i)(\\\"errorCode\\\"\\s{0,2}:|\\bAccessDenied(?:Exception)?\\b|PERMISSION_DENIED|\\\"resultType\\\"\\s{0,2}:\\s{0,2}\\\"Fail)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Bulk Cloud Secrets Retrieval Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555"],
  },

  // ── CI/CD Pipeline Attacks ─────────────────────────────────────────────────
  {
    name: "Dependency Confusion Attack",
    description: "Detects installation of private package names from public registries, indicating a dependency confusion attack.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "Open Source Package Dependency
      // Confusion" -- two prose chains, one technique. The attack is an internal
      // package name resolving from the PUBLIC registry, and a package manager says
      // so: it prints the registry it fetched from. That is the observable, not the
      // phrase "dependency confusion supply chain".
      { field: "message", operator: "regex", value: "(?i)(dependency[\\s_-]?confusion|namespace[\\s_-]?confusion|(internal|private|scoped)[\\s_-]?(package|module|artifact)[^\\n]{0,70}(public[\\s_-]?registr|registry\\.npmjs\\.org|pypi\\.org|repo1\\.maven\\.org)|(registry\\.npmjs\\.org|pypi\\.org)[^\\n]{0,70}(internal|private)[\\s_-]?(package|scope|namespace)|resolved[^\\n]{0,60}(public|upstream|registry\\.npmjs\\.org|pypi\\.org|repo1\\.maven\\.org)[^\\n]{0,40}instead of[^\\n]{0,40}(internal|private|local))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Dependency Confusion Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.001"],
  },
  {
    name: "Pipeline Poisoning via Pull Request",
    description: "Detects CI/CD pipeline poisoning where a pull request modifies workflow files to execute malicious code during the build.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(PR.*modify.*workflow.*file|\\.github.*workflows.*modified.*untrusted|pipeline.*yaml.*modified.*fork|Jenkinsfile.*modified.*PR|CI.*workflow.*tampered)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "CI/CD Pipeline Poisoning via PR",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.002"],
  },

  // ── Insider Threat - Financial ─────────────────────────────────────────────
  {
    name: "Unauthorized Discount or Price Override",
    description: "Detects employees applying unauthorized discounts, price overrides, or refunds above their approval threshold in financial systems.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(discount.*override.*exceed|price.*manual.*adjust.*unauthori[sz]ed|refund.*exceed.*threshold|approval.*limit.*exceeded.*override)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Unauthorized Financial Override Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Ghost Employee or Vendor Creation",
    description: "Detects creation of employee or vendor records immediately followed by payment transactions, indicating ghost payee fraud.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(new.*vendor.*created|new.*employee.*added|payee.*created)" },
      { field: "message", operator: "regex", value: "(?i)(payment.*issued|invoice.*approved|payroll.*added|transfer.*new.*vendor)" },
    ],
    ruleLogic: { threshold: 1, sequenceMaxGapMinutes: 60 },
    timeWindowMinutes: 120,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Ghost Employee/Vendor Fraud Pattern Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1078"],
    // DISABLED: this rule's selectivity lives in a ruleLogic key the flat-AND
    // correlator does not implement (sequenceMaxGapMinutes / deviation /
    // baselineDays), so it was evaluating ONLY its flat conditions at
    // threshold 1 — firing a multi-stage-attack alert from a single event that
    // matched just the first stage. Per the SeedRule contract above, rules whose
    // narrowing logic has no reader ship disabled rather than assert a chain
    // nobody observed. Re-enable when sequence/baseline support lands.
    isEnabled: false,
  },
  {
    name: "Excessive After-Hours Financial Transactions",
    description: "Detects unusually high volume of financial transactions processed outside business hours by a single employee.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(transaction.*after.*hours|payment.*processed.*night|financial.*transaction.*weekend|SAP.*financial.*entry.*off.*hours)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 120,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Excessive After-Hours Financial Transactions",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Geolocation & Travel Anomalies ────────────────────────────────────────
  {
    name: "Login Velocity Too High for Physical Travel",
    description: "Detects sequential logins from geographically distant locations within a timeframe impossible for physical travel.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A SIEM cannot compute this from one line -- it needs
      // two sign-ins and a distance -- but the identity provider ALREADY DOES, and
      // publishes the verdict as a named risk event. Reading Entra's
      // riskEventType=impossibleTravel is not relaying someone's opinion; it is the
      // only place the computation exists.
      { field: "message", operator: "regex", value: "(?i)(impossible[\\s_-]?travel|(atypical|unfamiliar|anomalous)[\\s_-]?travel|travel[\\s_-]?velocity[^\\n]{0,40}(exceed|impossible|implausible)|riskEventType[\\s:=\\\"]{1,4}(impossibleTravel|unfamiliarFeatures)|geo[\\s_-]?velocity[^\\n]{0,40}(violation|exceed|impossible)|(sign[\\s_-]?in|login)[^\\n]{0,60}(two|2)[\\s_-]?(countries|continents)[^\\n]{0,40}(minute|hour))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Impossible Travel Login Velocity Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  // "VPN Exit Node Geo-Mismatch with Profile" was WITHDRAWN here. Four wildcard prose
  // chains against a PROFILE — `user.*location.*profile.*mismatch.*login`,
  // `unexpected.*country.*no.*travel.*request`, `geo.*mismatch.*no.*exception` — and
  // this engine keeps no per-user location baseline, holds no travel calendar, and
  // ingests no exception register, so the comparison the rule is named for has nothing
  // on either side of it.
  //
  // What a provider DOES publish is read already, and by rules rewritten onto exactly
  // that evidence earlier in this release series: `First-Time Country Login for
  // Organization` reads Okta's own first-time-geo verdict and Google's account
  // warning, and `Impossible Travel Login Detected` reads the velocity check. A third
  // name for the same question, answered by nobody, is worse than no rule — it reads
  // as coverage. Declared in RETIRED_RULE_NAMES.

  // ── Email Infrastructure Attacks ──────────────────────────────────────────
  {
    name: "Subdomain Takeover for Email Spoofing",
    description: "Detects dangling DNS CNAME records pointing to unclaimed cloud services that could be taken over for phishing.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(subdomain.*takeover|dangling.*CNAME|unclaimed.*subdomain|DNS.*CNAME.*no.*service|azurewebsites.*unclaimed|s3.*bucket.*not.*exist.*CNAME)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Phishing",
    alertTitle: "Subdomain Takeover Risk Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1584.001"],
  },
  {
    name: "Mail Server Open Relay Detected",
    description: "Detects mail servers accepting and relaying email from unauthorized external senders, enabling spam and phishing abuse.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: five chains, four of which asked an MTA to describe itself
      // as an open relay. It does not; it either relays or refuses, and the refusal is
      // the only one it narrates. Measured, the two real records in this corpus went
      // in opposite directions from what the rule expected:
      //
      //   postfix  NOQUEUE: reject: RCPT from unknown[203.0.113.9]: 554 5.7.1
      //     <victim@external.example>: Relay access denied
      //       → the control WORKING, and correctly read by nothing.
      //   nessus   plugin_id=11832 plugin_name="SMTP Server Open Relay" host=10.0.0.25
      //     result="The remote SMTP server is an open relay"
      //       → the verdict itself, and it reached NOTHING anywhere in the library.
      //
      // A scanner is the right sensor for this: an open relay is a configuration
      // property, not an event, and the only log line that states it is the one from
      // whatever tested it. The plugin id and the plugin name are both read, because
      // a plugin can be renamed and an id cannot.
      { field: "message", operator: "regex", value: "(?i)(open[\\s_-]?relay|relay[\\s_-]?(?:is[\\s_-]?)?open|\\bplugin_?id[\"'=:\\s]{1,4}1183[12]\\b|smtp[^\\n]{0,30}relay[^\\n]{0,30}(?:anyone|any[\\s_-]?sender|unauthenticated|third[\\s_-]?part)|relay[\\s_-]?test[^\\n]{0,20}(?:pass|succeed|accept))" },
      // The refusal names the same words. `Relay access denied` is the control doing
      // its job, and an alert on it would report every spam attempt against a
      // correctly configured server as a misconfiguration of that server.
      { field: "message", operator: "not_regex", value: "(?i)(relay[\\s_-]?(?:access[\\s_-]?)?(?:denied|refused|rejected|not[\\s_-]?permitted|disallowed)|5\\.7\\.1|relay[\\s_-]?test[^\\n]{0,20}(?:fail|refus|denied)|not[\\s_-]?an?[\\s_-]?open[\\s_-]?relay|\\brelay[\\s_-]?closed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Mail Server Open Relay Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },
  {
    name: "Bulk Email Sent by Internal User (Possible Spam Bot)",
    description: "Detects internal user accounts sending an abnormally high volume of outbound emails, indicating account compromise for spam distribution.",
    ruleType: "threshold",
    conditions: [
      // "email sent count" is a phrase from a report, not from a mail system.
      // Exchange writes Operation:Send with a RecipientCount; that number IS the
      // volume, so the rule no longer needs 200 separate events to notice one
      // blast — and it can now also catch the smaller, nastier case: a mailbox
      // sending colleagues an .iso/.htm/.lnk, which is internal spearphishing
      // regardless of how few people it went to.
      { field: "message", operator: "regex", value: "(?i)((Operation\"?\\s*:?\\s*\"?(Send|MailItemsSent)|\\bSendAs|SendOnBehalf)[^\\n]{0,400}RecipientCount\"?[^\\n]{0,5}\\b([1-9]\\d{2,})\\b|RecipientCount\"?[^\\n]{0,5}\\b([1-9]\\d{2,})\\b[^\\n]{0,400}(Operation\"?\\s*:?\\s*\"?(Send|MailItemsSent))|AttachmentName\"?[^\\n]{0,10}[^\\n\"]{0,60}\\.(\\bhtm|\\bhta|\\biso|\\bimg|\\blnk|\\bjs|\\bvbs|\\bscr|\\bjse|\\bwsf|\\bone)\\b|internal[^\\n]{0,20}(\\bspear)?phish)" },
    ],
    ruleLogic: { threshold: 1, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Bulk Email Sent from Internal Account - Possible Spam Bot",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1534"],
  },

  // ── Authentication Protocol Attacks ───────────────────────────────────────
  {
    name: "NTLM Relay Attack Detected",
    description: "Detects NTLM relay attacks using tools like Responder and ntlmrelayx that capture and relay NTLM authentication to other services.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten, and absorbs "SMB Relay Attack Detected" -- two critical
      // rules for one technique, and SMB is simply the protocol the relay most
      // often lands on. This rule was already PROVEN, but four of its seven
      // branches were `.*` chains (NTLM .* relay .* LDAP, NTLM .* relay .* SMB)
      // that demanded those words in that order on one line, which only the
      // tool names were carrying. The tool names now do the work explicitly:
      // ntlmrelayx, smbrelayx, MultiRelay and Impacket's SMBRelayServer are
      // what appears in the attacker's own output, and the relay targets are
      // matched with a bounded gap instead of an unbounded one. The
      // signed/unsigned branch is the defender's side of the same event -- a
      // relay only succeeds where SMB signing is off, and that is what the
      // server logs.
      { field: "message", operator: "regex", value: "(?i)(\\bntlmrelayx|\\bsmbrelayx|\\bMultiRelay|SMBRelayServer|\\bRelayServer\\b|NTLM[\\s_-]?relay|relay[^\\n]{0,20}(NTLM|NetNTLMv[12])|Responder[^\\n]{0,30}(captur|\\bhash|poison)|relay(ed|ing)?[^\\n]{0,30}(to|against)[^\\n]{0,20}(LDAPS?\\b|SMB\\b|ADCS|HTTP)|SMB[\\s_-]?signing[^\\n]{0,30}(disabl|not[\\s_-]?required|\\boff\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "NTLM Relay Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557.001"],
  },
  {
    name: "Kerberos Delegation Abuse",
    description: "Detects abuse of unconstrained or constrained Kerberos delegation to impersonate users and gain unauthorized access.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. Every branch used to be a VERDICT bridged by unbounded `.*`:
      // `unconstrained.*delegation.*abuse`, `kerberos.*delegation.*exploit`,
      // `s4u2self.*exploit`. Active Directory logs delegation ATTRIBUTES, never
      // the word "abuse" — so the rule could not fire on a real domain no matter
      // what an attacker did, and the two branches that did not need a verdict
      // (`Rubeus.*s4u`, `resource.*based.*constrained.*delegation`) crossed the
      // whole record with `.*`, matching a Rubeus mention on one part of a line
      // and an s4u mention on another.
      //
      // What replaces them is the evidence the directory actually writes: the
      // two delegation attributes (msDS-AllowedToDelegateTo for constrained,
      // msDS-AllowedToActOnBehalfOfOtherIdentity for RBCD), the two
      // userAccountControl flags, the S4U ticket extensions by name, and 4738
      // (account changed) within 160 characters of a delegation mention.
      { field: "message", operator: "regex", value: "(?i)(msDS-AllowedToDelegateTo|msDS-AllowedToActOnBehalfOfOtherIdentity|TRUSTED_FOR_DELEGATION|TRUSTED_TO_AUTH_FOR_DELEGATION|\\bS4U2Self\\b|\\bS4U2Proxy\\b|\\bRBCD\\b|rubeus[^\\n]{0,40}\\bs4u|\\b4738\\b[^\\n]{0,160}delegat|(unconstrained|constrained|resource[\\s_-]based)[\\s_-]?delegation[^\\n]{0,40}(\\badd|\\bmodif|\\bwrit|\\bset|\\bgrant|\\benabl))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Kerberos Delegation Abuse Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1558"],
  },

  // ── Firmware & Hardware Supply Chain ──────────────────────────────────────
  {
    name: "IPMI / BMC Unauthorized Access",
    description: "Detects unauthorized access to IPMI or BMC (Baseboard Management Controller) interfaces which provide out-of-band control over servers.",
    ruleType: "pattern_match",
    conditions: [
      // BMCs are the forgotten attack surface of a small business: a management
      // processor with its own network stack, often on the flat LAN, frequently
      // still on the vendor default password. Cipher suite 0 is the one that
      // matters — it accepts ANY password — and the BMC logs it as `cipher=0`,
      // not as "unauthorized".
      { field: "message", operator: "regex", value: "(?i)(IPMI[^\\n]{0,60}(unauthori[sz]ed|\\banonymous|cipher[^\\n]{0,12}0\\b|null\\s?auth)|cipher=0\\b[^\\n]{0,60}(\\bprivilege|ADMINISTRATOR|\\badmin)|(\\biDRAC|\\biLO|\\bBMC|\\bIMM|\\bXClarity)[^\\n]{0,80}(unauthori[sz]ed|unexpected[^\\n]{0,10}login|session opened[^\\n]{0,60}(\\badmin|\\broot))|ipmitool[^\\n]{0,60}(-C\\s*0|user list|user set password))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "IPMI/BMC Unauthorized Access Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1133"],
  },
  {
    name: "USB Rubber Ducky / HID Attack",
    description: "Detects HID (Human Interface Device) injection attacks where malicious USB devices emulate keyboards to execute commands.",
    ruleType: "pattern_match",
    conditions: [
            // Survivor of a name-collision pair found by `npm run rules:names`. The
      // union keeps every alternative both sides had; the twin is retired so one
      // event raises one alert.
      { field: "message", operator: "regex", value: "(?i)(rubber[\\s_-]?ducky|bash[\\s_-]?bunny|\\bBadUSB\\b|hak5[^\\n]{0,20}device|\\bOMG[\\s_-]?cable|USB[\\s_-]?ninja|keystroke[^\\n]{0,20}(injection|injector)|(hid|usb)[^\\n]{0,30}(inject|rapid[\\s_-]?input|sudden[\\s_-]?input)|usb[^\\n]{0,20}keyboard[^\\n]{0,20}(inject|rapid))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "HID Attack Device Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1200"],
  },

  // ── Network Perimeter Defense ──────────────────────────────────────────────
  {
    name: "Firewall Policy Modified - Permissive Rule Added",
    description: "An any-source, any-destination allow rule was added to a firewall, router ACL or host firewall. This is how a foothold is turned into a door: the rule survives reboots, it is invisible to anyone not reading the config diff, and everything that comes afterwards looks like ordinary permitted traffic. Five prose branches claimed this and matched none of the four vendor forms it was measured against.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED, and why each branch failed on a real line:
      //
      //   `ACL.*permit.*any.*any`        — Cisco ASA writes `%ASA-5-111008: User
      //     'admin' executed the 'access-list outside_access_in extended permit
      //     ip any any' command.` The word ACL is nowhere in it; the product
      //     spells it `access-list`.
      //   `firewall.*rule.*any.*any`     — FortiOS writes the policy as
      //     `cfgpath="firewall.policy" cfgattr="srcintf[any]dstintf[any]
      //     srcaddr[all]dstaddr[all]service[ALL]action[accept]"`. There is no
      //     "any any" in it at all: the addresses are `all`, and `rule` is
      //     `policy`.
      //   `iptables.*ACCEPT.*0\.0\.0\.0/0` — ordering. A real invocation is
      //     `iptables -A INPUT -s 0.0.0.0/0 -p tcp --dport 3389 -j ACCEPT`, with
      //     the CIDR BEFORE the target, so the pattern's sequence is backwards.
      //   `network.*policy.*allow.*all.*ports` and `firewall.*policy.*broadening`
      //     — nothing logs either. They are conclusions, not records.
      //
      // Read as the product's own config syntax. Each branch is one vendor's
      // spelling of "from anywhere, to anywhere, allow", verified against a real
      // line rather than a guess at one.
      // AND THE SHAPE A FORTIGATE ACTUALLY WRITES WHEN A POLICY IS FLIPPED. The branch
      // above expects `srcaddr[all] … dstaddr[all] … action[accept]`, in that order. A
      // FortiGate editing an existing policy writes the CHANGED attribute first and
      // records it as a TRANSITION:
      //
      //   cfgattr="action[deny->accept],srcaddr[all],dstaddr[all]"
      //
      // so the order is reversed and the value is `deny->accept`, which `action[accept]`
      // does not match. Probed against the real record and it reached nothing — turning
      // an existing deny rule into an any-to-any allow is the commonest way this is
      // done, because adding a new policy is more visible in the GUI than editing one.
      { field: "message", operator: "regex", value: "(?i)(access-list[^\\n]{0,60}permit\\s+(ip|any|tcp|udp)\\s+any\\s+any|permit\\s+ip\\s+any\\s+any|srcaddr\\[all\\][^\\n]{0,40}dstaddr\\[all\\][^\\n]{0,40}action\\[accept\\]|action\\[(?:deny|close|block|reject)[\\s-]{0,2}>\\s?accept\\][^\\n]{0,60}srcaddr\\[all\\][^\\n]{0,40}dstaddr\\[all\\]|source[\"'\\s:=]{1,3}any[^\\n]{0,40}destination[\"'\\s:=]{1,3}any[^\\n]{0,40}(allow|accept|permit)|iptables[^\\n]{0,80}0\\.0\\.0\\.0\\/0[^\\n]{0,60}(-j\\s+ACCEPT|--jump\\s+ACCEPT))" },
      // A rule being REMOVED, a DENY rule, and a hit COUNTER on an existing
      // permissive rule all carry this vocabulary and are not this event.
      // AND THE NEGATION KILLED THE FINDING ON ITS OWN. `\bdeny\b` is here to ignore a
      // rule that DENIES — and it matches inside `deny->accept`, which is a deny rule
      // being turned INTO an allow rule: the opposite, and exactly what this rule
      // exists for. Measured on the record above: even with the positive branch fixed,
      // the negation excluded it. A token's PRESENCE is not its direction, which is the
      // same defect as the `--dry-run=false` bypass fixed one release ago.
      { field: "message", operator: "not_regex", value: "(?i)(\\bno\\s+access-list|\\bdelete\\b|\\bremov\\w{0,3}|\\bdeny\\b(?![\\s-]{0,2}>\\s?accept)|action\\[deny\\](?!\\s*>)|\\bflush\\w{0,2}|\\bhitcount\\b|-D\\s+INPUT)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Overly Permissive Firewall Rule Added",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.004"],
  },
  {
    name: "IPS/IDS Signature Update Failure",
    description: "Detects when IPS or IDS signature updates fail for extended periods, leaving the network exposed to known attack patterns.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(IPS.*signature.*update.*failed|IDS.*update.*error.*[0-9]+.*hours|Snort.*rules.*outdated|Suricata.*update.*fail|signature.*database.*stale)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "IDS/IPS Signature Update Failure",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "Proxy PAC File Modified",
    description: "Detects modifications to proxy auto-configuration (PAC) files that could redirect traffic through attacker-controlled proxies.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Windows states the registry value — AutoConfigURL — and the URL it was pointed at.
      // DET-13: a bare AutoConfigURL matched `reg query ... /v AutoConfigURL`, a read. The value name now
      // counts only beside a registry WRITE (Sysmon 13, SetValue, reg add, Set/New-ItemProperty).
      { field: "message", operator: "regex", value: "(?i)(proxy[^\\n]{0,20}pac[^\\n]{0,20}file[^\\n]{0,20}modif|\\.pac\\b[^\\n]{0,30}(?:file[^\\n]{0,10})?chang|WPAD[^\\n]{0,20}modif|proxy[^\\n]{0,20}auto-config[^\\n]{0,20}tamper|(?:Registry[\\s_]value[\\s_]set|SetValue|RegSetValue|reg(?:\\.exe)?\\s{1,4}add|Set-ItemProperty|New-ItemProperty)[^\\n]{0,200}AutoConfigURL|AutoConfigURL[^\\n]{0,60}(?:\\bset\\b|chang|modif|written|updat)|wpad\\.dat[^\\n]{0,40}(?:unauthori[sz]ed|chang))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Proxy PAC File Modified",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1090"],
  },
  {
    name: "DNS Server Configuration Change",
    description: "Detects unauthorized changes to DNS server configurations that could enable DNS hijacking or cache poisoning.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. A DNS server being given a plugin DLL is the takeover, and Windows states the setting name. `serverlevelplugindll` is the finding.
      // DET-14: a bare serverlevelplugindll matched `dnscmd /info /serverlevelplugindll`, a read. It now
      // counts only with /config, a registry write, or the DNS service reporting it configured.
      { field: "message", operator: "regex", value: "(?i)(DNS[^\\n]{0,30}server[^\\n]{0,20}config[^\\n]{0,20}chang|named\\.conf[^\\n]{0,40}(?:modif|key[\\s:=])|resolv\\.conf[^\\n]{0,40}(?:tamper|key[\\s:=])|(?:/config\\b|Registry[\\s_]value[\\s_]set|SetValue|reg(?:\\.exe)?\\s{1,4}add|Set-ItemProperty|New-ItemProperty)[^\\n]{0,120}serverlevelplugindll|serverlevelplugindll[^\\n]{0,80}(?:has[\\s_]been[\\s_]configured|configured[\\s_]to|set[\\s_]to|changed)|dnscmd[^\\n]{0,40}/config|DNS[^\\n]{0,30}forwarder[^\\n]{0,30}chang)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "DNS Server Configuration Unauthorized Change",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1565.002"],
  },

  // ── Advanced Exfiltration Techniques ──────────────────────────────────────
  {
    name: "Source Repository Made Public or Exported",
    description:
      "A private repository was made public, exported as an archive, or transferred out of the organisation. For a company whose product is its code — and for anyone who has ever committed a credential — this is the whole loss in one audit record, and the platforms state it plainly: GitHub writes `repo.access` with `visibility: public`, GitLab writes `project_export_started`, and both write the transfer.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: five prose chains — `github.*push.*sensitive`,
      // `gitlab.*upload.*internal.*code`, `git.*exfil.*external` — needing a git
      // host to call a push sensitive. No platform writes that, and a push is the
      // wrong event to watch anyway: developers push all day, and the audit log
      // does not see what is in the diff.
      //
      // What a platform DOES state, exactly once, is the moment the code stops
      // being private:
      //
      //   {"action":"repo.access","actor":"jdoe","repo":"corp/payroll","visibility":"public"}
      //   gitlab: project_export_started project=corp/payroll user=jdoe ip=203.0.113.9
      //   {"action":"repo.transfer","repo":"corp/backend","org":"corp"}
      //
      // MEASURED against the whole library. The export raised nothing — the GitLab
      // parser was calling every line from that product a security finding, so the
      // word `export` never reached a rule at all, and that is fixed in the same
      // commit. And the repository going public raised exactly one alert: **Google
      // Drive Permissions Shared Externally**, because a GitHub audit record carries
      // `"visibility":"public"` and that rule read the key without checking the
      // product. A responder was sent to Google Drive while the payroll repository
      // sat open on github.com. That rule now excludes the repository vocabulary.
      //
      // `repo.destroy` is NOT here: a deleted repository is destruction, not
      // disclosure, and `Backup or Snapshot Protection Removed` and the impact
      // rules own that shape of finding.
      //
      // KNOWN TUNING CASE, stated rather than guessed away: a site that schedules
      // GitLab exports as its backup will see this nightly, by a service account
      // from an internal address. The alternative — trying to tell backup
      // automation from an insider by the actor's name — would miss the export that
      // matters, since anyone exfiltrating a repository can use the CI account.
      // Exports are rare enough on a normal estate that the rule fires on all of
      // them and leaves the judgement to the customer.
      { field: "message", operator: "regex", value: "(?i)((?:repo(?:sitory)?|project)[\\s_.-]?(?:access|visibility|change_visibility)[^\\n]{0,80}[\"'\\s:=]{1,4}public\\b|visibility[\"'\\s:=]{1,4}\"?public\\b[^\\n]{0,80}(?:repo|project)|project_export_(?:started|created)|repository_download|(?:repo|project)[\\s_.-]?transfer(?:red)?\\b|made[\\s_-]public[^\\n]{0,30}(?:repo|project))" },
      // The reverse change — public to private — is the remediation, and it is
      // written with the same words.
      { field: "message", operator: "not_regex", value: "(?i)(visibility[\"'\\s:=]{1,4}\"?(?:private|internal)\\b|to[\\s_-]private\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Source Repository Made Public or Exported",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.001"],
  },
  {
    name: "Exfiltration via Cloud Sync Tool",
    description: "Detects use of cloud sync clients (Dropbox, Box, OneDrive personal, Google Backup) syncing from sensitive work directories.",
    ruleType: "pattern_match",
    conditions: [
      // Kept apart from 'Cloud Storage Exfiltration Tooling (rclone/Mega/S3)',
      // which is PROVEN and reads command lines. This is the CASB and proxy
      // view of the same goal reached a different way: the sanctioned sync
      // client driving a PERSONAL account. Every branch needs that instance
      // value, or a consumer endpoint with an eight-digit byte count -- never
      // merely the app name beside an activity field. The first draft required
      // a FIELD rather than a VALUE and fired on `app=OneDrive
      // instance_type=corporate activity=Upload`, which is the product working.
      // That is the identical mistake the proxy rule made one release earlier,
      // caught the identical way, by a benign template written for it. A
      // corporate-tenant upload that is merely LARGE is left to 'Large File
      // Upload to External Storage', which already reads exactly that and is a
      // DLP question rather than this one.
      { field: "message", operator: "regex", value: "(?i)((?:app|cloud_?app)[\"\\'\\s:=]{1,4}\"?(?:Dropbox|OneDrive|Box|Google ?Drive|MEGA)\\b[^\\n]{0,160}(?:instance_?type|tenant|account_?type)[\"\\'\\s:=]{1,4}\"?(?:personal|unsanctioned|consumer|unmanaged)|(?:instance_?type|tenant|account_?type)[\"\\'\\s:=]{1,4}\"?(?:personal|unsanctioned|consumer|unmanaged)\\b[^\\n]{0,120}(?:Dropbox|OneDrive|Box|Google ?Drive|MEGA)|(?:dropbox|box\\.com|drive\\.google|onedrive\\.live|1drv\\.ms|mega\\.nz)[^\\n]{0,120}\\b(?:upload|POST|PUT)\\b[^\\n]{0,60}\\b\\d{8,}\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Sensitive Data Synced via Personal Cloud Client",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.002"],
  },
  {
    name: "Physical Media Write - CD/DVD Burn or ISO Create",
    description: "A disc-image or disc-burning tool ran: oscdimg, mkisofs / genisoimage / xorriso, ImgBurn, cdrecord / wodim, growisofs. Packing a folder into an ISO is how data is staged for removal on physical media, and how malware is wrapped to shed the mark-of-the-web. Expected on build machines; not on a finance workstation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\\b(?:oscdimg|mkisofs|genisoimage|xorriso|imgburn|cdrecord|wodim|growisofs)\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Data Written to Optical Media or ISO",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1052"],
  },

  // ── Blockchain / DeFi Threats ──────────────────────────────────────────────
  {
    name: "Suspicious Cryptocurrency Transaction Pattern",
    description: "Detects structured cryptocurrency transactions designed to evade transaction monitoring (chain-hopping, mixers, tumbling).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(crypto.*mixer|coin.*tumbler|tornado.*cash|wasabi.*wallet.*mix|chain.*hop.*crypto|crypto.*structuring|monero.*privacy.*coin.*corporate)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Suspicious Cryptocurrency Transaction Structuring",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },
  {
    name: "NFT Smart Contract Phishing",
    description: "Detects wallet approval transactions granting unlimited token spending permissions to malicious smart contracts.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(setApprovalForAll.*malicious.*contract|ERC20.*approve.*unlimited.*suspicious|NFT.*approval.*phish|wallet.*drain.*approval|token.*unlimited.*approve.*unknown)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Phishing",
    alertTitle: "Malicious NFT/Token Approval Phishing Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },

  // ── AI/ML Model Security ───────────────────────────────────────────────────

  // ── Targeted Phishing Variants ────────────────────────────────────────────
  {
    name: "Watering Hole Attack Indicator",
    description: "Detects indicators of watering hole attacks where attacker-compromised websites serve malware to targeted visitors.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(watering.*hole|strategic.*web.*compromise|SWC.*detected|trusted.*site.*malware.*serve|industry.*site.*exploit.*kit|legitimate.*site.*iframe.*malicious)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Watering Hole Attack Indicator Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1189"],
  },
  // "Spear Phishing with LinkedIn Reconnaissance" was WITHDRAWN here. Four wildcard
  // prose chains — `spear.*phish.*linkedin`, `targeted.*phish.*employee.*profile`,
  // `personalized.*phish.*org.*chart`, `spear.*phish.*job.*title.*match` — and the
  // premise is not a fact any log carries. A mail gateway sees a message; it does not
  // see which social network the attacker read first, and a SIEM that ingests no
  // LinkedIn telemetry (there is none to ingest) cannot supply it. Whether a phish was
  // researched is an attribution judgement made after the incident, not a property of
  // the event, and the event itself — a targeted message that fails authentication —
  // is read by `Email Thread Hijacking Attack` and `Phishing Email Detected`, both
  // measured in this release. Declared in RETIRED_RULE_NAMES.
  {
    name: "Callback Phishing (Voice Phishing / Vishing)",
    description: "Detects callback phishing emails that instruct users to call a fake support number to initiate remote access scams.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(callback.*phishing|vishing.*email|call.*number.*subscription|fake.*support.*phone.*email|\\bBazarCall|\\bBazaCall|call.*cancel.*subscription.*phish)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Phishing",
    alertTitle: "Callback Phishing (Vishing) Email Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.001"],
  },

  // ── Adversary Simulation Detection ────────────────────────────────────────
  {
    name: "MITRE ATT&CK Evaluation Technique Cluster",
    description: "Detects clusters of ATT&CK techniques firing in sequence that match known adversary emulation scenarios from MITRE evaluations.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(initial.*access.*technique|execution.*technique.*detected)" },
      { field: "message", operator: "regex", value: "(?i)(persistence.*technique|privilege.*escalation.*technique)" },
      { field: "message", operator: "regex", value: "(?i)(lateral.*movement.*technique|exfiltration.*technique)" },
    ],
    ruleLogic: { threshold: 1, sequenceMaxGapMinutes: 120 },
    timeWindowMinutes: 240,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Multi-Stage ATT&CK Technique Cluster Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
    // DISABLED: this rule's selectivity lives in a ruleLogic key the flat-AND
    // correlator does not implement (sequenceMaxGapMinutes / deviation /
    // baselineDays), so it was evaluating ONLY its flat conditions at
    // threshold 1 — firing a multi-stage-attack alert from a single event that
    // matched just the first stage. Per the SeedRule contract above, rules whose
    // narrowing logic has no reader ship disabled rather than assert a chain
    // nobody observed. Re-enable when sequence/baseline support lands.
    isEnabled: false,
  },
  {
    name: "Red Team Tool Execution Detected",
    description: "Detects execution of common red team and penetration testing tools on production systems.",
    ruleType: "pattern_match",
    conditions: [
      // Narrowed so the specific rule owns its own tool. SharpHound went to
      // "Active Directory Enumeration", Rubeus to "Kerberoasting Attack
      // Detected", Invoke-Mimikatz to "Credential Dumping Tool Detected" —
      // each of which already matched the same string, so one host running one
      // tool raised two alerts that said different things about one event.
      // What is left is the offensive tooling no other rule claims.
      { field: "message", operator: "regex", value: "(?i)(\\bRubeus|Certify\\.exe|\\bPowerView|PowerSploit|\\bInveigh|\\bSeatbelt|Watson\\.exe|\\bSharpUp|PrivescCheck|\\bBeRoot|\\bwinPEAS|\\blinPEAS)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Red Team / Pen Test Tool Executed on Production System",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Atomic Red Team Test Execution",
    description: "Detects execution of Atomic Red Team test procedures on endpoints, indicating either authorized security testing or unauthorized activity.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Invoke-AtomicTest|AtomicRedTeam|atomic.*test.*T[0-9]{4}|PathToAtomicsFolder|atomicredteam)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Intrusion",
    alertTitle: "Atomic Red Team Test Execution Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },

  // ── Endpoint - macOS Extended ──────────────────────────────────────────────
  {
    name: "macOS XProtect or MRT Disabled",
    description: "Detects disabling of macOS built-in malware protection (XProtect) or Malware Removal Tool (MRT).",
    ruleType: "pattern_match",
    conditions: [
      // All five branches were prose, and `com.apple.security.*disable` was
      // broad enough to match a log line about disabling almost anything under
      // that reverse-DNS prefix. What turns XProtect or MRT off is a launchctl
      // unload or bootout of the service, or its plist being disabled -- which
      // is an act, and it is what this now reads.
      { field: "message", operator: "regex", value: "(?i)((?:launchctl\\s+(?:unload|bootout|disable|remove)|defaults\\s+write|\\brm\\s+-\\w{0,3}f)[^\\n]{0,120}(?:com\\.apple\\.XProtect|com\\.apple\\.MRT|XProtect\\w{0,12}|\\bMRTd?\\b)|\\bXProtect\\w{0,12}\\b[^\\n]{0,60}(?:\\bunload|\\bdisabl|\\bstopped|\\bremoved|\\bkilled)|\\bMRTd?\\b[^\\n]{0,40}(?:\\bunload|\\bdisabl|\\bstopped|\\bremoved)|com\\.apple\\.XprotectFramework[^\\n]{0,80}(?:\\bdisabl|\\bunload|\\bremov))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "macOS Malware Protection Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "macOS Login Item Persistence Added",
    description: "Detects addition of login items via LSSharedFileList or SMJobBless for user-level persistence on macOS.",
    ruleType: "pattern_match",
    conditions: [
      // Three of five branches were prose (login.*item.*add.*suspicious,
      // SMJobBless.*unauthori[sz]ed, com.apple.loginitems.*new.*entry). The API
      // names are the evidence and they did not need the adjective. SMJobBless
      // is qualified rather than dropped: it is the supported way to install a
      // privileged helper, so Docker and VMware both call it on a normal
      // install -- what is not normal is calling it on a bundle staged in /tmp
      // or Downloads.
      { field: "message", operator: "regex", value: "(?i)(osascript[^\\n]{0,140}(?:make\\s+new\\s+login\\s+item|login\\s+item\\s+with\\s+properties)|LSSharedFileListInsertItemURL|SMLoginItemSetEnabled[^\\n]{0,60}(?:\\btrue\\b|\\bYES\\b|,\\s*1\\b)|\\bSMJobBless\\b[^\\n]{0,120}(?:/tmp/|/var/tmp/|/private/tmp/|/Users/Shared/|/Users/[^\\n/]{1,32}/Downloads/)|com\\.apple\\.backgroundtaskmanagement[^\\n]{0,80}(?:\\badded|\\bnew\\b|\\bmodif|\\bregister))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "macOS Login Item Persistence Added",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.015"],
  },
  {
    name: "macOS Launchctl Service Execution Abuse",
    description: "Detects use of launchctl to load malicious plists or manipulate launchd services on macOS.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed: the old name promised cron and the pattern never mentioned it
      // -- every branch was about launchctl, which is T1569.001, a different
      // thing from a crontab. All five branches were also prose
      // (launchctl.*load.*suspicious, .*bootstrap.*malicious,
      // launchd.*plist.*exec.*http), so the rule named a technique it could not
      // detect. Loading a plist is what every Mac does at login, so the
      // evidence is not the load: it is `launchctl submit` handing a shell or
      // interpreter a command directly, or a load pointing at a world-writable
      // staging directory.
      { field: "message", operator: "regex", value: "(?i)(launchctl\\s+submit\\b[^\\n]{0,120}(?:/bin/sh|/bin/bash|/bin/zsh|\\bpython\\w{0,3}\\b|\\bcurl\\b|\\bosascript\\b|\\bruby\\b|\\bperl\\b|\\s-c\\s)|launchctl\\s+(?:load|bootstrap|enable|start)\\b[^\\n]{0,120}(?:/tmp/|/var/tmp/|/private/tmp/|/Users/Shared/|/Users/[^\\n/]{1,32}/(?:Downloads|Public)/))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "macOS launchctl Abuse for Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1569.001"],
  },

  // ── Emerging Threat Detection ──────────────────────────────────────────────
  {
    name: "Generative AI Abuse for Code Generation",
    description: "Detects employees uploading proprietary source code or sensitive data to external AI coding assistants in violation of data policies.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(copilot.*upload.*proprietary|ChatGPT.*source.*code.*upload|claude\\.ai.*internal.*code|AI.*assistant.*corporate.*data.*upload|codex.*internal.*codebase)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Corporate Data Uploaded to External AI Service",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567"],
  },

  // ── Container & Kubernetes Security ──────────────────────────────────────
  {
    name: "Kubernetes Privileged Container Deployment",
    description: "Detects deployment of privileged containers in Kubernetes that can escape to host.",
    ruleType: "pattern_match",
    conditions: [
      // Fired on the HEALTHY state — the line a working system emits. That class
      // has now surfaced five times (privileged=false, riskState=none, "no
      // jailbreak indicators", "chassis intrusion sensor armed", and this),
      // always the same shape: the rule matches a key, a control name or a noun
      // and ignores the polarity around it, so the hardened case becomes the
      // alert. tools/rule-healthy-state-audit.mjs now asks the question directly.
      // The `securityContext.{0,40}privileged` branch read the KEY and ignored
      // the VALUE, so it fired on `securityContext.privileged=false` — the line a
      // correctly-hardened pod emits. Every routine container start was a
      // CRITICAL. It now requires the value to be true, which is what the rule
      // has always claimed to detect.
            // Survivor of a four-way family. One privileged-pod creation raised FOUR
      // criticals/highs that all say "a privileged container was created":
      // this rule, "Kubernetes Privileged Container Created", "Privileged
      // Container Started" and "Privileged Container Created". Widened to the
      // proven union first — `docker run --privileged`, allowPrivilegeEscalation,
      // hostIPC and the SYS_ADMIN capability were each unique to a retired rule —
      // and every retired alternative was re-checked against this pattern before
      // the retirements were written. A pod with runAsNonRoot and
      // allowPrivilegeEscalation:false stays quiet.
      //
      // "Container Runtime Escape Detected" is NOT folded in: runc/CVE exploitation
      // is different evidence from a privileged pod being scheduled.
      { field: "message", operator: "regex", value: "(?i)(\"?privileged\"?\\s*[:=]\\s*true|privileged[^\\n]{0,20}container[^\\n]{0,14}(\\bcreat|\\bstart|\\badmit|\\bdeploy|\\blaunch|\\brunning)|container[^\\n]{0,20}privileged[^\\n]{0,10}true|docker[^\\n]{0,20}run[^\\n]{0,40}--privileged|securityContext[^\\n]{0,40}privileged[\"'\\s]{0,3}[:=][\"'\\s]{0,3}true|allowPrivilegeEscalation[^\\n]{0,10}[:=][^\\n]{0,4}true|host(PID|Network|IPC)[^\\n]{0,10}:?\\s*true|capabilities[^\\n]{0,20}add[^\\n]{0,20}SYS_ADMIN)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    // THE TITLE SAID KUBERNETES FOR AN EVENT THAT NEED NOT INVOLVE IT. This
    // rule deliberately absorbed the Docker forms when it took over three
    // retired rules — `docker run --privileged` is one of its branches — so
    // `dockerd: container create image=alpine:latest privileged=true` fires it,
    // on a host that may have no Kubernetes at all, and the analyst was told a
    // Kubernetes container had been deployed. Only the title is changed: the
    // rule NAME is a stable identifier that three retirement mappings and a gate
    // point at, and renaming it would buy an analyst nothing they can see. No
    // playbook binds this title — checked.
    alertTitle: "Privileged Container Deployed (Kubernetes or Docker)",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1610"],
  },
  {
    name: "Container Image from Untrusted Registry",
    description: "Detects containers being pulled from untrusted or unknown registries bypassing security controls.",
    ruleType: "pattern_match",
    conditions: [
      // An allow-list expressed as a negative lookahead on the REGISTRY HOST,
      // which is the only place the answer lives. The old pattern tried this
      // and got it backwards: `pull.*from.*registry(?!.*ecr|.*gcr)` puts the
      // lookahead after an unbounded gap, where it is satisfied by almost any
      // line, so the exclusion never excluded anything. Here the lookahead sits
      // on the host itself. Self-hosted Harbor, Nexus and Artifactory are
      // allowed by name because most estates run one and the rule would
      // otherwise fire on every internal deploy -- narrow that list to the real
      // hostnames when tuning.
      //
      // Naming the three PRODUCTS was not enough, and the threshold bench found
      // why: most estates do not name the host after the software. An ordinary
      // kubelet line -- `Successfully pulled image "registry.corp/app:1.4"` --
      // matched, and at threshold 3 in 10 minutes TENANT-WIDE three routine
      // deploys anywhere in the cluster raised a HIGH "untrusted registry"
      // alert. That is the failure the comment above warns about, arriving
      // through the gap the comment left.
      //
      // So the allow-list also covers the private-namespace SUFFIXES, which is
      // the convention estates actually follow. These are not a guess at what
      // looks internal: ICANN permanently reserved `corp`, `home` and `mail`
      // from delegation and reserved `internal` in 2024, `local` is RFC 6762's
      // mDNS namespace, and `svc` is Kubernetes' own in-cluster service domain
      // -- none of them can be a public registry. A host that merely CONTAINS
      // the word registry is still untrusted, so `evil-registry.ru/miner`
      // fires exactly as before.
      { field: "message", operator: "regex", value: "(?i)((?:pull\\w{0,3}|image|from)[\\s:=\"\\']{1,6}(?!(?:docker\\.io|index\\.docker\\.io|[a-z0-9.-]{0,40}\\.dkr\\.ecr\\.|gcr\\.io|[a-z0-9-]{0,20}\\.pkg\\.dev|[a-z0-9-]{0,30}\\.azurecr\\.io|quay\\.io|registry\\.k8s\\.io|ghcr\\.io|public\\.ecr\\.aws|mcr\\.microsoft\\.com|harbor|nexus|artifactory|localhost|[a-z0-9.-]{0,40}\\.(?:internal|intranet|corp|lan|local|home|svc)(?:[:/]|\\b)))[a-z0-9][a-z0-9.-]{2,50}\\.[a-z]{2,10}(?::[0-9]{2,5})?/[a-z0-9])" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Container Image Pulled from Untrusted Registry",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1525"],
  },
  {
    name: "Kubernetes RBAC Privilege Escalation",
    description: "Detects RBAC binding changes that grant cluster-admin or overly broad permissions.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(RBAC[^\\n]{0,24}wildcard[^\\n]{0,24}resource|apiGroups[^\\n]{0,20}\\*[^\\n]{0,40}verbs[^\\n]{0,20}\\*|verbs[^\\n]{0,40}(\\bbind\\b|\\bescalate\\b|\\bimpersonate\\b)|ClusterRole\\b[^\\n]{0,40}(\\bbind\\b|escalat)|RBAC[^\\n]{0,24}privilege[^\\n]{0,24}escalat|serviceaccount[^\\n]{0,24}token[^\\n]{0,24}escalat|impersonate[^\\n]{0,24}(admin|system:masters)|system:masters)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Kubernetes RBAC Privilege Escalation Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078.004","T1078.001"],
  },
  {
    name: "Pod Security Policy Disabled in Kubernetes",
    description: "Detects disabling of Pod Security Policies or Admission Controllers weakening cluster security.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbed 'Kubernetes Pod Security Admission Controller Bypass', and the
      // merge is the point: PSP was removed in Kubernetes 1.25 and replaced by
      // Pod Security Admission, so an estate has one or the other and a rule
      // for each means one of them is always dead. Both mechanisms are here now
      // -- the policy object deleted or the plugin disabled on the API server,
      // and the PSA namespace label set back to `privileged`, which is the
      // 1.25-and-later way to turn enforcement off without deleting anything.
      { field: "message", operator: "regex", value: "(?i)(PodSecurityPolic\\w{0,3}[^\\n]{0,60}(?:delet|remov|disabl)|--disable-admission-plugins[^\\n]{0,60}PodSecurity|pod-security\\.kubernetes\\.io/(?:enforce|audit|warn)[\\s:=\"']{1,4}privileged|(?:verb|operation)[\\s:=\"']{1,4}(?:delete|patch)[^\\n]{0,80}podsecuritypolic|namespace[^\\n]{0,70}pod-security[^\\n]{0,40}privileged)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Kubernetes Pod Security Policy Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Serverless & Function-as-a-Service Attacks ───────────────────────────
  {
    name: "AWS Lambda Function Code Modification",
    description: "Detects unauthorized modifications to Lambda function code which could indicate backdoor insertion.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbed 'AWS Lambda Function Code Injection', which was a dead prose chain but named three things this rule did not read: a malicious LAYER (a layer is code, and PublishLayerVersion plus a layer ARN from an account that is not yours is the supply-chain form of this attack), environment-variable injection (Lambda's env is where the runtime hooks live -- AWS_LAMBDA_EXEC_WRAPPER and LD_PRELOAD both run attacker code before the handler), and an unauthorised trigger. Retiring a rule must not lose a token, so those went in first.
      { field: "message", operator: "regex", value: "(?i)((UpdateFunctionCode|CreateFunction|UpdateFunctionConfiguration|AddPermission)[^\\n]{0,400}lambda|lambda[^\\n]{0,400}(UpdateFunctionCode|CreateFunction|AddPermission[^\\n]{0,200}(\\*|\\bAllowAll))|lambda[^\\n]{0,40}(\\bbackdoor|reverse[\\s_]?shell)|PutFunctionCode|PublishLayerVersion|(?:Layers|layer)[^\\n]{0,60}arn:aws:lambda:[^\\n]{0,40}:layer:|(?:UpdateFunctionConfiguration|CreateFunction)[^\\n]{0,240}(?:AWS_LAMBDA_EXEC_WRAPPER|LD_PRELOAD))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "AWS Lambda Function Code Unauthorized Modification",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1525"],
  },
  {
    name: "Serverless Function Environment Variable Exfiltration",
    description: "Detects access to environment variables within serverless functions containing secrets.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(lambda.*env.*secret.*access|GetFunctionConfiguration.*environment|serverless.*env.*var.*read.*mass|function.*environment.*secret.*exfil)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Serverless Function Environment Variable Exfiltration",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "Cloud Function SSRF via HTTP Trigger",
    description: "Detects SSRF exploitation through cloud function HTTP triggers to access internal metadata services.",
    ruleType: "pattern_match",
    conditions: [
      // Four prose chains needing the words cloud function or serverless SSRF
      // beside the metadata IP. Two problems with that shape, not one. The
      // words are not in the log -- and if they were, the rule would be wrong
      // anyway, because a Lambda reads 169.254.169.254 on EVERY invocation to
      // fetch its own role credentials; that is how the AWS SDK works, and
      // `Cloud Instance Metadata Service (IMDS) Abuse` already owns the
      // client-reaches-IMDS lane. What makes it SSRF is the metadata address
      // arriving inside a request PARAMETER, which is user-controlled input, so
      // that is what this reads -- including the percent-encoded form attackers
      // use to get past naive filters.
      { field: "message", operator: "regex", value: "(?i)([?&][a-z0-9_]{1,24}=[^\\n&]{0,50}169\\.254\\.169\\.254|(?:\\burl|\\buri|target|dest|redirect|callback|fetch|image|proxy|webhook)[\"'\\s:=]{1,4}[^\\n]{0,24}169\\.254\\.169\\.254|http%3[aA]%2[fF]%2[fF]169\\.254|%31%36%39%2[eE]%32%35%34|[?&][a-z0-9_]{1,24}=[^\\n&]{0,50}metadata\\.google\\.internal|169\\.254\\.170\\.2/v2/credentials)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Cloud Function SSRF to Metadata Service",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1552.005"],
  },

  // ── Database Attack Techniques ────────────────────────────────────────────

  // ── Web Application Security ──────────────────────────────────────────────
  {
    name: "GraphQL Introspection Abuse",
    description: "Detects excessive GraphQL introspection queries used for API reconnaissance.",
    ruleType: "threshold",
    conditions: [
      // Survivor of the pair. The introspection query is literally `__schema` or
      // `IntrospectionQuery` in the request body; an ordinary GraphQL query is
      // not.
      { field: "message", operator: "regex", value: "(?i)(__schema\\s*[{(]|\"query\"\\s*:\\s*\"[^\"\\n]{0,60}__schema|IntrospectionQuery|__type\\s*\\(\\s*name|graphql[^\\n]{0,60}introspection|introspection[^\\n]{0,40}(\\bquery|\\benabled|\\bbypass)[^\\n]{0,40}graphql)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "GraphQL API Schema Enumeration via Introspection",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.002"],
  },

  // ── Mobile & IoT Security ─────────────────────────────────────────────────
  {
    name: "Mobile Device Management Bypass Detected",
    description: "Detects attempts to bypass or unenroll mobile devices from MDM management.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(MDM.*unenroll.*force|device.*management.*bypass|MDM.*profile.*removed.*unauthori[sz]ed|JAMF.*device.*escape|Intune.*unenroll.*unauthori[sz]ed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "MDM Management Bypass Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  // RETIRED into "Default Credentials Used on Network Device" (see
  // RETIRED_RULE_NAMES). Every branch of this rule required the LOG LINE to
  // contain the word "iot" or "device" — `admin.*admin.*login.*iot`,
  // `root.*root.*device.*login`, `telnet.*iot.*default.*pass`. No camera, NVR,
  // thermostat or MQTT broker calls itself IoT in its own logs; that is a word
  // people use about a product category, not a word a product writes. The rule
  // stood UNTESTED against a corpus of 1,200+ scenarios, and a rule nothing
  // reaches is worse than a missing one because the coverage is on the board
  // and the detection is not. The survivor covers the same technique
  // (T1078.001) on the same devices, reading the credential rather than the
  // category noun.
  {
    name: "MQTT Broker Unauthorized Topic Subscription",
    description: "Detects unauthorized broad-scope MQTT topic subscriptions used for IoT espionage.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(MQTT[^\\n]{0,100}subscribe[^\\n]{0,100}#[^\\n]{0,100}wildcard|MQTT[^\\n]{0,100}unauthori[sz]ed[^\\n]{0,100}topic[^\\n]{0,100}all|mqtt[^\\n]{0,100}\\+\\/\\+[^\\n]{0,100}subscribe[^\\n]{0,100}anon|IoT[^\\n]{0,100}MQTT[^\\n]{0,100}espionage[^\\n]{0,100}subscription)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "MQTT Broker Wildcard Topic Subscription by Unauthorized Client",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1119"],
  },

  // ── Ransomware & Wiper Malware ────────────────────────────────────────────
  {
    name: "Ransomware Note File Dropped",
    description: "Detects creation of ransomware note files across multiple directories.",
    ruleType: "threshold",
    conditions: [
      // Rewritten on real evidence. "READ_ME.txt.*created" needed the filename and the
      // word "created" in that order; a Sysmon file-create event writes
      // TargetFilename and no verb at all. The note filenames below are the ones
      // families actually drop. Bare README.txt is deliberately NOT among them --
      // every source tree on earth has one, and the extension anchor plus the
      // HOW_TO / RESTORE / RECOVER stems is what separates a ransom note from a
      // project file.
      { field: "message", operator: "regex", value: "(?i)((HOW[\\s_-]?TO[\\s_-]?(DECRYPT|BACK[\\s_]?FILES|RESTORE)|RESTORE[\\s_-]?(MY[\\s_-]?)?FILES|RECOVER[\\s_-]?(MY[\\s_-]?)?FILES|DECRYPT[\\s_-]?(MY[\\s_-]?)?FILES|YOUR[\\s_-]?FILES[\\s_-]?ARE[\\s_-]?ENCRYPTED|HELP[\\s_-]?DECRYPT|_readme|#Recovery|readme[\\s_-]?for[\\s_-]?decrypt)[^\\n]{0,24}\\.(txt|hta|html?|rtf)|\\.onion[^\\n]{0,120}(decrypt|ransom|\\bpay\\b|bitcoin|recover)|ransom[\\s_-]?note[^\\n]{0,40}(creat|drop|written|detect))" },
    ],
    // A per-host, per-path count, and it works — which an earlier release in this
    // session wrongly removed. The pivot audit that condemned these two fields
    // built its events from parseLogLine alone; ingest also runs
    // normalizeParsedLine, which is where `file.path` and `host.name` come from.
    // With the real path in place both resolve, so five DISTINCT note paths on
    // one host is what this counts, and that precision is worth having: five
    // notes in one directory is one drop, five directories is the spread.
    ruleLogic: { threshold: 5, groupBy: "host", uniqueField: "file_path" },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Ransomware Ransom Note Dropped on Multiple Directories",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "Recursive Directory Encryption Pattern",
    description: "Detects process recursively accessing files across directories at high rate, typical of ransomware.",
    ruleType: "threshold",
    conditions: [
      // Rewritten to match a single file event, which is the only shape that
      // works here. This rule counts 200 DISTINCT file paths from one process,
      // so its condition has to be true of ONE ordinary file write or the
      // counter never advances past zero -- and the old chain, "file .* open .*
      // write .* high .* rate", described the conclusion the counter is
      // supposed to reach. It is deliberately generic because that is the
      // point: the two ransomware extension rules catch a family whose
      // extension is known, and this one catches a family whose extension is
      // not, purely on the shape of one process opening two hundred files it
      // has never touched. Sysmon event 11 and the EDR file-write verbs are
      // what carry it.
      { field: "message", operator: "regex", value: "(?i)((Event[\\s_]?ID|EventCode)[\\s:=]{1,3}11\\b|\\bFileCreate\\b|file[\\s_-]?(creat|written|writ|renam|modif|overwrit|delet)\\w{0,4}\\b|\\bIRP_MJ_(WRITE|SET_INFORMATION)\\b|CreateFile[^\\n]{0,40}(GENERIC_WRITE|FILE_WRITE_DATA)|\\b(NtWriteFile|ZwWriteFile|MoveFileEx|SetRenameInformationFile)\\b)" },
    ],
    ruleLogic: { threshold: 200, groupBy: "process_name", uniqueField: "file_path" },
    // UNPARKED, and the reason it was parked did not hold. Its precision lives
    // entirely in `200 distinct file_paths from one process_name`, and a pivot
    // audit reported both fields dead — but that audit parsed lines without the
    // normalisation ingest applies, and `process.name` and `file.path` both come
    // from there. Checked against the real path, both resolve. The rule counts
    // what it says it counts.
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Ransomware Recursive File Encryption Activity",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },

  // ── Threat Intelligence Integration ──────────────────────────────────────
  {
    name: "Connection to Known Malware C2 Infrastructure",
    description: "Detects network connections to IP addresses or domains on threat intelligence block lists.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs BOTH "Threat Intelligence Feed IOC Match" and "Known Exploit
      // Kit Domain Access". The first was a strict duplicate: this rule already
      // reads a threat feed, blocklist or IOC reporting a match or a hit, and
      // names MISP, AlienVault OTX and Recorded Future directly. The second
      // brought the exploit kits by name, folded in rather than dropped -- the
      // era of RIG and Fallout has largely passed with Flash, but a kit that
      // resurfaces will resurface under its old name and a token costs nothing.
      // The second condition arrived with a benign line and is the more
      // important half of this change: "threat feed sync completed -- 41,204
      // indicators loaded from MISP, 0 matches in the last hour" fired this
      // rule at critical, because MISP and the word match are both in it. A
      // feed telling you it found nothing is the single most common line a
      // threat-intelligence integration writes, and a rule that alerts on its
      // own plumbing is worse than no rule at all.
      { field: "message", operator: "regex", value: "(?i)(command[\\s_-]?and[\\s_-]?control|botnet[^\\n]{0,4}(c&?c|command)|\\bbotnets?\\b[^\\n]{0,20}(block|categor|denied)|\\bET\\s{0,2}(CNC|TROJAN)|ETPRO[\\s_-]?TROJAN|A Network Trojan was detected|(threat[\\s_-]?(feed|list|intel)|blocklist|blackhole|\\bIOC\\b|reputation)[^\\n]{0,40}(match|\\bhit\\b|block|critical)|(MISP|AlienVault|OTX|Recorded[\\s_-]?Future)[^\\n]{0,40}(match|\\bhit\\b)|exploit[\\s_-]?kit|\\b(RIG|Fallout|Spelevo|Magnitude|Underminer|Purple[\\s_-]?Fox)\\b[^\\n]{0,20}(\\bEK\\b|exploit|kit|landing)|malvertis)" },
      { field: "message", operator: "not_regex", value: "(?i)((feed|indicator|blocklist|ruleset)[^\\n]{0,40}(sync|updat|import|load|refresh|subscrib)|(sync|updat|import|load)\\w{0,3}[^\\n]{0,30}(indicator|\\bIOC\\b|feed)|\\bno\\b[^\\n]{0,14}(match|hit|detection)|(?<![:\\d])0\\s[^\\n]{0,10}(match|hit|detection|indicator)|none[^\\n]{0,10}(found|matched))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Connection to Threat Intelligence Known C2",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "Hash Match Against Known Malware Samples",
    description: "Detects file execution where file hash matches known malware signatures from threat feeds.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "STIX/TAXII Indicator Match - File
      // Hash" -- two prose chains for one thing. A threat-intel platform names itself
      // and reports a hit; VirusTotal reports a detection ratio. Kept distinct from
      // "Known Malware Hash Executed", which reads an EDR's verdict on a file that
      // RAN: this rule is a feed match on an observed hash, a different sensor and a
      // different confidence.
      //
      // The not_regex is the same one that rule carries. A feed being LOADED lists
      // thousands of hashes beside the word malware, and a catalogue is not a
      // sighting -- the confusion that made a MISP feed update raise two criticals.
      { field: "message", operator: "regex", value: "(?i)((STIX|TAXII|\\bMISP\\b|OpenCTI|ThreatConnect|Anomali|\\bTIP\\b|threat[\\s_-]?intel\\w{0,8})[^\\n]{0,80}(hash|sha-?256|sha-?1|md5)[^\\n]{0,60}(match|\\bhit\\b|indicator)|(hash|sha-?256|sha-?1|md5)[^\\n]{0,40}(\\bIOC\\b|indicator)[^\\n]{0,40}(match|\\bhit\\b|positive)|(VirusTotal|\\bVT\\b)[^\\n]{0,40}([0-9]{1,2}\\/[0-9]{2,3}|detection[\\s_-]?ratio)|reputation[^\\n]{0,30}(hash|file)[^\\n]{0,40}(known[\\s_-]?(bad|malware)|blocklist))" },
      { field: "message", operator: "not_regex", value: "(?i)((feed|indicator|\\bIOC\\b|signature|ruleset|hashset)[^\\n]{0,40}(updat|load|import|sync|refresh|publish|ingest)|(updat|load|import|sync|ingest)\\w{0,3}[^\\n]{0,30}(indicator|\\bIOC\\b|hash)e?s\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Known Malware Hash Executed",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },

  // ── Active Directory & Identity Attacks ───────────────────────────────────
  {
    name: "AD Schema Modification",
    description: "Detects unauthorized modifications to Active Directory schema, which can be used for persistence.",
    ruleType: "pattern_match",
    conditions: [
      // Was `CN=Schema.*modified.*unauthorized` — the word "unauthorized" is a
      // verdict the DC cannot know. Now reads the schema naming context itself,
      // the schema object classes, schemaUpdateNow, and a Schema Admins
      // membership add. A health check reporting the schema version stays quiet.
      { field: "message", operator: "regex", value: "(?i)(CN=Schema,CN=Configuration|\\bschemaIDGUID\\b|schemaUpdateNow|objectClass[^\\n]{0,25}(classSchema|attributeSchema)|(add|member|join)\\w{0,3}[^\\n]{0,60}\\bSchema[\\s_-]?Admins\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Active Directory Schema Modification Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098"],
  },
  {
    name: "LDAP Blind Enumeration Attack",
    description: "Detects high-volume LDAP queries used for AD user/group enumeration without proper authorization.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(LDAP.*query.*all.*users|LDAP.*samAccountName.*enum|ldapsearch.*base.*DC=|LDAP.*bulk.*query.*objects|AD.*LDAP.*mass.*enumerate|a0=\\\"ldapsearch\\\"[^\\n]{0,300}\\\"-b\\\" a\\d=\\\"(?:DC|dc)=[^\\\"\\n]{1,120}\\\"[^\\n]{0,200}objectClass=(?:user|person|computer|\\*))" },
    ],
    ruleLogic: { threshold: 50, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "LDAP Bulk Active Directory Enumeration",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1087.002"],
  },

  // ── Network Protocol Abuse ────────────────────────────────────────────────
  {
    name: "LLMNR/NBT-NS Poisoning Attack",
    description: "Detects LLMNR and NetBIOS name service poisoning used to steal NTLM credentials.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(LLMNR.*poison.*response|NBT-NS.*spoof.*answer|Responder.*LLMNR.*capture|name.*resolution.*poison.*NTLM|LLMNR.*NBT-NS.*attack)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "LLMNR/NBT-NS Poisoning Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557.001"],
  },
    // ── Endpoint Persistence Techniques ──────────────────────────────────────
  {
    name: "Scheduled Task Created via API",
    description: "Detects scheduled task creation using COM APIs or direct WMI bypassing command-line logging.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs `Scheduled Task Created via API (No schtasks.exe)`, retired
      // into this rule: same technique, same severity, same category, two
      // names. The one branch the retired rule had that this one lacked was
      // Schedule.Service...CreateTask, added here; its remaining branches were
      // prose (`task.*created.*no.*schtasks`) or a bare product string
      // (`StealthTask`).
      { field: "message", operator: "regex", value: "(?i)(RegisterTaskDefinition|ITaskService[^\\n]{0,40}(RegisterTask|NewTask)|Schedule\\.Service[^\\n]{0,40}(CreateObject|RegisterTask|CreateTask)|(^|\\D)4698\\D[^\\n]{0,200}(<Hidden>true|Hidden[\\s:=]{1,3}true)|Task[\\s_-]?Scheduler[^\\n]{0,40}COM[^\\n]{0,30}(bypass|direct))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Scheduled Task Created via COM API (Bypass)",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.005"],
  },

  // ── Lateral Movement Techniques ───────────────────────────────────────────
  {
    name: "SSH Tunneling for Internal Pivoting",
    description: "Detects SSH tunneling or port forwarding used to pivot into internal network segments.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message",       // Was `ssh.*-L.*port.*forward` — three terms in a fixed order that no
      // OpenSSH log emits. Real sshd says "Local forwarding listening on
      // 127.0.0.1 port 5432", or logs the channel type "direct-tcpip"; the "-L"
      // only ever appears in a captured COMMAND LINE, and even there "port" and
      // "forward" do not follow it. The rule could not match its own technique.
      //
      // Found by the coverage probe for tools/bench-threshold-false-positives.ts:
      // a benign template modelling a developer's port-forward exercised ZERO
      // threshold rules, which is only possible if the rule that claims to cover
      // that traffic cannot see it. A corpus template that matches nothing is as
      // informative as one that matches too much.
operator: "regex", value: "(?i)(local forwarding listening|remote forwarding (\\blistening|\\bsuccess)|\\bdirect-tcpip\\b|\\bdynamic-tcpip\\b|forwarded-tcpip|\\bssh\\b[^\\n]{0,40}\\s-[LRD]\\s*\\d|allow-remote-port-forwarding|\\bpermitopen|ssh[^\\n]{0,20}tunnel[^\\n]{0,20}internal)" },
    ],
    ruleLogic: { threshold: 2, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "SSH Tunneling/Pivoting Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1572"],
  },

  // ── Cloud Storage Attacks ─────────────────────────────────────────────────
  {
    name: "Cloud Storage Mass File Download",
    description: "Detects bulk downloads from cloud storage services indicating data exfiltration.",
    ruleType: "threshold",
    conditions: [
      // WHAT THIS REPLACED: five prose chains that each required the log to have
      // already reached this rule's conclusion — `S3.*GetObject.*bulk`,
      // `cloud.*storage.*mass.*download`, `object.*storage.*exfil.*download`.
      // No object store writes the word "bulk". Each read is one flat record,
      // and "mass" is what the THRESHOLD on this rule is for — 100 distinct
      // objects from one user inside ten minutes. The rule was asking a single
      // event to know what only the counter can know.
      //
      // Measured MISS against the whole library on a real S3 `GetObject` data
      // event, a real Azure `GetBlob`, and a Dropbox `shared_content_download`.
      // The M365 and Google Drive download events are deliberately NOT here:
      // "High Volume File Download Before Resignation" already counts those and
      // fired on both in the same run. This rule owns the object-storage APIs,
      // which say nothing about "downloading" at all.
      //
      // Both orders of the S3 branch are written out because the composed
      // message puts the operation FIRST (`GetObject by jdoe service=s3…`) while
      // the raw record puts the service first — a field-ORDER assumption has
      // silently disabled rules in this repo before.
      //
      // THIS RULE NOW MATCHES BENIGN TRAFFIC, DELIBERATELY, and the ledger's
      // `accumulatesOnBenign` count rose 15 → 16 because of it. An application
      // reading its own configuration object out of S3 is in the clean corpus
      // and matches this pattern, as it must: a mass download is MADE of
      // ordinary reads, and no pattern can separate the hundredth from the
      // first. The whole discrimination is `uniqueField: "object_key"`, and
      // that is measured rather than argued —
      // tests/mass-download-counts-distinct-objects.test.ts drives the real
      // fire path and shows 100 reads of ONE object raising nothing, while 100
      // DIFFERENT objects alert. tools/bench-threshold-false-positives.ts
      // reports 0 threshold rules firing on attack-free traffic.
      { field: "message", operator: "regex", value: "(?i)(\"?eventName\"?[\"'\\s:=]{1,4}GetObject\\b|\\bGetObject\\b[^\\n]{0,80}s3\\.amazonaws\\.com|s3\\.amazonaws\\.com[^\\n]{0,80}\\bGetObject\\b|\\bAWS S3 GetObject\\b|operationName[\"'\\s:=]{1,4}GetBlob\\b|\\bAzure Blob GetBlob\\b|\\bstorage\\.objects\\.get\\b|\\bshared_content_download\\b|\"?event_type\"?[\"'\\s:=]{1,6}\"?DOWNLOAD\\b)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "user", uniqueField: "object_key" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Cloud Storage Bulk Data Download Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },
  {
    name: "Cross-Account S3 Bucket Access",
    description: "Detects access to S3 buckets from different AWS accounts, which may indicate account compromise.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(S3.*cross.*account.*access|GetObject.*assumed.*role.*external.*account|s3.*bucket.*different.*account.*access|cross-account.*S3.*unauthori[sz]ed)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Cross-Account S3 Bucket Access Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1530"],
  },

  // ── Compliance & Data Governance ──────────────────────────────────────────
  {
    name: "PCI DSS - Cardholder Data Access Outside Business Hours",
    description: "Detects access to cardholder data stores outside normal business hours violating PCI DSS controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cardholder.*data.*access.*after.*hours|PAN.*database.*access.*off.*hours|credit.*card.*data.*access.*weekend|PCI.*scope.*system.*access.*midnight)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "PCI DSS Cardholder Data Access Outside Business Hours",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "HIPAA PHI Unauthorized Email Disclosure",
    description: "Detects protected health information transmitted via email without proper encryption or authorization.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, as three conditions. A mail gateway's DLP names the
      // POLICY it matched and, separately, the transport -- it does not write "PHI
      // email unencrypted" in that order. Kept distinct from "Healthcare PHI Data
      // Exfiltration", which reads a bulk EHR export: different channel, different
      // remediation, and a nurse mailing one record is not a database dump.
      //
      // The third condition is the one that matters. DLP inspects EVERY outbound
      // message and logs each scan, so `DLP` beside the word `patient` matched a
      // clean referral to a colleague that had explicitly matched no policy. A scan
      // that found nothing is the system working.
      { field: "message", operator: "regex", value: "(?i)((\\bDLP\\b|content[\\s_-]?filter|data[\\s_-]?loss)[^\\n]{0,60}(\\bPHI\\b|HIPAA|patient|medical[\\s_-]?record|health[\\s_-]?record|\\bePHI\\b)|(\\bPHI\\b|HIPAA|\\bePHI\\b)[^\\n]{0,60}(polic|violation|match|disclosure))" },
      { field: "message", operator: "regex", value: "(?i)(\\bsmtp\\b|\\bemail\\b|\\bmail\\b|recipient|message[\\s_-]?id|attachment|outbound)" },
      { field: "message", operator: "not_regex", value: "(?i)(no[\\s_-]polic\\w{0,4}[\\s_-]?match|no[\\s_-]violation|nothing[\\s_-]?match|scan[\\s_-]?complet\\w{0,3}[^\\n]{0,40}\\bno\\b|permitted and delivered|\\bdelivered\\b[^\\n]{0,20}\\bclean\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Policy Violation",
    alertTitle: "HIPAA PHI Unauthorized Email Disclosure",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "GDPR Data Subject Request Mishandling",
    description: "Detects failure to process or unauthorized handling of GDPR data subject access requests.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. Not a threat detection and not pretending to be one: a
      // data-subject request that runs past its statutory month is a fine
      // waiting to happen, and a small business without a privacy team is
      // exactly who misses it. The old chain wanted "GDPR .* SAR .* expired .*
      // unprocessed" in that order, which no privacy tool writes. What they
      // write is the ticket state -- overdue, breached SLA, past due, escalated
      // -- and the failure of the job that was meant to do the work, because an
      // erasure that errors out silently leaves the record in place while the
      // ticket closes. Severity stays HIGH rather than critical: nobody is in
      // the network, but the clock is running and it does not stop.
      { field: "message", operator: "regex", value: "(?i)((DSAR|\\bSAR\\b|data[\\s_-]?subject[\\s_-]?(access[\\s_-]?)?request|subject[\\s_-]?access[\\s_-]?request|right[\\s_-]?to[\\s_-]?(erasure|be[\\s_-]?forgotten))[^\\n]{0,60}(overdue|past[\\s_-]?due|expired|breach\\w{0,3}[\\s_-]?SLA|missed[\\s_-]?deadline|unprocessed|not[\\s_-]?(processed|actioned)|fail\\w{0,3}|reject\\w{0,3}|escalat)|(overdue|past[\\s_-]?due|expired|missed[\\s_-]?deadline)[^\\n]{0,50}(DSAR|\\bSAR\\b|erasure|data[\\s_-]?subject)|erasure[^\\n]{0,40}(job|request|task)[^\\n]{0,30}(fail|error|incomplete))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "GDPR Data Subject Request Compliance Violation",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },

  // ── Advanced Persistent Threat Indicators ────────────────────────────────
  {
    name: "Long-Term Dormant Account Sudden Activity",
    description: "Detects sudden activity from accounts dormant for 90+ days, common APT access pattern.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(dormant.*account.*activity|account.*inactive.*days.*login|\\blast\\b.*logon.*90.*days.*activity|stale.*account.*sudden.*access|\\bAPT\\b.*dormant.*credential.*use)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Dormant Account Sudden Activity - Possible APT",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Low-and-Slow Password Spraying",
    description: "Detects password spraying spread over extended periods to avoid account lockouts.",
    ruleType: "aggregation",
    conditions: [
      // Was `event_type equals authentication_failure`, but normalized logs have
      // no event_type field, so this single-condition rule never fired. Match the
      // real message field like the sibling brute-force/spray rules.
      { field: "message", operator: "regex", value: "(?i)(\\bfailed|\\binvalid|\\bincorrect)\\s+(\\blogin|\\blogon|\\bauth|\\bpassword)" },
    ],
        // The grouping was INVERTED: groupBy user / uniqueField sourceIp counts
    // "3 distinct IPs failing against ONE account in an hour", which is credential
    // stuffing, not spraying — and at threshold 3 an ordinary person mistyping a
    // password on their laptop, phone and VPN fires a HIGH. Measured firing on
    // attack-free traffic by tools/bench-threshold-false-positives.ts.
    //
    // Password spraying is ONE SOURCE against MANY DISTINCT ACCOUNTS, which is
    // what both sibling rules already encode. What makes this one "low and slow"
    // is the WINDOW.
    //
    // But the window alone was not enough, and the earlier fix stopped one step
    // short: at the SAME 10-distinct-user bar as the 15-minute sibling, a
    // 60-minute window is a strict SUPERSET of it. Every spray that trips the
    // fast rule also trips this one, and this one caught nothing the fast rule
    // missed — so it contributed a second alert per spray and no coverage. The
    // library-wide multiplicity sweep found it as a 4-rule cluster on one
    // authentication-failure record.
    //
    // Low-and-slow means pacing UNDER the fast rule's rate. That needs a LOWER
    // bar over the longer window: five distinct accounts from one source in an
    // hour never reaches ten in fifteen minutes, so this rule now detects
    // exactly the sprayer the fast rule is built to miss. Measured on
    // attack-free traffic by tools/bench-threshold-false-positives.ts before
    // shipping — a lower bar is the direction that costs noise, so it does not
    // go in unmeasured.
    ruleLogic: { threshold: 5, groupBy: "sourceIp", uniqueField: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Low-and-Slow Password Spraying Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.003"],
  },
  {
    name: "Living-Off-the-Land Binary Execution Chain",
    description: "Detects chained execution of multiple LOLBins indicating hands-on-keyboard attacker activity.",
    ruleType: "sequence",
    conditions: [
      // The condition was a bare alternation of LOLBin NAMES and the threshold
      // is 3 per host, so three mentions of rundll32 in the window raised a
      // high alert -- and a healthy Windows desktop runs rundll32 dozens of
      // times an hour for control-panel applets and printer UI. It was caught
      // firing on a legitimate screensaver change whose only sin was that the
      // writing process was rundll32.exe. A LOLBin is not evidence; a LOLBin
      // reaching the network or a user-writable path is. The counter now only
      // advances on the second kind, so the threshold of 3 means three abuses
      // rather than three boots.
      { field: "message", operator: "regex", value: "(?i)\\b(?:certutil|bitsadmin|regsvr32|mshta|wscript|cscript|rundll32|msiexec|installutil|regasm|regsvcs|odbcconf|xwizard)\\b[^\\n]{0,160}(?:https?://|ftp://|\\\\\\\\[^\\n]{0,24}\\\\|\\\\Temp\\\\|\\\\AppData\\\\|\\\\ProgramData\\\\|\\\\Users\\\\Public|%temp%|%appdata%|%public%|-decode\\b|-urlcache\\b|javascript:|vbscript:|scrobj\\.dll|\\.hta\\b|\\.b64\\b|/i:)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "host" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "LOLBin Execution Chain Detected - Possible Hands-on-Keyboard Attack",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218"],
  },
  {
    name: "APT Staging Directory Usage",
    description: "Detects file writes to common APT staging directories before exfiltration.",
    ruleType: "threshold",
    conditions: [
      // Three of five branches were verdict relays -- APT.*staging.*directory
      // and exfil.*stage.*hidden.*directory need the log to have named the
      // campaign. The other two matched ANY file write into ProgramData or
      // Temp, which every host does hundreds of times an hour; the threshold of
      // 10 distinct paths per host was carrying a condition that fires on all
      // of them, so the counter was measuring ordinary activity. Narrowed to
      // the artefact staging actually leaves: an archive, dump or blob sitting
      // in a world-writable directory. Ten distinct ones on a host is
      // collection; ten temp files is Tuesday. The run between the directory
      // and the extension excludes DOTS rather than slashes. Excluding slashes
      // was the first draft and it missed C:\ProgramData\svc\collect-01.7z
      // outright, because real staging paths have a subdirectory. Excluding
      // dots instead keeps the property that matters -- the first extension
      // after the directory is the one matched -- so a .txt in Temp cannot
      // reach an unrelated .dat later on the same record.
      { field: "message", operator: "regex", value: "(?i)(?:\\\\ProgramData\\\\|\\\\Users\\\\Public\\\\|\\\\Windows\\\\Tasks\\\\|\\\\Temp\\\\|\\\\AppData\\\\Local\\\\Temp\\\\|/tmp/|/dev/shm/|/var/tmp/)[^\\n.]{0,60}\\.(?:7z|rar|zip|cab|tar|gz|tgz|bz2|bak|dmp|dat|bin|enc)\\b" },
    ],
    ruleLogic: { threshold: 10, groupBy: "host", uniqueField: "file_path" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "APT File Staging Activity Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1074.001"],
  },

  // ── Security Tool & Audit Log Tampering ───────────────────────────────────
  {
    name: "SIEM Agent Stopped or Uninstalled",
    description: "Detects stopping or removal of SIEM/EDR agents that would create blind spots.",
    ruleType: "pattern_match",
    conditions: [
      // Fired on the HEALTHY state — the line a working system emits. That class
      // has now surfaced five times (privileged=false, riskState=none, "no
      // jailbreak indicators", "chassis intrusion sensor armed", and this),
      // always the same shape: the rule matches a key, a control name or a noun
      // and ignores the polarity around it, so the hardened case becomes the
      // alert. tools/rule-healthy-state-audit.mjs now asks the question directly.
      { field: "message", operator: "regex", value: "(?i)((splunk[\\s_-]?forwarder|sysmon|winlogbeat|filebeat|ossec|wazuh|osquery|nxlog|rsyslog|auditd|EDR[\\s_-]?agent|SIEM[\\s_-]?(agent|collector))[^\\n]{0,30}(service[\\s_-]?stop|stopped|uninstall|removed|disabled|terminated|kill)|(service|process)[^\\n]{0,20}(sysmon|splunkd|winlogbeat|wazuh)[^\\n]{0,20}(stop|delete)|heartbeat[^\\n]{0,24}(lost|missing|timeout|stale)|agent[^\\n]{0,20}(check-?in|heartbeat)[^\\n]{0,20}(overdue|missed))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "SIEM/EDR Agent Stopped or Removed",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  // NOT A RULE: "Audit Log Configuration Changed" was WITHDRAWN in 2.1309.0 as a
  // pure duplicate, and measured as one rather than assumed. Probed against six
  // real Windows audit-tampering lines it fired on exactly ONE — a 4719 — which
  // `Windows Audit Policy Disabled or Weakened` already raised, along with the
  // auditpol, wevtutil and Linux auditd forms this rule missed entirely. Its
  // other four branches (`logging.*configuration.*reduced`,
  // `EventLog.*size.*decreased`, `Group.*Policy.*audit.*modified`) matched
  // nothing any product writes.
  //
  // It also fired on audit policy being STRENGTHENED — `Changes: Success added`
  // — at HIGH. That same defect was found in the surviving rule and fixed
  // there; the `MaxSize` shrink this rule gestured at is a real branch of it
  // now. See RETIRED_RULE_NAMES.
  {
    name: "Security Log Maximum Size Reduced",
    description: "Detects reduction of Windows Security Event Log maximum size to cause log overwrites.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. `wevtutil sl Security /ms:` IS the reduction; the rule wanted the word 'decrease' beside it.
      // DET-12: `wevtutil sl Security /ms:` matched in any direction, so raising the log to 1 GB raised a
      // 'size reduced' alert. A size is now 'reduced' only when it is below the Windows default
      // (20,971,520 bytes): /ms: and the MaxSize registry value must be under 20,000,000.
      { field: "message", operator: "regex", value: "(?i)(Security[^\\n]{0,20}EventLog[^\\n]{0,20}MaxSize[^\\n]{0,20}reduc|wevtutil[^\\n]{0,30}\\bsl\\b[^\\n]{0,20}Security[^\\n]{0,20}/ms:(?:\\d{1,7}|1\\d{7})\\b|EventLog[^\\n]{0,20}Security[^\\n]{0,20}size[^\\n]{0,20}shrink|audit[^\\n]{0,20}log[^\\n]{0,20}overwrite[^\\n]{0,20}enable|Eventlog\\\\\\\\Security[^\\n]{0,40}MaxSize[^\\n]{0,40}(?:0x0*[0-9a-f]{1,6}\\b|\\b(?:\\d{1,7}|1\\d{7})\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Security Event Log Size Reduced - Log Overwrite Risk",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.002"],
  },
];
