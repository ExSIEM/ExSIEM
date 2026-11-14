/**
 * ExSIEM Out-of-Box Rules — pack 03 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK03: SeedRule[] = [
  // ── PowerShell Advanced Attacks ────────────────────────────────────────────
  {
    name: "PowerShell Download Cradle Execution",
    description: "Detects PowerShell download cradles using IEX, Invoke-Expression, Net.WebClient, or BitsTransfer to fetch and execute remote payloads.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(IEX.*Net\\.WebClient|Invoke-Expression.*DownloadString|iwr.*UseBasicParsing.*iex|Invoke-WebRequest.*exec|BitsTransfer.*http|WebClient.*DownloadFile.*exe))|(?:(IEX.*New-Object.*Net.*WebClient|Invoke-Expression.*downloadstring|powershell.*webclient.*downloadstring|iex.*\\(new-object.*net\\.webclient\\)|ps.*download.*cradle.*exec))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "PowerShell Download Cradle Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.001"],
  },
  {
    name: "PowerShell Constrained Language Mode Bypass",
    description: "Detects attempts to bypass PowerShell Constrained Language Mode restrictions.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Setting LanguageMode to FullLanguage IS the bypass, and that is what the script block says.
      { field: "message", operator: "regex", value: "(?i)(__PSLockDownPolicy|LanguageMode[^\\n]{0,20}bypass|constrained[^\\n]{0,20}language[^\\n]{0,20}bypass|PSLockdown[^\\n]{0,20}overrid|powershell[^\\n]{0,20}clm[^\\n]{0,20}bypass|LanguageMode[\\s:=]{1,4}[\\s']{0,2}FullLanguage)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "PowerShell CLM Bypass Attempt",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1059.001"],
  },
  {
    name: "PowerShell Script Block Logging Disabled",
    description: "Detects attempts to disable PowerShell script block logging or module logging to evade detection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Set-Item.*EnableScriptBlockLogging.*0|ScriptBlockLogging.*disabled|ModuleLogging.*disabled|HKLM.*PowerShell.*Logging.*0|DisableScriptBlockLogging)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "PowerShell Logging Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Cloud Storage Misconfigurations ───────────────────────────────────────
  {
    name: "Azure Storage Blob Container Made Public",
    description: "Detects when Azure Blob Storage containers are set to public access, potentially exposing sensitive data.",
    ruleType: "pattern_match",
    conditions: [
      // parseAzureLog sets source = obj.resourceId (e.g. /subscriptions/…/Microsoft.Storage/…)
      // which does NOT contain the literal "Azure", so `source contains "Azure"` was DEAD for
      // the canonical Azure Activity Log events this rule targets — the source gate and the
      // message regex were only jointly satisfiable by different logs, making the rule inert.
      // Gate on the real resourceId shape (or the "azure" fallback source) instead.
      { field: "source", operator: "regex", value: "(?i)(\\bazure|/subscriptions/)" },
      { field: "message", operator: "regex", value: "(?i)(Set-AzStorageContainerAcl.*PublicAccess|blob.*public.*access.*container|storage.*container.*anonymous.*read|containers/write.*publicAccess=(\\bContainer|\\bBlob))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Azure Blob Container Set to Public",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
  },
  {
    name: "GCP Storage Bucket Public Access Enabled",
    description: "Detects when GCP Cloud Storage buckets are made publicly accessible via allUsers or allAuthenticatedUsers bindings.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "regex", value: "(?i)(googleapis\\.com|^gcp$|google.?cloud)" },
      { field: "message", operator: "regex", value: "(?i)(storage\\.buckets\\.setIamPolicy.*(\\ballUsers|allAuthenticatedUsers)|bucket.*public.*iam|gsutil.*acl.*public-read)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "GCP Storage Bucket Made Public",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
  },
  {
    name: "Cloud Instance Metadata Service (IMDS) Abuse",
    description: "Detects attempts to access EC2 instance metadata service (IMDS) for credential theft from within instances.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the metadata pair: both read 169.254.169.254 plus IAM, one at
      // critical and one at high, so one curl to the metadata service raised two
      // alerts at two severities and an analyst had to decide which was true. The
      // credential path is the finding; an instance reading its own instance-id
      // is what cloud-init does on every boot.
      // TWO PATH-FREE BRANCHES REMOVED, and they were the ones that fired. They read
      // `(curl|wget|Invoke-WebRequest|…)` within 80 characters of 169.254.169.254 — any
      // HTTP client reaching the metadata address, whatever it asked for. On a cloud
      // instance that is boot and every monitoring cycle: `instance-id`, `ami-id`,
      // `placement/availability-zone`. Measured on the clean corpus, `curl -s
      // http://169.254.169.254/latest/meta-data/instance-id` raised this rule — named
      // "IMDS Abuse" — 100 times out of 100, and `Server-Side Request Forgery` beside
      // it, for a request every instance makes about itself.
      //
      // Nothing is lost: the surviving branch reads the address followed by a
      // CREDENTIAL-bearing path (`iam`, `security-credentials`, `latest/api/token`),
      // which is the only order a URL can be written in, and the gate's existing IMDS
      // cases all use that path. The GCP equivalent and the IMDSv1 scanner verdict are
      // untouched. What stopped firing is an instance asking its own name.
      { field: "message", operator: "regex", value: "(?i)(169\\.254\\.169\\.254[^\\n]{0,60}(latest/meta-data/iam|security-credentials|latest/api/token)|metadata\\.google\\.internal[^\\n]{0,60}(service-accounts|\\btoken)|\\bIMDSv1\\b[^\\n]{0,40}(\\bcredential|\\btoken|\\bsteal)|(instance[\\s_-]?profile|EC2[\\s_-]?role)[^\\n]{0,30}credential[^\\n]{0,30}(\\btheft|\\bstolen|\\bexfil))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "EC2 IMDS Credential Theft Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.005"],
  },
  {
    name: "Cloud Resource Created in Unusual Region",
    description: "Detects cloud resources (VMs, databases, functions) being provisioned in geographic regions not normally used by the organization.",
    ruleType: "pattern_match",
    conditions: [
      // Not verdict vocabulary — an over-tight tail. The rule read the API call
      // and the region correctly, then demanded the words "unexpected" or "first
      // time" as well, which CloudTrail does not supply. The call plus the region
      // IS the observable; read-only calls stay out.
      { field: "message", operator: "regex", value: "(?i)((RunInstances|CreateInstance|CreateFunction|CreateCluster|CreateBucket|instances\\.insert)[^\\n]{0,300}\\b(ap-east-1|af-south-1|me-south-1|me-central-1|eu-south-[12]|sa-east-1|ap-southeast-[34]|il-central-1|ap-south-2)\\b|region[^\\n]{0,20}(ap-east-1|af-south-1|me-south-1|sa-east-1)[^\\n]{0,80}(\\bfirst|\\bnew|\\bnever))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    // Dropped from high when the AWS twin was folded in. The twin was medium and
    // argued for it in its own comment: a SIEM cannot know from one event which
    // region is "yours", so this is a heuristic on the regions nobody reaches by
    // accident. A company whose business IS in ap-east-1 sees it on every launch,
    // and a heuristic that a customer must tune should not page anyone at high.
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Cloud Resource Provisioned in Unusual Region",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1578"],
  },
  {
    name: "AWS GuardDuty Finding - High Severity",
    description: "Forwards high and critical severity Amazon GuardDuty findings into the SIEM for unified incident management.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the pair. The twin keyed on a `severity` token in the
      // message; invariant 256 records why that is wrong — all three GuardDuty
      // parsers encode the numeric severity into the LEVEL field (sev>=7 ->
      // error), and only one of them also spells `severity=` in the message. The
      // level gate is the one that holds for every parser, so it is what the
      // surviving rule reads. Paired with 'AWS GuardDuty Finding Generated',
      // which now owns the warn band (sev 4-6) at medium, the two rules cover
      // disjoint severity bands and no finding fires both.
      { field: "source", operator: "contains", value: "GuardDuty" },
      { field: "level", operator: "equals", value: "error" },
      // A SAMPLE FINDING IS NOT A FINDING. `CreateSampleFindings` is how an account
      // tests this very pipeline, and AWS stamps `sample: true` on what it generates
      // — at real severities, with real finding types. Measured on the clean corpus,
      // a sample high-severity finding fired this rule 100 times out of 100: pressing
      // the button marked "generate test findings" told the customer they were
      // compromised. The flag had to be added to the parser's message first, because
      // a negation reads the composed message and never the raw record.
      { field: "message", operator: "not_regex", value: "(?i)(sample=true|archived=true|GeneratedFinding)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "AWS GuardDuty High/Critical Finding",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1526"],
  },
  {
    name: "Azure Defender for Cloud Alert",
    description: "Ingests high-severity Microsoft Defender for Cloud (CSPM) alerts for unified SIEM visibility.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the pair. Defender writes the severity as a field, in either
      // order relative to the product name, and sometimes with no separator at
      // all ('alert severity Critical'). A Low alert and a recommendation stay
      // out.
      { field: "message", operator: "regex", value: "(?i)((Microsoft )?Defender for Cloud|Azure Security Center|\\bASC\\b[^\\n]{0,20}alert)[^\\n]{0,300}(\"?(alert)?severity\"?\\s*[:=]?\\s*\"?(High|Critical)|\\b(High|Critical)\\b[^\\n]{0,20}severity)|(\"?(alert)?severity\"?\\s*[:=]?\\s*\"?(High|Critical))[^\\n]{0,300}((Microsoft )?Defender for Cloud|Azure Security Center)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Microsoft Defender for Cloud High Severity Alert",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1526"],
  },

  // ── DevSecOps / Code Security ─────────────────────────────────────────────
  {
    name: "Secrets Committed to Git Repository",
    description: "Detects API keys, passwords, private keys, or connection strings committed to version control repositories.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "regex", value: "(?i)(\\bGitHub|\\bGitLab|\\bBitbucket|git.*commit)" },
      { field: "message", operator: "regex", value: "(?i)(AWS_SECRET_ACCESS_KEY|BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[0-9A-Za-z-]{10,}|api[_-]?key\\s*[=:]\\s*[A-Za-z0-9_-]{16,}|secret.{0,4}(\\bcommit|\\bpush))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Secret/Credential Committed to Git",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "Infrastructure as Code Security Violation",
    description: "Detects Terraform, CloudFormation, or Ansible configurations that violate security policies such as open ports, unencrypted storage, or public access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(terraform.*security.*violation|checkov.*FAILED|tfsec.*HIGH|cfn.*nag.*WARN|ansible.*security.*check.*fail|iac.*policy.*violation)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "IaC Security Policy Violation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.001"],
  },

  // ── Network Reconnaissance Techniques ────────────────────────────────────
  {
    name: "Masscan / Zmap Network Scanner Detected",
    description: "Detects use of high-speed network scanners (Masscan, Zmap) which can scan the entire internet in minutes.",
    ruleType: "pattern_match",
    conditions: [
      // A leading \b with no TRAILING one does not scope a short token: `\bESC8`
      // matches the ticket id ESC81042, `\bzmap` matches zmap1042, `\bphish`
      // matches phish1042. Found by embedding each rule's own shortest satisfying
      // string mid-word in ordinary log lines — the alphanumeric counterpart to
      // the integer-collision audit, which asks the same question about numbers.
      { field: "message", operator: "regex", value: "(?i)(\\bmasscan\\b|\\bzmap\\b|shodan[^\\n]{0,20}scan|--rate[^\\n]{0,10}[0-9]{5,}|scanner[^\\n]{0,20}[0-9]{6,}[^\\n]{0,20}packets)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "High-Speed Network Scanner Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.001"],
  },
  {
    name: "OS Fingerprinting Attempt",
    description: "Detects passive and active OS fingerprinting attempts using Nmap OS detection or p0f.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(nmap.*-O|OS.*fingerprint.*attempt|p0f.*detected|\\bxprobe|OS.*detection.*scan|TCP.*IP.*stack.*fingerprint)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "source_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "OS Fingerprinting Activity Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1592.001"],
  },
  {
    name: "Service Version Enumeration Scan",
    description: "Detects service and version enumeration scans using Nmap -sV or similar tools that probe for running services.",
    ruleType: "threshold",
    conditions: [
      // ReDoS-hardened: the old `[0-9]+.*ports.*scanned.*version` alternative began
      // with an UNANCHORED unbounded quantifier — on a crafted all-digit log line it
      // matched at every position and, combined with the following `.*` chain over
      // absent literals, backtracked O(n³) → ~22 s to test a single 4 KB message,
      // freezing the ingest worker (event-loop hang = platform-wide DoS, reachable by
      // any source that can emit a long numeric log line). Bounding the leading count
      // (`{1,6}`) and replacing the greedy `.*` gaps with bounded `.{0,N}` gaps keeps
      // the same detection intent ("N ports scanned … version", incl. "1024 open
      // ports scanned") while capping the match at a few ms. The runtime correlation
      // gate (isSafeRegexShape) intentionally omits the strict quantifier limits to
      // avoid false-rejecting ~1,700 legit multi-anchor vendor rules, so a seeded rule
      // like this one bypassed that check — the redos-shipped-rules test now guards
      // every shipped rule against an adversarial 4 KB battery.
      { field: "message", operator: "regex", value: "(?i)(nmap.*-sV|version.*scan|service.*enum|banner.*grab.*bulk|[0-9]{1,6}[^\\n]{0,12}ports[^\\n]{0,60}scanned[^\\n]{0,60}version)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "source_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Service Version Enumeration Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1046"],
  },
  {
    name: "Web Application Vulnerability Scanner",
    description: "Detects automated web application scanning tools (Nikto, Burp, OWASP ZAP, SQLMap) probing for vulnerabilities.",
    ruleType: "threshold",
    conditions: [
      // `\bnikto\b` matched the filename nikto-mapping.yaml — the leading
      // boundary holds after `/` and the trailing one before `-`, so anchoring
      // cannot help a bare tool name that is also a legal word in a path. A
      // scanner announces itself in a user-agent, a version string or a scan
      // verdict, so nikto now needs one of those. Found by injecting each
      // parser's claim-gate token into a neutral line and asking whether a RULE
      // fired: two did, both on this token.
      // A leading \b with no TRAILING one does not scope a short token: `\bESC8`
      // matches the ticket id ESC81042, `\bzmap` matches zmap1042, `\bphish`
      // matches phish1042. Found by embedding each rule's own shortest satisfying
      // string mid-word in ordinary log lines — the alphanumeric counterpart to
      // the integer-collision audit, which asks the same question about numbers.
      //
      // `\bZAP\b` was a NAME COLLISION, not a word-boundary bug: Microsoft
      // Defender for Office 365 writes ZAP for zero-hour auto purge, a mail
      // remediation action, and OWASP ZAP is an unrelated web proxy. So
      // `mdo: ZAP moved message to quarantine, ThreatsAndTypes: Phish` alerted
      // as a vulnerability scan. `rules:collide` cannot find this class — it
      // asks whether a token appears inside a longer WORD, and both products
      // spell it as the standalone word ZAP. The only fix is to require the
      // proxy's own vocabulary alongside it.
      { field: "message", operator: "regex", value: "(?i)(\\bnikto[\\s/_-]{0,2}(\\d|\\bscan|\\bdetect|\\bprobe|\\bversion)|(user[\\s_-]?agent|\\bUA\\b|\\bcurl\\b|\\bsqlmap\\b|\\bwpscan\\b|scanner)[^\\n]{0,60}\\bnikto\\b|\\bnikto\\b[^\\n]{0,40}(GET|POST|HTTP/)|\\bw3af\\b|\\bburpsuite\\b|(OWASP[\\s_-]?ZAP|\\bzaproxy\\b|\\bZAP\\b[^\\n]{0,30}(scan|proxy|spider|attack|crawl))|\\bsqlmap\\b|\\bgobuster\\b|\\bdirb\\b|\\bdirbuster\\b|nuclei[^\\n]{0,20}scan|\\bwfuzz\\b|ffuf[^\\n]{0,20}FUZZ)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "source_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Web Application Scanner Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.002"],
  },
  {
    name: "SMB Network Share Enumeration",
    description: "Detects bulk SMB share enumeration commonly used for lateral movement target identification.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(net view|NetShareEnum|SMB.*share.*enum|smbclient.*-L|crackmapexec.*shares|spider_plus|\\bsmbmap)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "source_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "SMB Network Share Enumeration",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1135"],
  },

  // ── Credential Dumping & Harvesting ───────────────────────────────────────
  {
    name: "Browser Credential Theft",
    description: "Detects attempts to steal saved passwords from browsers (Chrome, Firefox, Edge) by accessing credential store files.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbed the browser-history artifacts (places.sqlite,
      // formhistory.sqlite) from "Browser History and Saved Credentials
      // Discovery", which is withdrawn along with "Browser Saved Password
      // Extraction". Both asked for `.*extract`, `.*steal.*detect` and
      // `.*read.*unauthorized` — a verdict, bridged across the whole record —
      // while this rule matches the artifact path the theft actually touches.
      // Every alternative was ORDER-DEPENDENT: `Login Data.*Chrome` needs the file
      // before the browser. Real telemetry is a PATH, and the path runs the other
      // way — `…\\Google\\Chrome\\User Data\\Default\\Login Data`. Measured SILENT on
      // a stealer copying exactly that file, which is the single most common
      // credential theft on a small business endpoint. Now matched in both orders,
      // with the other browser credential stores added.
      { field: "message", operator: "regex", value: "(?i)((Login ?Data|key4\\.db|logins\\.json|cookies\\.sqlite|places\\.sqlite|formhistory\\.sqlite|Web ?Data|Local State)[^\\n]{0,80}(\\bchrom|\\bfirefox|\\bedge|\\bbrave|\\bopera)|(\\bchrom|\\bfirefox|\\bedge|\\bbrave|\\bopera)[^\\n]{0,120}(Login ?Data|key4\\.db|logins\\.json|cookies\\.sqlite|places\\.sqlite|formhistory\\.sqlite)|SharpChromium|HackBrowserData|\\bLaZagne)" },
      // …AND THE BROWSER ITSELF WAS SETTING IT OFF. Measured while rewriting
      // `Browser Cookie Theft` next door: Sysmon logs a FileCreate every time
      // Firefox writes its own `cookies.sqlite`, and branch 2 —
      // `(\bfirefox)[^\n]{0,120}(cookies\.sqlite)` — matches the image path and
      // the target filename in one line. A HIGH at threshold 1, on Firefox
      // being Firefox.
      //
      // The tool-name branches (SharpChromium, HackBrowserData, LaZagne) are
      // unaffected: they carry no `Image:` naming a browser, and neither does a
      // PowerShell command line that copies the store.
      { field: "message", operator: "not_regex", value: "(?i)Image:[^\\n]{0,140}[\\\\/](chrome|msedge|firefox|brave|opera|vivaldi|iexplore|chrome_proxy)\\.exe" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Browser Credential Theft Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555.003"],
  },
  {
    name: "Credential Manager / Windows Vault Access",
    description: "Detects access to Windows Credential Manager for harvesting stored credentials.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(vaultcmd.*list|cmdkey.*list|CredEnumerate|Windows.*Vault.*access|credential.*manager.*dump|\\bSharpDPAPI|PasswordVault\\b[^\\n]{0,60}(RetrieveAll|Retrieve|FindAllByResource)|Windows\\.Security\\.Credentials)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Windows Credential Manager Accessed",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555.004"],
  },
  {
    name: "Kerberoasting Attack Detected",
    description: "Detects Kerberoasting attacks where service ticket requests (TGS-REQ) target service accounts with SPNs for offline password cracking.",
    ruleType: "threshold",
    conditions: [
      // Absorbs THREE rules, all T1558.003 in substance. `Kerberoastable
      // Service Account Targeted` was prose that needed the log to say
      // kerberoasting. `Kerberoasting - RC4 Service Ticket Request (Event
      // 4769)` and `Kerberos Ticket Anomaly - Unusual Lifetime` both read a
      // single 4769 with encryption type 0x17 at THRESHOLD 1 -- and an AD
      // estate with any legacy service account issues RC4 service tickets all
      // day, so both fired on ordinary Kerberos traffic, the second at
      // CRITICAL. Kerberoasting is a VOLUME attack: one RC4 ticket is Tuesday,
      // five for one principal inside the window is somebody walking the SPN
      // list, which is why this rule keeps threshold 5 grouped by user. The
      // precise field forms the retired pair carried are carried across,
      // because they match vendors the looser 4769 branch did not. The second
      // condition is the report guard: a rule that reads a NAME reads it in the
      // report ABOUT the name, and a quarterly threat briefing saying
      // kerberoasting remains a top AD technique -- with zero detections in the
      // estate -- raised this rule in testing.
      { field: "message", operator: "regex", value: "(?i)(\\bkerberoast|GetUserSPNs|Invoke-Kerberoast|rubeus[^\\n]{0,40}(\\bkerberoast|\\basreproast|\\btgtdeleg|\\bspn)|TGS[^\\n]{0,24}request[^\\n]{0,24}RC4|(?:^|\\D)4769\\D[^\\n]{0,240}(?:Ticket[\\s_-]?Encryption[\\s_-]?Type[\\s:=\"']{1,4}0x17\\b|enc=RC4-HMAC|\\(0x17\\)|\\bRC4\\b|\\b0x1f\\b)|(?:Ticket[\\s_-]?Encryption[\\s_-]?Type[\\s:=\"']{1,4}0x17\\b|enc=RC4-HMAC)[^\\n]{0,200}(?:^|\\D)4769\\D|SPN[^\\n]{0,24}(\\brequest|\\broast)[^\\n]{0,24}(\\bbulk|\\bmass|\\bRC4))" },
      { field: "message", operator: "not_regex", value: "(?i)(threat[\\s_-]?(briefing|bulletin|advisory|report|intel\\w{0,7}[\\s_-]?(report|brief))|\\bnewsletter\\b|\\bwebinar\\b|\\bdigest\\b|\\b(?:0|no)\\s+(?:detections?|matches|findings|results|hits)\\b|remain\\w{0,3}\\s+the\\s+top\\b|training\\s+(?:module|course|material)|security\\s+awareness)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Kerberoasting Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1558.003"],
  },
  {
    name: "AS-REP Roasting Attack",
    description: "Detects AS-REP Roasting where accounts with Kerberos pre-authentication disabled are targeted to harvest crackable ticket hashes.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of FOUR definitions shipped under this one name, all high, all
      // T1558.004 — so one roast raised four alerts the seeder had numbered
      // (variant 2), (variant 3), (variant 4). Every `.*` is bounded now: an
      // unbounded bridge let `4768.*0x17` pair a ticket request with a `0x17`
      // sitting in an unrelated field. Adds the userAccountControl flag
      // (4194304 / DONT_REQ_PREAUTH) — the account being MADE roastable, which
      // is the event you want before the roast, and which none of the four had.
      { field: "message", operator: "regex", value: "(?i)(AS[-_]?REP[^\\n]{0,20}roast|\\basreproast|\\bGetNPUsers|Rubeus[^\\n]{0,40}asreproast|(?:^|[^\\d])4768\\b[^\\n]{0,200}(\\b0x17|\\b0x12)[^\\n]{0,120}(no[\\s_-]?pre|pre[\\s_-]?auth[^\\n]{0,20}(\\bnot|\\bdis))|PreAuthNotRequired|DONT_REQ_PREAUTH|pre[\\s_-]?authentication[^\\n]{0,20}(not required|\\bdisabled)|userAccountControl[^\\n]{0,40}4194304)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "AS-REP Roasting Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1558.004"],
  },

  // ── Exfiltration Techniques ────────────────────────────────────────────────
  {
    name: "Steganography Tool Usage Detected",
    description: "Detects use of steganography tools to hide data within images or files for covert exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bsteghide|\\bopenstego|\\bstegsolve|stegano.*tool|snow.*steganograph|exiftool.*embed.*data|invoke-steg|Invoke-PSImage\\b|\\bcloakify\\b|\\bzsteg\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Steganography Tool Usage Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1027.003"],
  },
  {
    name: "FTP Exfiltration to Unknown Server",
    description: "Detects FTP connections to external servers not in the approved data transfer list.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((\\bSTOR\\b|\\bRETR\\b|OK\\s+(\\bUPLOAD|\\bDOWNLOAD))|ftp.{0,30}(\\bupload|\\bdownload|\\btransfer))" },
      // EXFILTRATION is about volume. Matching any STOR/RETR at threshold 1
      // would alert on every routine FTP file transfer — an alert flood in any
      // environment that still uses FTP. Require a bulk payload (>=100 MB) so
      // ordinary transfers stay quiet.
      { field: "message", operator: "regex", value: "(?i)([0-9]{9,20}\\s*bytes|bytes.{0,3}[0-9]{9,20}|[0-9]{3,20}\\s*(\\bMB|\\bGB)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "FTP Data Exfiltration Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048.003"],
  },
  {
    name: "Exfiltration via Encrypted Channel to Non-Standard Port",
    description: "Detects data exfiltration attempts using encrypted protocols over non-standard ports to bypass security controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ssl[^\\n]{0,100}non-standard[^\\n]{0,100}port|tls[^\\n]{0,100}port[^\\n]{0,100}(4444|1337|8443|9443|4443)|encrypted[^\\n]{0,100}non-standard[^\\n]{0,100}port[^\\n]{0,100}large[^\\n]{0,100}data|tunnel[^\\n]{0,100}custom[^\\n]{0,100}port)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "source_ip" },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Encrypted Exfiltration on Non-Standard Port",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048.002"],
  },
  {
    name: "Paste Site Data Upload",
    description: "Detects uploads to pastebin-style sites (Pastebin, Ghostbin, Hastebin, GitHub Gist) that may be used for data exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten, and absorbs "Data Exfiltration via Paste Site" -- two rules
      // for one technique, both prose. The old survivor asked for a host and
      // the string POST somewhere in the same line, which a proxy log only
      // sometimes puts in that order. Match the upload endpoints instead:
      // pastebin.com/api/api_post, the gists API, hastebin /documents, rentry
      // /api/new. Reading a paste never touches those paths, so the method is
      // implied by the URL and the direction of the transfer is no longer a
      // guess.
      { field: "message", operator: "regex", value: "(?i)(pastebin\\.com/api/api_post|api\\.github\\.com/gists\\b|hastebin\\.com/documents|paste\\.ee/api|dpaste\\.(com|org)/api|privatebin[^\\n]{0,24}/\\?paste|rentry\\.co/api/new|controlc\\.com/api|ghostbin\\.[a-z]{2,4}/paste|\\b0x0\\.st\\b|\\btermbin\\.com\\b|paste\\.rs/[A-Za-z0-9])" },
    ],
        // `groupBy: "user"` resolved to "" on both records this rule matches. A
    // proxy writes `-` for the user unless the deployment authenticates, and
    // these uploads are the unauthenticated case, so three paste-site uploads
    // by three DIFFERENT people inside the window counted as one burst. The
    // client address is on every proxy record; where a proxy does authenticate,
    // the user is in the message and the alert names them.
    ruleLogic: { threshold: 3, groupBy: "sourceIp" },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Data Uploaded to Paste Site",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.003"],
  },

  // ── Financial / Fraud Detection ───────────────────────────────────────────
  {
    name: "Unusual Wire Transfer Approval",
    description: "Detects wire transfers or ACH payments approved outside normal business hours, above threshold, or to new beneficiaries.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wire.{0,10}(\\btransfer|\\bapprove|\\bpayment)|\\bACH\\b|\\bSWIFT\\b|\\bbeneficiar|\\bpayee|\\bIBAN\\b|payment.{0,10}(\\bapprove|\\binitiat|\\breleas))" },
      { field: "message", operator: "regex", value: "(?i)(\\bnew\\b|first.?time|\\bunusual|chang\\w*|amount\\s*[=:]?\\s*[0-9]{5,15}|[0-9]{6,15}\\.[0-9]{2}|\\bexceed|after.?hours|\\bthreshold)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Policy Violation",
    alertTitle: "Unusual Wire Transfer Approved",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },
  {
    name: "Financial Application Administrator Signed In",
    description: "An administrator-level sign-in to the system that moves the money — SAP, Oracle Financials, NetSuite, Dynamics, QuickBooks, Sage, Xero. For a small business that is the account which can create a supplier and then pay it, so one alert per sign-in is a reasonable price. It does NOT claim the sign-in was out of hours: this engine has no reader for business hours, and a title promising a clock it cannot read is worse than no rule.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: four chains, each requiring the log to say `after.*hours`,
      // `night`, `weekend` or `unusual.*time`. NOT ONE CONDITION READ A CLOCK, and none
      // could have: `ruleLogic.timeCondition` has no reader in the correlation engine —
      // `Off-Hours Access to Sensitive Systems` ships DISABLED in this library for
      // exactly that reason, with the note that at threshold 1 it fired on every
      // info-level login regardless of the hour. An ERP never writes "after hours", and
      // this product cannot work it out.
      //
      // The name promised a clock the product does not have, which is worse than no
      // rule because it reads as coverage. RENAMED to what it can see: an administrator
      // signing in to the system that moves the money. Measured, a real NetSuite record
      // — `audit role="Administrator" user=jdoe@corp.example action=login
      // status=success` — reached NOTHING, and a SAP logon carrying `role=SAP_ALL` only
      // reached a rule about user-master edits because that fixture happened to carry
      // transaction SU01 as well.
      //
      // Business hours stay a NAMED LEAD rather than a silent gap: a per-tenant
      // business-hours and timezone gate in the engine would let this rule, and the
      // disabled one, ask the question they are named for.
      { field: "message", operator: "regex", value: "(?i)(\\bSAP\\b|SAPMSYST|\\bS/4HANA\\b|oracle[\\s_-]?financials|\\bEBS\\b|\\bNetSuite\\b|\\bDynamics[\\s_-]?(?:365|GP|NAV)\\b|\\bQuickBooks\\b|\\bSage[\\s_-]?(?:50|100|200|intacct)\\b|\\bXero\\b|\\bConcur\\b|\\bCoupa\\b|\\bWorkday[\\s_-]?financ|\\bERP\\b|general[\\s_-]?ledger|accounts[\\s_-]?payable)" },
      { field: "message", operator: "regex", value: "(?i)(SAP_ALL|SAP_NEW|\\bDDIC\\b|role[\"\\x27=:\\s]{1,4}\"?(?:administrator|admin|sysadmin|superuser|full[\\s_-]?access)|profile[\"\\x27=:\\s]{1,4}\"?SAP_ALL|administrator[\\s_-]?(?:role|login|logon|sign)|\\badmin\\b[^\\n]{0,20}(?:logon|login|sign[\\s_-]?in|authenticated)|(?:logon|login|sign[\\s_-]?in)[^\\n]{0,24}\\badmin)" },
      // A refused administrator logon is the control working and the brute-force rules
      // own it; a logoff is not an access at all.
      { field: "message", operator: "not_regex", value: "(?i)(\\bfail|\\bdenied\\b|\\blocked\\b|\\bincorrect\\b|\\binvalid\\b|\\brejected\\b|status[\"\\x27=:\\s]{1,4}\"?(?:fail|error|denied)|\\blogoff\\b|\\blogout\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "An Administrator Signed In to the Finance System",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1078"],
  },
  // "Payment Card Data Accessed in Bulk" was WITHDRAWN here. Five wildcard prose
  // chains — `credit.*card.*bulk.*query`, `payment.*card.*export`,
  // `PAN.*data.*mass.*access`, `card.*number.*retrieve.*[0-9]{4,}`, `POS.*card.*dump`
  // — and a duplicate besides. Probed against five real bulk-card records (a pgaudit
  // SELECT of twenty thousand rows from a cardholder table, a postgres COPY of card
  // numbers to a file, a MySQL query with LIMIT 50000, an RDS audit record, and an
  // Oracle MICROS "Credit Card Batch Detail" report of 18,422 rows), this rule fired
  // on NONE of them, while `PCI DSS Cardholder Data Environment Anomaly` and
  // `Database Bulk Data Export` read four each. Declared in RETIRED_RULE_NAMES so the
  // existing rows are withdrawn rather than orphaned. The gap those two rules DID have
  // — the COPY-to-a-file record — is fixed in them, where the coverage already works.

  // ── Threat Hunting Enablement ──────────────────────────────────────────────
  {
    name: "Long-Running Suspicious Process",
    description: "Detects processes with unusual names running for extended periods from temp directories, which may indicate stealthy malware.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(process[^\\n]{0,100}running[^\\n]{0,100}[0-9]{3,}[^\\n]{0,100}hours[^\\n]{0,100}(\\bAppData|\\bTemp|ProgramData|\\\\Users\\\\Public)|long[^\\n]{0,100}running[^\\n]{0,100}suspicious[^\\n]{0,100}process)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Long-Running Suspicious Process Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1543"],
  },
  {
    name: "Domain Generation Algorithm (DGA) Traffic",
    description: "Detects DNS queries to algorithmically generated domains commonly used by malware for resilient C2 communication.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair, and the merge is a UNION OF CONDITIONS, not just of
      // the first one. The retired rule's real work was in its SECOND condition —
      // a seven-consonant run — and in a third the survivor never had: an
      // exclusion for internal domains. Retiring it without folding both in took
      // the consonant-dense scenario dark, and the efficacy gate caught it. That
      // is the third merge this session to lose a detection by copying only
      // condition[0].
      { field: "message", operator: "regex", value: "(?i)(\\bdns\\b|\\bnamed|\\bquery\\b|\\bresolver|\\bnxdomain|\\bin\\s+(a|\\baaaa|\\btxt|\\bcname)\\b)" },
      { field: "message", operator: "regex", value: "(?i)(\\b(?=[a-z0-9]*[0-9][a-z0-9]*[0-9])[a-z0-9]{12,}\\.(\\bcom|\\bnet|\\borg|\\binfo|\\bbiz|\\bru|\\bcn|\\btop|\\bxyz|\\bcc|\\bpw|\\btk|\\bml|\\bga|\\bcf|\\bgq|\\bsu)\\b|[bcdfghjklmnpqrstvwxz]{7,})" },
      // Corporate hostnames are consonant-dense too. Without this the union
      // would alert on srv-sqlcluster.corp.internal every time it resolved.
      { field: "message", operator: "not_regex", value: "(?i)\\.(internal|local|lan|corp|intranet|home\\.arpa|localdomain)\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "DGA Domain Activity Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1568.002"],
  },
  {
    name: "Low and Slow Data Exfiltration",
    description: "Detects slow, low-volume data exfiltration designed to evade volume-based detection thresholds.",
    ruleType: "aggregation",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(slow.*exfil|low.*volume.*sustained.*transfer|baseline.*outbound.*deviation|gradual.*data.*leak)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "source_ip", deviation: "2_sigma" },
    timeWindowMinutes: 120,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "Low-and-Slow Exfiltration Baseline Deviation",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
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
    name: "User Baseline Deviation - Unusual Hours",
    description: "Detects when a user accesses corporate systems at hours significantly outside their established behavioral baseline.",
    ruleType: "aggregation",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(login.*unusual.*hour|access.*off.*baseline|user.*behavior.*anomaly.*time|UEBA.*time.*anomaly)" },
    ],
    ruleLogic: { threshold: 1, deviation: "3_sigma" },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "User Access Outside Behavioral Baseline Hours",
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
    name: "User Baseline Deviation - New Application Access",
    description: "Detects when a user accesses an application they have never used before, which may indicate compromised credentials.",
    ruleType: "aggregation",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(first.*time.*application|\\bnew\\b.*app.*access.*user|UEBA.*application.*anomaly|never.*accessed.*this.*app)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "User Accessing New Application - Baseline Deviation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── MITRE ICS / Cybersecurity Framework ──────────────────────────────────
  {
    name: "Engineering Workstation Unusual Process Execution",
    description: "Detects execution of unexpected processes on OT engineering workstations, which should have highly predictable process baselines.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(engineering[^\\n]{0,100}workstation[^\\n]{0,100}(cmd\\.exe|\\bpowershell|\\bwscript|\\bcscript|\\bmshta)|EWS[^\\n]{0,100}unexpected[^\\n]{0,100}process|HMI[^\\n]{0,100}workstation[^\\n]{0,100}unusual[^\\n]{0,100}exec)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Unusual Process on OT Engineering Workstation",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T0871"],
  },
  {
    name: "Historian Database Unauthorized Access",
    description: "Detects unauthorized access to industrial data historians (OSIsoft PI, GE Historian, Wonderware) which store operational data.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Historian Server Unauthorized Data Access", a prose chain
      // naming the same products this rule already names on the real artifact
      // -- PI Data Archive, Wonderware, AVEVA, port 5450. Its one branch with
      // nowhere to go was exfiltration, which is what a bulk historian read is
      // FOR: process history is the recipe, and a competitor who has it knows
      // how the plant is run.
      { field: "message", operator: "regex", value: "(?i)((OSIsoft|\\bPI[\\s_-]?(Data[\\s_-]?Archive|Web[\\s_-]?API|Vision|AF)\\b|Wonderware|AVEVA[\\s_-]?Historian|Canary[\\s_-]?Historian|GE[\\s_-]?(Proficy|Historian)|\\bPHD\\b)[^\\n]{0,60}(unauthori[sz]|denied|anomal|unexpected|bulk[\\s_-]?export|exfil|PIWorld)|\\b5450\\b[^\\n]{0,40}(pi|historian)|historian[^\\n]{0,40}(unauthori[sz]|unexpected[\\s_-]?access|exfil|bulk[\\s_-]?(read|export)))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Industrial Historian Database Unauthorized Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T0802"],
  },

  // ── Zero Trust / Identity ─────────────────────────────────────────────────
  {
    name: "Passwordless Authentication Bypass Attempt",
    description:
      "What a WebAuthn relying party actually writes when a passkey assertion does not add up: a signature counter that failed to advance (the spec's own cloned-authenticator signal), an rpIdHash that does not match, an origin outside the allowed list, or a challenge presented twice. Absorbed 'Passkey/FIDO2 Bypass Attempt', which covered the same technique with the same shape of prose.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED, AND WHY IT DETECTED NOTHING. The rule shipped as
      // `fido2.*replay|webauthn.*bypass|passkey.*manipulation|authenticator.*
      // assertion.*forged|fido.*challenge.*reuse` — five prose chains, each
      // waiting for an authentication server to name the attack in English and
      // in that word order. Probed against five real WebAuthn rejection lines,
      // it matched none of them, and neither did its duplicate.
      //
      // What a relying party DOES write is the mechanism. The signature counter
      // is the strongest of these and is not a heuristic: WebAuthn requires the
      // authenticator to increment it on every assertion, so a value that fails
      // to advance is the specification's own evidence that the credential has
      // been cloned. rpIdHash and origin checks are what fail when an
      // adversary-in-the-middle proxy relays an assertion from a lookalike
      // domain, which is the phishing case passkeys exist to defeat.
      //
      // `user verification failed` is deliberately NOT here. That line is what a
      // fingerprint reader writes when a finger is at the wrong angle, dozens of
      // times a day per office, and it would have made this rule unreadable in
      // exactly the environments that deploy passkeys.
      { field: "message", operator: "regex", value: "(?i)((signature[\\s_-]?counter|signCount)[^\\n]{0,60}(not[\\s_-]?greater|did[\\s_-]?not[\\s_-]?increase|regress|decreas|replay|clon)|clon(e|ed|ing)[^\\n]{0,30}(authenticator|passkey|credential)|rpIdHash[^\\n]{0,40}(mismatch|did[\\s_-]?not[\\s_-]?match|invalid|unexpected)|(webauthn|fido2?|passkey|relying[\\s_-]?party)[^\\n]{0,60}(origin[^\\n]{0,60}(mismatch|not[\\s_-]?(among|allowed)|invalid|unexpected)|challenge[^\\n]{0,30}(mismatch|reuse|replay|already[\\s_-]?used)|\\bbypass|downgrade|\\bclon))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Passwordless Authentication Bypass Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1556"],
  },
  {
    name: "Zero Trust Policy Evaluation Failure Spike",
    description: "Detects a spike in Zero Trust policy evaluation failures which may indicate unauthorized access attempts or policy misconfiguration.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(zero.*trust.*policy.*deny|ztna.*access.*denied|BeyondCorp.*access.*denied|microsegmentation.*blocked)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "Zero Trust Policy Failure Spike",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Privileged Identity Management Alert",
    description: "Detects events from Privileged Identity Management (PIM) systems including out-of-policy elevation requests and approval bypass.",
    ruleType: "pattern_match",
    conditions: [
      // Scoped to the POLICY being weakened rather than a role being activated,
      // which is what PIM is for and happens hundreds of times a week. Azure
      // writes 'Update role setting in PIM' when approval, MFA or justification
      // requirements are turned off, and a permanent assignment where an
      // eligible one belongs is the same move made structural. Counting
      // ordinary activations is the neighbouring rule's job.
      { field: "message", operator: "regex", value: "(?i)(\\bPIM\\b|CyberArk|\\bSailPoint\\b|\\bSaviynt\\b|BeyondTrust|Delinea|Thycotic|RoleAssignmentSchedule|PrivilegedAccess)" },
      { field: "message", operator: "regex", value: "(?i)(Update role setting in PIM|role setting[^\\n]{0,50}(?:approval|\\bMFA\\b|justification)[^\\n]{0,30}(?:disabled|removed|false|not required)|activat\\w{0,4}[^\\n]{0,50}(?:without approval|no approval|approval[\\s_-]?(?:bypass|skipped|waived|not required))|(?:out[\\s_-]?of[\\s_-]?policy|policy violation)[^\\n]{0,40}(?:activat|elevat)|permanent[^\\n]{0,25}(?:assignment|eligib\\w{0,4})[^\\n]{0,30}(?:granted|created|added)|privileged[\\s_-]?role[^\\n]{0,30}bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "PIM Policy Violation - Unauthorized Elevation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Vulnerability Management ──────────────────────────────────────────────
  {
    name: "Critical Vulnerability Detected on Internet-Facing Asset",
    description: "Detects when vulnerability scanners identify critical CVEs on internet-exposed assets requiring immediate attention.",
    ruleType: "pattern_match",
    conditions: [
      // CVSS 10.0 -- the highest score the scale defines -- was NOT matched:
      // the condition read CVSS.*[9-9]\.[0-9], a character class holding a
      // single digit, so it covered 9.0 through 9.9 and stopped. A perfect-10
      // finding on an internet-facing asset is the exact event this rule exists
      // for and it was the one score excluded. THE EXPOSURE MARKER IS NOW
      // MANDATORY rather than one branch of an OR, because a bare CVSS 9+
      // branch made this rule and `Critical Vulnerability Detected` fire on the
      // same scan line at the same severity. The two now hold disjoint lanes:
      // exposed here, everything else there. The lookbehind stays because
      // CVSS[^\n]{0,24}10 alone matches the 10 inside a 4.10, which trades one
      // miss for a worse hit. A trailing \b was not enough on its own: with the
      // gap in front of it, `CVSS 4.10 host 10.2.3.4` reached the 10 in the
      // HOST ADDRESS -- preceded by a space so the lookbehind passed, followed
      // by a dot so \b passed. The lookahead is what stops a score being the
      // prefix of a longer number.
      { field: "source", operator: "regex", value: "(?i)(\\bTenable|\\bQualys|\\bRapid7|\\bNessus|\\bOpenVAS|\\bWiz\\b|\\bOrca\\b)" },
      { field: "message", operator: "regex", value: "(?i)((?:internet[\\s_-]?facing|externally[\\s_-]?(?:exposed|reachable)|public[\\s_-]?facing|perimeter[\\s_-]?scan|external[\\s_-]?scan)[^\\n]{0,140}(?:CVE-\\d{4}-\\d{4,7}|\\bcritical\\b|CVSS[^\\n]{0,20}(?<![.\\d])(?:10(?:\\.0)?|9\\.\\d)(?![.\\d]))|(?:CVE-\\d{4}-\\d{4,7}|\\bcritical\\b|CVSS[^\\n]{0,20}(?<![.\\d])(?:10(?:\\.0)?|9\\.\\d)(?![.\\d]))[^\\n]{0,140}(?:internet[\\s_-]?facing|externally[\\s_-]?(?:exposed|reachable)|public[\\s_-]?facing|external[\\s_-]?scan))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "critical",
    outputCategory: "Policy Violation",
    alertTitle: "Critical CVE on Internet-Facing Asset",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1592"],
  },
  {
    name: "Unpatched System Connecting to Sensitive Network",
    description: "Detects when endpoints with overdue patches attempt to connect to sensitive network segments.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(unpatched.*device.*sensitive.*segment|patch.*compliance.*failed.*access|missing.*patches.*[0-9]{2,}.*days.*sensitive)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Unpatched Device Accessing Sensitive Network",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── SIEM Health & Integrity ───────────────────────────────────────────────
  {
    name: "Log Source Going Silent",
    description: "Detects when a critical log source stops sending events, which could indicate tampering or a connectivity issue hiding an active attack.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(log.*source.*silent|no.*events.*received.*(30|60).*min|log.*collection.*stopped|heartbeat.*missing.*critical.*source)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Critical Log Source Stopped Sending Events",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.006"],
  },
  {
    name: "SIEM Rule Disabled or Deleted",
    description: "Detects when correlation rules are disabled or deleted, which could indicate an attacker eliminating detection coverage.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(correlation.*rule.*disabled|detection.*rule.*deleted|SIEM.*rule.*removed|alert.*suppressed.*permanently)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "SIEM Correlation Rule Disabled or Deleted",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Alert Flood / False Positive Storm",
    description: "Detects when an abnormal volume of alerts fires in a short period, which may indicate an alert flood attack to overwhelm the SOC.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(alert.*generated|incident.*created|SIEM.*event)" },
    ],
    ruleLogic: { threshold: 500 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Alert Flood Detected - Potential SOC Overwhelm",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1499"],
  },

  // ── Physical Security Integration ─────────────────────────────────────────
  {
    name: "Badge Access After Logical Security Alert",
    description: "Detects physical badge access by the same user who triggered a concurrent logical security alert, correlating physical and cyber indicators.",
    ruleType: "sequence",
    conditions: [
      // The `category equals "intrusion"` gate was INERT: no log parser emits the
      // category token "intrusion" (the physical-access-control parsers —
      // parseLenelSyslog / parseGenetecSyslog / parseSoftwareHouseSyslog /
      // parseMilestoneXprotectSyslog — all emit category "security" and source
      // = the PACS vendor name), and conditions are AND-ed with no message
      // fallback, so this rule could never fire on a real ingested PACS event.
      // The old message regex ("badge.*access.*same.*user" / "PACS.*correlat.*SIEM")
      // was likewise seeder-only synthetic text no PACS product emits. Gate on the
      // real PACS `source` (verified: Lenel/Genetec/Software House/Milestone) and
      // match the real badge/door access-control event tokens those parsers surface
      // into `message` — this fires on the physical-access leg of the correlation
      // while keeping the same threat intent, severity, and MITRE mapping.
      { field: "source", operator: "regex", value: "(?i)(\\bLenel|\\bGenetec|Software House|\\bCCURE|\\bMilestone|\\bBosch)" },
      { field: "message", operator: "regex", value: "(?i)(access\\s+(\\bgranted|\\bdenied)|badge\\s+(\\bdenied|not\\s+authori[sz]ed|\\bread)|door\\s+(\\bforced|held\\s+open)|anti-?passback|\\bcardholder|invalid\\s+badge)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Correlated Physical and Logical Security Event",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Tailgating / Piggybacking Detected",
    description: "Detects potential tailgating incidents where badge access logs show multiple door entries with only one badge swipe.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair with "Tailgating Incident Reported" — same technique,
      // same severity, same three signals in different word order. Union of both
      // sides: the tailgating/piggybacking alarm, an anti-passback violation, a
      // two-persons-one-badge report and a door held open.
      { field: "message", operator: "regex", value: "(?i)(tailgat\\w{0,4}[^\\n]{0,30}(detect|alarm|alert|incident|violat)|anti-?passback[^\\n]{0,20}violat|piggyback\\w{0,3}[^\\n]{0,30}(detect|alarm|alert|access)|(two|2|multiple)[^\\n]{0,20}person[^\\n]{0,20}(one|1|single)[^\\n]{0,20}badge|door[^\\n]{0,20}held[^\\n]{0,10}open[^\\n]{0,20}(too long|alarm|violat))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "Physical Tailgating / Anti-Passback Violation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Access to Server Room by Unauthorized Personnel",
    description: "Detects badge access to server rooms or data centers by users not in the approved access control list.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(server[^\\n]{0,100}room[^\\n]{0,100}unauthori[sz]ed[^\\n]{0,100}access|data[^\\n]{0,100}center[^\\n]{0,100}badge[^\\n]{0,100}denied[^\\n]{0,100}then[^\\n]{0,100}entered|PACS[^\\n]{0,100}server[^\\n]{0,100}room[^\\n]{0,100}anomaly|cage[^\\n]{0,100}access[^\\n]{0,100}unauthori[sz]ed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Unauthorized Server Room Access",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1200"],
  },

  // ── Deception Technology ──────────────────────────────────────────────────
  {
    name: "Honeypot / Canary Token Triggered",
    description: "Detects any interaction with honeypots, canary tokens, or deception assets which indicates active threat actor presence.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of FIVE rules. "Honey Credential Used in Authentication", "Honey
      // User Account Login Attempt", "Honeypot Credentials Used in Production" and
      // "Honeypot Service Accessed" all said the same thing: a deception asset was
      // touched. The union crosses every noun (pot, net, token, file, credential,
      // account, user, asset, service) with every verb, so a fifth spelling does
      // not need a sixth rule. A honeypot being DEPLOYED stays quiet.
      //
      // NOW THE SURVIVOR OF NINE. Four more were measured against real deception
      // output and withdrawn into this one: "Honey File Accessed" (whose only
      // live branch was two decoy FILENAMES, folded in below), "Honeyfile Access
      // Detected", "Canary File Accessed - Data Exfiltration Alert" and
      // "Honeynet Traffic - Internal Attacker Detected" — the last three pure
      // prose, and none of them fired on anything a product writes.
      //
      // THE PROBE ALSO FOUND THIS RULE DARK ON THE PRODUCT IT IS NAMED FOR. A
      // Thinkst Canary — the deception appliance a small business actually buys,
      // and the highest-fidelity signal it will ever have — reports:
      //
      //   [Canary] Incident: Shared File Opened, Canary: fileserver-canary
      //   [Canary] Incident: SMB File Open, Attacker: 10.0.0.55
      //
      // Neither raised anything in the whole library. The noun list above wants
      // `canary` followed by pot/net/token/file; the appliance writes `[Canary]`
      // and then its incident NAME, which is about SMB or SSH or HTTP and never
      // about canaries. `\[canary\]…incident` reads the bracketed product tag.
      //
      // A deception platform's own alert is the other shape: `[Decoy Engagement]
      // attacker=… decoy=FILESRV-DECOY`. The alert TYPE is not always about
      // decoys — a platform that calls it "Lateral Movement" says decoy only in
      // the field naming the asset — so `decoy=` is read as evidence in itself.
      //
      // THERE IS NO NEGATION FOR CANARY DEPLOYMENTS, and one was drafted. A
      // progressive-delivery rollout is the obvious false positive for the word
      // canary — Argo writes `Rollout finance-api step 2/4 setWeight canary
      // weight 25%`, Flagger `canary deployment … promoted` — but neither
      // matches any branch here: both new branches require the bracketed
      // `[Canary]` tag with an incident, or a `decoy` field. Both lines are
      // asserted quiet in the gate instead, which is the check that would catch
      // a future branch loose enough to need the guard.
      { field: "message", operator: "regex", value: "(?i)((honey|canary|decoy|deception|trap)[\\s_-]?(pot|net|token|file|cred|account|user|asset|service)[^\\n]{0,50}(trigger|access|used|open|log[io]n|auth|\\bhit\\b|interact)|(trigger|access|used|login|auth)\\w{0,4}[^\\n]{0,40}(honeypot|honeytoken|canary[\\s_-]?(token|file|account))|canarytokens?\\.(com|org|net|io)|\\bthinkst\\b[^\\n]{0,30}canary|\\[canary\\][^\\n]{0,20}\\bincident\\b|\\bdecoy\\b(\\s*[=:]\\s*\\S|[^\\n]{0,30}(engag|interact|touch|access))|aaaa_passwords\\.xlsx|zzzz_apikeys\\.txt)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Honeypot or Canary Token Triggered",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1083"],
  },
  // WITHDRAWN: "Honey File Accessed". Five of its six branches were prose —
  // `honey.*file.*accessed`, `decoy.*document.*opened`, `canary.*file.*read`,
  // `trap.*file.*touched` — each a spelling of what the rule above already
  // matches, in a word order no product commits to. The sixth was real and is
  // the reason this rule existed: two decoy FILENAMES, `aaaa_passwords.xlsx`
  // and `zzzz_apikeys.txt`, named to sort to the top and bottom of a directory
  // listing. Measured: a Windows 4663 on `C:\Finance\aaaa_passwords.xlsx` fired
  // this rule and nothing else deception-related. Both filenames are folded
  // into the survivor, which also carries CRITICAL rather than this rule's HIGH
  // — a decoy being opened is not a "maybe".

  // ── Multi-Stage Attack Correlation ────────────────────────────────────────
  {
    name: "Recon Followed by Exploitation Attempt",
    description: "Correlates port scanning or reconnaissance activity from the same source IP that subsequently attempts exploitation.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(port.*scan|network.*recon|\\bnmap|vulnerability.*scan)" },
      { field: "message", operator: "regex", value: "(?i)(exploit.*attempt|CVE.*attempt|rce.*attempt|sql.*injection|xss.*attempt)" },
    ],
    ruleLogic: { threshold: 1, sequenceMaxGapMinutes: 60 },
    timeWindowMinutes: 120,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Recon-to-Exploitation Attack Chain Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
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
    name: "Initial Compromise Followed by Lateral Movement",
    description: "Detects the attack progression from initial compromise to lateral movement activity from the same host.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(malware.*detected|exploit.*success|initial.*compromise|web.*shell.*exec)" },
      { field: "message", operator: "regex", value: "(?i)(lateral.*movement|pass.*the.*hash|net.*use|\\bpsexec|wmi.*remote|smb.*spread)" },
    ],
    ruleLogic: { threshold: 1, sequenceMaxGapMinutes: 120 },
    timeWindowMinutes: 240,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Initial Compromise Followed by Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021"],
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
    name: "Credential Theft Followed by Privileged Action",
    description: "Correlates credential dumping or theft with subsequent privileged operations, indicating successful credential-based attack chain.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(credential.*dump|lsass.*access|\\bmimikatz|\\bsekurlsa|password.*hash.*stolen)" },
      { field: "message", operator: "regex", value: "(?i)(admin.*login.*new.*host|privileged.*access.*new.*source|domain.*admin.*action|elevation.*new.*credential)" },
    ],
    ruleLogic: { threshold: 1, sequenceMaxGapMinutes: 60 },
    timeWindowMinutes: 120,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Credential Theft to Privileged Action Attack Chain",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1550"],
    // DISABLED: this rule's selectivity lives in a ruleLogic key the flat-AND
    // correlator does not implement (sequenceMaxGapMinutes / deviation /
    // baselineDays), so it was evaluating ONLY its flat conditions at
    // threshold 1 — firing a multi-stage-attack alert from a single event that
    // matched just the first stage. Per the SeedRule contract above, rules whose
    // narrowing logic has no reader ship disabled rather than assert a chain
    // nobody observed. Re-enable when sequence/baseline support lands.
    isEnabled: false,
  },

  // ── macOS-Specific Threats ─────────────────────────────────────────────────
  {
    name: "macOS LaunchAgent / LaunchDaemon Persistence",
    description: "Detects creation of LaunchAgent or LaunchDaemon plist files used for persistence on macOS systems.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs `macOS Plist Persistence Mechanism`: same technique T1543.001,
      // same severity, same threshold, and near-identical prose --
      // LaunchAgent.*plist.*created beside LaunchAgent.*plist.*new.*malicious.
      // One plist raised two alerts. The path is read as a path now, with the
      // [^\n/] run keeping the match to that directory's own entry. launchctl
      // load is deliberately NOT write evidence: a first draft counted it, and
      // `launchctl load -w /Library/LaunchAgents/com.zoom.updater.plist` then
      // fired at high -- loading an agent that is already installed is what a
      // Mac does at every login. Creating the plist is the act; loading one
      // from /tmp belongs to `macOS Launchctl Service Execution Abuse`. The
      // third condition excludes package-installer provenance, because Docker,
      // Zoom, jamf and every backup agent write here legitimately.
      { field: "message", operator: "regex", value: "(?i)/Library/(?:LaunchAgents|LaunchDaemons)/[^\\n/]{0,64}\\.plist\\b" },
      // `launchctl load` DOES NOT BELONG IN THIS LIST, and it was added here in
      // 2.1269.0 and taken straight back out. The reasoning that put it in — a
      // plist does nothing until launchd is told about it, so the load is the
      // act — is true of the attacker and equally true of every Mac in the
      // estate: `launchctl load -w /Library/LaunchAgents/com.zoom.updater.plist`
      // runs at every login for every legitimately installed agent, and the
      // benign corpus already carried that exact template with the finding
      // recorded on it from a previous attempt. Creating the plist is the act
      // this rule reads; loading one out of /tmp belongs to the launchctl
      // execution rule. Kept as a note because the argument for adding it is
      // persuasive enough to be made a third time.
      { field: "message", operator: "regex", value: "(?i)(\\bcreated|\\bwritten|\\bnew\\s+file|\\bdropped|\\bmodif|\\bchmod|\\bchown|\\brenam|\\bplutil\\b|defaults\\s+write|\\btee\\b|>>|syscall=(?:82|87|257|263|316)|FileCreate|ES_EVENT_TYPE_NOTIFY_(?:CREATE|WRITE|RENAME|EXCHANGEDATA))" },
      { field: "message", operator: "not_regex", value: "(?i)(\\bpkgutil\\b|\\bsoftwareupdate\\b|/usr/sbin/installer\\b|\\binstaller\\[|\\bPackageKit\\b|\\bmunki\\b|\\bjamf\\b|\\bMDM\\s+profile|\\bChef\\s+Client|\\bansible\\b|\\bpuppet\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "macOS LaunchAgent/Daemon Persistence Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1543.001"],
  },
  {
    name: "macOS Gatekeeper or SIP Disabled",
    description: "Detects disabling of macOS Gatekeeper or System Integrity Protection (SIP), which removes key security controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(csrutil.*disable|spctl.*--master-disable|Gatekeeper.*disabled|SIP.*disabled|csrutil.*status.*disabled|sudo.*spctl.*global-disable|xattr[^\\n]{0,40}-d[^\\n]{0,20}com\\.apple\\.quarantine|spctl[^\\n]{0,20}--add\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "macOS Gatekeeper or SIP Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1553.001"],
  },
  {
    name: "macOS Keychain Access by Unauthorized Process",
    description: "Detects unexpected processes accessing the macOS Keychain, which stores passwords, certificates, and sensitive credentials.",
    ruleType: "pattern_match",
    conditions: [
      // The name says unauthorized process and the pattern checked no process
      // -- the third rule in this family whose label described something it
      // never looked at. A bare `security find-generic-password` was raising
      // CRITICAL, and that is what every macOS CI job runs to fetch its own
      // deploy token. The first tightening then went one step too far and
      // dropped a real shape the suite already held: `-wa` by an unsigned
      // binary running out of a hidden directory. So the rule now reads the two
      // things that actually separate harvesting from fetching -- the
      // ALL-matching form of the flag, and the caller being unsigned or living
      // in a dotted path -- alongside dump-keychain, chainbreaker, and the
      // keychain file itself being copied or piped. OSX.KeyStealer is dropped:
      // a bare malware product name detects the day the vendor names it and
      // nothing after, and it was the one branch here that read a label rather
      // than an act.
      { field: "message", operator: "regex", value: "(?i)(security\\w{0,4}\\s+dump-keychain|\\bchainbreaker\\b|(?:login|System)\\.keychain(?:-db)?\\b[^\\n]{0,90}(?:\\bcp\\b|\\bcat\\b|\\bscp\\b|\\bcurl\\b|\\bbase64\\b|\\bxxd\\b|\\bzip\\b|\\bexfil)|find-(?:generic|internet)-password\\b[^\\n]{0,40}-(?:wa|aw)\\b|(?:keychain|find-(?:generic|internet)-password)[^\\n]{0,130}(?:\\bunsigned\\b|process=[^\\n]{0,40}/\\.[^\\n/ ]{1,24}/)|find-(?:generic|internet)-password[^\\n]{0,150}(?:\\|\\s{0,4}(?:base64|curl|nc\\b|mail|openssl)|>\\s{0,4}/|\\bfor\\s+\\w{1,12}\\s+in\\b|\\bwhile\\s+read\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "macOS Keychain Accessed by Unauthorized Process",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555.001"],
  },
  {
    name: "macOS Fake Credential Prompt via osascript",
    description: "Detects osascript being used to display a password dialog — the way every macOS infostealer asks the user for their login password, because it needs one to unlock the keychain and cannot get it any other way.",
    ruleType: "pattern_match",
    conditions: [
      // Nothing in the library read this, and it is the signature move of the
      // whole macOS stealer family: AppleScript can draw a dialog that looks
      // exactly like a system prompt, and `with hidden answer` turns it into a
      // password field. The user types their login password into a box the
      // attacker drew, and the keychain opens. Replayed
      // `osascript -e 'display dialog "Enter your password" default answer ""
      // with hidden answer'` through the live pipeline: MISS.
      //
      // Two halves are required and both are needed. `display dialog` alone is
      // how a great deal of legitimate Mac automation talks to a user — Jamf
      // scripts, self-service installers, IT notification tooling — so on its own
      // it is noise. `with hidden answer` is what makes the box a password
      // field, and password-adjacent wording is what makes it a credential
      // request; either one beside the dialog is the claim.
      { field: "message", operator: "regex", value: "(?i)osascript[^\\n]{0,200}display\\s+dialog" },
      { field: "message", operator: "regex", value: "(?i)(with\\s+hidden\\s+answer|\\bpassword\\b|\\bpasswd\\b|\\bcredential|keychain|unlock[^\\n]{0,20}(account|login|mac))" },
      // An administrator's own prompt is not this. Management tooling names
      // itself, and a script that asks for a password in order to RUN something
      // with elevated rights (`with administrator privileges`) is AppleScript's
      // documented, system-drawn prompt rather than one the attacker painted.
      { field: "message", operator: "not_regex", value: "(?i)(\\bjamf\\b|\\bmunki\\b|\\bmosyle\\b|\\bkandji\\b|\\bworkspace\\s?one\\b|\\bintune\\b|self[\\s_-]?service|with\\s+administrator\\s+privileges)" },
    ],
    ruleLogic: { threshold: 1, groupBy: "host" },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "macOS Fake Password Prompt Displayed by Script",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1056.002"],
  },
  {
    name: "macOS TCC Database Modified",
    description: "Detects direct modification of the macOS Transparency, Consent, and Control (TCC) database to bypass privacy controls.",
    ruleType: "pattern_match",
    conditions: [
      // Dropped `privacy.*preferences.*modified`: that is a person granting an
      // app the camera, which every Mac user does, and it was shipping at high
      // on threshold 1. The technique is going AROUND the privacy UI -- writing
      // TCC.db directly with sqlite, or resetting the whole database with
      // tccutil -- so those are what is read now.
      { field: "message", operator: "regex", value: "(?i)(TCC\\.db\\b[^\\n]{0,120}(?:\\bINSERT\\b|\\bUPDATE\\b|\\bDELETE\\b|\\bREPLACE\\s+INTO|\\bsqlite3?\\b|\\bwritten|\\bmodif|\\bchmod|\\bcp\\s)|\\bsqlite3?\\b[^\\n]{0,120}TCC\\.db\\b|tccutil\\s+reset\\b|com\\.apple\\.TCC/TCC\\.db[^\\n]{0,80}(?:\\bwrite|O_RDWR|\\bopen\\b[^\\n]{0,12}rw))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "macOS TCC Privacy Database Modified",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "macOS Dylib Injection via DYLD Environment Variables",
    description: "Detects DYLIB injection into macOS applications or use of DYLD_INSERT_LIBRARIES for code injection.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed: the old name said Dock and the pattern contained no dock, no
      // Dock plist and nothing dock-specific -- it was generic dylib injection
      // filed under a name an analyst searching for dock persistence would
      // trust and an analyst searching for DYLD abuse would never find. Four of
      // six branches were prose (dylib.*inject, OSX.*dylib.*hijack,
      // @rpath.*malicious, install_name_tool.*suspicious).
      // DYLD_INSERT_LIBRARIES with a dylib assigned to it is the one branch
      // that was already evidence, and it stays.
      { field: "message", operator: "regex", value: "(?i)(DYLD_INSERT_LIBRARIES[\\s:=]{1,3}[^\\n]{0,120}\\.dylib\\b|DYLD_(?:LIBRARY_PATH|FRAMEWORK_PATH|FALLBACK_LIBRARY_PATH)[\\s:=]{1,3}[^\\n]{0,100}(?:/tmp/|/var/tmp/|/private/tmp/|/Users/Shared/|/Users/[^\\n/]{1,32}/(?:Downloads|Public)/)|install_name_tool\\s+-change\\b[^\\n]{0,120}\\.dylib\\b|DYLD_INSERT_LIBRARIES\\b[^\\n]{0,80}(?:launchctl|osascript|\\bopen\\s+-a\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "macOS DYLIB Injection Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1574.006"],
  },
  {
    name: "macOS sudo Timestamp Abuse",
    description: "Detects manipulation of sudo timestamp files to maintain elevated privileges without re-authenticating.",
    ruleType: "pattern_match",
    conditions: [
      // All five branches were prose -- sudo.*timestamp.*modified,
      // sudo.*-n.*exploit, sudo.*caching.*abuse, tty_tickets.*bypass -- so the
      // rule needed the log to have already named the abuse. The act is forging
      // the timestamp file so a later sudo needs no password, or widening the
      // window in sudoers so the ticket never expires.
      { field: "message", operator: "regex", value: "(?i)((?:\\btouch\\b|\\bchmod\\b|\\bchown\\b|\\bcp\\s|\\bwrit|\\bcreated|\\bmodif)[^\\n]{0,80}/var/db/sudo\\b|/var/db/sudo(?:/ts)?/[^\\n]{0,48}(?:\\btouch|\\bmodif|\\bwritten|\\bcreated|syscall=(?:82|87|257|263|316))|/etc/sudoers[^\\n]{0,100}(?:timestamp_timeout\\s*=\\s*-1|!\\s*tty_tickets|tty_tickets\\s*=\\s*(?:false|off|0))|\\btty_tickets\\b[^\\n]{0,40}(?:\\bdisabl|\\bfalse\\b|\\boff\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "macOS sudo Timestamp Manipulation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.003"],
  },

  // ── Lateral Movement Techniques ───────────────────────────────────────────
  {
    name: "RDP Lateral Movement - New Host",
    description: "Detects RDP connections from workstations to servers or other workstations, which is unusual in most environments and indicates lateral movement.",
    ruleType: "threshold",
    conditions: [
      // Survivor of three RDP-lateral rules. This one counts, so its condition
      // has to match ONE remote-desktop logon or the counter never sees an
      // event -- three source-to-destination pairs from one host in the window
      // is the finding, not any single connection. Logon type 10 and
      // RemoteInteractive are the same fact written two ways depending on which
      // collector normalised it; 1149 is the RemoteConnectionManager's own
      // successful-connection record, which arrives even when Security-log
      // forwarding does not.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4}|EventID=?\\s*)(?:4624|4778|4779)\\b[^\\n]{0,140}(?:Logon\\s?Type[\\s:=]{1,3}10\\b|RemoteInteractive)|Logon\\s?Type[\\s:=]{1,3}10\\b|\\bRemoteInteractive\\b|\\b1149\\b[^\\n]{0,80}(?:Remote Desktop|RemoteConnectionManager)|TerminalServices-(?:RemoteConnectionManager|LocalSessionManager)|mstsc(?:\\.exe)?[^\\n]{0,40}/v[\\s:=])" },
    ],
    // `uniqueField: "destination_ip"` RESOLVED TO "" ON EVERY RECORD THIS RULE
    // MATCHES, so the distinct count was zero and the rule could not fire
    // however many machines one address reached. A Windows RDP logon names the
    // CLIENT (`Source Network Address`) and is written BY the machine being
    // connected to — there is no destination address in the record at all. The
    // target's identity is its hostname, which is exactly how
    // `Ransomware Network Propagation` counts the spread it claims.
    //
    // Found by `npm run rules:pivots`, which this release taught to ask whether
    // a pivot resolves on the lines the rule MATCHES rather than on some line
    // somewhere: 0 of 5. Four rules in four releases have now had this defect.
    ruleLogic: { threshold: 3, groupBy: "source_ip", uniqueField: "hostname" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "RDP Lateral Movement to Multiple Hosts",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.001"],
  },
  {
    name: "WinRM Lateral Movement",
    description: "Detects use of Windows Remote Management (WinRM) for lateral movement, particularly from unusual source hosts.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(WinRM.*lateral|Enter-PSSession.*remote|Invoke-Command.*ComputerName|Evil-WinRM|winrm.*unauthori[sz]ed.*source|\\bwsmprovhost\\.exe)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "WinRM Lateral Movement Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.006"],
  },
  {
    name: "SMB Lateral Movement with Admin Shares",
    description: "Detects lateral movement using hidden administrative shares (C$, ADMIN$, IPC$) which is a hallmark of tools like PsExec and CrackMapExec.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message",       // Bare admin-share access was a THRESHOLD-1 alternative here, so a backup
      // agent reading \\*\C$ — how every Windows backup product, SCCM push and
      // remote admin tool works — raised a HIGH "SMB Lateral Movement", 100/100
      // measured. Reading the share is not the attack; the REMOTE EXECUTION on
      // top of it is, and those tool names are unambiguous. The volume-and-spread
      // case belongs to "SMB Lateral Movement - Admin Share Access", the
      // threshold-3 sibling that already counts it.
      // 2.1135.0: SharpRDP and Invoke-RDP arrived here from "Unauthorized RDP
      // Lateral Movement", retired in the same release. They are remote-execution
      // TOOLS like the rest of this list, not RDP sessions — the rule next door
      // counts sessions and a tool name has nothing to count. SharpWMI and
      // SharpNoPSExec are the same family and were missing outright.
operator: "regex", value: "(?i)(\\bpsexec\\b|\\bPSEXESVC\\b|\\bsmbexec\\b|crackmapexec|\\bwmiexec\\b|\\batexec\\b|\\bpaexec\\b|net\\s+use[^\\n]{0,40}\\\\\\\\[^\\n]{0,40}\\$[^\\n]{0,40}/user|sc\\s+\\\\\\\\[^\\n]{0,30}\\s+create|\\bSharpRDP\\b|\\bInvoke-RDP\\b|\\bSharpWMI\\b|\\bSharpNoPSExec\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "SMB Admin Share Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.002"],
  },

  // ── Application Layer Attacks ──────────────────────────────────────────────
  {
    name: "Server-Side Template Injection (SSTI)",
    description: "Detects Server-Side Template Injection attempts targeting Jinja2, Twig, Freemarker, and other template engines.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of 4 rules that all fired on each other's constructed
      // records. A library-wide multiplicity sweep found them: the alert bench
      // only measures rules a SCENARIO reaches, and none of these had one, so
      // the duplication cost nothing until the signal arrived. The naive union
      // of their patterns overflowed the 500-char shape ceiling -- because
      // near-duplicates repeat each other -- so this is written out by hand,
      // and the shared evidence collapsing makes it shorter AND better than any
      // single member was.
      { field: "message", operator: "regex", value: "(?i)(\\{\\{[^\\n}]{0,40}(7\\*7|self|config|request|__class__|__globals__|__subclasses__|application|lipsum|cycler|joiner|namespace)|\\$\\{[^\\n}]{0,40}(7\\*7|T\\(|class|Runtime|ProcessBuilder|@|#)|<%=?[^\\n%]{0,40}(7\\*7|Runtime|exec|system)|#\\{[^\\n}]{0,40}(7\\*7|Runtime|exec)|\\{%[^\\n%]{0,40}(import|include|extends)|(server[\\s_-]side[\\s_-])?template[\\s_-]inject|\\bSSTI\\b|freemarker[^\\n]{0,20}(exec|new\\()|velocity[^\\n]{0,20}(ClassTool|exec))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Server-Side Template Injection Attempt",
    mitreTactics: ["TA0001", "TA0002"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "XXE Injection Attack",
    description: "Detects XML External Entity (XXE) injection attempts that could read local files or cause SSRF.",
    ruleType: "pattern_match",
    conditions: [
            // Survivor of a name-collision pair found by `npm run rules:names`. The
      // union keeps every alternative both sides had; the twin is retired so one
      // event raises one alert.
      // Survivor of a THREE-way now: "XML External Entity (XXE) Injection" and
      // "XML External Entity Injection Detected" were folded in alongside the pair
      // merged one release earlier. Added the PUBLIC identifier form and the
      // `&xxe;` expansion, which neither of the retired rules' unions covered.
      { field: "message", operator: "regex", value: "(?i)(<!ENTITY[^\\n]{0,60}(SYSTEM|PUBLIC)|<!DOCTYPE[^\\n]{0,80}ENTITY|xml[^\\n]{0,20}external[^\\n]{0,20}entity|SYSTEM[^\\n]{0,20}(file|expect|php):\\/\\/|&xxe;|ENTITY[^\\n]{0,40}SYSTEM[^\\n]{0,40}etc\\/passwd)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "XML External Entity (XXE) Injection Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Insecure Deserialization Exploitation",
    description: "Detects exploitation of insecure deserialization vulnerabilities in Java, PHP, Python, and .NET applications.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of 4 rules that all fired on each other's constructed
      // records. A library-wide multiplicity sweep found them: the alert bench
      // only measures rules a SCENARIO reaches, and none of these had one, so
      // the duplication cost nothing until the signal arrived. The naive union
      // of their patterns overflowed the 500-char shape ceiling -- because
      // near-duplicates repeat each other -- so this is written out by hand,
      // and the shared evidence collapsing makes it shorter AND better than any
      // single member was.
      { field: "message", operator: "regex", value: "(?i)(\\bysoserial\\b|\\bmarshalsec\\b|insecure[\\s_-]deserial|deserialization[^\\n]{0,30}(attack|exploit|rce|gadget)|(readObject|ObjectInputStream|XMLDecoder|readResolve)[^\\n]{0,60}(exploit|gadget|untrusted|payload)|\\bAC ?ED ?00 ?05\\b|rO0AB|(CommonsCollections|CommonsBeanutils|Jdk7u21|Spring1|Groovy1|C3P0|JRMPClient)\\d{0,2}\\b|(pickle|cPickle|yaml\\.load|unserialize|BinaryFormatter|TypeNameHandling)[^\\n]{0,40}(untrusted|payload|exploit|rce))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Insecure Deserialization Exploitation",
    mitreTactics: ["TA0001", "TA0002"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Cross-Site Scripting (XSS) Attack Pattern",
    description: "Detects XSS attack payloads in web requests attempting to inject malicious scripts.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(<script.*alert|javascript:.*alert|onerror=.*alert|onload=.*eval|<img.*onerror|document\\.cookie.*xss|<svg.*onload.*=|^(?:GET|POST) [^\\n]{0,400}%3Cscript[^\\n]{0,80}%3E|^(?:GET|POST) [^\\n]{0,400}(?:%3Cimg|%3Csvg)[^\\n]{0,80}on(?:error|load)(?:=|%3D))" },
    ],
    ruleLogic: { threshold: 3, groupBy: "source_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Intrusion",
    alertTitle: "Cross-Site Scripting (XSS) Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1059.007"],
  },
  {
    name: "HTTP Request Smuggling Attack",
    description: "Detects HTTP request smuggling attempts exploiting discrepancies in how frontend and backend servers parse HTTP requests.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of three definitions. The observable is the two length headers
      // disagreeing on one request; an ordinary chunked upload is not that.
      { field: "message", operator: "regex", value: "(?i)((HTTP[\\s_-]?)?request[\\s_-]?smuggl|HTTP[\\s_-]?desync|\\bCL[.:_-]?TE\\b|\\bTE[.:_-]?CL\\b|Transfer-Encoding[^\\n]{0,120}Content-Length[^\\n]{0,60}(\\bconflict|\\bmismatch|\\bboth|\\bduplicate)|Content-Length[^\\n]{0,120}Transfer-Encoding[^\\n]{0,60}(\\bconflict|\\bmismatch|\\bboth|\\bduplicate)|duplicate[^\\n]{0,20}(Content-Length|Transfer-Encoding)[^\\n]{0,20}header|chunked[^\\n]{0,40}(content-length)[^\\n]{0,20}mismatch)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "HTTP Request Smuggling Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── VPN / Remote Access Threats ───────────────────────────────────────────
  {
    name: "VPN Split Tunneling Policy Violation",
    description: "Detects endpoints configured with VPN split tunneling that bypass security controls for non-corporate traffic.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the pair, which carried two different technique ids. The old
      // `AllowedIPs.*0\.0\.0\.0.*split` was backwards: `AllowedIPs = 0.0.0.0/0`
      // is a FULL tunnel, the compliant configuration.
      { field: "message", operator: "regex", value: "(?i)(split[\\s_-]?tunnel(ing)?[^\\n]{0,60}(\\bviolat|\\bdetect|\\benabl|not permitted|\\bdenied|non[\\s_-]?complian)|(\\bviolat|\\bdetect|\\benabl|\\bdenied|non[\\s_-]?complian)[^\\n]{0,60}split[\\s_-]?tunnel|AllowedIPs\\s*=\\s*(?!0\\.0\\.0\\.0/0)[0-9]{1,3}\\.[0-9]{1,3}[^\\n]{0,60}split|tunnel[\\s_-]?all[^\\n]{0,20}(\\bdisabl|\\boff)[^\\n]{0,60}(\\bvpn|\\bgateway)|vpn[^\\n]{0,40}(\\bbypass|direct[\\s_-]?internet)[^\\n]{0,40}(\\bpolicy|\\bcorporate))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "VPN Split Tunneling Policy Violation",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1599"],
  },
  {
    name: "Multiple Simultaneous VPN Sessions",
    description: "Detects a single user account with concurrent VPN sessions from geographically different locations.",
    ruleType: "threshold",
    conditions: [
            // `vpn.*connected` matched "dis(connected)". Every VPN session END counted
      // toward a rule about SIMULTANEOUS sessions — two disconnects are not two
      // concurrent logins, and an ASA logs one of these for every user, every day.
      // `\bconnected\b` excludes it, because the character before "connected" in
      // "disconnected" is a word character.
      //
      // Widened at the same time to the connect forms this pattern never had:
      // Cisco's "assigned to session" (how AnyConnect actually logs a successful
      // connect), Fortinet's `action="tunnel-up"`, and NetScaler's SSLVPN LOGIN.
      // Fortinet's tunnel-DOWN stays quiet.
      { field: "message", operator: "regex", value: "(?i)(vpn[^\\n]{0,60}\\bconnected\\b|vpn[^\\n]{0,60}session[^\\n]{0,20}(\\bestablish|\\bstart|\\bcreat)|vpn[^\\n]{0,60}\\blogin\\b|tunnel[^\\n]{0,20}\\bup\\b|assigned to session|SSLVPN[^\\n]{0,30}LOGIN)" },
    ],
    ruleLogic: { threshold: 2, groupBy: "user", uniqueField: "source_ip" },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Multiple Concurrent VPN Sessions Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "VPN Credentials Used from TOR / Anonymous Proxy",
    description: "Detects VPN or remote access authentication originating from Tor exit nodes or known anonymous proxy services.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: five chains requiring the VPN concentrator to know that the
      // client address was a Tor exit or an anonymiser. A concentrator logs the address
      // and nothing about its reputation — that knowledge lives in the identity
      // provider's own enrichment or in threat intelligence, never in the tunnel log.
      //
      // Measured on a real FortiGate SSL-VPN record whose client address IS a Tor exit
      // relay (185.220.101.45), this rule read nothing, and the only alert raised was
      // `Multiple Simultaneous VPN Sessions`. The Okta record for the same login —
      // which carries `securityContext.isProxy: true, asOrg: "Tor Exit Relay"` —
      // reached `Tor Exit Node Communication`, so the enrichment path works.
      //
      // That rule and this one are NOT duplicates, and the distinction is the point:
      // it fires on traffic from an anonymiser, which happens to every internet-facing
      // service all day; this fires on a REMOTE-ACCESS AUTHENTICATION SUCCEEDING from
      // one, which means somebody is inside with valid credentials. Hence two
      // conditions: the remote-access event, and the anonymiser verdict.
      { field: "message", operator: "regex", value: "(?i)(\\bvpn\\b|tunnel[\\s_-]?up|ssl[\\s_-]?login|\\bipsec\\b|\\banyconnect\\b|globalprotect|\\bopenvpn\\b|remote[\\s_-]?access|user\\.session\\.start|\\brdp\\b|\\bcitrix\\b)" },
      { field: "message", operator: "regex", value: "(?i)(tor[\\s_-]?exit|\\bexit[\\s_-]?node\\b|\\bonion\\b|isProxy[\"'=:\\s]{1,4}true|\\banonymiz|\\banonymis|anonymous[\\s_-]?proxy|\\bproxy[\\s_-]?detect|asOrg[\"'=:\\s]{1,8}\"?[^\"\\n]{0,40}(?:tor|vpn|hosting|datacenter|data[\\s_-]?centre)|threat[\\s_-]?class[\"'=:\\s]{1,4}\"?(?:anonymizer|proxy|tor))" },
      // The authentication has to have SUCCEEDED. A refused login from an anonymiser is
      // the control working and the brute-force rules own it; this rule exists for the
      // one that got in, which is a different alert and a different response.
      { field: "message", operator: "not_regex", value: "(?i)(\\bfail|\\bdenied\\b|\\bdeny\\b|\\breject|\\bblocked\\b|AUTH_FAILED|\\bincorrect\\b|\\binvalid\\b|outcome[\"'=:\\s]{1,8}\"?FAILURE|tunnel[\\s_-]?down|\\blogout\\b|\\bdisconnect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "VPN Login from Tor/Anonymous Proxy",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1090.003"],
  },
  {
    name: "TLS Certificate Verification Failure",
    description: "A TLS peer presented a certificate that failed verification (untrusted issuer, self-signed chain, bad path). Repeated failures can indicate an in-path interception device, an injected root CA, or C2 infrastructure using throwaway certificates.",
    ruleType: "pattern_match",
    conditions: [
      // The common wordings across stacks: OpenSSL/squid ("certificate verify
      // failed", "unable to get local issuer"), generic proxies ("certificate
      // verification failed"), Java ("PKIX path building failed"), Go ("x509:
      // certificate signed by unknown authority"), Windows Schannel
      // (CERT_E_UNTRUSTEDROOT), and the self-signed-chain case.
      { field: "message", operator: "regex", value: "(?i)(certificate verif(y|ication) fail|unable to get (local )?issuer cert|self[- ]signed certificate in certificate chain|PKIX path building failed|unable to find valid certification path|x509: certificate signed by unknown authority|CERT_E_UNTRUSTEDROOT|certificate is not trusted)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    // Medium, not high: a single failure is routine in networks with
    // misconfigured internal services. The signal is the pattern (many
    // failures, or one on a path that normally succeeds), which the analyst
    // triages — a critical severity here would train them to ignore it.
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "TLS Certificate Verification Failure",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1553.004"],
  },

  // ── Email Advanced Threats ─────────────────────────────────────────────────
  {
    name: "Homoglyph / Unicode Domain Phishing",
    description: "Detects phishing emails using homoglyph or Unicode lookalike characters in domains to impersonate legitimate organizations.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(homoglyph.*domain|punycode.*phish|IDN.*homoglyph|xn--.*phish|unicode.*lookalike.*domain|cyrillic.*latin.*mix)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Phishing",
    alertTitle: "Homoglyph Domain Phishing Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.001"],
  },
  {
    name: "HTML Smuggling via Email Attachment",
    description: "Detects HTML smuggling attacks where malicious files are assembled client-side from encoded blobs in HTML email attachments.",
    ruleType: "pattern_match",
    conditions: [
            // Survivor of a name-collision pair found by `npm run rules:names`. The
      // union keeps every alternative both sides had; the twin is retired so one
      // event raises one alert.
      { field: "message", operator: "regex", value: "(?i)(html[^\\n]{0,20}smuggl|msSaveOrOpenBlob|atob\\([^\\n]{0,60}(blob|createObjectURL)|createObjectURL[^\\n]{0,40}(download|a\\.click)|html[^\\n]{0,40}base64[^\\n]{0,40}blob)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Phishing",
    alertTitle: "HTML Smuggling Email Attachment Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1027.006"],
  },
  // "Reply-Chain Phishing Attack" was WITHDRAWN here as a duplicate. It and
  // "Email Thread Hijacking Attack" were the same finding written twice, in the same
  // shape — four and six wildcard prose chains respectively, each waiting for a mail
  // gateway to call a message a reply-chain hijack. Neither fired on either of the two
  // real records in this corpus. The survivor is rewritten onto what a gateway does
  // state: a subject claiming a conversation the recipient is already in, beside a
  // sender that cannot prove it is who the From says. Declared in RETIRED_RULE_NAMES.
  {
    name: "Somebody Is Sending Mail as Your Own Domain",
    description: "A message that claims to come from your own domain, addressed to your own domain, which failed the authentication check that would prove it. That is the shape of invoice fraud and of the 'urgent wire transfer' mail sent in the owner's name — and the only way to tell it from an ordinary supplier whose mail server is misconfigured. An unaligned bulk sender you use legitimately (a newsletter tool sending as you) produces the same record, which is a tuning decision rather than a defect.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: four chains asking the log to say `DMARC.*fail.*internal
      // .*domain`, `SPF.*fail.*corporate.*sender`, `DKIM.*fail.*company.*domain`. A
      // mail gateway writes `dmarc=fail` and `compauth=fail reason=001`; it has no idea
      // which domain is "corporate" and never writes the word. So the rule was
      // unfirable, and the finding it is named for — the one that costs small
      // businesses money — had no rule at all.
      //
      // Measured on six real mail records before anything was touched. A spoof of the
      // owner's address to the accounts-payable clerk and a supplier's genuinely
      // misconfigured invoice mail reached the SAME generic alert, `Email Header
      // Spoofing Detection`, which reports that some message failed some check. The
      // two need different answers: one is fraud in progress, the other is a phone
      // call to the supplier's IT.
      //
      // THE DISCRIMINATOR IS IN THE RECORD, with no configuration: the From domain
      // EQUALS the recipient domain. Mail claiming to be from inside, arriving from
      // outside, failing the aligned check. That is a comparison between two fields of
      // one record, which a back-reference does: `@(domain)` … `@\1`. It resolves
      // across four vendor shapes that spell every field differently — postfix
      // Authentication-Results, a Microsoft 365 message trace, Barracuda's
      // `envelope_from`/`rcpt`, and Mimecast's JSON — and needs no list of the
      // customer's domains, which this product does not have.
      //
      // The verdict half deliberately requires the AUTHORITATIVE check — `dmarc=fail`,
      // `dmarc: reject`, `compauth=fail`, or the gateway's own spoof verdict — and not
      // a bare SPF softfail. Internal mail that is forwarded or relayed fails SPF
      // routinely, and a rule keyed on that would fire on the mail room.
      { field: "message", operator: "regex", value: "(?i)(?:dmarc\"?\\s*[=:]\\s*\"?(?:fail|reject|quarantine)|compauth\\s*=\\s*fail|sender[\\s_-]?spoof|\\bimpostor)" },
      { field: "message", operator: "regex", value: "(?i)(?:from|sender|envelope_from|header_from)\\w{0,8}[\"\\s=:<]{1,4}[^\\n@]{1,40}@([a-z0-9][a-z0-9.-]{1,60}\\.[a-z]{2,24})\\b[^\\n]{0,240}(?:\\bto\\b|rcpt|recipient)\\w{0,8}[\"\\s=:<\\[]{1,4}[^\\n@]{1,40}@\\1\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Phishing",
    alertTitle: "Mail Claiming to Be From Your Own Domain Failed Its Check",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.001"],
  },

  // ── Kubernetes Advanced ────────────────────────────────────────────────────
  {
    name: "Kubernetes Secret Enumeration",
    description: "Detects bulk listing or reading of Kubernetes secrets which may expose credentials, API keys, and certificates.",
    ruleType: "threshold",
    conditions: [
      // `secrets` unanchored also matches `secretsmanager`, so this Kubernetes
      // rule was counting AWS Secrets Manager `GetSecretValue` calls into its
      // per-user threshold: five of those from one IAM principal would raise
      // "Kubernetes Secret Enumeration" on an estate with no Kubernetes at all.
      // A word boundary keeps every real form — `list secrets/`, `get
      // secrets/admin-token`, `*v1.Secret: secrets is forbidden` — and excludes
      // `secretsmanager.amazonaws.com`, where the next character is a letter.
      { field: "message", operator: "regex", value: "(?i)((\\bget|\\blist|\\bwatch)[^\\n]{0,300}\\bsecrets\\b|kubectl[^\\n]{0,300}get[^\\n]{0,300}\\bsecrets?\\b|\\bsecrets\\b[^\\n]{0,300}enumerat)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Kubernetes Secret Enumeration Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.007"],
  },
  {
    name: "Kubernetes Node Compromise via Kubelet API",
    description: "Detects unauthenticated or anomalous access to the Kubelet API which can allow node-level command execution.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair whose names differed by the capitalisation of "API".
      // Union of both, plus kubeletctl by name and the read-only port 10255. The
      // anonymous/unauthenticated test is bidirectional: a real line puts that
      // word before the port as often as after it.
      { field: "message", operator: "regex", value: "(?i)(\\bkubeletctl\\b|kubelet[^\\n]{0,60}(unauthenticated|unauthori[sz]|anonymous)|(10250|10255)[^\\n]{0,40}(anonymous|unauthenticated|unauthori[sz]|exploit|\\/run\\/|\\/exec\\/)|(anonymous|unauthenticated|unauthori[sz])[^\\n]{0,40}(10250|10255)|(curl|wget)[^\\n]{0,40}:10250|kubelet[^\\n]{0,40}(exec|run)[^\\n]{0,30}(unauthori[sz]|anonymous)|kubelet[^\\n]{0,40}cert[^\\n]{0,20}bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Kubelet API Unauthorized Access",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1609"],
  },
  {
    name: "Kubernetes Service Account Token Theft",
    description: "Detects exfiltration of Kubernetes service account tokens from /var/run/secrets/kubernetes.io.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of FOUR definitions, three critical and one high, under two
      // different technique ids. The token PATH is the observable, plus the
      // JWT header prefix every Kubernetes service-account token starts with.
      { field: "message", operator: "regex", value: "(?i)(/var/run/secrets/kubernetes\\.io/serviceaccount(/token)?|/run/secrets/kubernetes\\.io/serviceaccount|(service ?account|\\bSA\\b|\\bprojected)[\\s_-]?token[^\\n]{0,40}(\\bsteal|\\bexfil|\\bextract|\\bdump|read by|\\bbase64)|kubernetes[^\\n]{0,20}(\\bJWT|\\btoken)[^\\n]{0,20}(\\bexfil|\\bsteal|\\bextract)|automountServiceAccountToken[^\\n]{0,20}true[^\\n]{0,60}(\\babuse|\\bprivileged)|eyJhbGciOiJSUzI1NiIsImtpZCI6)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Kubernetes Service Account Token Exfiltrated",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1528"],
  },
  {
    name: "Kubernetes Workload Running as Root",
    description: "Detects container workloads configured to run as root (UID 0), violating least-privilege principles.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(runAsUser.*0|runAsRoot.*true|container.*running.*root|securityContext.*runAsUser: 0|uid.*0.*container)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Container Running as Root User",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1610"],
  },
  {
    name: "Kubernetes Admission Controller Bypass",
    description: "Detects attempts to bypass Kubernetes admission controllers (OPA, Kyverno, Pod Security Policies) to deploy non-compliant workloads.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and scoped to RUN TIME. Admission control is the
      // last gate before a pod runs, and it can be defeated without touching its
      // configuration at all: if the controller is unreachable when the API server
      // calls it, the cluster admits the pod and carries on looking configured.
      //
      // The webhook CONFIGURATION being weakened is the other half of this technique
      // and belongs to "Admission Webhook Modification", which reads the audit record
      // for the change. Carrying both in both rules would have put two alerts on one
      // event, which is what the evidence audit exists to catch before it ships.
      { field: "message", operator: "regex", value: "(?i)((\\bOPA\\b|gatekeeper|kyverno|admission[\\s_-]?(controller|webhook))[^\\n]{0,70}(unavailable|unreachable|timed?[\\s_-]?out|failed[\\s_-]?open|not[\\s_-]?ready|connection[\\s_-]?refused)|admission[\\s_-]?webhook[^\\n]{0,60}(bypass|skipped|ignored)[^\\n]{0,50}(polic|enforce|admit)|(failed[\\s_-]?open|fail[\\s_-]?open)[^\\n]{0,60}(admission|webhook|polic)|webhook[^\\n]{0,40}call[^\\n]{0,40}(fail|error)[^\\n]{0,50}(admitted|allowed|proceed))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Kubernetes Admission Controller Bypassed",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1610","T1562"],
  },

  // ── Serverless / Function-as-a-Service ────────────────────────────────────
  {
    name: "Cloud Function Invoked with Unexpected Parameters",
    description: "Detects cloud function invocations with unexpected or anomalous parameters that may indicate exploitation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(lambda.*anomalous.*invocation|cloud.*function.*unexpected.*param|serverless.*exploit.*attempt|function.*invoc.*SQL.*injection|function.*invoc.*command.*inject)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Cloud Function Invoked with Malicious Parameters",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1648"],
  },
  {
    name: "Event-Driven Function Trigger Abuse",
    description: "An EventBridge rule was pointed at a Lambda function (PutTargets). Wiring a function to a schedule or to an event is how persistence is planted in an AWS account: the code then runs with the function's role every time the rule fires, with nobody signed in. Routine for deployment pipelines — exclude their roles; anything else deserves a look at which rule and which function.",
    ruleType: "pattern_match",
    conditions: [
      { field: "action", operator: "equals", value: "PutTargets" },
      { field: "message", operator: "regex", value: "(?i)events\\.amazonaws\\.com" },
      { field: "message", operator: "regex", value: "arn:aws[a-z-]*:lambda:" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Cloud Event Trigger Abuse Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1648"],
  },

  // ── Endpoint Detection & Response (EDR) Integration ──────────────────────
  {
    name: "EDR Agent Tampered or Uninstalled",
    description: "Detects tampering with, disabling, or uninstallation of EDR agents, eliminating endpoint visibility.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and narrowed to the REMOVAL path. The prose chain
      // needed a log naming the vendor and then saying "tamper"; nothing writes that.
      // What is written is the service-control command or the vendor's own uninstall
      // tool. Disabling protection while leaving the agent installed is a different
      // action with a different remediation, and is now its own rule -- these two
      // used to be near-duplicate prose chains covering neither.
      { field: "message", operator: "regex", value: "(?i)((sc(\\.exe)?[^\\n]{0,16}(stop|delete)|net[\\s_]stop|systemctl[\\s_](stop|disable|mask)|Stop-Service)[^\\n]{0,60}(CSFalconService|CSAgent|falcon-sensor|SentinelAgent|SentinelOne|cbdefense|CarbonBlack|CylanceSvc|cortex|traps|MsMpEng|WinDefend|\\bSense\\b|sophos|mcafee)|CsUninstallTool|SentinelCtl[^\\n]{0,20}unload|wmic[^\\n]{0,80}(crowdstrike|sentinelone|carbon\\s?black)[^\\n]{0,30}call\\s+uninstall|(EDR|XDR|endpoint[\\s_](protection|security))[^\\n]{0,40}(agent[^\\n]{0,16})?(uninstall|removed|unloaded))" },
      { field: "message", operator: "not_regex", value: "(?i)((polic|complian|awareness|training|course)[^\\n]{0,30}(complet|assign|pass)|(upgrade|migration)[^\\n]{0,40}(succeeded|completed)|approved[\\s_]maintenance)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "EDR Agent Tampered or Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Security Misconfiguration ──────────────────────────────────────────────
  {
    name: "Default Credentials Used on Network Device",
    description: "Authentication that SUCCEEDED using a well-known default credential — on a router, switch, camera, NVR, MQTT broker or any other management interface. Requires the log to show a default password being accepted, or a factory account name that nobody deploys deliberately. A username alone is not enough: `admin` is both the commonest default and the commonest legitimate account, and alerting on every admin login is an alert nobody reads.",
    ruleType: "pattern_match",
    conditions: [
      // ORDER-INDEPENDENT, and that is the fix. The previous single condition
      // required the success token to appear AFTER the username
      // (`user=cisco …[0,60]… logged in`), and real devices write it the other
      // way round or not in that shape at all:
      //   Cisco   %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: cisco]
      //   SSH     Accepted password for ubnt from 10.2.3.8 port 51022 ssh2
      // Both were measured SILENT against the rule written for exactly them.
      // The success context is its own condition now, so it can sit anywhere.
      { field: "message", operator: "regex", value: "(?i)(\\baccepted\\b|\\bsucceed|\\bsuccess|logged[\\s_-]?in|\\bgranted\\b|\\bauthenticated\\b|result[\\s\"':=]{1,3}(ok|success)|\\bconnected\\b)" },
      // The evidence, in the two forms a log can actually carry it.
      //
      // (a) A DEFAULT PASSWORD, visibly accepted. This is what makes `admin`
      //     and `root` safe to cover at last — the old rule excluded both on the
      //     correct grounds that the username alone is ambiguous, which left
      //     admin/admin, the most-used credential pair in the world,
      //     undetected. The password resolves the ambiguity: an administrator
      //     logging in with a real password produces no `password=admin`.
      //     Devices that log the pair are exactly the ones that ship with
      //     defaults — Hikvision and Dahua recorders, MQTT brokers, telnet
      //     daemons.
      //
      // (b) A FACTORY ACCOUNT NAME. `ubnt`, `cisco`, `dahua`, `supervisor` and
      //     the numeric Hikvision accounts are not names anyone chooses; a
      //     deployment that has been set up renames or removes them. `admin`
      //     and `root` stay OUT of this half, deliberately, for the reason the
      //     original comment gave.
      //
      // (c) The vendor's own verdict, kept — a device that genuinely says
      //     "default password accepted" is real evidence, not a prose chain.
      { field: "message", operator: "regex", value: "(?i)(default[\\s_-]?(credential|password)s?|(pass(word|wd)?|pwd|\\bpw)[\\s\"':=]{1,4}'?\"?(admin123|admin|password|passwd|1234|12345|123456|12345678|root|toor|ubnt|default|public|guest|changeme|letmein|abc123|000000|888888)\\b|\\b(user(name)?|login|account|for)[\\s\"':=]{1,4}'?\"?(ubnt|cisco|netgear|tplink|zyxel|dahua|hikvision|supervisor|888888|666666)\\b)" },
      // A failure showing the same pair is the attacker NOT getting in, and the
      // brute-force rules own it. A password being reset or expiring names a
      // default without one being used.
      { field: "message", operator: "not_regex", value: "(?i)(\\bfail|\\bdenied\\b|\\binvalid\\b|\\bincorrect\\b|\\brejected\\b|\\brefused\\b|\\blocked[\\s_-]?out\\b|password[\\s_-]?(reset|change|expir|polic|complexity)|\\bnot logged\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Default Credentials Used on Network Device",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.001"],
  },
  {
    name: "Exposed Management Interface Accessed from Internet",
    description:
      "Somebody logged in to the administration plane of a router, firewall, NAS or switch, and the address they came from is on the public internet. For a small business this is the whole compromise in one line: the admin panel should not be reachable from outside at all, and a successful login from outside means it is. Six vendors' spellings of that event — Cisco, FortiGate, Synology DSM, pfSense, UniFi and OpenSSH — raised nothing anywhere in the library before this rewrite.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: six prose chains — `SSH.*internet.*access`,
      // `mgmt.*interface.*public.*ip`, `admin.*console.*external` — waiting for a
      // router to editorialise about its own exposure. No device writes that
      // sentence. What they write is an ordinary successful administrative login
      // with the peer address in it, and the exposure is a property OF THE
      // ADDRESS, which the rule can test.
      //
      // MEASURED, against the whole library, on six real records of an
      // administrator logging in from 203.0.113.9:
      //
      //   Cisco IOS  %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: …]
      //   FortiGate  logdesc="Admin login successful" user="admin" ui="https(…)"
      //   Synology   Connection user [admin] from [203.0.113.9] via [DSM] logged in successfully.
      //   pfSense    /index.php: Successful login for user 'admin' from: 203.0.113.9
      //   UniFi      admin login successful from 203.0.113.9
      //   OpenSSH    Accepted password for admin from 203.0.113.9 port 51234 ssh2
      //
      // Every single one raised NOTHING — not this rule, not `Default Credentials
      // Used on Network Device` (the password was not a default), not the
      // brute-force rules (the login succeeded). The most common way a small
      // business is taken over was unwatched.
      //
      // TWO HALVES, because one of these platforms is not like the others.
      // Branches 1-5 are DEVICE MANAGEMENT PLANES: a Cisco enable session, a
      // FortiGate admin UI, Synology's DSM console (`via [DSM]` — not `via [SMB]`,
      // which is file sharing and a different rule's business), pfSense's
      // webConfigurator, a UniFi controller. Those should never face the
      // internet, whatever the authentication method.
      //
      // A NAS FILE SHARE reachable from the internet — Synology's `via [SMB]`,
      // from a public address — is a real finding and NOT this one. Nothing in the
      // library owns it today, and that is a gap recorded here rather than
      // absorbed: a rule whose scope drifts to cover everything adjacent is a rule
      // nobody can tune, and this rule's claim is the management plane.
      //
      // Branch 6 is SSH, and it requires `Accepted password` specifically. An
      // administrator reaching a cloud server over SSH from an office with a
      // static public address is ordinary practice and does it WITH A KEY;
      // `Accepted publickey for ubuntu from <public ip>` is not a finding and is
      // deliberately not matched. A PASSWORD accepted for an administrative
      // account from the open internet is the exposure.
      { field: "message", operator: "regex", value: "(?i)(SEC_LOGIN-5-LOGIN_SUCCESS|logdesc=\"Admin login successful\"|Administrator[^\\n]{0,30}logged in successfully|via[\\s_-]?\\[DSM\\][^\\n]{0,30}logged in|webConfigurator[^\\n]{0,40}(success|login)|Successful login for user[^\\n]{0,40}from|admin login successful|Accepted password for (root|admin|administrator|ubnt|cisco|manager|sysadmin)\\b)" },
      // THE EXPOSURE IS THE ADDRESS, and this is the same test `Exposed RDP Port
      // on Internet` uses: RFC 1918, loopback, link-local and the carrier-grade
      // NAT block are not the internet. It is a negation rather than a guess at
      // the customer's own ranges, because a record cannot say which public
      // addresses a company owns — and a rule that hardcoded a range would be
      // wrong for every customer but one.
      { field: "message", operator: "regex", value: "(?:\\d{1,3}\\.){3}\\d{1,3}" },
      { field: "message", operator: "not_regex", value: "(?:\\[|from:?\\s|Source:\\s|srcip=|\\(|\\s)(10\\.|127\\.|192\\.168\\.|169\\.254\\.|100\\.6[4-9]\\.|100\\.[7-9]\\d\\.|100\\.1[01]\\d\\.|100\\.12[0-7]\\.|172\\.(1[6-9]|2\\d|3[01])\\.)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Management Interface Exposed to Internet",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1133"],
  },
  {
    name: "TLS 1.0 / 1.1 or Weak Cipher Usage",
    description: "Detects use of deprecated TLS versions (1.0/1.1) or weak cipher suites in corporate communications.",
    ruleType: "pattern_match",
    conditions: [
      // A leading \b with no TRAILING one does not scope a short token: `\bESC8`
      // matches the ticket id ESC81042, `\bzmap` matches zmap1042, `\bphish`
      // matches phish1042. Found by embedding each rule's own shortest satisfying
      // string mid-word in ordinary log lines — the alphanumeric counterpart to
      // the integer-collision audit, which asks the same question about numbers.
      { field: "message", operator: "regex", value: "(?i)(TLSv1\\.0|TLSv1\\.1|\\bSSLv3\\b|RC4[^\\n]{0,20}cipher|\\bDES[^\\n]{0,20}cipher|NULL[^\\n]{0,20}cipher|EXPORT[^\\n]{0,20}cipher|ANON[^\\n]{0,20}cipher|weak[^\\n]{0,20}tls[^\\n]{0,20}negotiated)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Deprecated TLS Version or Weak Cipher Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557.001"],
  },
  {
    name: "Misconfigured CORS Policy Exploitation",
    description: "Detects exploitation of misconfigured Cross-Origin Resource Sharing policies allowing unauthorized cross-origin requests.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CORS.*wildcard.*exploit|Access-Control-Allow-Origin.*\\*.*sensitive|cors.*misconfiguration.*exploit|null.*origin.*cors.*accept)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Intrusion",
    alertTitle: "CORS Misconfiguration Exploited",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Threat Actor Toolkits ──────────────────────────────────────────────────
  {
    name: "Impacket Toolkit Activity Detected",
    description: "Detects usage of the Impacket framework for network protocol attacks including wmiexec, smbexec, and secretsdump.",
    ruleType: "pattern_match",
    conditions: [
      // The script names only ever appear on the ATTACKER'S box. On the victim —
      // which is where our agent is — Impacket leaves output redirected to
      // \\127.0.0.1\ADMIN$ under an epoch-stamped temp name, and a randomly named
      // service. Those artefacts are the detection.
      { field: "message", operator: "regex", value: "(?i)(\\bimpacket|(\\bwmiexec|\\bsmbexec|\\bpsexec|secretsdump|\\bGetNPUsers|GetUserSPNs|\\batexec|\\bdcomexec|\\bntlmrelayx|\\bticketer|\\braiseChild)\\.py|\\\\{1,2}127\\.0\\.0\\.1\\\\{1,2}ADMIN\\$|ADMIN\\$\\\\{1,2}__\\d{10}|cmd\\.exe\\s+/Q\\s+/c[^\\n]{0,120}1>[^\\n]{0,60}ADMIN\\$|service\\s+BTOBTO)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Impacket Framework Activity Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021"],
  },
  {
    name: "Brute Ratel C4 Activity",
    description: "Detects Brute Ratel C4 (BRC4) framework activity which is sold to legitimate red teams but has been widely adopted by threat actors.",
    ruleType: "pattern_match",
    conditions: [
      // `\bBRC4` had a LEADING boundary and no trailing one, so it matched
      // inside an MD5 hash — `Hashes=MD5=brc4a1b2…` raised a CRITICAL. The rest
      // of this pattern was a machine union of four near-identical rule bodies
      // joined by unbounded `.*`; rewritten on the tool's actual names.
      // Survivor of 3 rules that all fired on each other's records.
      // A library-wide multiplicity sweep found them: the alert-multiplicity
      // bench only sees rules a SCENARIO reaches, and none of these had one, so
      // 3 rules for one signal cost nothing until the signal arrived. This is
      // the union of the family, at the highest severity any member carried.
      { field: "message", operator: "regex", value: "(?i)(brute[\\s_-]?ratel|\\bBRC4\\b|\\bbadger\\.exe\\b|badger[^\\n]{0,20}(implant|beacon|stager|c2)|(\\bBRC4\\b|bruteratel)[^\\n]{0,24}(beacon|badger|stager|payload|c2|implant|keylog|artifact))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Brute Ratel C4 Activity Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "Mythic C2 Framework Activity",
    description: "Detects Mythic C2 framework implants and callbacks, an open-source alternative to Cobalt Strike.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. Mythic is a framework of named agents -- Apollo,
      // Athena, Poseidon, Medusa -- and every one of those names is also an ordinary
      // English or classical word, so each is qualified. Only `Mythic` itself and
      // the server binaries are matched with less around them.
      { field: "message", operator: "regex", value: "(?i)(\\bMythic\\b[^\\n]{0,40}(\\bc2\\b|agent|payload|apfell|callback|framework|teamserver)|\\b(apfell|poseidon|athena|medusa|apollo)\\b[^\\n]{0,40}(mythic|agent|payload|callback|implant)|\\bMythic\\b[^\\n]{0,30}(Apollo|Athena|Poseidon|Medusa|Merlin)|mythic_?(cli|server|admin|sync))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Mythic C2 Framework Activity Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },

  // ── Disk & Partition Manipulation ─────────────────────────────────────────
  {
    name: "Disk Encryption or Wiper Activity",
    description: "Detects tools and commands used to encrypt or wipe entire disk volumes as part of destructive attacks.",
    ruleType: "pattern_match",
    conditions: [
      // `dd.*if=/dev/zero` fired CRITICAL on any use of dd with a zero source,
      // which includes making a swapfile, zeroing a scratch file and benchmarking
      // a disk. The false-positive bench caught it at 100/100 the moment a benign
      // swapfile line existed to catch it with.
      //
      // The destructive part is never the INPUT. It is the OUTPUT being a whole
      // device — /dev/sda, an nvme namespace, an LVM mapper node — which is the
      // same discriminator the MBR rule uses. `dd if=/dev/sda of=backup.img` reads
      // a disk and writes a file, and stays quiet as it should.
      //
      // `cipher /w` IS GONE from this rule, and that is a correction rather than
      // a narrowing. `cipher /w:C:\Users\jdoe` overwrites FREE space — the blocks
      // behind deleted files — and destroys no live data whatever. Reporting it
      // as "Disk Encryption or Wiper Activity" at CRITICAL sent an analyst
      // looking for ransomware or a destroyed volume; the only reason anyone runs
      // it is to make deleted files unrecoverable, which is anti-forensics.
      // `Anti-Forensics Tool Detected` owns it now, beside sdelete and Eraser.
      { field: "message", operator: "regex", value: "(?i)(disk[^\\n]{0,20}wipe|diskpart[^\\n]{0,20}clean\\b|\\bdd\\b[^\\n]{0,60}of=/dev/(sd[a-z]|nvme\\d+n\\d+|vd[a-z]|hd[a-z]|mapper/)|shred[^\\n]{0,40}/dev/(sd[a-z]|\\bnvme|vd[a-z]|hd[a-z])|format[^\\n]{0,20}(\\bentire|\\bwhole)[^\\n]{0,10}disk|diskcryptor[^\\n]{0,20}ransom|\\bnotpetya|\\bshamoon|\\bkillDisk\\b|wiper[^\\n]{0,20}(\\bpayload|\\bmalware|\\bexecuted))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Disk Wiper or Destructive Encryption Activity",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1561.001"],
  },
  {
    name: "Master Boot Record Overwrite",
    description: "Detects direct writes to the Master Boot Record (MBR) or GUID Partition Table (GPT) which destroys bootability and is used by wiper malware.",
    ruleType: "pattern_match",
    conditions: [
      // A wiper writes to the raw device; it does not narrate. Sysmon calls that
      // EventID 9 RawAccessRead against \\.\PhysicalDrive0, and on Linux it is dd
      // pointed at a whole DISK rather than a partition or a file — which is the
      // discriminator, because `dd of=/var/swapfile` and `dd of=backup.iso` are
      // ordinary. The old `dd.*of=/dev/sda.*bs=512` additionally insisted on one
      // specific device name and one specific block size.
      // Absorbs "Master Boot Record Wiper Detected" — same technique, same
      // severity, both firing on one dd. Its only branch not already here was the
      // DeviceIoControl/IOCTL_DISK_MBR path, folded in.
      { field: "message", operator: "regex", value: "(?i)(MBR[^\\n]{0,20}(\\boverwrit|\\bwipe|\\bdestroy|\\bcorrupt)|\\\\\\\\\\.\\\\PhysicalDrive\\d|RawAccessRead[^\\n]{0,200}(HarddiskVolume|PhysicalDrive)|\\\\Device\\\\Harddisk\\w{0,10}\\d[^\\n]{0,120}(\\bwrite|\\bwiper|\\boverwrit)|\\bdd\\b[^\\n]{0,60}of=/dev/(sd[a-z]|nvme\\d+n\\d+|vd[a-z]|hd[a-z])\\b|write[^\\n]{0,20}sector\\s*0\\b|(\\bGPT|partition\\s?table)[^\\n]{0,20}(\\boverwrit|\\bdestroy|\\bcorrupt|\\bwipe)|bootkit[^\\n]{0,10}mbr|IOCTL_DISK_(SET_DRIVE_LAYOUT|MBR)|DeviceIoControl[^\\n]{0,60}PhysicalDrive)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Master Boot Record Overwrite Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1561.002"],
  },

  // ── Firmware & BIOS/UEFI Threats ──────────────────────────────────────────
  {
    name: "Secure Boot Disabled",
    description: "Detects disabling of UEFI Secure Boot which allows loading of unsigned bootloaders and operating systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Secure.*Boot.*disabled|SecureBoot.*value.*0|mokutil.*disable.*secure.*boot|Secure.*Boot.*state.*off)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Secure Boot Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1542.001"],
  },

  // ── Network Protocol Anomalies ─────────────────────────────────────────────
  {
    name: "IPv6 Tunneling over IPv4",
    description: "Detects IPv6-in-IPv4 tunneling (Teredo, 6to4, ISATAP) which can bypass IPv4-only security controls.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten, and absorbs "IPv6 Tunneling for IPv4 Bypass" -- same
      // technique, same pack family, both chains. Neither matched anything a
      // firewall or flow record emits. What those emit is a protocol number and
      // an address, so match those: IP protocol 41 is the 6in4 encapsulation
      // every one of these tunnels rides on, UDP 3544 and the 2001:0::/32
      // prefix are Teredo, 2002::/16 is 6to4, and ::5efe: is ISATAP. Tunnel
      // brokers are matched by name and by phrase, since the retired rule
      // looked for the phrase. The point of the rule is that an IPv6 tunnel
      // carries traffic straight past an IPv4-only egress policy.
      { field: "message", operator: "regex", value: "(?i)(\\bproto(col)?[\\s_=-]{1,3}41\\b|ipv6[\\s_-]?in[\\s_-]?ipv4|\\b6in4\\b|\\b6to4\\b|\\bteredo\\b|\\bisatap\\b|\\b(dst|dest|destination)[\\s_=-]{0,3}port[\\s_=-]{1,3}3544\\b|\\b3544/udp\\b|\\b2001:0{1,4}:[0-9a-f]|\\b2002:[0-9a-f]{1,4}:[0-9a-f]{1,4}::|::(ffff:)?5efe:|tunnel[\\s_-]?broker|\\bgogo6\\b|\\bfreenet6\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "IPv6 Tunneling over IPv4 Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1599.001"],
  },
  {
    name: "GRE Tunnel to Unexpected Destination",
    description: "Detects GRE tunnel creation to external or unexpected destinations that could be used for C2 or data exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bGRE\\b.*tunnel.*external|\\bprotocol\\b[^\\n]{0,30}\\b47\\b[^\\n]{0,40}unexpected|\\bGRE\\b.*unauthori[sz]ed.*destination|\\bip\\b[^\\n]{0,20}\\bproto\\w{0,3}\\b[^\\n]{0,20}\\b47\\b[^\\n]{0,40}new[^\\n]{0,30}destination)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "GRE Tunnel to Unexpected Destination",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1572"],
  },
  {
    name: "SNMP Community String Brute Force",
    description: "Detects brute-force attempts against SNMP community strings to gain network device configuration access.",
    ruleType: "threshold",
    conditions: [
      // Survivor of three definitions that carried THREE DIFFERENT technique ids
      // (T1110.001, T1595.001, T1595) for one event — an analyst got three
      // alerts naming three different attacks. Keys on the authentication
      // failure snmpd emits and on the scanner names, not on the word 'brute'.
      { field: "message", operator: "regex", value: "(?i)(SNMP[^\\n]{0,40}(authentication[\\s_-]?failure|auth[\\s_-]?fail|bad[\\s_-]?community|invalid[\\s_-]?community|wrong[\\s_-]?community|access[\\s_-]?denied)|invalid[\\s_-]?community[\\s_-]?string|authenticationFailure[^\\n]{0,40}(\\bsnmp|1\\.3\\.6\\.1)|onesixtyone|snmpbulkwalk[^\\n]{0,80}(-c\\s|\\bcommunity)|snmp[^\\n]{0,20}community[^\\n]{0,20}(\\bbrute|\\bguess))" },
    ],
    ruleLogic: { threshold: 10, groupBy: "source_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "SNMP Community String Brute Force",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1110.001"],
  },
  {
    name: "NetBIOS Name Service Poisoning",
    description: "Detects NBNS (NetBIOS Name Service) poisoning attacks commonly used by tools like Responder to capture NTLM hashes.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(NBNS.*poison|NetBIOS.*spoofing|Responder.*NBNS|LLMNR.*poisoning|NBT-NS.*spoofing|Inveigh.*NBNS)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "NBNS/LLMNR Poisoning Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557.001"],
  },
];
