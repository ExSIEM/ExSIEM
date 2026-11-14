/**
 * ExSIEM Out-of-Box Rules — pack 06 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK06: SeedRule[] = [
  // ── Supply Chain & Third-Party Risk ──────────────────────────────────────
  {
    name: "NPM Package with Postinstall Script Execution",
    description: "While npm was installing packages, node started a shell that downloads or runs something: curl, wget, PowerShell, certutil, bitsadmin. A package's install script runs with the developer's or the build agent's rights, and a malicious dependency uses it to fetch its real payload. Read from process creation: the parent command line is npm install / ci / rebuild.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)ParentCommandLine: [^\\n]{0,400}\\bnpm[^\\n]{0,20}\\s(?:install|i|ci|rebuild|update)\\b" },
      { field: "message", operator: "regex", value: "(?i)\\b(?:curl|wget|powershell|pwsh|certutil|bitsadmin|invoke-webrequest|iwr|mshta)(?:\\.exe)?\\s" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Suspicious NPM Package Postinstall Script Execution",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.001"],
  },
  {
    name: "PyPI Package Typosquatting Install",
    description: "Detects installation of PyPI packages with names closely resembling popular packages.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(pip.*install.*requets|pip.*install.*urllib4|pip.*install.*pyOpenssl|pip.*install.*colourama|pip.*install.*typosquatt|pip.*malicious.*package.*typo)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Potential PyPI Typosquatting Package Installation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.001"],
  },
  {
    name: "Software Bill of Materials Violation",
    description: "Detects deployment of software components not listed in the approved SBOM.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SBOM.*violation.*component|unlisted.*dependency.*deployed|unapproved.*library.*detected|software.*inventory.*mismatch|component.*not.*in.*SBOM)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "Software Component Not in Approved SBOM",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.002"],
  },

  // ── Application Layer Attacks ─────────────────────────────────────────────
  {
    name: "Business Logic Abuse - Mass Account Creation",
    description: "Detects automated mass account creation indicating fraud or bot activity.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(account.*created.*bulk|mass.*registration.*detected|bot.*account.*creation|disposable.*email.*registration.*mass|automated.*signup.*detected)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Fraud",
    alertTitle: "Mass Automated Account Creation Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1136"],
  },
  {
    name: "API Rate Limit Bypass Attempt",
    description: "Detects attempts to bypass API rate limiting through IP rotation or header manipulation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(rate[^\\n]{0,100}limit[^\\n]{0,100}bypass[^\\n]{0,100}X-Forwarded-For|API[^\\n]{0,100}throttle[^\\n]{0,100}bypass[^\\n]{0,100}header|rate[^\\n]{0,100}limit[^\\n]{0,100}evade[^\\n]{0,100}IP[^\\n]{0,100}rotate|X-Real-IP[^\\n]{0,100}spoof[^\\n]{0,100}rate[^\\n]{0,100}limit|API[^\\n]{0,100}abuse[^\\n]{0,100}rate[^\\n]{0,100}limit[^\\n]{0,100}defeat)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Intrusion",
    alertTitle: "API Rate Limit Bypass Attempt Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498"],
  },

  // ── Cryptographic Attacks ─────────────────────────────────────────────────
  {
    name: "TLS Certificate Pinning Bypass",
    description: "Detects mobile or application attempts to bypass TLS certificate pinning.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(frida[^\\n]{0,40}(unpin|ssl|pinning|hook)|objection[^\\n]{0,80}(sslpinning|unpin|disable)|SSL[_ -]?Kill[_ -]?Switch|TrustKit[^\\n]{0,24}(bypass|disabl)|certificate[^\\n]{0,16}pinning[^\\n]{0,16}(bypass|disabl|defeat|removed)|xposed[^\\n]{0,24}(justtrustme|sslunpinning)|frida-server|\\bapk[^\\n]{0,24}(repack|patch)[^\\n]{0,24}(pin|cert))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "TLS Certificate Pinning Bypass Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1553.004"],
  },
  {
    name: "Private Key Material Exposed in Logs",
    description: "Detects accidental logging of private keys, certificates, or secrets in log files.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(-----BEGIN.*PRIVATE.*KEY-----|private.*key.*logged|RSA.*private.*key.*log|AWS.*secret.*access.*key.*log|api.*secret.*key.*logged|BEGIN.*OPENSSH.*PRIVATE.*KEY)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Private Key Material Exposed in Application Log",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },

  // ── Zero-Day & Exploit Development Indicators ────────────────────────────
  {
    name: "Heap Spray Shellcode Pattern Detected",
    description: "Detects heap spray techniques used to position shellcode in memory for exploitation.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair with "Heap Spray Attack Pattern". Union of both, on
      // the artefacts rather than the phrasing: the classic 0x0c0c0c0c and
      // 0x0a0a0a0a spray constants, a NOP sled, and Exploit Guard's own
      // HeapSpray mitigation. A JVM reporting heap usage stays quiet.
      { field: "message", operator: "regex", value: "(?i)(heap[\\s_-]?spray|\\bNOP[\\s_-]?sled|0x0c0c0c0c|0x0a0a0a0a|spray[^\\n]{0,20}(shellcode|allocation)[^\\n]{0,30}pattern|ExploitGuard[^\\n]{0,30}HeapSpray)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Heap Spray Shellcode Attempt Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1203"],
  },
  {
    name: "Browser Zero-Day Exploitation Attempt",
    description: "Detects exploitation of browser engines through unusual child process creation patterns.",
    ruleType: "sequence",
    conditions: [
      // Was TWO separate whole-record conditions -- a browser name ANYWHERE and a
      // shell name ANYWHERE. Conditions are ANDed but each searches the entire
      // message, so any record mentioning both was a CRITICAL zero-day: a proxy
      // log with a Chrome user-agent beside a PowerShell one, an EDR summary
      // line, a 404 for a favicon logged next to a WinRM shell. Found by a
      // field-splice audit that concatenates two BENIGN records and asks which
      // rules fire on the pair when neither half fires alone.
      //
      // The T1203 observable is a browser process SPAWNING a shell. That is a
      // parent/child relationship, and a relationship has a direction -- both
      // orders are read, because Sysmon writes Image before ParentImage.
      { field: "message", operator: "regex", value: "(?i)((cmd\\.exe|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil)[^\\n]{0,300}(Parent\\w{0,14}|ppid_name)[^\\n]{0,80}(chrome|firefox|msedge|iexplore|safari|brave)|(Parent\\w{0,14}|ppid_name)[^\\n]{0,80}(chrome|firefox|msedge|iexplore|safari|brave)[^\\n]{0,300}(cmd\\.exe|powershell|wscript|mshta|rundll32|regsvr32)|(browser|renderer)[^\\n]{0,20}sandbox[^\\n]{0,10}escape|CVE-\\d{4}-\\d{4,5}[^\\n]{0,60}(chrome|firefox|msedge|webkit|\\bv8\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Browser Zero-Day Exploitation - Suspicious Child Process",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1203"],
  },
  {
    name: "Sandbox Evasion - Anti-Analysis Techniques",
    description: "Detects malware sandbox evasion including sleep, mouse movement checks, and VM detection.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. A dropper asks WMI for the model and manufacturer, or calls IsDebuggerPresent. It does not announce an anti-analysis technique.
      // DET-15: `wmic computersystem get model` is what every inventory agent runs. Alone it is not
      // anti-analysis; it now needs a hypervisor string to test against, or a parent in a user-writable path.
      // DET-15: `wmic computersystem get model` is what every inventory agent runs. Alone it is not
      // anti-analysis; it now needs a hypervisor string to test against, or a parent in a user-writable path.
      { field: "message", operator: "regex", value: "(?i)(sandbox[^\\n]{0,20}evasion|IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess[^\\n]{0,40}Debug|(?:computersystem|Win32_ComputerSystem|Win32_BIOS)[^\\n]{0,120}(?:VMware|VirtualBox|VBOX|QEMU|\\bXen\\b|Hyper-?V|\\bKVM\\b)|computersystem[^\\n]{0,20}get[^\\n]{0,30}model[^\\n]{0,160}ParentImage\\W{1,3}[^\\n]{0,60}(?:\\\\Users\\\\Public\\\\|\\\\AppData\\\\|\\\\Temp\\\\|\\\\Downloads\\\\)|\\bSbieDll\\b|anti[\\s_-]?vm[^\\n]{0,20}technique|cpuid[^\\n]{0,30}hypervisor)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Malware Sandbox Evasion Technique Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1497"],
  },

  // ── Advanced Malware Families ─────────────────────────────────────────────
  {
    name: "Named Malware Family Reported by Endpoint Security",
    description: "Detects Emotet infection indicators including Word macro delivery and module downloads.",
    ruleType: "pattern_match",
    conditions: [
      // One rule where the library had TEN. Six were `.*` chains and UNTESTED
      // -- Emotet, Dridex, Ursnif/Gozi, AsyncRAT, TrickBot, PlugX. Four more
      // were PROVEN and better built but organised the same way, one per
      // family: Emotet/TrickBot Loader Behavior, IcedID/BokBot, QakBot/QBot,
      // SocGholish/FakeUpdates. The second set was found only by running the
      // first rewrite through the pipeline and watching five rules fire on one
      // Defender line; a name-collision audit cannot see them, because
      // "IcedID/BokBot Banking Malware" and "Emotet Banking Trojan Activity"
      // share one filler word. A rule per family is obsolete the week a new
      // loader is named and costs a whole rule to add. Here a family is a
      // token. What it reads is a product NAMING a family, which is the one
      // verdict worth relaying: a hash conviction says something is bad, a
      // family name says what happens next. Most names match bare because
      // nothing else is called that; the ones that are ordinary English --
      // Bumblebee, Raccoon, Vidar, Amadey, RedLine -- need a malware word
      // beside them. Qbot joined that group after the false-positive corpus
      // caught a regression: a previous session had already qualified
      // \\bqbot\\b and left a decoy behind saying why -- a Slack channel called
      // #qbot-project for a bot rollout -- and the first draft of this
      // consolidation put it back in the bare list. Qakbot and Pinkslipbot stay
      // bare because nothing else is called that. A draft also folded email
      // thread hijacking in as a technique from the QakBot rule; running it
      // showed "Email Thread Hijacking Attack" already owns that ground, so the
      // branch was withdrawn rather than shipped. The second condition is the
      // guard Known Malware Hash Executed carries, and it is not optional --
      // every one of these names appears in a signature update and a vendor
      // blog, and a rule that alerts on its own threat feed is worse than no
      // rule.
      { field: "message", operator: "regex", value: "(?i)(\\b(Emotet|TrickBot|Dridex|Ursnif|Gozi|ISFB|Qak[Bb]ot|Pinkslipbot|IcedID|BokBot|PhotoLoader|BazarLoader|BazarBackdoor|PlugX|ShadowPad|AsyncRAT|njRAT|Remcos|AgentTesla|FormBook|Lokibot|SmokeLoader|Gootloader|SocGholish|FakeUpdates|Latrodectus|DarkGate|Pikabot|Lumma|Rhadamanthys|StealC|WarzoneRAT|Ave[\\s_-]?Maria)\\b|(Bumblebee|Raccoon|Vidar|Amadey|RedLine|Qbot)[^\\n]{0,30}(malware|stealer|loader|trojan|\\bC2\\b|payload|detect))" },
      { field: "message", operator: "not_regex", value: "(?i)((feed|indicator|\\bIOC\\b|signature|ruleset|definition)[^\\n]{0,40}(updat|load|import|sync|refresh|publish)|(updat|load|import|sync)\\w{0,3}[^\\n]{0,30}(indicator|\\bIOC\\b|signature)|(blog|advisory|newsletter|training|awareness)[^\\n]{0,30}(publish|read|shared|complet)|verdict[\\s:=\"]{1,4}(good|benign|clean))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Emotet Banking Trojan Activity Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1566.001"],
  },
  {
    name: "QakBot Initial Access via OneNote",
    description: "Detects QakBot delivery via malicious OneNote attachments with embedded scripts.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The delivery is a .one file with an embedded script
      // the user is tricked into double-clicking, so the observable is ONENOTE.EXE
      // as the PARENT of a script host -- a lineage Sysmon writes on every process
      // create. Both directions are matched because vendors put parent and child in
      // either order.
      { field: "message", operator: "regex", value: "(?i)(onenote\\.exe[^\\n]{0,120}(spawn|child|->|created process|CommandLine)[^\\n]{0,60}(cmd\\.exe|powershell|wscript|cscript|mshta|rundll32|curl\\.exe|hh\\.exe)|(cmd\\.exe|powershell|wscript|cscript|mshta|rundll32)[^\\n]{0,120}(ParentImage|parent)[^\\n]{0,50}onenote\\.exe|\\.one\\b[^\\n]{0,80}(attach|embedded)[^\\n]{0,60}\\.(cmd|bat|hta|js|vbs|wsf|ps1|exe)|OneNote[^\\n]{0,40}embedded[^\\n]{0,30}(file|attachment)[^\\n]{0,30}(extract|open|launch))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "QakBot Delivery via Malicious OneNote File",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.001"],
  },
  {
    name: "AgentTesla Keylogger Data Exfiltration",
    description: "Detects AgentTesla keylogger exfiltrating captured credentials via SMTP or FTP.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AgentTesla.*SMTP.*exfil|agenttesla.*keylog.*send|agent.*tesla.*credential.*email|smtp.*keylogger.*data.*send|AgentTesla.*FTP.*upload)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "AgentTesla Keylogger Data Exfiltration Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1056.001"],
  },

  // ── Social Engineering & Human Factor ────────────────────────────────────
  {
    name: "Pretexting Call to Help Desk Detected",
    description: "Detects pattern of multiple password reset requests following suspicious pretext calls.",
    ruleType: "sequence",
    conditions: [
      // Dropped a second `event_type equals "password_reset"` condition: logs
      // have no event_type field, so ANDing it made this rule never fire. The
      // message regex is the actual (and sufficiently specific) signal.
      { field: "message", operator: "regex", value: "(?i)(help.*desk.*call.*password.*reset|social.*engineering.*helpdesk|IT.*support.*call.*credential|vishing.*helpdesk.*reset)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Possible Help Desk Vishing Social Engineering",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },
  {
    name: "SMS Smishing Attack Detected",
    description: "Detects SMS-based phishing campaigns targeting corporate mobile devices.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(smishing.*SMS.*phishing|SMS.*malicious.*link.*corp.*device|text.*message.*phish.*MDM.*detect|SMS.*credential.*harvest.*corporate)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "SMS Smishing Campaign Targeting Corporate Devices",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },

  // ── Threat Hunting Query Triggers ─────────────────────────────────────────
  {
    name: "Suspicious Base64 Encoded Command Execution",
    description: "Detects execution of base64-encoded commands in PowerShell or other shells.",
    ruleType: "pattern_match",
    conditions: [
      // Five branches: two duplicated `Encoded PowerShell Execution`, which is
      // CRITICAL and matches the same -enc command line, so every hit here was
      // a second alert carrying no new fact at a lower severity. The other
      // three were prose chains needing the log to contain the literal word
      // exec or execute next to base64 -- a shell does not narrate. This is now
      // the lane the PowerShell rule does not cover: certutil -decode, a base64
      // -d piped into an interpreter, and an in-script FromBase64String handed
      // to IEX or Assembly.Load. certutil -urlcache is deliberately NOT here
      // despite living on the same command line in practice: it is a download,
      // not an encoding, and the LOLBAS rule already owns it. The
      // FromBase64String branch reads BOTH directions because the sink is
      // written first as often as last --
      // [Reflection.Assembly]::Load([Convert]::FromBase64String($b)) puts it in
      // front.
      { field: "message", operator: "regex", value: "(?i)(certutil(?:\\.exe)?[^\\n]{0,80}-decode\\b|\\bbase64\\s+(?:-d|-D|--decode)[^\\n]{0,60}(?:\\||\\bsh\\b|\\bbash\\b|\\bpython|\\bperl\\b|>\\s{0,4}/)|\\becho\\b[^\\n]{0,200}\\|\\s{0,4}base64\\s+(?:-d|--decode)|FromBase64String[^\\n]{0,100}(?:IEX\\b|Invoke-Expression|Reflection\\.Assembly|::Load\\b|Start-Process)|(?:IEX\\b|Invoke-Expression|Reflection\\.Assembly|::Load\\b)[^\\n]{0,100}FromBase64String|\\bopenssl\\s+(?:base64|enc)[^\\n]{0,40}\\s-d\\b[^\\n]{0,60}\\|)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Base64 Encoded Command Execution Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027"],
  },
  {
    name: "Environment Variable Code Injection",
    description: "Detects a process started with LD_PRELOAD pointing at a library in a world-writable directory (/tmp, /dev/shm, /var/tmp) — code injected through an environment variable.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten against a real record. The five patterns this replaced were prose
      // ("env.*variable.*code.*inject", "LD_PRELOAD.*malicious.*lib") that no audit
      // trail writes, and their chained `.*` sat close enough to the regex execution
      // budget that adding one alternative had the engine switch the rule off on a
      // slow load. A preload hijack in a command line looks like this.
      { field: "message", operator: "regex", value: "(?i)LD_PRELOAD=(/tmp/|/dev/shm/|/var/tmp/)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Environment Variable Code Injection Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1574.007"],
  },
  {
    name: "Alternate Data Stream Usage for Hiding",
    description: "Detects creation of NTFS alternate data streams to hide malicious files or payloads.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(file\\.exe:hidden\\.vbs|NTFS.*ADS.*create|alternate.*data.*stream.*exec|wscript.*:Zone\\.Identifier.*ads|file.*stream.*hidden.*payload|ADS.*hide.*malware|cmd=[^\\n]{0,60}\\b(?:wscript|cscript|mshta|rundll32|regsvr32)\\b[^\\n]{0,200}\\.\\w{1,5}:[\\w.-]{1,60}\\.(?:vbs|js|exe|dll|ps1|hta)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "NTFS Alternate Data Stream Used for Hiding Content",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1564.004"],
  },
  {
    name: "Timestomping File Attribute Manipulation",
    description: "Detects modification of file timestamps to hide malicious file activity.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(timestomp.*file.*attribute|file.*timestamp.*modified.*suspicious|SetFileTime.*malware.*anti-forensic|touch.*timestamp.*alter.*investigate|Invoke-Timestomp)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "File Timestomping Anti-Forensics Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.006"],
  },
  {
    name: "Steganography Data Hiding Detected",
    description: "Detects use of steganography tools to hide data or commands within image/audio files.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(steghide.*embed.*secret|steganography.*tool.*exec|LSB.*encode.*hidden.*data|image.*steganography.*detect|audio.*steganography.*channel)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Steganography Data Hiding Technique Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027.003"],
  },

  // ── Cloud Identity & Access Management ───────────────────────────────────
  {
    name: "GCP IAM Policy Overly Permissive Binding",
    description: "Detects GCP IAM policy bindings granting roles/owner or roles/editor to allUsers or allAuthenticatedUsers.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. GCP audit logs name the method
      // (SetIamPolicy) and carry the binding members verbatim; they never contain
      // the phrase "overpermissive". allUsers / allAuthenticatedUsers beside a
      // privileged role is the finding.
      { field: "message", operator: "regex", value: "(?i)((setIamPolicy|SetIamPolicy|\\.setIamPolicy)[^\\n]{0,300}(allUsers|allAuthenticatedUsers)|(allUsers|allAuthenticatedUsers)[^\\n]{0,140}roles\\/(owner|editor|iam\\.securityAdmin|iam\\.serviceAccountTokenCreator|resourcemanager\\.projectIamAdmin)|roles\\/(owner|editor|iam\\.securityAdmin)[^\\n]{0,140}(allUsers|allAuthenticatedUsers))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "GCP IAM Overly Permissive Public Binding Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078.004"],
  },
  {
    name: "Cloud Service Principal Secret Rotation Disabled",
    description: "Detects disabling of automatic secret/credential rotation for cloud service principals.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED, and the half of it that was never serviceable.
      // Five prose chains, of which `service.*principal.*rotation.*disabled`
      // and `client.*secret.*expiry.*never` could NEVER have matched anything:
      // Entra has no secret-rotation feature to disable, so there is no event
      // to write. A long-lived app secret is a posture finding somebody
      // computes, not something the tenant logs.
      //
      // What IS an event is AWS Secrets Manager rotation being cancelled —
      // `CancelRotateSecret` is a real CloudTrail eventName, and so is an
      // `UpdateSecret` carrying `rotationEnabled: false`. Both were measured
      // MISS against every rule that should own them: the only thing that fired
      // was `AWS Secrets Manager Secret Accessed`, through a `secretId.*prod`
      // branch that made it fire on every management call on a production
      // secret. That branch is gone in the same release, so this rule now owns
      // the ground cleanly rather than sharing it with a misfire.
      { field: "message", operator: "regex", value: "(?i)(\\bCancelRotateSecret\\b|rotationEnabled[\"'\\s:=]{1,4}(false|0)\\b|RotationRules[^\\n]{0,60}AutomaticallyAfterDays[\"'\\s:=]{1,4}0\\b|\\bDisableKeyRotation\\b|rotation[\\s_-]?polic\\w{0,3}[^\\n]{0,20}(delet|remov|disabl))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Cloud Service Principal Credential Rotation Disabled",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.001"],
  },
  // "OAuth Application Excessive Scope Grant" was WITHDRAWN here — the THIRD rule in
  // the library for one finding, and the second of the three that could not fire. Its
  // five chains each required the literal word `OAuth` in the record, then `consent`,
  // then a scope, each within 100 characters: an Entra ID consent record does not
  // contain the string "OAuth" at all. It writes `Consent to application` and
  // `ConsentAction.Permissions`; the protocol's name appears only in the
  // `Add OAuth2PermissionGrant` operation, which is a different event. Requiring a
  // vocabulary the vendor does not use is the same defect as requiring a judgement it
  // does not make, and it is less visible, because the words look plausible.
  //
  // `Azure AD OAuth Application Consent Granted` reads the scopes a user consents to,
  // and the APPLICATION-permission form — `Add app role assignment to service
  // principal` carrying `Mail.ReadWrite`, which is app-only access to every mailbox in
  // the tenant — is read by `Service Principal / App Registration Abuse`. Checked
  // rather than assumed: a separate rule for that form was written during this batch
  // and then deleted, because that one already covers the record, and its window is
  // 300 characters rather than 80 for a reason the replacement would have had to
  // relearn — the parsed message puts the permission a few characters from the
  // operation while the raw record carries the whole targetResources array in between.
  // Declared in RETIRED_RULE_NAMES.

  // ── Industrial Control Systems / OT ───────────────────────────────────────
  {
    name: "DNP3 Protocol Unauthorized Command",
    description: "Detects unauthorized DNP3 control commands on industrial networks.",
    ruleType: "pattern_match",
    conditions: [
      // Was `DNP3.*function.*code.*129`, which is the UNSOLICITED RESPONSE code
      // and belongs to the other DNP3 rule — this rule is named for commands.
      // Now reads the control function names and codes an operate actually uses
      // (DIRECT_OPERATE, SELECT-BEFORE-OPERATE, COLD/WARM RESTART). A poll cycle
      // stays quiet.
      { field: "message", operator: "regex", value: "(?i)(DNP3[^\\n]{0,60}(DIRECT[\\s_-]?OPERATE|SELECT[\\s_-]?BEFORE[\\s_-]?OPERATE|COLD[\\s_-]?RESTART|WARM[\\s_-]?RESTART|func(tion)?[\\s_-]?code[\\s:=\"']{1,4}(0x0?[3456dD]|13|14)\\b)|(DIRECT[\\s_-]?OPERATE|COLD[\\s_-]?RESTART)[^\\n]{0,40}DNP3|DNP3[^\\n]{0,40}(unauthori[sz]|unexpected[\\s_-]?master|rogue))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "DNP3 Unauthorized Control Command on ICS Network",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0855"],
  },
  {
    name: "Safety Instrumented System Bypass",
    description: "Detects attempts to bypass or inhibit Safety Instrumented Systems (SIS/SIL).",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Nuclear Facility Safety System Alert" as well as the two rules
      // folded in before it. A reactor protection system IS a safety
      // instrumented system -- the same function, the same failure consequence,
      // a different regulator -- so it joins the group here rather than keeping
      // a rule of its own that no log line could reach. TRITON / TRISIS /
      // HatMan are the three names for the malware that attacked a Triconex
      // controller, matched bare because nothing else is called that.
      // TriStation is the engineering protocol that malware spoke, and a key
      // switch left in PROGRAM is the physical precondition for writing to the
      // controller at all. Everything else is qualified: SIS and SIL appear in
      // ordinary process engineering all day.
      { field: "message", operator: "regex", value: "(?i)(\\bTRITON\\b|\\bTRISIS\\b|\\bHatMan\\b|\\bTriStation\\b|(Triconex|\\bSIS\\b|reactor[\\s_-]?protection|safety[\\s_-]?(instrumented[\\s_-]?system|controller|PLC))[^\\n]{0,70}(bypass|inhibit|overrid|disabl|tamper|unauthori[sz]ed|forced|defeat)|safety[\\s_-]?interlock[^\\n]{0,40}(bypass|overrid|disabl|jump)|key[\\s_-]?switch[^\\n]{0,46}PROGRAM|\\bSIL[\\s_-]?[1-4]\\b[^\\n]{0,40}(overrid|bypass|degrad|disabl)|IEC[\\s_-]?61511[^\\n]{0,30}violat)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Inhibit Response Function",
    alertTitle: "Safety Instrumented System Bypass Attempt",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0838"],
  },

  // ── API Security ──────────────────────────────────────────────────────────
  {
    name: "Secret Committed to a Source Repository",
    description: "Detects API keys or secrets committed to public repositories detected by secret scanning.",
    ruleType: "pattern_match",
    conditions: [
      // Was five `secret.*<verdict>` phrasings. Now reads what the scanners
      // actually emit — GitHub's secret_scanning_alert and secret_type, gitleaks,
      // trufflehog — plus the key shapes themselves (AKIA, ghp_, github_pat_,
      // xox*, sk_live_, a PEM private-key header). A repository being made public
      // is not, on its own, a leak. The separator between `secret_type` and the
      // provider is spelled out rather than written `[^a-z]`: the reachability
      // generator fills a gap with letters, so a class that excludes them can
      // never be satisfied and the rule grades UNKNOWN — reachable in fact,
      // unprovable by the instrument, which for a gate is the same thing.
      // The AKIA branch moved out to "Cloud API Keys Exposed in Logs". NOTE, because
      // that rule has since changed under this one: a bare `AKIA…`/`ASIA…` no longer
      // fires ANY rule on its own, and should not. An access key ID is the username
      // half of the pair — AWS writes it into every CloudTrail record made with a
      // key — and matching it alone turned a plain `DescribeInstances` into two
      // criticals. A cloud key in a commit is still caught here, by the scanner
      // vocabulary and the repository evidence below; what no longer happens is a
      // key id in ordinary cloud traffic raising anything.
      { field: "message", operator: "regex", value: "(?i)(secret_scanning_alert|secret[\\s_-]?type[\\s:=\"']{1,4}(aws|github|slack|stripe|google)|\\bgitleaks\\b|\\btrufflehog\\b|\\bghp_[A-Za-z0-9]{30,}|\\bgithub_pat_[A-Za-z0-9_]{20,}|\\bxox[baprs]-[A-Za-z0-9-]{10,}|\\bsk_live_[A-Za-z0-9]{20,}|-{5}BEGIN[^\\n]{0,20}PRIVATE KEY)" },
      // A REPOSITORY HAS TO BE INVOLVED, and it was not required. The key-shape
      // branches read a secret wherever it appears, which is right for a rule about
      // key shapes and wrong for a rule whose alert says "API Key Exposed in Public
      // Code Repository". Measured on an ordinary application log:
      //
      //   nodejs: config loaded: tls_key=-----BEGIN RSA PRIVATE KEY-----MIIEog…
      //     → raised BOTH `Private Key Material Exposed in Logs`, which is the right
      //       rule and already fires on it, AND this one — sending the responder to
      //       scrub a repository that has nothing to do with the finding.
      //
      // The scanners satisfy this condition by name, because gitleaks, trufflehog and
      // GitHub secret scanning only ever run against a repository. A bare key shape
      // now needs the record to say where it was found.
      { field: "message", operator: "regex", value: "(?i)(secret_scanning_alert|\\bgitleaks\\b|\\btrufflehog\\b|\\bgit(hub|lab)?\\b|bitbucket|\\brepo(sitor(y|ies))?\\b|\\bcommit\\b|\\bbranch\\b|pull[\\s_-]?request|merge[\\s_-]?request|\\.git\\b|pre-commit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "API Key Exposed in Public Code Repository",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "Broken Function Level Authorization in API",
    description: "Detects exploitation of BFLA vulnerabilities where users access admin-level API functions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(BFLA.*admin.*endpoint.*user|user.*access.*admin.*API.*function|broken.*function.*auth.*API|non-admin.*admin.*endpoint.*hit|API.*authori[sz]ation.*bypass.*admin)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Broken Function Level Authorization Exploitation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "JWT Token Manipulation Attack",
    description: "Detects JWT token manipulation including algorithm confusion (none alg) and key confusion attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(eyJhbGciOiJub25lI|JWT.*alg.*none.*attack|JWT.*algorithm.*confusion|jwt.*key.*confusion.*RS256.*HS256|JWT.*signature.*bypass|json.*web.*token.*tamper)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "JWT Token Manipulation Attack Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1550.001"],
  },

  // ── Forensic & Incident Response Triggers ────────────────────────────────
  // WITHDRAWN: "Evidence Destruction - Secure Delete Tool". Five prose chains,
  // every one of them requiring the log to editorialise about evidence:
  // `sdelete.*secure.*delete`, `shred.*overwrite.*evidence`,
  // `cipher.*overwrite.*free.*space`. Sysmon writes `sdelete64.exe -p 3 -s -z
  // C:\Users\jdoe\Documents`; auditd writes the argv of `shred`. Measured
  // against the real command lines of all five tools, this rule matched none.
  //
  // It was also a duplicate. `Anti-Forensics Tool Detected` (pack04) claims the
  // same tools at the same severity for the same reason, with T1070.004 against
  // this one's T1485 — and it is the one that fired. Two rules for one act is
  // two alerts and two tuning decisions for a customer, so the weaker
  // definition goes and the survivor was widened to read the command lines the
  // tools actually produce, including Eraser's, which neither rule could read.
  //
  // Declared in RETIRED_RULE_NAMES so existing rows are withdrawn, not orphaned.
  {
    name: "Browser History and Cache Wiping",
    description: "A command line cleared browser history: Internet Explorer / legacy Edge through ClearMyTracksByProcess, or a delete of Chrome, Edge or Firefox history, cookie or cache files. Browsers clear their own data from inside the browser process; a shell doing it is someone removing traces — after a phishing click, or by an insider.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ClearMyTracksByProcess|\\b(?:del|erase|rd|rmdir|rm|remove-item)\\b[^\\n]{0,200}\\\\(?:Google\\\\Chrome|Microsoft\\\\Edge|Mozilla\\\\Firefox|BraveSoftware)\\\\[^\\n]{0,200}(?:\\\\History\\b|\\\\Cookies\\b|places\\.sqlite|\\\\Cache\\b|\\\\Network\\\\Cookies))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Browser History Wiped - Anti-Forensics",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.004"],
  },
  // NOTE: a second "Windows Event Log Cleared" rule lived here — a duplicate NAME,
  // which the seeder silently dropped (it de-dupes by name), so it never protected
  // anyone. Its one unique branch ("log was cleared", the phrase EventID 1102
  // actually emits) has been folded into the surviving rule above. Removed rather
  // than renamed: two rules for one observable is noise, not defense in depth.
  {
    name: "Prefetch Files Deletion",
    description: "Detects deletion of Windows Prefetch files used to hide program execution history.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(prefetch.*files.*deleted|\\\\Windows\\\\Prefetch.*delete|prefetch.*disable.*registry|HKLM.*EnablePrefetcher.*0|prefetch.*anti-forensic.*clear)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Windows Prefetch Files Deleted - Anti-Forensics",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.004"],
  },

  // ── Network Reconnaissance Advanced ──────────────────────────────────────
  {
    name: "Passive DNS Enumeration via AXFR",
    description: "Detects DNS zone transfer requests (AXFR/IXFR) for full domain enumeration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DNS.*AXFR.*request|zone.*transfer.*request|IXFR.*DNS.*transfer|dig.*AXFR.*attempt|nslookup.*ls.*domain.*transfer|transfer of '[^'\\n]{1,255}/IN': AXFR started)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "DNS Zone Transfer (AXFR) Request Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1590.002"],
  },
  {
    name: "Network Device Config Backup Exfiltration",
    description: "Detects unauthorized access to network device configurations (router, switch, firewall).",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: five chains, four of which asked the DEVICE to agree the
      // copy was unauthorised or an exfiltration. A router logs the command it ran.
      // Measured on the real one:
      //
      //   %SYS-6-CFG_COPY: copy running-config tftp://203.0.113.9/rtr1-config by
      //     admin from vty0 (10.0.0.31)        → NOTHING, anywhere in the library
      //
      // and that single line is the network's whole blueprint leaving the building:
      // a running-config carries the SNMP community strings, the VPN pre-shared keys,
      // the ACLs, the management addresses and usually a password hash per local
      // account. For a small business it is the most valuable file on the network.
      //
      // The command and the DESTINATION are what the rule reads now. `copy
      // running-config` to a file or a URL is the artefact; the second condition is
      // what separates the nightly backup from the theft.
      { field: "message", operator: "regex", value: "(?i)((?:copy|archive|upload|export)[\\s_-]+(?:running|startup)[\\s_-]?config|(?:running|startup)[\\s_-]?config[\\s_-]+(?:to|tftp|ftp|scp|sftp|http)|CFG_COPY|CONFIG_COPY|\\bcopy\\b[^\\n]{0,30}\\b(?:tftp|ftp|scp|sftp|https?)://|show[\\s_-]+(?:running|tech)[^\\n]{0,20}\\|[^\\n]{0,20}(?:tftp|redirect))" },
      // AN EXTERNAL DESTINATION. The address classes are spelled out rather than
      // negated loosely, because the ordinary case — `copy running-config
      // tftp://10.0.0.5/` to the configuration-management server — is a nightly job on
      // every managed network, and a rule that alerts on it is a rule somebody mutes
      // in week one. RFC1918, CGNAT, loopback and link-local are all internal.
      { field: "message", operator: "regex", value: "(?i)(?:tftp|ftp|scp|sftp|https?)://(?!(?:10\\.|127\\.|169\\.254\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.|100\\.(?:6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.|localhost))[A-Za-z0-9.:\\[-]" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Network Device Configuration Exfiltration",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1005"],
  },
  {
    name: "Subnet Pivot Scan from Compromised Host",
    description: "Detects internal subnet scanning originating from a non-scanner workstation.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(internal.*scan.*workstation|subnet.*pivot.*scan|compromised.*host.*scan.*internal|lateral.*recon.*scan|host.*scanning.*internal.*subnet)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "src_ip", uniqueField: "dst_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "Internal Subnet Scan from Non-Scanner Host",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1046"],
  },

  // ── Identity Provider & SSO Attacks ──────────────────────────────────────
  {
    name: "SAML Response Manipulation",
    description: "Detects manipulation of SAML assertions for authentication bypass or privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. An IdP or SP writes the validation OUTCOME --
      // "signature validation failed", "assertion is not signed" -- never the phrase
      // "SAML assertion tamper". Signature-wrapping (XSW) is the named technique and
      // Golden SAML the named attack; both appear verbatim in vendor detections.
      // `golden[\\s_-]?SAML` was removed from this lane, because the rule right
      // beside it in this same pack is named 'Golden SAML Attack Detected' and
      // matches the same token. Any line saying "golden SAML" raised TWO
      // criticals on the same technique (T1606.002) — one titled for a forged
      // ADFS token, one for assertion manipulation — describing a single event
      // to the responder twice.
      //
      // The lanes now divide by evidence rather than by wording: the other rule
      // reads the ATTACK TOOLING and certificate theft (ADFSDump, AADInternals,
      // Update-MgDomain, token-signing-cert export), this one reads what the
      // SERVICE PROVIDER sees when a forged or wrapped assertion arrives —
      // signature validation failure, an unsigned assertion, XML signature
      // wrapping, a replayed assertion, an untrusted issuer.
      { field: "message", operator: "regex", value: "(?i)(SAMLResponse[^\\n]{0,120}(unsigned|signature[^\\n]{0,30}(invalid|fail|missing|not[\\s_-]?verified))|(assertion|SAMLResponse|Response)[^\\n]{0,60}signature[^\\n]{0,40}(validation[\\s_-]?fail|verification[\\s_-]?fail|invalid|mismatch|missing)|XML[\\s_-]?signature[\\s_-]?wrapping|\\bXSW\\b[^\\n]{0,24}attack|assertion[^\\n]{0,40}(not[\\s_-]?signed|replay(ed)?)|issuer[^\\n]{0,40}(mismatch|untrusted)[^\\n]{0,40}saml)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "SAML Assertion Manipulation for Authentication Bypass",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1606.002"],
  },
  {
    name: "Golden SAML Attack Detected",
    description: "Detects Golden SAML attacks forging SAML tokens using stolen ADFS signing certificates.",
    ruleType: "pattern_match",
    conditions: [
      // `token.?signing.?cert` fired on "token-signing certificate rotation
      // completed on schedule" — the routine annual maintenance every AD FS
      // estate performs — at CRITICAL. The healthy-state class again, and the
      // real Golden SAML signals were already here: ADFSDump, AADInternals,
      // Export-*Certificate, a federation cmdlet. The certificate branch now
      // needs the key to be leaving, not merely rotating.
      // Survivor of 2 rules that all fired on each other's records.
      // A library-wide multiplicity sweep found them: the alert-multiplicity
      // bench only sees rules a SCENARIO reaches, and none of these had one, so
      // 2 rules for one signal cost nothing until the signal arrived. This is
      // the union of the family, at the highest severity any member carried.
      { field: "message", operator: "regex", value: "(?i)(golden.?saml|\\bADFSDump\\b|\\bAADInternals\\b|Set-\\w{0,20}DomainAuthentication|Update-MgDomain\\b|Export-\\w{0,20}Certificate|token[\\s_-]?signing[\\s_-]?cert\\w{0,10}[^\\n]{0,50}(export|extract|dump|steal|private[\\s_-]?key|unauthori[sz])|saml[^\\n]{0,30}assertion[^\\n]{0,30}(invalid[\\s_-]?signature|forged|self-?signed)|saml[^\\n]{0,40}(unexpected|unknown)[\\s_-]?issuer)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Golden SAML Attack Using Forged ADFS Token",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1606.002"],
  },
  {
    name: "OIDC Token Leakage via Redirect URI",
    description: "Detects OIDC/OAuth token leakage through open redirect exploitation.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Keycloak writes `error=invalid_redirect_uri` with the URI it was asked to send the code to. `portal.corp.example.attacker.io` is a different registrable domain from `portal.corp.example`, and the error IS the attempt.
      // DET-37: error=invalid_redirect_uri on LOGIN_ERROR is the IdP REJECTING the redirect, with no code
      // issued. The rule now needs evidence a code or token reached an unregistered redirect
      // (CODE_TO_TOKEN_ERROR after issuance, 'delivered/issued to unregistered redirect').
      { field: "message", operator: "regex", value: "(?i)(redirect_uri[^\\n]{0,120}(?:unregistered|not[\\s_]registered|mismatch)[^\\n]{0,120}(?:code|token)[^\\n]{0,30}(?:issued|delivered|sent|returned)|CODE_TO_TOKEN_ERROR[^\\n]{0,120}redirect|(?:delivered|issued|sent)[^\\n]{0,60}unregistered[\\s_]redirect[\\s_]URI|redirect[\\s_]uri[^\\n]{0,60}id_token[^\\n]{0,30}fragment|authorization[\\s_]code[^\\n]{0,60}delivered[^\\n]{0,60}unregistered)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "OIDC/OAuth Token Leaked via Redirect URI Manipulation",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1550.001"],
  },

  // ── Data Loss Prevention Triggers ─────────────────────────────────────────
  {
    name: "Source Code Repository Mass Clone",
    description: "Detects mass cloning of source code repositories indicating intellectual property theft.",
    ruleType: "threshold",
    conditions: [
      // `git.*clone.*multiple.*repos` is four words in a fixed order that no forge
      // writes. GitLab says "cloned 214 repositories". The observable is a COUNT
      // next to the word repository, in either order — which also keeps a single
      // `git clone` in CI quiet.
      // THE RULE DEMANDED THE AGGREGATE IT EXISTS TO COMPUTE. Every branch wanted
      // a COUNT in the log line — `clone … 20 … repositories`, `mass repo clone`
      // — while the rule itself counts 5 distinct repositories per user. A
      // GitHub audit record describes ONE clone: `git.clone by mallory on
      // corp/payments-core`. Probed against exactly that, the rule matched
      // nothing, so the threshold never had anything to count.
      //
      // Single-clone spellings are now matched and the counting is left to the
      // threshold, which is the half that works. The aggregate branches stay for
      // products that do summarise.
      { field: "message", operator: "regex", value: "(?i)(\\bgit[.\\s_-]?clone\\b|git-upload-pack|repo(sitory)?[\\s_.-]{0,3}clone\\b|(\\bclone|\\bdownload)[^\\n]{0,40}\\b\\d{2,}\\b[^\\n]{0,20}(\\brepositor|repos\\b)|\\b\\d{2,}\\b[^\\n]{0,20}(\\brepositor|repos\\b)[^\\n]{0,30}(\\bclone|\\bdownload)|mass[^\\n]{0,10}repo[^\\n]{0,10}clone|(\\bgithub|\\bgitlab|\\bbitbucket)[^\\n]{0,20}(\\bbulk|\\bmass)[^\\n]{0,20}(\\bclone|\\bdownload)|source[^\\n]{0,10}code[^\\n]{0,20}(\\bbulk|\\bmass)[^\\n]{0,10}clone)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user", uniqueField: "repository" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Mass Source Code Repository Cloning Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1213.003"],
  },
  {
    name: "DLP Block Overridden by a User",
    description: "A data-loss-prevention block was undone — overridden at the prompt, released from quarantine or hold, or reported as a false positive — so data a policy refused left anyway. This is the control being bypassed, which no other rule in the library covers, and it is the step a responder has to see because the matching block alert says 'stopped' and is no longer true.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: `DLP.*credit.*card.*email`, `PAN.*number.*email.*trigger`,
      // `credit.*card.*outbound.*email.*block`, `DLP.*policy.*card.*number.*detect`,
      // `O365.*DLP.*credit.*card` — five wildcard chains, each requiring a product to
      // write three chosen words in one chosen order. Probed against nine real DLP
      // records from six vendors, this rule fired on none of them, and the card-policy
      // records it was meant for are read by `Payment Card Data Matched by DLP`, so
      // rewriting it as a card rule would have duplicated a rule that works.
      //
      // The unowned finding in the same corpus is the OVERRIDE. Microsoft 365 writes a
      // separate operation for it:
      //
      //   {"Operation":"DlpRuleUndo","Workload":"Exchange","UserId":"admin@corp.example",
      //    "PolicyDetails":[{"PolicyName":"PCI DSS","Rules":[{"Actions":["Override"]}]}]}
      //
      // — and nothing in the library read it except the Slack DLP rule, which called it
      // sensitive data shared in a Slack channel. The other products name it too:
      // Mimecast releases a held message, Forcepoint logs `action=released`, Symantec
      // and Zscaler write a justification the user typed at the prompt.
      //
      // Both conditions are required: the DLP context AND the undoing. `release` and
      // `override` on their own belong to half the software ever written.
      { field: "message", operator: "regex", value: "(?i)(\\bDLP\\b|DlpRule|data[\\s_-]?loss|ViolatedRuleName|SensitiveInformationType|content[\\s_-]?filter|\\bquarantine\\b|\\bpolicy[\\s_-]?violation|\\bincident[\\s_-]?id)" },
      { field: "message", operator: "regex", value: "(?i)(DlpRuleUndo|\\boverr(?:ide|idden|ode)\\b|\\bbypass(?:ed)?\\b|user[\\s_-]?justification|\\bjustification[\"':=\\s]|false[\\s_-]?positive[\\s_-]?(?:report|submit)|action[\"':=\\s]{1,4}\"?releas|\\breleased[\\s_-]?(?:by|from)\\b|releas\\w{0,2}[\\s_-]?from[\\s_-]?(?:quarantine|hold)|\\bundo\\b)" },
      // A quarantine EXPIRING, a scheduled digest and an administrator deleting the
      // held copy are not an override — the data did not move. Measured on Mimecast's
      // own vocabulary, which uses `release` for both the action and the daily digest
      // that merely offers it.
      // The separator class matters and was measured: a product writes
      // `override=denied`, not `override denied`, and a not_regex that only allowed
      // whitespace would have let a REFUSED override through as a bypass.
      { field: "message", operator: "not_regex", value: "(?i)(releas\\w{0,2}[\\s_=:\"'-]{0,3}(?:request|digest|pending|denied|refus)|\\bexpire|auto[\\s_-]?delet|\\bnot[\\s_-]?releas|overr\\w{0,4}[\\s_=:\"'-]{0,3}(?:denied|refus|not[\\s_-]?permitted|disabled|unavailable|false))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "DLP Block Overridden — Data Left Anyway",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },

  // ── Threat Actor Technique Clustering ────────────────────────────────────

  // ── Virtualization & Hypervisor Attacks ───────────────────────────────────
  {
    name: "vSphere/ESXi Unauthorized Management API Access",
    description: "Repeated rejected logins to a hypervisor's management interface from one source. This is the front door of every ESXi ransomware campaign on record: the crew reaches vCenter or hostd over HTTPS or the SDK, guesses at root, and once it is in, `esxcli` does the rest. The rule is volumetric by design — one rejected login is a typo.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch of the old pattern required the hypervisor to describe the
      // access as unauthorised: `ESXi.*API.*unauthori[sz]ed`,
      // `vSphere.*management.*unauth.*access`, `vCenter.*API.*access.*unusual`.
      // No VMware component writes any of those words. What hostd actually
      // writes, on the API and UI path alike, is:
      //
      //   Hostd: [Originator@6876 sub=Vimsvc.ha-eventmgr] Event 45 :
      //     Cannot login root@203.0.113.7
      //
      // and on the shell path, `Rejected password for user root from …`. vCenter
      // records an SSO failure through `vmware-sts-idmd` / vpxd instead.
      //
      // `Cannot login user@ip` was measured MISS against the WHOLE library — not
      // just this rule — while `Rejected password for user root` and sshd's
      // `Failed password` were already picked up by the generic brute-force
      // rules. So the gap is specifically hostd's own wording for a rejected
      // API or UI login, which is the path that does not go through sshd at all
      // and therefore reaches none of those rules.
      // `vim.fault.NoPermission` was a branch here and CAME OUT. It is an
      // AUTHORIZATION fault, not a rejected login: a read-only monitoring
      // account querying a datastore it has no rights on raises it on every
      // poll, and at threshold 3 per source in ten minutes that account is an
      // incident every ten minutes forever. `InvalidLogin` stays — that one is
      // the credential being refused.
      { field: "message", operator: "regex", value: "(?i)(cannot\\s+login\\s+\\S{1,40}@|rejected\\s+password\\s+for\\s+user|(vpxd|hostd|vmware-sts-idmd|SsoAdminServiceImpl)[^\\n]{0,80}(failed\\s+to\\s+authenticat|authenticat\\w{0,4}\\s+fail|login\\s+fail|invalid\\s+credential)|vim\\.fault\\.InvalidLogin)" },
      // THERE IS DELIBERATELY NO NEGATION, and that is a finding rather than an
      // omission. One was written here — `\blogged\s+in\b|login\s+success|…` —
      // against hostd's `User root@10.0.0.9 logged in`, and deleting it left the
      // suite green: every branch above already requires a REFUSAL verb, so no
      // success line can reach a negation at all. It was decoration, and this
      // repo has shipped a test that could not fail before. Narrowing the
      // positive is what actually removed the false positive; see NoPermission.
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Unauthorized VMware ESXi/vSphere API Access",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Virtual Machine Mass Snapshot Deletion",
    description: "Detects mass deletion of VM snapshots indicating ransomware or destructive attack.",
    ruleType: "threshold",
    conditions: [
      // No hypervisor logs the word "mass", and none logs "ransomware" — that is
      // the conclusion this rule exists to reach. It now reads the API names AWS,
      // vSphere, Azure and Veeam actually emit, and the "mass" part is left where
      // it belongs: in the threshold.
      //
      // Snapshot rotation is the benign source of these events and it is not rare,
      // so the threshold is where the judgement lives — ten deletions by one
      // principal inside ten minutes. Automated lifecycle deletion is excluded
      // outright by the second condition below: AWS DLM and Azure backup policy
      // name themselves in the caller, so the rule can tell a policy from a person
      // instead of guessing from volume alone.
      { field: "message", operator: "regex", value: "(?i)(DeleteSnapshot|RemoveSnapshot(_Task)?|RemoveAllSnapshots|SNAPSHOTS/DELETE|snapshots?[^\\n]{0,20}(\\bdeleted|\\bremoved|\\bdestroyed)|(\\bESXi|\\bvSphere|\\bVeeam)[^\\n]{0,40}(\\bsnapshot|restore\\s?point|\\bbackup)[^\\n]{0,20}(\\bdelete|\\bremove|\\bwipe|\\bdestroy)|restore\\s?point[^\\n]{0,20}(\\bdeleted|\\bremoved))" },
      // The exclusion above named ONE vendor's scheduler. AWS DLM is not the
      // only thing that deletes snapshots on a timer — Veeam, Azure Backup and
      // vSphere all expire restore points nightly, and
      // `veeam: backup agent removed 411 expired snapshots from vault prod-01`
      // satisfied the Veeam branch and started a counter that runs every night
      // in every environment that has a backup product. Found by writing that
      // line as a decoy for a different rule entirely.
      //
      // Retention has its own vocabulary and destruction does not borrow it: an
      // attacker wiping restore points does not call them EXPIRED. That word,
      // and the scheduler nouns beside it, is the separation — a caller-name
      // check cannot be, because it only ever knows the vendors already listed.
      // A STORAGE APPLIANCE IS NOT A HYPERVISOR, and this rule's description names AWS,
      // vSphere, Azure and Veeam — so a QNAP `[Snapshot Vault] Deleted snapshot […] of
      // volume [DataVol1]`, which satisfies the generic snapshot branch, raises an alert
      // naming an object the record does not contain. It is DELIBERATELY left here all
      // the same: that record carries no actor and no retention reason, so nothing in it
      // distinguishes a person from scheduled expiry, and what was doing the work is
      // this rule's threshold — ten by one principal in ten minutes. A draft of
      // 2.1388.0 excluded it and replaced the detection with nothing, which a re-probe
      // caught. The wrong title is the smaller fault until a QNAP-aware rule can read an
      // actor.
      //
      // An exclusion for the Synology and TrueNAS spellings was also drafted here and
      // REMOVED as decoration: the mutation pass showed this rule's positive never
      // matched those records at all — `Snapshot [daily-…] of shared folder [data] was
      // deleted` puts more than twenty characters between the noun and the verb — so the
      // lane was already clean and the exclusion protected nothing.
      { field: "message", operator: "not_regex", value: "(?i)(DataLifecycleManager|\\bexpir\\w{0,4}\\b|\\bretention\\b|lifecycle[\\s_-]?polic|scheduled[\\s_-]?(job|task|cleanup|deletion)|rotation[\\s_-]?polic|aged[\\s_-]?out|past[\\s_-]?retention)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Mass Virtual Machine Snapshot Deletion",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490"],
  },

  // ── Linux & Unix Specific Threats ─────────────────────────────────────────
  {
    name: "Linux Capabilities Abuse for Privilege Escalation",
    description: "Detects exploitation of Linux capabilities (CAP_NET_RAW, CAP_SYS_ADMIN) for privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      // cap_net_raw and cap_chown were dropped from the list when the loose twin
      // was folded in: tcpdump's and wireshark's own postinst scripts run
      // `setcap cap_net_raw,cap_net_admin+eip`, so keeping them meant a high
      // privilege-escalation alert on the day someone installs a packet capture.
      // `setcap` is the observable, and it is one command. The rule wanted the
      // phrase "capabilities privesc". Scoped to the capabilities that actually
      // grant root — cap_setuid, cap_sys_admin, cap_dac_read_search — so
      // `cap_net_bind_service+ep` on nginx, which every web server package does,
      // stays quiet.
      { field: "message", operator: "regex", value: "(?i)(setcap[^\\n]{0,60}cap_(sys_admin|setuid|setgid|dac_override|dac_read_search|sys_ptrace|sys_module)[^\\n]{0,20}(\\bep|\\beip)\\b|cap_(setuid|sys_admin|dac_read_search|sys_ptrace|sys_module)[^\\n]{0,20}\\+ep[^\\n]{0,80}/[a-z/]{0,12}bin/(\\bbash|\\bsh|\\bpython|\\bperl|\\bruby|\\bphp|\\bnode|\\bdash|\\bzsh|\\bfind|\\bvim|\\btar)|getcap[^\\n]{0,120}cap_(setuid|sys_admin|dac_read_search)|capsh[^\\n]{0,40}--gid=0)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Linux Capabilities Abuse for Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
  },
  {
    name: "Linux SUID Binary Exploitation",
    description: "Detects execution of SUID binaries in unusual ways to gain elevated privileges.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bfind\\b[^\\n]{0,120}-perm[^\\n]{0,12}(-4000|-04000|-u=s|/4000)|SUID.*binary.*exploit|find.*perm.*-4000.*exec|suid.*privesc.*gtfobins|SUID.*shell.*escape|bash.*SUID.*escalation)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Linux SUID Binary Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.001"],
  },
  {
    name: "Linux PAM Module Backdoor",
    description: "Detects unauthorized modification of PAM modules for authentication backdoor installation.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair with "Linux PAM Module Modification" — the same file,
      // the same technique, two names. A PAM backdoor is a file event: a write
      // under /etc/pam.d, pam_unix.so replaced or failing its package hash,
      // pam_exec.so appearing in a stack, or an unexpected .so in the security
      // directory. Config management validating PAM stays quiet.
      { field: "message", operator: "regex", value: "(?i)(\\/etc\\/pam\\.d[^\\n]{0,60}(modif|chang|writ|tamper|replac|nametype=(CREATE|DELETE))|pam_unix\\.so[^\\n]{0,40}(modif|replac|tamper|hash[\\s_-]?mismatch)|pam_exec\\.so[^\\n]{0,40}(added|inject|new)|\\/lib\\w{0,8}\\/security\\/[^\\n]{0,40}\\.so[^\\n]{0,40}(unknown|unsigned|unexpected)|PAM[^\\n]{0,30}(backdoor|credential[\\s_-]?harvest))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Linux PAM Module Backdoor Installation",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1556.003"],
  },

  // ── Windows Advanced Defense Evasion ────────────────────────────────────
  {
    name: "Process Hollowing Detected",
    description: "Detects process hollowing where a legitimate process is unmapped and replaced with malicious code.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and the machine-made union of two identical
      // definitions written out by hand. Hollowing is a specific sequence: start a
      // process SUSPENDED, unmap the image it was going to run, write a different one
      // in its place, point the thread at it and resume. NtUnmapViewOfSection is the
      // step nothing legitimate performs, and the image-versus-memory mismatch is the
      // same fact observed afterwards.
      //
      // "Fileless Malware - Process Injection" no longer carries hollowing; the two
      // fired together, and this is the rule that can say which technique it saw.
      { field: "message", operator: "regex", value: "(?i)((Nt|Zw)UnmapViewOfSection|CreateProcess\\w{0,2}[^\\n]{0,60}(CREATE_)?SUSPENDED[^\\n]{0,90}(WriteProcessMemory|UnmapView|SetThreadContext)|process[\\s_-]?hollow|(image|module)[^\\n]{0,30}(on[\\s_-]?disk|backing[\\s_-]?file)[^\\n]{0,50}(differ|mismatch|does not match)[^\\n]{0,40}memory|hollowed[^\\n]{0,20}(process|image))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Process Hollowing Code Injection Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055.012"],
  },
  {
    name: "Atom Bombing Code Injection",
    description: "Detects AtomBombing technique that uses Windows atom tables for code injection.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and the machine-made union of two identical
      // definitions written out by hand. The technique is a specific API pair: the
      // payload is stashed in the global atom table with GlobalAddAtom and pulled
      // into the victim by an APC that calls GlobalGetAtomName. Those names appear
      // in EDR telemetry; "AtomBombing.technique" appears nowhere.
      { field: "message", operator: "regex", value: "(?i)(\\batom[\\s_-]?bombing\\b|GlobalAddAtom[AW]?[^\\n]{0,90}(NtQueueApcThread|QueueUserAPC|GlobalGetAtomName)|(NtQueueApcThread|QueueUserAPC)[^\\n]{0,90}GlobalGetAtomName[AW]?|GlobalGetAtomName[AW]?[^\\n]{0,70}(inject|remote|WriteProcessMemory)|atom[\\s_-]?table[^\\n]{0,40}(inject|payload|shellcode))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "AtomBombing Code Injection Technique Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055"],
  },
  {
    name: "Userland API Unhooking Detected",
    description: "Detects EDR unhooking attempts where malware removes API hooks to bypass security tools.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. An EDR does not log "EDR unhook detected"; it logs
      // the memory operation. Unhooking means restoring ntdll's .text section from a
      // clean copy, or calling the syscall directly to skip the hooked stub, and the
      // public implementations have names that appear in tooling and telemetry.
      { field: "message", operator: "regex", value: "(?i)((ntdll|kernel32|kernelbase)\\.dll[^\\n]{0,90}(\\.text[^\\n]{0,30}(restor|overwrit|remap|unhook)|section[^\\n]{0,20}remap|re-?(load|map)\\w{0,3} from disk)|NtProtectVirtualMemory[^\\n]{0,80}(ntdll|PAGE_EXECUTE_READWRITE)|(direct|indirect)[\\s_-]?syscall[^\\n]{0,40}(stub|invoke|\\bNt[A-Z])|\\bHell'?s\\s?Gate\\b|\\bHalo'?s\\s?Gate\\b|\\bSysWhispers\\b|unhook\\w{0,3}[^\\n]{0,30}(ntdll|\\bEDR\\b|userland|API))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "EDR API Unhooking Bypass Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Cloud-Native Privilege Escalation ────────────────────────────────────
  {
    name: "Azure VM Run Command Abuse",
    description: "Detects use of Azure VM Run Command feature to execute code inside VMs.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(Azure.*RunCommand.*VM.*exec|az.*vm.*run-command.*invoke|Azure.*Virtual.*Machine.*run.*command|Microsoft\\.Compute.*runCommand.*unauth|VM.*run.*command.*lateral))|(?:(RunCommand.*Azure.*VM|Invoke-AzVMRunCommand|microsoft\\.compute.*runCommand|azure.*vm.*execute.*script|AzureRunCommandExtension|CustomScriptExtension.*malicious|azure.*vm.*command.*suspicious))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Azure VM Run Command Abuse Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1651"],
  },
  {
    name: "GCP Cloud Shell Persistent Backdoor",
    description: "Detects persistence mechanisms established via Google Cloud Shell home directory.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(GCP.*Cloud.*Shell.*backdoor|cloudshell.*bashrc.*modified|cloud.*shell.*persist.*cron|GCP.*shell.*persistence.*mechanism|google.*cloud.*shell.*malicious)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "GCP Cloud Shell Persistence Backdoor Installed",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1059.004"],
  },

  // ── Email Security Advanced ───────────────────────────────────────────────
  {
    name: "Email Account Delegation Added",
    description: "Detects addition of account delegation allowing access to another user's mailbox.",
    ruleType: "pattern_match",
    conditions: [
      // Exchange writes the cmdlet and the right it granted. Every branch here
      // wanted a judgement word beside them — "suspicious", "external", "new" —
      // so full access to the chief executive's mailbox produced nothing.
      // Remove-MailboxPermission stays out: revoking access is not granting it.
      { field: "message", operator: "regex", value: "(?i)((Add-MailboxPermission|Add-RecipientPermission|Add-MailboxFolderPermission)[^\\n]{0,400}(\\bFullAccess|\\bSendAs|SendOnBehalf|\\bOwner)|(\\bFullAccess|\\bSendAs|SendOnBehalf)[^\\n]{0,300}(Add-MailboxPermission|Add-RecipientPermission)|mailbox[^\\n]{0,20}delegation[^\\n]{0,20}(\\badded|\\bgranted)|Set-Mailbox[^\\n]{0,80}GrantSendOnBehalfTo)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Email Mailbox Delegation Permission Added",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.002"],
  },
  {
    name: "Phishing Link Clicked by Multiple Users",
    description:
      "Three or more DISTINCT users following a flagged phishing link inside half an hour — a campaign that got past the mail filter and is being clicked, rather than one person having a bad morning. Counts blocked clicks as well as allowed ones on purpose: three people reaching for the same bait is a response decision even when the product caught each of them. The single-event lane, 'Phishing Link / Malicious URL Clicked', reports an ALLOWED click on its own at high severity.",
    ruleType: "threshold",
    conditions: [
      // The pattern was five prose chains — `phishing.*URL.*clicked`,
      // `ATP.*phish.*click.*user` — none of which any mail-security product
      // writes. It now needs a click EVENT from a real product (Defender's
      // UrlClickEvents, Safe Links, Proofpoint URL Defense) and a phishing
      // VERDICT beside it, as two conditions that must both hold.
      { field: "message", operator: "regex", value: "(?i)(UrlClickEvents|safe[\\s_-]?links|urldefense\\.proofpoint|URL[\\s_-]?Defense|Click(?:Allowed|Blocked|Permitted)|click[\\s_-]?(?:allowed|permitted|blocked))" },
      { field: "message", operator: "regex", value: "(?i)(\\bphish|ThreatTypes[=: ]{1,3}[^\\n]{0,20}Phish|malicious[^\\n]{0,10}(?:url|link)|credential[\\s_-]?harvest)" },
      // The count has to be REAL. uniqueField counts distinct resolved values
      // and drops empties, so without this guard a stream of events carrying no
      // user contributes nothing while still looking like traffic. Requiring the
      // field makes the threshold mean what the rule's name says.
      { field: "user", operator: "not_equals", value: "" },
    ],
    // `groupBy: "url"` WAS REMOVED BECAUSE IT NEVER RESOLVED. No parser in the
    // tree populates a `url` field for these events — resolveGroupKey returned
    // "" for every mail-security line probed — so every phishing click in the
    // estate shared one bucket, and three users clicking three UNRELATED
    // phishing URLs would have been reported as one campaign against one link.
    // A pivot that always resolves to the same value is not a pivot.
    //
    // Counting distinct users over the window without that grouping is what the
    // engine can actually do, and it is what the rule's NAME claims. The
    // description no longer promises same-URL correlation.
    //
    // KNOWN GAP, stated rather than hidden: Microsoft's UrlClickEvents format
    // writes the user as `AccountUpn=`, which no parser currently maps to
    // `user`, so on that vendor format the distinct count stays at zero and this
    // rule will not fire. The Safe Links and Proofpoint text formats do populate
    // `user` and do work. Closing that needs a parser, not a rule.
    ruleLogic: { threshold: 3, uniqueField: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Active Phishing Campaign - Multiple Users Clicked",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.002"],
  },
  {
    name: "Email Attachment Executed After Receipt",
    description: "Detects execution of files within minutes of email delivery, indicating malicious attachment.",
    ruleType: "sequence",
    conditions: [
      // Rewritten on real evidence. Outlook does not announce that an attachment was
      // saved -- it writes the file into a fixed cache directory, and that PATH is the
      // whole detection: a process whose image sits under Content.Outlook or an OLK
      // temp folder was an email attachment a moment ago.
      //
      // The dangerous extension has to follow the CACHE PATH, which a first draft did
      // not require -- it asked only for an execution word and an executable
      // extension somewhere on the line, and WINWORD.EXE opening a .docx out of that
      // same cache satisfied both. The [^\n"] guard stops the match crossing the
      // closing quote of the path into an unrelated token.
      { field: "message", operator: "regex", value: "(?i)((Process Create|CommandLine|\\bImage\\b|executed|launched|\\brun\\b)[^\\n]{0,140}(\\\\Content\\.Outlook\\\\|\\\\INetCache\\\\Content\\.Outlook|\\\\Temporary Internet Files\\\\OLK|\\\\OLK[0-9A-F]{4,}\\\\)[^\\n\\\"]{0,80}\\.(exe|scr|js|jse|vbs|vbe|hta|cmd|bat|ps1|jar|lnk|iso|img|pif|com)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Malicious Email Attachment Executed",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1566.001"],
  },

  // ── Wireless Security ─────────────────────────────────────────────────────
  {
    name: "WiFi Deauthentication Flood Attack",
    description: "Detects 802.11 deauthentication frame flooding used for DoS or to force clients to evil twin APs.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(deauth.*frame.*flood|802\\.11.*deauthentication.*mass|WiFi.*deauth.*attack|aireplay.*deauth|wireless.*client.*disconnect.*mass)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "src_mac" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Impact",
    alertTitle: "WiFi Deauthentication Flood Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498"],
  },
    // ── DNS Security Advanced ─────────────────────────────────────────────────
  {
    name: "Malicious DNS CNAME Redirect Chain",
    description: "Detects DNS CNAME chains redirecting to malicious infrastructure for phishing.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CNAME.*chain.*redirect.*malicious|DNS.*CNAME.*phish.*chain|CNAME.*redirect.*TI.*hit|DNS.*CNAME.*suspicious.*final|cname.*chain.*C2)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Malicious DNS CNAME Redirect Chain Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1568.001"],
  },
  {
    name: "DoH (DNS over HTTPS) C2 Tunneling",
    description: "Detects C2 communication tunneled through DNS-over-HTTPS to bypass traditional DNS monitoring.",
    ruleType: "pattern_match",
    conditions: [
      // Reaching a public DoH resolver is what Firefox and Chrome do BY DEFAULT,
      // and this is a THRESHOLD rule -- so a browser accumulated toward a high C2
      // alert just by browsing. The ledger calls that a slow false positive
      // waiting for volume, and it is the worst kind, because it arrives weeks
      // after the change that caused it. The finding is a DoH resolver reached by
      // something that is NOT a browser, or the tunnel wording the proxy itself
      // supplies. Same shape as the GitHub dead-drop rule: the resolver is not
      // the signal, the client is. Plus one more shape the client cannot supply:
      // an IDS records the SNI and the byte counts but no user-agent, so the
      // fourth alternative reads the VOLUME. 800 KB down a DNS channel is a
      // tunnel; 1.1 KB is a name being resolved, and the same signature fires on
      // both. The count is bound to the `bytes_to*` key rather than merely near
      // it, because a loose gap is how an epoch timestamp satisfied a byte-count
      // pattern in the outbound-transfer rule this same pass.
      { field: "message", operator: "regex", value: "(?i)((\\bDoH|dns.{0,3}over.{0,3}https)[^\\n]{0,30}(\\bC2|\\btunnel|\\bbeacon|\\bexfil)|(cloudflare-dns|dns\\.google|dns\\.quad9|doh\\.opendns|nextdns\\.io|/dns-query|dns-message)[^\\n]{0,160}(python-requests|curl/|Go-http|\\bpowershell|\\bWinHttp|\\burllib|\\blibcurl)|(python-requests|curl/|Go-http|\\bpowershell|\\bWinHttp)[^\\n]{0,160}(cloudflare-dns|dns\\.google|/dns-query|dns-message)|(cloudflare-dns|dns\\.google|dns\\.quad9|/dns-query)[^\\n]{0,140}bytes_to(server|client)\\s{0,3}[:=]\\s{0,3}[1-9]\\d{4,})" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "DNS-over-HTTPS C2 Tunneling Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071.004"],
  },
  {
    name: "DNS Amplification DDoS Attack",
    description: "Detects DNS amplification attacks using large DNS responses to overwhelm victims.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DNS.*amplification.*attack|ANY.*query.*amplification|DNS.*reflection.*DDoS|large.*DNS.*response.*amplify|DNS.*flood.*amplification)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "DNS Amplification DDoS Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498.002"],
  },

  // ── Insider Threat Advanced ───────────────────────────────────────────────
  // TWO RULES WITHDRAWN HERE, both for the same reason: their premise is a fact
  // no log carries, and this product ingests no feed that would supply it.
  //
  // "Data Hoarding Prior to Resignation" wanted `resignation.*pending`,
  // `two.*week.*notice` and `employee.*leaving` in a free-text security event. A
  // file server does not know somebody resigned. `Departing Employee Data
  // Staging` already covers the serviceable version of this — a DLP or UEBA
  // product's OWN departure tag beside a data-movement event — so this was a
  // duplicate of a rule that works, expressed as a rule that cannot.
  //
  // "Disgruntled Employee Access Pattern" wanted `grievance.*filed`,
  // `disciplinary.*action`, `HR.*flag` and `performance.*plan`. A SIEM receives
  // no HR case records at all; there is no source in this product that could
  // ever satisfy it. The same watchlist mechanism DOES carry the equivalent —
  // Code42 writes `watchlist=HIGH_RISK_EMPLOYEE`, Varonis an at-risk list — and
  // those tags are folded into `Departing Employee Data Staging`, which reads a
  // product's tag rather than an English sentence about somebody's mood.
  //
  // Both are declared in RETIRED_RULE_NAMES so existing rows are withdrawn
  // rather than orphaned.
  {
    name: "Disabled or Expired Account Still Being Used",
    description:
      "An authentication attempt against an account the platform has already retired — disabled, expired, locked or deprovisioned. This is what a failed offboarding looks like from a log: the leaver, the contractor or the ex-supplier is gone, their credential is not, and something is still presenting it. Windows says so in the status code of a 4625, Kerberos in result 0x12, Linux in pam_unix, and Okta in USER_STATUS_DEPROVISIONED.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED, and why the rename. Five prose chains —
      // `contractor.*account.*expired.*active`, `SOW.*expired.*vendor.*login`,
      // `third-party.*account.*post.*contract` — which need the log to know a
      // contract had ended. NOTHING a SIEM receives knows that. No statement of
      // work reaches a domain controller, and this product ingests no HR or
      // procurement feed, so the rule's own premise was unavailable to it.
      //
      // What IS available is the platform's own verdict, and it is precise:
      //
      //   4625 … Status: 0xC0000193   the password expired
      //   4625 … Status: 0xC0000072   the account is disabled
      //
      // and the PREFIX is `0xC0000` with four zeros for 193 and five for 072 —
      // written as one `0xC00000…` alternation first, which silently matched
      // neither the expired-password code nor anything else. The probe caught it:
      // the rule appeared to work because a different branch read the sentence
      // beside the code.
      //   4768 … Result Code: 0x12    client credentials revoked
      //   sshd: User x not allowed because account is locked
      //   pam_unix(sshd:account): account x has expired
      //   {"eventType":"user.session.start","reason":"USER_STATUS_DEPROVISIONED"}
      //
      // MEASURED, against the whole library: every one of those either raised
      // nothing at all (the Kerberos code, both Linux forms) or raised `Failed
      // Login Attempt` and `Password Spray` — the same two alerts a MISTYPED
      // PASSWORD raises. A retired credential still in use was indistinguishable
      // from a fat finger, and the fact that makes it serious — that the platform
      // had already retired the account — was in the record and read by nobody.
      //
      // 0xC0000234 (locked out) is deliberately NOT here: a lockout is what the
      // brute-force rules exist to produce, and matching it would fire this rule
      // on every one of them. This rule is about an account that should no longer
      // exist, not one being attacked.
      { field: "message", operator: "regex", value: "(?i)(Status[\"':=\\s]{1,4}0xC0000(?:072|071|193)\\b|(?:Result|Error)[\\s_-]?Code[\"':=\\s]{1,4}0x12\\b|not allowed because account is locked|account[^\\n]{0,40}has expired|USER_STATUS_DEPROVISIONED|(?:account|user)[\\s_-]{0,2}(?:is[\\s_-])?(?:disabled|deprovisioned|expired)[^\\n]{0,30}(?:logon|login|sign[\\s_-]?in|authenticat)|(?:logon|login|authenticat\\w{0,4})[^\\n]{0,30}(?:disabled|deprovisioned|expired)[\\s_-]{0,2}account)" },
      // THERE IS NO NEGATION HERE, and that is deliberate. One was written —
      // excluding 4725, Disable-ADAccount, `user.lifecycle.deactivate` and
      // `will expire in`, so the rule could not fire on administration retiring
      // an account or on a password-expiry reminder. Removing it again left the
      // whole suite green: the positive refuses all of those by itself, because
      // every branch keys on the platform REFUSING an authentication and none of
      // them matches `account was disabled` or `will expire`. A condition that
      // cannot be shown to change an outcome is decoration, and this repo has
      // shipped one of those before. The decoys stay in the benign corpus.
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Retired Account Still Being Used",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Financial Crime & Fraud Detection ────────────────────────────────────
  {
    name: "Unauthorized Wire Transfer Initiation",
    description: "Detects wire transfer initiation outside normal business hours or unusual amounts.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wire.*transfer.*off.*hours|unusual.*wire.*amount.*high|wire.*transfer.*new.*account|ACH.*transfer.*unauthori[sz]ed|SWIFT.*transfer.*suspicious.*amount)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Suspicious Wire Transfer Initiation Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },
  {
    name: "Account Takeover Fraudulent Profile Change",
    description: "Detects account takeover pattern of credential change followed by profile modification.",
    ruleType: "sequence",
    conditions: [
      // Both conditions were prose, and the first was unreachable:
      // password.*changed.*new.*IP needs an identity provider to write the
      // phrase new IP, which none does. The pair also asked for a password
      // change and a profile change in ONE record, which is a sequence across
      // events rather than a line. What an IdP does put on one record is its
      // own RISK assessment of the session alongside the change the session
      // made -- Entra writes riskLevel and riskState on the sign-in, Okta
      // writes behaviors.newDevice and its ThreatInsight verdict. So the first
      // condition is the risk marker and the second is the change worth
      // committing fraud with: a mail or phone rewrite that redirects recovery,
      // an MFA method enrolled, or bank and payroll details changed.
      { field: "message", operator: "regex", value: "(?i)(riskLevel\\w{0,12}[\"'\\s:=]{1,4}(?:high|medium)|riskState[\"'\\s:=]{1,4}(?:atRisk|confirmedCompromised)|behaviors\\.newDevice|newDevice[\"'\\s:=]{1,4}true|unfamiliar[\\s_-]?(?:features|sign)|impossible[\\s_-]?travel|threat[\\s_-]?suspected|ThreatInsight|suspicious[\\s_-]?activity)" },
      { field: "message", operator: "regex", value: "(?i)(user\\.account\\.update_profile|(?:e-?mail|phone|mobile)[\\s_-]{0,3}(?:address|number)?[\\s_-]{0,3}(?:chang|updat|modif|rewrit)\\w{0,4}|(?:MFA|multi[\\s_-]?factor|StrongAuthentication)\\w{0,12}[^\\n]{0,40}(?:\\badd|\\bregist|\\benrol|\\bupdat)|direct[\\s_-]?deposit|(?:bank|payroll)[\\s_-]?(?:account|detail|info)\\w{0,3}[^\\n]{0,30}(?:chang|updat))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Account Takeover Pattern - Credentials and Profile Changed",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Card Present Fraud - CNP Velocity",
    description: "Detects card-not-present fraud via high velocity of transactions from single card.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CNP.*transaction.*high.*velocity|card.*not.*present.*rapid.*charge|ecommerce.*card.*velocity.*fraud|credit.*card.*multiple.*merchant.*fast|card.*fraud.*CNP.*detect)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Fraud",
    alertTitle: "Card-Not-Present Transaction Velocity Fraud",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },

  // ── Emerging Cloud Threats ────────────────────────────────────────────────
  {
    name: "Kubernetes etcd Unauthorized Access",
    description: "Detects unauthorized direct access to Kubernetes etcd datastore bypassing API server.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      // Was `etcd.*direct.*access.*unauth` and eleven more verdicts. etcd states
      // this itself: etcdctl run without client certs, port 2379 reached from
      // outside the control plane, `client-cert-auth=false`, or a direct read of
      // /registry/secrets — which is the whole cluster's secrets in plaintext. A
      // healthy cluster reporting its members stays quiet.
      { field: "message", operator: "regex", value: "(?i)(etcdctl[^\\n]{0,60}(--insecure|--endpoints|get[^\\n]{0,20}\\/registry)|\\b2379\\b[^\\n]{0,60}(unauthenticated|anonymous|external|unauthori[sz]|exposed)|(unauthenticated|anonymous|external|unauthori[sz]|exposed)[^\\n]{0,40}\\b2379\\b|etcd[^\\n]{0,50}(no[\\s_-]?client[\\s_-]?cert|client-cert-auth[\\s:=]{1,3}false|insecure)|\\/registry\\/secrets\\/)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Kubernetes etcd Unauthorized Direct Access",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.007","T1552"],
  },
  {
    name: "Container Registry Image Poisoning",
    description: "Detects unauthorized pushes to container registries that could poison images.",
    ruleType: "pattern_match",
    conditions: [
      // The PUSH side, deliberately kept apart from the pull rule: poisoning a
      // registry and pulling from a bad one are different halves of the same
      // supply chain and a responder answers them in different places. ECR's
      // PutImage is the CloudTrail name; an existing tag being overwritten is
      // the part that matters, because a mutable `latest` means every node that
      // restarts gets the new image without anyone deploying anything.
      // PutImage on its own is every CI run in the estate — it fired on 100 of
      // 100 benign samples in the first draft. The finding is the MUTABLE tag:
      // an image pushed over latest or prod reaches every node that restarts,
      // without anyone deploying anything. Making a repository mutable again,
      // or deleting images out of it, are the other two ways to the same
      // place, and those keep the looser context.
      { field: "message", operator: "regex", value: "(?i)(PutImage[^\\n]{0,160}imageTag[^\\n]{0,4}(?:latest|prod|stable|main|master)\\b|(?:BatchDeleteImage|PutImageTagMutability)[^\\n]{0,120}(?:repositoryName|registryId)|docker push[^\\n]{0,80}:(?:latest|prod|stable|main)\\b|(?:image|tag|manifest)[^\\n]{0,40}(?:overwrit|mutat|replac)\\w{0,4}[^\\n]{0,40}(?:latest|existing tag|same digest)|registry[^\\n]{0,50}(?:tamper|poison|unauthori[sz]ed push)|(?:harbor|quay|nexus|artifactory)[^\\n]{0,60}push[^\\n]{0,40}(?:unauthori[sz]ed|unapproved|denied))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Container Registry Image Unauthorized Modification",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1525"],
  },
  {
    name: "Terraform/IaC State File Exfiltration",
    description: "Detects unauthorized access to Terraform state files containing sensitive infrastructure secrets.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. An S3 access log states the operation and the key: `REST.GET.OBJECT ... prod/terraform.tfstate ... 200`, with the user agent. A state file holds every credential Terraform manages.
      // TERRAFORM ITSELF READS THE STATE FILE on every plan and apply, so the object
      // alone is not a finding — the CLIENT is. A state file pulled by a browser or a
      // shell tool is somebody reading credentials; one pulled by Terraform or an AWS
      // SDK is Terraform doing its job.
      // DET-24: the exclusion used to be the User-Agent alone, which the CALLER writes: a stolen key sending
      // aws-sdk-go/1.2 read prod state silently. A Terraform/SDK client is now excused only when the
      // AUTHENTICATED principal is an IaC automation role (terraform, atlantis, spacelift, env0, …) —
      // the requester ARN is stamped by the provider, not the client.
      { field: "message", operator: "regex", value: "(?i)(REST\\.GET\\.OBJECT[^\\n]{0,120}\\.tfstate\\b|GET[^\\n]{0,80}\\.tfstate\\b[^\\n]{0,60}20[0-9]\\b|\\.tfstate\\b[^\\n]{0,80}(?:curl|wget|python-requests|aws-cli)|terraform\\.tfstate[^\\n]{0,60}(?:download|exfil|unauthori[sz])|tfstate[^\\n]{0,40}(?:copied|downloaded)[^\\n]{0,40}extern)" },
      { field: "message", operator: "not_regex", value: "(?i)((?:assumed-role|role)/[\\w+=,.@-]{0,64}(?:terraform|\\btf[-_]|atlantis|spacelift|env0|scalr|iac[-_]|infra[-_]?(?:ci|deploy|pipeline))[^\\n]{0,400}(?:Terraform/[0-9]|HashiCorp|aws-sdk-[a-z]{2,6}/|APN/[0-9]|Boto3/)|(?:Terraform/[0-9]|HashiCorp|aws-sdk-[a-z]{2,6}/|APN/[0-9]|Boto3/)[^\\n]{0,400}(?:assumed-role|role)/[\\w+=,.@-]{0,64}(?:terraform|\\btf[-_]|atlantis|spacelift|env0|scalr|iac[-_]|infra[-_]?(?:ci|deploy|pipeline)))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Terraform State File Unauthorized Access - Secrets Exposed",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },

  // ── Endpoint Detection Advanced ───────────────────────────────────────────
  {
    name: "Parent Process Spoofing (PPID Spoofing)",
    description: "Detects PPID spoofing where malicious processes fake their parent to avoid detection.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. An EDR names the API — UpdateProcThreadAttribute — and writes 'parent process spoofing', in that order. The rule demanded the reverse.
      // DET-35: UpdateProcThreadAttribute sets MANY attributes (mitigation policy, handle lists, job lists).
      // Only the PARENT_PROCESS attribute is the spoof, so the bare API name no longer matches.
      { field: "message", operator: "regex", value: "(?i)(PPID[^\\n]{0,40}spoof|spoof[^\\n]{0,40}\\bPPID\\b|parent[\\s_]process[^\\n]{0,30}spoof|spoof[^\\n]{0,30}parent[\\s_]process|PROC_THREAD_ATTRIBUTE_PARENT_PROCESS|UpdateProcThreadAttribute[^\\n]{0,80}PARENT_PROCESS|parent[^\\n]{0,20}process[^\\n]{0,20}ID[^\\n]{0,20}manipulat)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "PPID Spoofing Process Parent Manipulation",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1134.004"],
  },
  {
    name: "Suspicious Certutil Usage",
    description: "Detects certutil used for downloading files or decoding payloads (LOLBin abuse).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)certutil[^\\n]{0,80}(-urlcache|-decode|-encode|-split|-ping|-verifyctl|\\bdownload\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Certutil LOLBin Abuse - Download or Decode",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1140"],
  },

  // ── Privileged Access Management ──────────────────────────────────────────
  {
    name: "PAM Vault Credential Checkout Anomaly",
    description: "Detects anomalous patterns of privileged credential checkouts from PAM vaults (CyberArk, Delinea).",
    ruleType: "threshold",
    conditions: [
            // `CyberArk.*credential.*bulk.*checkout` — three words in an order CyberArk
      // does not write. It writes "retrieved 47 passwords". The COUNT is the
      // detection, and it has to sit between the verb and the noun: a first
      // attempt allowed 40 characters of slack and matched the 4412 in
      // `ticket=INC-4412` on a single legitimate checkout.
      { field: "message", operator: "regex", value: "(?i)((\\bCyberArk|\\bDelinea|\\bThycotic|BeyondTrust|Secret ?Server|HashiCorp Vault|\\bPAM)[^\\n]{0,160}(\\bretriev|\\bcheckout|check-out|\\bfetch)\\w{0,4}[^\\n]{0,4}\\b\\d{2,}\\b[^\\n]{0,4}(\\bpassword|\\bsecret|\\bcredential)|\\b\\d{2,}\\b[^\\n]{0,4}(\\bpassword|\\bsecret|\\bcredential)s[^\\n]{0,40}(\\bretriev|\\bcheckout|check-out)|(\\bPAM|\\bvault)[^\\n]{0,20}(\\bbulk|\\bmass)[^\\n]{0,20}(\\bcheckout|\\bretriev))" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "PAM Vault Anomalous Credential Checkout",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555"],
  },
  {
    name: "Break-Glass Emergency Account Activated",
    description: "Detects activation of break-glass emergency admin accounts which should trigger immediate review.",
    ruleType: "pattern_match",
    conditions: [
      // Was `break.*glass.*account.*login` — five phrasings that all needed the
      // word order the logs do not use. This is a POLICY rule: the break-glass
      // account being used at all is the event, so it reads the account naming
      // conventions (break-glass, firecall, emergency-admin) next to a sign-in,
      // an activation or a vault checkout. Documentation that mentions the
      // procedure stays quiet.
      { field: "message", operator: "regex", value: "(?i)((break[\\s_-]?glass|breakglass|fire[\\s_-]?call|firecall|emergency[\\s_-]?(admin|access|account))[^\\n]{0,60}(sign[\\s_-]?in|log(ged|in|on)|authenticat|check(ed)?[\\s_-]?out|retriev|activat|enabl|\\bused\\b)|(sign[\\s_-]?in|log(ged|in|on)|checkout)[^\\n]{0,40}(break[\\s_-]?glass|breakglass|firecall))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Break-Glass Emergency Account Activated",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078.002"],
  },

  // ── Secrets Management ────────────────────────────────────────────────────
  {
    name: "HashiCorp Vault Unsealed Remotely",
    description: "Detects remote unsealing of HashiCorp Vault from unexpected IP addresses.",
    ruleType: "pattern_match",
    conditions: [
      // Needed "unauth", "external" or "suspicious" IN the log. Vault writes
      // `core: vault is unsealed  operation=unseal  remote_address=…`. It never
      // says the unseal was suspicious — that is the SIEM's job, and this rule was
      // waiting for someone else to do it. Measured SILENT on a real unseal.
      { field: "message", operator: "regex", value: "(?i)(vault[^\\n]{0,40}(is )?unseal(ed)?[^\\n]{0,80}(remote_addr|remote address|from [0-9]{1,3}\\.|root token)|vault[^\\n]{0,20}operator[^\\n]{0,10}unseal|(HashiCorp )?Vault[^\\n]{0,20}unseal[^\\n]{0,20}(\\bunauth|\\bexternal|\\bunexpected|\\bsuspicious)|vault[^\\n]{0,20}generate-root)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "HashiCorp Vault Remotely Unsealed from Unexpected Source",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555"],
  },
      // ── Container Security Advanced ───────────────────────────────────────────
  {
    name: "Container Running as Root User",
    description: "Detects containers running as root user, violating container security best practices.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(container.*running.*root.*user|k8s.*pod.*user.*0.*root|docker.*run.*user.*root|container.*root.*uid.*0|securityContext.*runAsUser.*0)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "host" },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Multiple Containers Running as Root User",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1610"],
  },
  {
    name: "Admission Webhook Modification",
    description: "Detects unauthorized modifications to Kubernetes admission webhooks used for policy enforcement.",
    ruleType: "pattern_match",
    conditions: [
      // Split into two conditions. The verb-plus-resource keying stays -- that is what a
      // Kubernetes audit event carries, and invariant 842 pins it -- but keying on it
      // ALONE made every Helm upgrade a critical alert, because installing a chart
      // creates its webhook and upgrading one updates it. Measured at 100 of 100
      // samples on a routine `verb=update ... failurePolicy=Fail`.
      //
      // The second condition is the WEAKENING: the policy set to Ignore so the
      // cluster fails open, the configuration deleted outright, or a selector added
      // that exempts a namespace from inspection. A webhook changed in a way that
      // leaves it enforcing is the chart doing its job.
      //
      // Run-time fail-open -- gatekeeper unavailable, OPA timing out -- is NOT here:
      // that is "Kubernetes Admission Controller Bypass", which reads the controller
      // rather than its configuration. Config-time and run-time, one rule each.
      { field: "message", operator: "regex", value: "(?i)((\\bcreate|\\bdelete|\\bupdate|\\bpatch|\\breplace)[^\\n]{0,200}(\\bvalidating|\\bmutating)webhookconfiguration|(\\bvalidating|\\bmutating)webhookconfigurations?[^\\n]{0,120}(\\bdeleted|\\bremoved|\\bupdated|\\bpatched))" },
      { field: "message", operator: "regex", value: "(?i)(failurePolicy[\\s:=\\\"]{1,4}Ignore|\\bdelete\\b|\\bdeleted\\b|\\bremoved\\b|namespaceSelector|objectSelector|\\bexempt|rules[\\s:=\\\"]{1,4}\\[\\s*\\])" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Kubernetes Admission Webhook Unauthorized Modification",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Physical Security Integration ──────────────────────────────────────────
  {
    name: "Badge Access to Restricted Area Outside Hours",
    description: "Detects physical badge access to restricted areas outside authorized time windows.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(badge.*access.*restricted.*after.*hours|physical.*access.*server.*room.*off.*hours|data.*center.*access.*unauthori[sz]ed.*time|badge.*swipe.*restricted.*zone.*weekend|physical.*security.*alert.*after.*hours)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Badge Access to Restricted Area Outside Business Hours",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Badge Cloning Suspected",
    description: "Detects badge card usage in two locations too close in time indicating cloning.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair with "Badge Cloning/Physical Access Anomaly" — the same
      // three signals in different word order, under two names a responder could
      // not tell apart. Union of both: a credential called out as cloned or
      // duplicated, the same card at two readers, impossible travel between
      // sites, and the Wiegand/facility-code mismatch a cloned card produces.
      // Anti-passback stays with the tailgating rule, which already owns it.
      { field: "message", operator: "regex", value: "(?i)((badge|card|credential)[^\\n]{0,40}(clon|duplicat)|(same|identical|duplicate)[^\\n]{0,20}(badge|card|credential)[^\\n]{0,60}(two|2|multiple)[^\\n]{0,20}(reader|door|site|location)|(badge|card|credential)[^\\n]{0,60}impossible[^\\n]{0,20}travel|facility[\\s_-]?code[^\\n]{0,20}mismatch|wiegand[^\\n]{0,30}(mismatch|invalid|malformed))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Physical Badge Cloning Suspected - Simultaneous Access",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Zero Trust Architecture Violations ───────────────────────────────────
  {
    name: "Unmanaged Device Accessing Corporate Resources",
    description: "Detects corporate resource access from devices not enrolled in MDM or compliant with policy.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(unmanaged.*device.*corp.*access|non-compliant.*device.*O365|MDM.*unregistered.*access.*sharepoint|BYOD.*non-enrolled.*sensitive.*access|device.*compliance.*fail.*resource.*access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Unmanaged/Non-Compliant Device Accessing Corporate Resources",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Micro-segmentation Policy Violation",
    description: "Detects traffic violating zero trust micro-segmentation policies between workloads.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(micro.*segmentation.*violation|zero.*trust.*policy.*block|workload.*segmentation.*breach|NSX.*policy.*violation|Illumio.*policy.*block.*lateral)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "Zero Trust Micro-Segmentation Policy Violation",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1599"],
  },
  // WITHDRAWN: "Continuous Verification Failed - Risk Score Spike". Five prose
  // chains — `UEBA.*risk.*score.*spike`, `adaptive.*auth.*risk.*score.*critical`,
  // `continuous.*verification.*fail` — against a numeric score nothing in a
  // customer's estate logs in those words, and which this product does not compute.
  //
  // It was also a duplicate of coverage that already works. Measured on a real
  // Entra sign-in carrying `riskLevelDuringSignIn: high` and
  // `riskEventTypes_v2: [unfamiliarFeatures]`, TWO rules fired — `Azure AD Risky
  // Sign-In` and `Account Compromise Confirmed - Force Reset Trigger` — and this
  // one did not. The provider's risk verdict is read; a third rule claiming the
  // same record would be a third alert and a third tuning decision.
  //
  // Declared in RETIRED_RULE_NAMES so existing rows are withdrawn, not orphaned.

  // ── Threat Emulation & Red Team Detection ─────────────────────────────────
  {
    name: "Metasploit Framework Activity Detected",
    description: "Detects Metasploit Framework payloads, handlers, or exploitation signatures.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Metasploit Framework Activity" and "Metasploit Meterpreter Session
      // Detected" -- three rules for one framework across three packs, and the two
      // retired ones fired together with this on every line that reached any of
      // them. Their unique branches are unioned in: the bare \\bmetasploit token, the
      // msf-with-payload-argument form, and the post-exploitation verbs (migrate,
      // getsystem) that appear without the word meterpreter on the same line.
      { field: "message", operator: "regex", value: "(?i)(\\bmetasploit|\\bmeterpreter\\b|\\bmsfconsole\\b|\\bmsfvenom\\b|\\bmsfdb\\b|\\bmsfrpcd\\b|\\bmsf\\b[^\\n]{0,30}(payload|exploit|shellcode|lhost|stager)|(windows|linux|java|php|python|osx|cmd)\\/(x64\\/|x86\\/)?(meterpreter(_reverse_(tcp|https?)|\\/(reverse|bind)_(tcp|https?|ipv6_tcp))|shell(_reverse_tcp|\\/(reverse|bind)_tcp))|exploit\\/(windows|linux|multi|unix|osx)\\/[a-z0-9_]{3,40}\\/[a-z0-9_]{3,40}|auxiliary\\/(scanner|admin|gather)\\/[a-z0-9_\\/]{4,50}|\\bgetsystem\\b[^\\n]{0,40}(session|privilege))" },
      { field: "message", operator: "not_regex", value: "(?i)((feed|indicator|\\bIOC\\b|signature|ruleset|advisory)[^\\n]{0,40}(updat|load|import|sync|refresh|publish)|(authoriz|approved|scheduled)[^\\n]{0,30}(pen[\\s_-]?test|red[\\s_-]?team|engagement)|training[^\\n]{0,30}(lab|course|module))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Metasploit Framework Activity Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1587.001"],
  },
  {
    name: "Havoc C2 Framework Demon Agent",
    description: "Detects Havoc C2 framework demon agent activity.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. Havoc's implant is called Demon and its loader
      // KaynLdr; both names appear in EDR telemetry and in the artefacts left on
      // disk. \bhavoc\b is qualified because the word is ordinary English and turns
      // up in incident prose -- the same trap that had \bHive\b matching Apache Hive
      // query logs.
      { field: "message", operator: "regex", value: "(?i)(\\bhavoc\\b[^\\n]{0,40}(demon|teamserver|\\bc2\\b|framework|listener|profile)|\\bdemon\\.(x64|x86)\\.(exe|dll|bin)\\b|\\bKaynLdr\\b|(demon|havoc)[^\\n]{0,30}(agent|implant)[^\\n]{0,40}(check-?in|beacon|task))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Havoc C2 Framework Demon Agent Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
];
