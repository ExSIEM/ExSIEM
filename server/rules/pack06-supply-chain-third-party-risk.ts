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
    description: "Detects npm package installations with suspicious postinstall scripts that execute code.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(npm.*install.*postinstall.*exec|package\\.json.*scripts.*postinstall.*curl|npm.*hook.*postinstall.*suspicious|node.*package.*install.*run.*script|npm.*lifecycle.*postinstall.*cmd)" },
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
      { field: "message", operator: "regex", value: "(?i)(rate.*limit.*bypass.*X-Forwarded-For|API.*throttle.*bypass.*header|rate.*limit.*evade.*IP.*rotate|X-Real-IP.*spoof.*rate.*limit|API.*abuse.*rate.*limit.*defeat)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Intrusion",
    alertTitle: "API Rate Limit Bypass Attempt Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498"],
  },
  {
    name: "Insecure Direct Object Reference Exploitation",
    description: "Detects IDOR attacks where users access resources belonging to other users.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(IDOR.*access.*other.*user|object.*reference.*unauthori[sz]ed.*access|resource.*ID.*sequential.*probe|BOLA.*broken.*object.*level|unauthori[sz]ed.*object.*access.*IDOR)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "IDOR Attack Pattern Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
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
      { field: "message", operator: "regex", value: "(?i)(sandbox.*evasion.*sleep.*long|CPUID.*hypervisor.*check|vmware.*artifact.*check|IsDebuggerPresent.*anti.*analysis|mouse.*movement.*check.*sandbox|anti.*vm.*technique)" },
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
    name: "Emotet Banking Trojan Activity",
    description: "Detects Emotet infection indicators including Word macro delivery and module downloads.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message",       // Same substring collision: "Emotet.*detected" matched "CreateR-emoteT-hread
      // detected". Anchored.
operator: "regex", value: "(?i)(\\bEmotet\\b.*detected|winword.*spawn.*cmd|Word.*macro.*powershell.*download|\\bemotet\\b.*epoch.*C2|malware.*\\bemotet\\b.*banking)" },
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
    name: "TrickBot Lateral Movement Module",
    description: "Detects TrickBot worm/lateral movement module activity including SMB spreading.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(TrickBot.*worm.*module|trickbot.*nwormDll|trickbot.*lateral.*SMB|TrickBot.*C2.*beacon|trickbot.*networkDll.*lateral)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "TrickBot Lateral Movement Module Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.002"],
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
      { field: "message", operator: "regex", value: "(?i)(powershell.*-enc.*[A-Za-z0-9+/]{100}|cmd.*base64.*decode.*exec|-EncodedCommand.*[A-Za-z0-9]{50}|bash.*echo.*base64.*-d.*exec|certutil.*-decode.*execute)" },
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
    description: "Detects injection of executable code or payloads through environment variables.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(env.*variable.*code.*inject|PATH.*hijack.*malicious.*binary|LD_PRELOAD.*malicious.*lib|PYTHONPATH.*inject.*malicious|env.*injection.*exec)" },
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
      { field: "message", operator: "regex", value: "(?i)(file\\.exe:hidden\\.vbs|NTFS.*ADS.*create|alternate.*data.*stream.*exec|wscript.*:Zone\\.Identifier.*ads|file.*stream.*hidden.*payload|ADS.*hide.*malware)" },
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
      { field: "message", operator: "regex", value: "(?i)(service.*principal.*rotation.*disabled|client.*secret.*expiry.*never|credential.*rotation.*off.*service.*account|API.*key.*rotation.*disabled|secret.*never.*expire.*service)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Cloud Service Principal Credential Rotation Disabled",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.001"],
  },
  {
    name: "OAuth Application Excessive Scope Grant",
    description: "Detects OAuth applications being granted excessive permissions (read all mail, full access).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(OAuth.*consent.*mail\\.read.*all|OAuth.*app.*full.*access.*grant|OAuth.*delegation.*excessive.*scope|MS.*Graph.*full.*access.*consent|OAuth.*phishing.*consent.*grant)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "OAuth Application Excessive Permission Grant",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.003"],
  },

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
    name: "PLC Program Modification Detected",
    description: "Detects unauthorized modifications to PLC ladder logic programs on OT networks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(PLC.*program.*modified|ladder.*logic.*change.*unauthori[sz]ed|Siemens.*S7.*program.*write|Allen-Bradley.*program.*download.*unauth|ICS.*PLC.*code.*changed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "PLC Program Unauthorized Modification",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0836"],
  },
  {
    name: "Safety Instrumented System Bypass",
    description: "Detects attempts to bypass or inhibit Safety Instrumented Systems (SIS/SIL).",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "Safety System Tampering Detected" --
      // two rules for one technique in two packs, both prose chains, both carrying
      // TRITON and "SIS bypass". A safety instrumented system is the last thing
      // standing between a process excursion and people being hurt, so its bypass is
      // worth one unambiguous alert rather than two competing ones.
      //
      // TRITON / TRISIS / HatMan are the three names for the malware that attacked a
      // Triconex controller, and they are matched bare because nothing else is called
      // that. Everything else is qualified: SIS and SIL appear in ordinary process
      // engineering all day.
      { field: "message", operator: "regex", value: "(?i)(\\bTRITON\\b|\\bTRISIS\\b|\\bHatMan\\b|(Triconex|\\bSIS\\b|safety[\\s_-]?(instrumented[\\s_-]?system|controller|PLC))[^\\n]{0,70}(bypass|inhibit|overrid|disabl|tamper|unauthori[sz]ed|forced|defeat)|safety[\\s_-]?interlock[^\\n]{0,40}(bypass|overrid|disabl|jump)|\\bSIL[\\s_-]?[1-4]\\b[^\\n]{0,40}(overrid|bypass|degrad)|IEC[\\s_-]?61511[^\\n]{0,30}violat)" },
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
      // The AKIA branch moved out to "Cloud API Keys Exposed in Logs", which is
      // named for raw cloud key shapes and reads them wherever they appear. This
      // rule keeps the repository-specific evidence — GitHub secret scanning,
      // gitleaks, trufflehog — and the key shapes no cloud rule covers. A cloud
      // key in a commit still fires the cloud rule; it no longer fires two.
      { field: "message", operator: "regex", value: "(?i)(secret_scanning_alert|secret[\\s_-]?type[\\s:=\"']{1,4}(aws|github|slack|stripe|google)|\\bgitleaks\\b|\\btrufflehog\\b|\\bghp_[A-Za-z0-9]{30,}|\\bgithub_pat_[A-Za-z0-9_]{20,}|\\bxox[baprs]-[A-Za-z0-9-]{10,}|\\bsk_live_[A-Za-z0-9]{20,}|-{5}BEGIN[^\\n]{0,20}PRIVATE KEY)" },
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
    name: "Mass API Enumeration with Credential Stuffing",
    description: "Detects credential stuffing attacks against authentication APIs.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(credential.*stuffing.*API|API.*auth.*failure.*mass|login.*API.*bulk.*attempt|credential.*list.*API.*attack|API.*authentication.*rapid.*fail)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "API Credential Stuffing Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.004"],
  },
  {
    name: "JWT Token Manipulation Attack",
    description: "Detects JWT token manipulation including algorithm confusion (none alg) and key confusion attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(JWT.*alg.*none.*attack|JWT.*algorithm.*confusion|jwt.*key.*confusion.*RS256.*HS256|JWT.*signature.*bypass|json.*web.*token.*tamper)" },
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
  {
    name: "Memory Forensics Tool Execution",
    description: "Detects execution of memory forensics tools on production systems (authorized or unauthorized).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(volatility.*memory.*analysis|Rekall.*forensic.*exec|WinPmem.*memory.*dump|DumpIt.*memory.*acquisition|memory.*forensic.*tool.*prod)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "Memory Forensics Tool Executed on Production System",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1005"],
  },
  {
    name: "Evidence Destruction - Secure Delete Tool",
    description: "Detects use of secure deletion tools intended to destroy forensic evidence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sdelete.*secure.*delete|shred.*overwrite.*evidence|Eraser.*secure.*wipe|cipher.*overwrite.*free.*space|secure.*erase.*evidence.*destroy)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Evidence Destruction via Secure Delete Tool",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1485"],
  },
  {
    name: "Browser History and Cache Wiping",
    description: "Detects automated clearing of browser history, cookies, and cache to destroy forensic evidence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(browser.*history.*delete.*automated|Clear-BrowsingHistory.*script|cookies.*cache.*wipe.*forensic|browser.*artifact.*destroy|chrome.*history.*delete.*script)" },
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
      { field: "message", operator: "regex", value: "(?i)(DNS.*AXFR.*request|zone.*transfer.*request|IXFR.*DNS.*transfer|dig.*AXFR.*attempt|nslookup.*ls.*domain.*transfer)" },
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
      { field: "message", operator: "regex", value: "(?i)(show.*running.*config.*unauth|router.*config.*download.*unauth|TFTP.*config.*backup.*external|network.*device.*config.*exfil|firewall.*config.*copy.*unauthori[sz]ed)" },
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
      { field: "message", operator: "regex", value: "(?i)(golden[\\s_-]?SAML|SAMLResponse[^\\n]{0,120}(unsigned|signature[^\\n]{0,30}(invalid|fail|missing|not[\\s_-]?verified))|(assertion|SAMLResponse|Response)[^\\n]{0,60}signature[^\\n]{0,40}(validation[\\s_-]?fail|verification[\\s_-]?fail|invalid|mismatch|missing)|XML[\\s_-]?signature[\\s_-]?wrapping|\\bXSW\\b[^\\n]{0,24}attack|assertion[^\\n]{0,40}(not[\\s_-]?signed|replay(ed)?)|issuer[^\\n]{0,40}(mismatch|untrusted)[^\\n]{0,40}saml)" },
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
      { field: "message", operator: "regex", value: "(?i)(OIDC.*token.*leak.*redirect|OAuth.*open.*redirect.*token|redirect_uri.*mismatch.*token.*expose|OIDC.*fragment.*token.*leak|OAuth.*code.*intercept.*redirect)" },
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
      { field: "message", operator: "regex", value: "(?i)((\\bclone|\\bdownload)[^\\n]{0,40}\\b\\d{2,}\\b[^\\n]{0,20}(\\brepositor|repos\\b)|\\b\\d{2,}\\b[^\\n]{0,20}(\\brepositor|repos\\b)[^\\n]{0,30}(\\bclone|\\bdownload)|mass[^\\n]{0,10}repo[^\\n]{0,10}clone|(\\bgithub|\\bgitlab|\\bbitbucket)[^\\n]{0,20}(\\bbulk|\\bmass)[^\\n]{0,20}(\\bclone|\\bdownload)|source[^\\n]{0,10}code[^\\n]{0,20}(\\bbulk|\\bmass)[^\\n]{0,10}clone)" },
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
    name: "DLP Policy Triggered - Credit Card Numbers in Email",
    description: "Detects DLP policy trigger for credit card numbers found in outbound email.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DLP.*credit.*card.*email|PAN.*number.*email.*trigger|credit.*card.*outbound.*email.*block|DLP.*policy.*card.*number.*detect|O365.*DLP.*credit.*card)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "DLP - Credit Card Numbers Detected in Outbound Email",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Sensitive File Access by Terminated Employee Account",
    description: "Detects access to sensitive files by accounts belonging to terminated employees.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(terminated.*employee.*access|offboarded.*user.*login|deprovisioned.*account.*file.*access|former.*employee.*account.*active|terminated.*user.*still.*active)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Terminated Employee Account Active Access Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Threat Actor Technique Clustering ────────────────────────────────────
  {
    name: "Sandworm Destructive Attack Indicator",
    description: "Detects Sandworm (GRU) attack indicators including NotPetya/Industroyer-style activity.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Sandworm.*wiper.*detect|Industroyer.*ICS.*attack|NotPetya.*like.*behavior|GRU.*attack.*indicator|VPNFilter.*network.*attack|Sandworm.*destructive)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Sandworm Destructive Attack Indicators Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1561"],
  },

  // ── Virtualization & Hypervisor Attacks ───────────────────────────────────
  {
    name: "vSphere/ESXi Unauthorized Management API Access",
    description: "Detects unauthorized access to VMware vSphere or ESXi management APIs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ESXi.*API.*unauthori[sz]ed|vSphere.*management.*unauth.*access|VMware.*SOAP.*API.*unauth|esxcli.*unauthori[sz]ed|vCenter.*API.*access.*unusual)" },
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
      { field: "message", operator: "not_contains", value: "DataLifecycleManager" },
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
    name: "Linux Cron Job Persistence Added",
    description: "Detects addition of malicious cron jobs for persistent execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(crontab.*new.*entry.*suspicious|/etc/cron\\.d.*new.*file|cron.*job.*wget.*curl.*exec|crontab.*malicious.*add|/etc/crontab.*modified.*unauth)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Linux Cron Job Persistence Mechanism Added",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.003"],
  },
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
      { field: "message", operator: "regex", value: "(?i)(SUID.*binary.*exploit|find.*perm.*-4000.*exec|suid.*privesc.*gtfobins|SUID.*shell.*escape|bash.*SUID.*escalation)" },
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
    description: "Detects when multiple users click the same suspicious URL indicating active phishing campaign.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(phishing.*URL.*clicked|Safe.*Links.*block.*detonation|ATP.*phish.*click.*user|email.*security.*phish.*click|URL.*phishing.*multiple.*users)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "url", uniqueField: "user" },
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
    name: "Evil Twin WiFi Access Point Detected",
    description: "Detects rogue WiFi access points mimicking corporate SSIDs for credential capture.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(evil.*twin.*AP.*detect|rogue.*SSID.*corporate.*match|deauth.*attack.*WiFi|karma.*attack.*wireless|hostapd-wpe.*credential.*capture)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Evil Twin Rogue WiFi Access Point Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557"],
  },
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
  {
    name: "WPA3/WPA2 PMKID Attack Attempt",
    description: "Detects PMKID attacks attempting to crack WPA2/WPA3 passwords offline.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(PMKID.*attack.*detected|hcxdumptool.*PMKID|WPA2.*offline.*crack.*attempt|WiFi.*PMKID.*capture|hcxpcaptool.*PMKID)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "WPA2/WPA3 PMKID Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },

  // ── DNS Security Advanced ─────────────────────────────────────────────────
  {
    name: "DNS Rebinding Attack Detected",
    description: "Detects DNS rebinding attacks used to bypass same-origin policy restrictions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DNS.*rebinding.*attack|rebinding.*192\\.168\\.|DNS.*TTL.*0.*rebind|rebind\\.it.*attack|DNS.*rebind.*localhost.*192)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "DNS Rebinding Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1584.002"],
  },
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
  {
    name: "Data Hoarding Prior to Resignation",
    description: "Detects pattern of bulk data access and collection by an employee who recently submitted resignation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(departing.*employee.*data.*collect|resignation.*pending.*bulk.*access|employee.*leaving.*data.*hoard|pre-departure.*bulk.*download|two.*week.*notice.*data.*access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Departing Employee Data Hoarding Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Disgruntled Employee Access Pattern",
    description: "Detects unusual access to sensitive systems by employees with recent HR disciplinary actions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HR.*flag.*employee.*system.*access|disciplinary.*action.*sensitive.*access|performance.*plan.*sensitive.*data|grievance.*filed.*elevated.*access|at-risk.*employee.*unusual.*access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "At-Risk Employee Anomalous Sensitive Data Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Contractor Account Access After Contract End",
    description: "Detects contractor or vendor accounts accessing systems after their contract end date.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(contractor.*account.*expired.*active|vendor.*access.*contract.*expired|third-party.*account.*post.*contract|SOW.*expired.*vendor.*login|contractor.*offboard.*fail.*access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Contractor Account Active After Contract Expiration",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Financial Crime & Fraud Detection ────────────────────────────────────
  {
    name: "Cryptocurrency Miner Process Detected",
    description: "Detects unauthorized cryptocurrency mining processes consuming system resources.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(xmrig.*mining.*detected|cryptominer.*process|monero.*mining.*cpu|stratum.*mining.*pool.*connect|coinhive.*inject.*web|nicehash.*unauthori[sz]ed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Unauthorized Cryptocurrency Miner Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1496"],
  },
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
      { field: "message", operator: "regex", value: "(?i)(password.*changed.*new.*IP|account.*password.*reset.*unusual.*location)" },
      { field: "message", operator: "regex", value: "(?i)(email.*address.*changed|phone.*number.*changed|MFA.*device.*added|direct.*deposit.*changed)" },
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
      { field: "message", operator: "regex", value: "(?i)(container.*registry.*push.*unauth|ECR.*image.*push.*unauthori[sz]ed|docker.*hub.*push.*malicious|image.*tag.*latest.*overwrite|registry.*image.*tamper)" },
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
    name: "Cloud WAF Bypass via Encoding",
    description: "Detects attempts to bypass cloud WAF rules using various encoding techniques.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(WAF.*bypass.*unicode.*encode|cloudflare.*bypass.*encoding|WAF.*evade.*double.*encode|cloud.*WAF.*bypass.*attempt|web.*application.*firewall.*evade)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Cloud WAF Bypass Attempt via Encoding",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027"],
  },
  {
    name: "Terraform/IaC State File Exfiltration",
    description: "Detects unauthorized access to Terraform state files containing sensitive infrastructure secrets.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(terraform\\.tfstate.*unauthori[sz]ed.*read|tfstate.*secret.*exfil|Terraform.*state.*S3.*unauth|IaC.*state.*file.*access.*unusual|terraform.*backend.*state.*steal)" },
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
      { field: "message", operator: "regex", value: "(?i)(PPID.*spoof.*detect|parent.*process.*ID.*spoof|UpdateProcThreadAttribute.*PARENT|CreateProcess.*fake.*parent|process.*parent.*ID.*manipulate)" },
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
  {
    name: "Secret Scanning Alert - Hardcoded Credentials",
    description: "Detects hardcoded credentials or secrets detected by secret scanning in code.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(secret.*scan.*hardcoded.*credential|trufflehog.*secret.*found|gitleaks.*detect.*secret|hardcoded.*password.*commit|credential.*code.*scan.*alert)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Hardcoded Credentials Detected by Secret Scanner",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "AWS Secrets Manager Mass Retrieval",
    description: "Detects bulk retrieval of multiple secrets from AWS Secrets Manager.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(GetSecretValue.*bulk|SecretsManager.*list.*all.*retrieve|AWS.*Secrets.*mass.*read|secrets.*manager.*bulk.*access|GetSecretValue.*multiple.*secrets)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "AWS Secrets Manager Bulk Secret Retrieval",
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
    name: "Kubernetes Network Policy Bypassed",
    description: "Detects pods communicating outside defined Kubernetes network policy rules.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(NetworkPolicy.*bypass.*detected|k8s.*pod.*communication.*unallowed|kubernetes.*network.*policy.*violation|pod.*egress.*unauthori[sz]ed.*networkpolicy|calico.*policy.*violation)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "host" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "Kubernetes Network Policy Bypass Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1599"],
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
  {
    name: "Continuous Verification Failed - Risk Score Spike",
    description: "Detects spike in user risk scores from continuous verification systems (UEBA).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(UEBA.*risk.*score.*spike|user.*risk.*high.*threshold|continuous.*verification.*fail|adaptive.*auth.*risk.*score.*critical|behavioral.*risk.*score.*elevated)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "UEBA Risk Score Critical Spike Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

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
