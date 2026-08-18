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
      { field: "message", operator: "regex", value: "(?i)(IDOR.*access.*other.*user|object.*reference.*unauthorized.*access|resource.*ID.*sequential.*probe|BOLA.*broken.*object.*level|unauthorized.*object.*access.*IDOR)" },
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
      { field: "message", operator: "regex", value: "(?i)(certificate.*pinning.*bypass|SSL.*kill.*switch.*active|TrustKit.*bypass.*detected|Frida.*SSL.*unpin|apk.*ssl.*unpin.*hook)" },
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
      { field: "message", operator: "regex", value: "(?i)(heap.*spray.*shellcode|NOP.*sled.*heap|0x0c0c0c0c.*memory.*alloc|heap.*spray.*exploit.*detect|shellcode.*heap.*position)" },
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
    name: "Return-Oriented Programming Chain Detected",
    description: "Detects ROP chain execution patterns used to bypass DEP/NX protections.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ROP.*chain.*detected|gadget.*chain.*exploit|return.*oriented.*programming|DEP.*bypass.*ROP|NX.*bypass.*gadget.*chain)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Return-Oriented Programming Exploit Chain Detected",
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
  {
    name: "Use-After-Free Memory Corruption Detected",
    description: "Detects use-after-free exploitation patterns in application crash telemetry or EDR data.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(use.*after.*free.*exploit|UAF.*vulnerability.*exploit|freed.*memory.*access.*attack|heap.*corruption.*UAF|dangling.*pointer.*exploit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Use-After-Free Memory Corruption Exploit Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1203"],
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
      { field: "message", operator: "regex", value: "(?i)(onenote.*spawn.*cmd|ONENOTE.*embed.*script.*exec|QakBot.*OneNote.*delivery|qbot.*onenote.*infection|one.*note.*malicious.*embed)" },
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
  {
    name: "IcedID Banking Trojan C2 Communication",
    description: "Detects IcedID (BokBot) banking trojan characteristic C2 communication patterns.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(IcedID.*C2.*beacon|BokBot.*communication|icedid.*gzip.*http.*C2|IcedID.*cookie.*inject|bokbot.*banking.*trojan)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "IcedID Banking Trojan C2 Communication",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071.001"],
  },

  // ── Social Engineering & Human Factor ────────────────────────────────────
  {
    name: "Executive Impersonation Email Detected",
    description: "Detects emails impersonating C-suite executives to conduct Business Email Compromise.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(BEC.*executive.*impersonation|CEO.*fraud.*email.*detect|CFO.*wire.*transfer.*request.*external|executive.*display.*name.*spoof|reply-to.*mismatch.*executive)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Business Email Compromise - Executive Impersonation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.003"],
  },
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
    name: "Quishing - QR Code Phishing Email",
    description: "Detects emails containing QR codes that lead to phishing pages (quishing attacks).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(QR.*code.*phishing|quishing.*email.*detect|qr.*redirect.*phish|email.*QR.*malicious.*link|qr.*code.*credential.*harvest)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "QR Code Phishing (Quishing) Email Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.002"],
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
      { field: "message", operator: "regex", value: "(?i)(GCP.*IAM.*allUsers.*roles\\/owner|allAuthenticatedUsers.*editor.*GCP|IAM.*policy.*public.*binding|GCP.*overpermissive.*IAM|roles\\/owner.*allUsers.*binding)" },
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
      { field: "message", operator: "regex", value: "(?i)(DNP3.*unauthorized.*control|DNP3.*direct.*operate.*command|DNP3.*function.*code.*129|ICS.*DNP3.*anomaly|SCADA.*DNP3.*attack)" },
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
      { field: "message", operator: "regex", value: "(?i)(PLC.*program.*modified|ladder.*logic.*change.*unauthorized|Siemens.*S7.*program.*write|Allen-Bradley.*program.*download.*unauth|ICS.*PLC.*code.*changed)" },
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
      { field: "message", operator: "regex", value: "(?i)(SIS.*bypass.*detected|safety.*system.*inhibit|SIL.*override.*unauthorized|safety.*interlock.*bypass|TRITON.*safety.*controller|SIS.*attack.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Inhibit Response Function",
    alertTitle: "Safety Instrumented System Bypass Attempt",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0838"],
  },
  {
    name: "HMI Remote Access Unauthorized",
    description: "Detects unauthorized remote access to Human-Machine Interface systems in OT environments.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HMI.*remote.*access.*unauthorized|SCADA.*HMI.*external.*login|Wonderware.*remote.*unauth|FactoryTalk.*unauthorized.*access|HMI.*external.*IP.*access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Unauthorized Remote Access to HMI System",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T0822"],
  },

  // ── API Security ──────────────────────────────────────────────────────────
  {
    name: "API Key Exposed in Public Repository",
    description: "Detects API keys or secrets committed to public repositories detected by secret scanning.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(secret.*scan.*API.*key.*public|github.*secret.*alert.*API.*key|api.*key.*commit.*detected|credentials.*public.*repo.*exposed|GITHUB_TOKEN.*hardcoded.*commit)" },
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
      { field: "message", operator: "regex", value: "(?i)(BFLA.*admin.*endpoint.*user|user.*access.*admin.*API.*function|broken.*function.*auth.*API|non-admin.*admin.*endpoint.*hit|API.*authorization.*bypass.*admin)" },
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
      { field: "message", operator: "regex", value: "(?i)(show.*running.*config.*unauth|router.*config.*download.*unauth|TFTP.*config.*backup.*external|network.*device.*config.*exfil|firewall.*config.*copy.*unauthorized)" },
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
      { field: "message", operator: "regex", value: "(?i)(SAML.*assertion.*tamper|SAML.*signature.*bypass|XML.*signature.*wrap.*SAML|SAMLResponse.*inject.*role|SAML.*attack.*detect)" },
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
      { field: "message", operator: "regex", value: "(?i)(golden.?saml|\\badfsdump\\b|aadinternals|Set-\\w*DomainAuthentication|Update-MgDomain|token.?signing.?cert|Export-\\w*Certificate)" },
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
  {
    name: "Large File Upload to Personal Storage",
    description: "Detects large file uploads to personal cloud storage (Dropbox, Google Drive personal) from corporate devices.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(upload.*dropbox.*personal.*large|google.*drive.*personal.*upload.*corp|onedrive.*personal.*large.*upload|icloud.*upload.*corp.*data|personal.*cloud.*upload.*sensitive)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Corporate Data Uploaded to Personal Cloud Storage",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.002"],
  },

  // ── Threat Actor Technique Clustering ────────────────────────────────────
  {
    name: "Lazarus Group Cryptocurrency Attack Pattern",
    description: "Detects Lazarus Group techniques targeting cryptocurrency exchanges and DeFi protocols.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Lazarus.*Group.*crypto.*attack|HIDDEN.*COBRA.*technique|Lazarus.*DeFi.*target|BlindingCan.*RAT|Lazarus.*cryptocurrency.*theft|DPRK.*crypto.*attack)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Lazarus Group Cryptocurrency Attack Pattern",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },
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
  {
    name: "FIN7 POS Malware Activity",
    description: "Detects FIN7 financial crime group activity targeting Point-of-Sale systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(FIN7.*POS.*malware|Carbanak.*detect|BATELEUR.*js.*backdoor|FIN7.*restaurant.*target|Anchor.*DNS.*FIN7|FIN7.*payment.*card.*scrape)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Collection",
    alertTitle: "FIN7 POS Malware Activity Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1505"],
  },

  // ── Virtualization & Hypervisor Attacks ───────────────────────────────────
  {
    name: "Hypervisor Escape Attempt Detected",
    description: "Detects attempts to escape virtual machine boundaries and access the hypervisor.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(VM.*escape.*exploit|hypervisor.*breakout|CVE.*VMSA.*escape|guest.*to.*host.*escape|vSphere.*VM.*escape.*attempt|hypervisor.*vulnerability.*exploit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Hypervisor VM Escape Attempt Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },
  {
    name: "vSphere/ESXi Unauthorized Management API Access",
    description: "Detects unauthorized access to VMware vSphere or ESXi management APIs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ESXi.*API.*unauthorized|vSphere.*management.*unauth.*access|VMware.*SOAP.*API.*unauth|esxcli.*unauthorized|vCenter.*API.*access.*unusual)" },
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
    name: "Linux Kernel Module Rootkit Insertion",
    description: "Detects loading of unauthorized kernel modules that may be rootkits.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(insmod.*unknown.*module|modprobe.*unsigned.*module|kernel.*module.*rootkit|LKM.*rootkit.*load|dkms.*unsigned.*module.*force|kernel.*module.*suspicious)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Linux Kernel Module Rootkit Insertion Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.006"],
  },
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
    name: "Linux /etc/passwd Modification",
    description: "Detects unauthorized modifications to /etc/passwd for account manipulation.",
    ruleType: "pattern_match",
    conditions: [
      // The TWIN of "/etc/passwd or /etc/shadow Modified", which was rewritten last
      // pass while this one was not -- the same defect, in the same shape, two
      // rules apart. The path or a user tool ANYWHERE, ANDed with any of
      // `modif|chang|creat|>>` ANYWHERE; a selectivity sweep measured that second
      // condition matching 9.5% of the clean corpus on its own. Reading
      // /etc/shadow as root is a password audit, not a modification.
      { field: "message", operator: "regex", value: "(?i)((usermod|useradd|userdel|chpasswd|vipw|adduser)[^\\n]{0,120}/etc/(passwd|shadow|group)|/etc/(passwd|shadow|group|gshadow)[^\\n]{0,120}(nametype=(CREATE|DELETE)|syscall=(rename|unlink|truncate)|O_WRONLY|O_RDWR|O_TRUNC|O_APPEND)|exe=\"?/usr/bin/(vim?|nano|sed|tee|dd)\"?[^\\n]{0,160}/etc/(passwd|shadow)|(>|>>)\\s{0,2}/etc/(passwd|shadow|group)|(useradd|usermod)\\s{1,3}[^\\n]{0,60}(-u\\s*0\\b|uid=0\\b|-G\\s*(root|sudo|wheel))|/etc/(passwd|shadow)[^\\n]{0,60}(modified|backdoor))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Linux /etc/passwd Unauthorized Modification",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136.001"],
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
      { field: "message", operator: "regex", value: "(?i)(/etc/pam\\.d.*modified|PAM.*module.*replaced|libpam.*unauthorized.*change|PAM.*backdoor.*install|pam_unix\\.so.*modified)" },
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
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(process.*hollow.*detect|NtUnmapViewOfSection.*WriteProcessMemory|svchost.*hollowing|CreateProcess.*SUSPENDED.*hollow|process.*hollow.*inject))|(?:(process.*hollow.*detect|NtUnmapViewOfSection.*suspicious|ZwUnmapViewOfSection.*inject|process.*memory.*unmap.*inject|VirtualAllocEx.*WriteProcessMemory.*SetThreadContext|hollow.*process.*svchost|process.*replace.*memory.*inject))" },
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
    name: "Process Doppelgänging Attack",
    description: "Detects process doppelgänging technique using NTFS transactions to evade AV scanning.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(process.*doppelgang|NtCreateTransaction.*malicious|NTFS.*transaction.*hollow|doppelgang.*TxF.*inject|process.*doppel.*evade)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Process Doppelgänging Evasion Technique",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055.013"],
  },
  {
    name: "Reflective DLL Injection",
    description: "Detects reflective DLL injection that loads DLLs without touching disk.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(reflective.*DLL.*inject|ReflectiveDllInjection|LoadRemoteLibraryR.*inject|reflective.*PE.*load.*memory|in-memory.*DLL.*inject.*disk))|(?:(reflective.*DLL.*inject|ReflectiveDllInjection.*detect|pe.*load.*memory.*reflect|dll.*inject.*no.*disk|in.*memory.*dll.*inject|reflective.*load.*pe.*detect|meterpreter.*reflective.*inject))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Reflective DLL Injection Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055.001"],
  },
  {
    name: "Atom Bombing Code Injection",
    description: "Detects AtomBombing technique that uses Windows atom tables for code injection.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(atom.*bomb.*inject|GlobalAddAtom.*malicious|NtQueueApcThread.*atom.*inject|AtomBombing.*technique|atom.*table.*code.*inject))|(?:(atom.*bomb.*inject|GlobalAddAtom.*QueueUserAPC|atom.*table.*inject.*detect|NtQueueApcThread.*atom.*inject|atom.*bomb.*technique|GlobalAddAtomW.*inject))" },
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
      { field: "message", operator: "regex", value: "(?i)(EDR.*unhook.*detected|ntdll.*hook.*removal|API.*unhook.*bypass.*EDR|direct.*syscall.*NtAllocateVirtualMemory|syscall.*stub.*bypass.*userland)" },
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
      { field: "message", operator: "regex", value: "(?i)(email.*attachment.*saved|Outlook.*saved.*attachment|email.*download.*attachment)" },
      { field: "message", operator: "regex", value: "(?i)(attachment.*process.*exec|downloaded.*file.*executed|email.*attachment.*run)" },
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
      { field: "message", operator: "regex", value: "(?i)(xmrig.*mining.*detected|cryptominer.*process|monero.*mining.*cpu|stratum.*mining.*pool.*connect|coinhive.*inject.*web|nicehash.*unauthorized)" },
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
      { field: "message", operator: "regex", value: "(?i)(wire.*transfer.*off.*hours|unusual.*wire.*amount.*high|wire.*transfer.*new.*account|ACH.*transfer.*unauthorized|SWIFT.*transfer.*suspicious.*amount)" },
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
      { field: "message", operator: "regex", value: "(?i)(?:(etcd.*direct.*access.*unauth|etcdctl.*unauthorized|etcd.*port.*2379.*external|kubernetes.*etcd.*bypass.*API|etcd.*secret.*direct.*read))|(?:(etcd.*unauthorized.*access|kubernetes.*etcd.*direct.*access|etcd.*port.*2379.*unauthorized|etcd.*credential.*expose|etcd.*backup.*unauthorized.*download|k8s.*etcd.*exposed))" },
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
      { field: "message", operator: "regex", value: "(?i)(container.*registry.*push.*unauth|ECR.*image.*push.*unauthorized|docker.*hub.*push.*malicious|image.*tag.*latest.*overwrite|registry.*image.*tamper)" },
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
      { field: "message", operator: "regex", value: "(?i)(terraform\\.tfstate.*unauthorized.*read|tfstate.*secret.*exfil|Terraform.*state.*S3.*unauth|IaC.*state.*file.*access.*unusual|terraform.*backend.*state.*steal)" },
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
    name: "Token Impersonation for Privilege Escalation",
    description: "Detects Windows token impersonation attacks to escalate privileges.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(token.*impersonation.*privesc|ImpersonateLoggedOnUser.*elevate|DuplicateTokenEx.*impersonate|token.*steal.*SYSTEM|Incognito.*token.*impersonate)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Windows Token Impersonation Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1134.001"],
  },
  {
    name: "Signed Binary Proxy Execution - Msiexec",
    description: "Detects abuse of msiexec.exe to execute malicious MSI packages or DLLs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(msiexec.*http.*msi.*exec|msiexec.*/quiet.*/i.*remote|msiexec.*DLL.*register|msiexec.*malicious.*package|msiexec.*LOLBin.*abuse)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Msiexec Signed Binary Proxy Execution",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218.007"],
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
      { field: "message", operator: "regex", value: "(?i)(break.*glass.*account.*login|emergency.*admin.*account.*active|firecall.*account.*used|break-glass.*credential.*checkout|emergency.*access.*account.*enable)" },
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
    name: "Docker Socket Mounted in Container",
    description: "Detects containers with the Docker socket mounted, allowing full Docker daemon control.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(docker.*socket.*mount.*container|/var/run/docker\\.sock.*volume|docker.*socket.*privileged.*container|docker-in-docker.*socket.*mount|container.*docker.*socket.*escape))|(?:(docker.*socket.*mount.*container|/var/run/docker\\.sock.*mount|container.*docker.*socket.*expose|docker.*socket.*privilege.*container|k8s.*pod.*docker.*socket.*mount))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Docker Socket Mounted in Container - Host Escape Risk",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },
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
      { field: "message", operator: "regex", value: "(?i)(NetworkPolicy.*bypass.*detected|k8s.*pod.*communication.*unallowed|kubernetes.*network.*policy.*violation|pod.*egress.*unauthorized.*networkpolicy|calico.*policy.*violation)" },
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
      // The alternatives paired the API kind with an English past participle
      // ("modified", "change", "delete unauth"). A Kubernetes audit event has
      // neither: it carries a `verb` and the resource as a LOWERCASE PLURAL —
      //   "verb":"delete", "objectRef":{"resource":"validatingwebhookconfigurations"}
      // Probed against that exact shape the rule did not fire, and nothing else
      // covered it — so deleting the admission webhook that enforces pod security
      // was invisible, which is the point of deleting it.
      //
      // `get`/`list`/`watch` are deliberately excluded: reading a webhook config is
      // what every controller and `kubectl get` does.
      { field: "message", operator: "regex", value: "(?i)((?:\\bcreate|\\bdelete|\\bupdate|\\bpatch|\\breplace)[^\\n]{0,200}(?:\\bvalidating|\\bmutating)webhookconfiguration|(?:\\bvalidating|\\bmutating)webhookconfigurations?[^\\n]{0,120}(?:\\bdeleted|\\bremoved|\\bupdated|\\bpatched)|admission.*webhook.*delete.*unauth|admission.*controller.*webhook.*tamper)" },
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
      { field: "message", operator: "regex", value: "(?i)(badge.*access.*restricted.*after.*hours|physical.*access.*server.*room.*off.*hours|data.*center.*access.*unauthorized.*time|badge.*swipe.*restricted.*zone.*weekend|physical.*security.*alert.*after.*hours)" },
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
    name: "Tailgating Incident Reported",
    description: "Detects potential tailgating events where physical access control flags multiple entries.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(tailgate.*physical.*access|anti-passback.*violation|piggybacking.*access.*control|physical.*access.*two.*persons.*one.*badge|PACS.*tailgating.*alert)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "Physical Tailgating Access Control Violation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Badge Cloning Suspected",
    description: "Detects badge card usage in two locations too close in time indicating cloning.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(badge.*two.*location.*impossible.*time|card.*clone.*physical.*access|RFID.*badge.*simultaneous.*swipe|physical.*card.*duplicate.*use|badge.*access.*different.*site.*rapid)" },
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
      { field: "message", operator: "regex", value: "(?i)(msfconsole.*session.*open|meterpreter.*session.*detect|metasploit.*payload.*exec|MSF.*reverse.*shell|msfvenom.*payload.*staged)" },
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
    name: "BloodHound/SharpHound AD Enumeration",
    description: "Detects BloodHound/SharpHound Active Directory reconnaissance queries.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SharpHound.*collect.*session|BloodHound.*enumerate.*AD|LDAP.*bloodhound.*query|SharpHound.*All.*collection|bloodhound.*ACL.*collect|SharpHound\\.exe.*exec)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "BloodHound/SharpHound AD Reconnaissance",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1087.002"],
  },
  {
    name: "Brute Ratel C4 Red Team Activity",
    description: "Detects Brute Ratel C4 badger implants and C2 communication.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(BruteRatel.*C4.*detect|brute.*ratel.*badger|Brute.*Ratel.*implant|BRC4.*C2.*communication|brute-ratel.*payload)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Brute Ratel C4 Red Team Implant Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "Havoc C2 Framework Demon Agent",
    description: "Detects Havoc C2 framework demon agent activity.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Havoc.*C2.*demon|havoc.*framework.*agent|demon.*payload.*havoc|havoc.*teamserver.*connect|HavocC2.*beacon.*detect)" },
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
