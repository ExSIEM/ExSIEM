/**
 * ExSIEM Out-of-Box Rules — pack 14 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK14: SeedRule[] = [
  // ── Batch 88: VPN and Remote Access Threats ───────────────────────────────────
  {
    name: "VPN Credential Stuffing Attack",
    description: "Detects credential stuffing attacks against VPN endpoints",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(vpn.*credential.*stuff|vpn.*multiple.*auth.*fail|ssl.*vpn.*password.*spray|anyconnect.*auth.*failure.*bulk|pulse.*vpn.*brute.*force|fortivpn.*mass.*auth.*fail|vpn.*many.*users.*fail|remote.*access.*spray)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "VPN Credential Stuffing Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.004"],
  },
  {
    name: "Unauthorized RDP Lateral Movement",
    description: "Detects suspicious RDP lateral movement between internal hosts",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(rdp.*lateral.*movement|4648.*rdp.*explicit.*cred|mstsc.*unusual.*internal|rdp.*new.*host.*chain|SharpRDP|Invoke-RDP|rdp.*pass.*hash|rdp.*multiple.*hop|terminal.*service.*spray|4624.*logon.*type.*10.*new.*host)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "Suspicious RDP Lateral Movement Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.001"],
  },
  {
    name: "SSH Lateral Movement Chain",
    description: "Detects chained SSH connections indicative of lateral movement",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ssh.*hop.*chain|ssh.*agent.*forward.*abuse|ProxyJump.*suspicious|ssh.*lateral.*move|accepted.*ssh.*from.*internal.*to.*internal|SSH.*key.*added.*authorized_keys|ssh.*new.*host.*key.*accept|openssh.*lateral)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "SSH Lateral Movement Chain Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.004"],
  },

  // ── Batch 89: Web Application Advanced Attacks ────────────────────────────────
  {
    name: "GraphQL Introspection/DoS Attack",
    description: "Detects GraphQL introspection queries and DoS attempts",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(graphql.*introspection|__schema.*query|graphql.*dos|graphql.*deep.*query|graphql.*batch.*attack|graphql.*circular.*query|graphql.*nested.*query.*deep|graphql.*resource.*exhaustion|graphql.*info.*leak)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "GraphQL Introspection or DoS Attack Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Prototype Pollution Attack",
    description: "Detects prototype pollution attacks in JavaScript applications",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(prototype.*pollut|__proto__.*inject|constructor.*prototype.*attack|Object\\.prototype.*tamper|proto.*pollut.*detect|prototype.*chain.*attack|nodejs.*prototype.*pollut|express.*prototype.*pollut)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Prototype Pollution Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Batch 90: Malware Families ─────────────────────────────────────────────────
  {
    name: "Metasploit Framework Activity",
    description: "Detects Metasploit framework exploitation or post-exploitation activity",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(metasploit|meterpreter|msf.*payload|msf.*exploit|reverse_tcp.*meterpreter|msfconsole|msfvenom|metasploit.*stager|Metasploit.*lhost|msf.*shellcode)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Metasploit Framework Activity Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Empire/PowerSploit Post-Exploitation",
    description: "Detects Empire or PowerSploit post-exploitation framework activity",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(powershell.*empire|PowerSploit|Invoke-Empire|empire.*stager|Invoke-Mimikatz|Invoke-TokenManipulation|Get-GPPPassword|Invoke-Shellcode|PowerView|Invoke-UserHunter|PowerUp.*escalation)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Empire/PowerSploit Post-Exploitation Activity",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.001"],
  },
  {
    name: "Sliver C2 Framework Activity",
    description: "Detects Sliver open-source C2 framework signatures",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sliver.*c2|sliver.*implant|sliver.*beacon|sliver.*session|sliver.*stager|sliver.*mtls|sliver.*wg.*tunnel|bishopfox.*sliver|sliver.*pivot)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Sliver C2 Framework Activity Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },

  // ── Batch 91: Physical/Environmental Security ──────────────────────────────────
  {
    name: "Badge/Physical Access Anomaly",
    description: "Detects physical security anomalies like tailgating or after-hours access",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(tailgat.*detect|physical.*access.*after.*hours|badge.*access.*unusual.*time|door.*access.*denied.*multiple|anti-passback.*violat|access.*control.*bypass|badge.*cloned|physical.*intrusion.*detect|door.*forced.*open)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Physical Security",
    alertTitle: "Physical Access Security Anomaly Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1200"],
  },
  {
    name: "USB HID Attack (Rubber Ducky)",
    description: "Detects USB HID device attacks like Rubber Ducky or Bash Bunny",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(rubber.*ducky|bash.*bunny|usb.*hid.*attack|keystroke.*injector|hak5.*device|malicious.*hid|usb.*keyboard.*inject|automated.*keystroke|usb.*script.*inject|HID.*device.*sudden.*input)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "USB HID Attack Device (Rubber Ducky) Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1200"],
  },

  // ── Batch 92: Application Layer Attacks ───────────────────────────────────────
  {
    name: "Deserialization Attack Detected",
    description: "Detects insecure deserialization exploitation",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(deserializ.*attack|java.*deserializ.*exploit|ysoserial|CommonsCollections.*payload|deserializ.*remote.*code|pickle.*deserializ.*exploit|php.*unserializ.*exploit|ruby.*marshal.*exploit|deserializ.*rce)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Insecure Deserialization RCE Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Template Injection (SSTI) Detected",
    description: "Detects server-side template injection attacks",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ssti.*detect|template.*inject|jinja2.*inject|twig.*inject|smarty.*inject|freemarker.*inject|velocity.*inject|\\{\\{.*7\\*7\\}\\}|\\$\\{7\\*7\\}|template.*rce.*detect|server.*side.*template)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Server-Side Template Injection (SSTI) Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "CORS Misconfiguration Exploitation",
    description: "Detects exploitation of CORS misconfiguration to steal data",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cors.*misconfigur.*exploit|access-control-allow-origin.*null|cors.*wildcard.*sensitive|cors.*bypass.*detect|cors.*reflect.*origin.*credenti|cors.*exploit.*token|cors.*misconfigur.*api)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "CORS Misconfiguration Exploitation Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Batch 93: Wireless/RF Threats ─────────────────────────────────────────────
  {
    name: "Evil Twin Wi-Fi Attack",
    description: "Detects rogue access points mimicking legitimate networks",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(evil.*twin|rogue.*ap.*detect|rogue.*access.*point|fake.*ssid.*detect|wips.*rogue.*ap|airbase.*ng|rogue.*bssid|unauthorized.*ap.*same.*ssid|wireless.*impersonation|wifi.*deauth.*attack)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Evil Twin / Rogue AP Wi-Fi Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1557"],
  },
  {
    name: "WPA2/WPA3 Handshake Capture",
    description: "Detects Wi-Fi handshake capture attempts for offline cracking",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wpa.*handshake.*capture|pmkid.*attack|4-way.*handshake.*sniff|airodump.*capture|hcxdumptool|wpa.*crack.*detect|wpa2.*deauth.*handshake|hashcat.*wpa.*crack|wpa.*pmkid.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Wi-Fi WPA Handshake Capture Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1040"],
  },
  {
    name: "Bluetooth Bluejacking/Bluesnarfing",
    description: "Detects Bluetooth-based attacks for data theft or device compromise",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(bluesnarfing|bluejacking|bluebugging|bluetooth.*attack|btlejack|bluetooth.*sniff|bluetooth.*unauthorized.*connect|BLE.*scan.*attack|bluetooth.*exploit|KNOB.*attack|bluetooth.*eavesdrop)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "Bluetooth Attack (Bluejacking/Bluesnarfing) Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1011"],
  },

  // ── Batch 94: Forensic Countermeasures / Anti-Forensics ──────────────────────
  {
    name: "File System Anti-Forensics",
    description: "Detects anti-forensic techniques to hide evidence on file systems",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(secure.*delete|shred.*file|wipe.*disk.*forensic|anti.*forensic|bleachbit|eraser.*tool.*forensic|overwrite.*free.*space|disk.*wipe.*utility|file.*shred.*detect|forensic.*counter.*measure|cipher.*wipe.*free)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Anti-Forensic File Wiping Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.004"],
  },
  {
    name: "Memory Forensics Countermeasures",
    description: "Detects attempts to thwart memory forensics and analysis",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(memory.*wipe.*detect|ram.*scrub.*forensic|process.*memory.*clear|heap.*spray.*forensic|anti.*memory.*dump|memory.*forensic.*evade|volatility.*detect.*evade|winpmem.*block|memory.*artifact.*destroy)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Memory Forensics Countermeasures Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070"],
  },
  {
    name: "Log Injection Attack",
    description: "Detects log injection attacks that pollute or forge log entries",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(log.*inject|log.*forging|crlf.*inject.*log|log.*poisoning|\\\\n.*inject.*log|newline.*inject.*log|log.*manipulat.*detect|syslog.*inject|log.*falsif|cve-2021-44228.*log4j.*inject)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Log Injection Attack Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070"],
  },

  // ── Batch 95: Critical Infrastructure Attacks ─────────────────────────────────
  {
    name: "Power Grid Attack Pattern",
    description: "Detects attack patterns targeting electrical grid infrastructure",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(power.*grid.*attack|SCADA.*grid.*compromise|blackenergy|industroyer|crashoverride.*ics|electric.*grid.*cyber|RTU.*substation.*attack|DNP3.*attack.*power|EMS.*energy.*management.*compromise|power.*plant.*cyber)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Power Grid / Electrical Infrastructure Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1489"],
  },
  {
    name: "Water Treatment Facility Attack",
    description: "Detects attacks targeting water treatment SCADA systems",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(water.*treatment.*attack|water.*scada.*compromise|chlorine.*level.*tamper|water.*plant.*cyber|oldsmar.*attack|water.*system.*unauthorized.*change|chemical.*dosing.*tamper|water.*treatment.*plc.*attack|HMI.*water.*unauthorized)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Water Treatment Facility Cyber Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1489"],
  },
  {
    name: "Nuclear Facility IT Intrusion",
    description: "Detects IT network intrusions associated with nuclear facility targeting",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(nuclear.*facility.*intrusion|nuclear.*plant.*cyber|SCADA.*nuclear.*compromise|reactor.*control.*unauthorized|nuclear.*safety.*system.*attack|stuxnet.*pattern|uranium.*enrichment.*cyber|nuclear.*HMI.*unauthorized)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Nuclear Facility IT Intrusion Pattern Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1489"],
  },

  // ── Batch 96: Financial Sector Threats ────────────────────────────────────────
  {
    name: "SWIFT Financial Fraud",
    description: "Detects unauthorized SWIFT transactions or message tampering",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SWIFT.*fraud|SWIFT.*unauthorized.*transfer|evtdiag.*swift|swift.*message.*tamper|MT103.*fraudulent|SWIFT.*Bangladesh.*hack|swift.*intermediary.*fraud|swift.*message.*inject|alliance.*access.*breach)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "SWIFT Financial Fraud Activity Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },
  {
    name: "Fraudulent Wire Transfer",
    description: "Detects BEC-related fraudulent wire transfer instructions",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wire.*transfer.*fraud|fraudulent.*wire.*instruction|bec.*wire.*transfer|account.*change.*wire.*request|vendor.*payment.*redirect|cfo.*impersonat.*wire|urgent.*wire.*transfer.*ceo|payment.*reroute.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "BEC Fraudulent Wire Transfer Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },
  {
    name: "Point-of-Sale RAM Scraping",
    description: "Detects POS RAM scraping malware activity",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(pos.*ram.*scraping|point.*of.*sale.*malware|pos.*memory.*scrape|track.*data.*steal.*pos|alina.*pos|dexter.*pos.*malware|backoff.*pos|cherrypicker.*pos|pos.*card.*data.*exfil|magnetic.*stripe.*scrape)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Collection",
    alertTitle: "Point-of-Sale RAM Scraping Malware Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1056"],
  },

  // ── Batch 97: Healthcare/Medical Device Security ───────────────────────────────
  {
    name: "Medical Device Network Attack",
    description: "Detects attacks targeting networked medical devices",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(medical.*device.*attack|infusion.*pump.*hack|pacemaker.*cyber|medical.*iot.*compromise|dicom.*unauthorized.*access|hl7.*message.*tamper|FDA.*medical.*device.*vuln|biomedical.*device.*breach|hospital.*device.*intrusion)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Medical Device Network Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1495"],
  },
  {
    name: "Healthcare PHI Data Exfiltration",
    description: "Detects bulk exfiltration of Protected Health Information",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(phi.*exfil|ehr.*bulk.*export|hipaa.*data.*breach|patient.*record.*mass.*access|medical.*record.*exfil|EHR.*unauthorized.*dump|EPIC.*bulk.*export.*unauthorized|Cerner.*mass.*data.*access|patient.*data.*extract.*large)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "Healthcare PHI Bulk Data Exfiltration Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },
  {
    name: "Ransomware Targeting Hospital",
    description: "Detects ransomware patterns specifically targeting healthcare systems",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(hospital.*ransomware|healthcare.*encrypt.*attack|EHR.*ransomware|ryuk.*hospital|hive.*healthcare|BlackCat.*hospital|clinical.*system.*encrypt|patient.*care.*ransomware|health.*system.*ransom)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Ransomware Attack on Healthcare System",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },

  // ── Batch 98: Telecommunications Threats ──────────────────────────────────────
  {
    name: "SS7 Protocol Attack",
    description: "Detects SS7 signaling protocol attacks for call interception",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ss7.*attack|sigtran.*attack|SS7.*intercept|sendRoutingInfo.*attack|ss7.*location.*track|MAP.*updateLocation.*fraud|ss7.*call.*forward.*attack|ss7.*sms.*intercept|telecom.*ss7.*exploit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Collection",
    alertTitle: "SS7 Signaling Protocol Attack Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1040"],
  },
  {
    name: "SIM Swapping Attack",
    description: "Detects SIM swap fraud enabling account takeover",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sim.*swap.*attack|sim.*hijack|simjacking|number.*port.*fraud|SIM.*transfer.*unauthorized|mobile.*number.*port.*suspicious|carrier.*fraud.*sim|sim.*change.*unusual|subscriber.*identity.*swap)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "SIM Swap Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "VoIP Toll Fraud Detected",
    description: "Detects VoIP toll fraud and unauthorized call routing",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(voip.*toll.*fraud|pbx.*hack|sip.*brute.*force|voip.*unauthorized.*call|international.*call.*anomaly|sip.*trunk.*abuse|asterisk.*hack.*detect|pbx.*toll.*bypass|sip.*registration.*flood|voip.*credential.*theft)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "VoIP/PBX Toll Fraud Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },

  // ── Batch 99: Geopolitical/Nation-State Patterns ──────────────────────────────
  {
    name: "Scattered Spider / UNC3944 Tactics",
    description: "Detects TTPs of Scattered Spider social engineering-focused group",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(scattered.*spider|UNC3944|sim.*swap.*social.*engineer|mfa.*fatigue.*attack|okta.*cross.*tenant.*impersonat|help.*desk.*vishing|identity.*provider.*pivot|scattered.*spider.*TTP|oktapus|help.*desk.*reset.*sim.*swap|Okta.*MFA.*bypass.*social|Azure.*AD.*MFA.*help.*desk.*bypass|UNC3944.*activity|octo.*tempest.*TTP|sim.*swap.*corporate|help.*desk.*MFA.*social.*engineer|vishing.*IT.*support.*MFA.*reset)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Threat Intelligence",
    alertTitle: "Scattered Spider / UNC3944 TTP Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },
  {
    name: "Remote-Access Tool Deployed From an Unusual Location",
    description: "A remote-management or data-transfer tool being INSTALLED or FETCHED from a user-writable path, or pushed silently — the way an intruder lands one, not the way a helpdesk runs one.",
    ruleType: "pattern_match",
    conditions: [
      // These tools are dual-use, and the shipped Scattered Spider rule listed
      // them as bare actor indicators — so every sanctioned AnyDesk/TeamViewer
      // support session and every nightly rclone backup raised a CRITICAL
      // "Scattered Spider" alert. Measured at 300/300 on routine traffic by
      // tools/bench-false-positives.ts. An MSP or a small business's IT
      // contractor runs these daily; their presence is not evidence of anything.
      { field: "message", operator: "regex", value: "(?i)(\\banydesk\\b|\\bteamviewer\\b|\\bscreenconnect\\b|\\bconnectwise\\s*control\\b|\\batera\\b|\\bsplashtop\\b|\\bngrok\\b|\\brclone\\b|\\bfrpc?\\.exe\\b)" },
      // What makes it suspicious is HOW it arrived: run from Temp/AppData/
      // Downloads, installed unattended, or pulled down by a LOLBin. A licensed
      // deployment lands in Program Files through the org's own installer.
      { field: "message", operator: "regex", value: "(?i)(\\\\temp\\\\|/tmp/|\\\\appdata\\\\|\\\\downloads\\\\|%temp%|\\bsilent\\b|/verysilent|/qn\\b|--unattended|\\bunattended\\b|msiexec[^\\n]{0,40}/q|\\bdownload(ed|ing)?\\b|certutil|bitsadmin|Invoke-WebRequest|curl\\s|wget\\s)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Command and Control",
    alertTitle: "Remote-Access Tool Installed From a User-Writable Path",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1219"],
  },
  {
    name: "ALPHV/BlackCat Ransomware Group",
    description: "Detects ALPHV/BlackCat ransomware group specific indicators",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(alphv.*ransomware|blackcat.*ransomware|NOBERUS|BlackCat.*group|alphv.*exfil.*threat|blackcat.*encryptor|alphv.*rust.*ransomware|blackcat.*data.*leak.*site|alphv.*affiliate)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Threat Intelligence",
    alertTitle: "ALPHV/BlackCat Ransomware Group Activity",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },

  // ── Batch 100: SIEM Evasion Techniques ────────────────────────────────────────
  {
    name: "Security Agent Uninstall Detected",
    description: "Detects uninstallation or disabling of security agents and AV",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(security.*agent.*uninstall|AV.*uninstall.*detect|EDR.*tamper.*detect|crowdstrike.*stop.*service|sentinel.*agent.*remove|defender.*disable.*tamper|carbon.*black.*uninstall|antivirus.*disable.*detect|endpoint.*protection.*kill)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Security Agent Uninstall / Tamper Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Indicator of Compromise Masking",
    description: "Detects techniques used to mask or hide indicators of compromise",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ioc.*mask|indicator.*hide|hash.*spoof|malware.*hash.*change|binary.*pad.*evade|pe.*section.*rename.*evade|signature.*evade.*detect|av.*bypass.*hash|ioc.*strip.*detect|artifact.*scrub.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "IOC Masking / Defense Evasion Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027"],
  },
  {
    name: "SIEM Query Evasion Pattern",
    description: "Detects attackers testing or evading SIEM detection rules",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(siem.*evasion|detection.*rule.*bypass|siem.*blind.*spot|alert.*threshold.*abuse|event.*rate.*suppress|noise.*flood.*siem|siem.*rule.*test.*attacker|log.*flood.*security.*tool|detection.*evade.*threshold)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "SIEM Detection Evasion Attempt",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },

  // ── Batch 101 – Authentication / Identity Providers ──────────────────────
  {
    name: "Okta Authentication Failure",
    description: "Detects failed authentication events in Okta, including invalid credentials.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(INVALID_CREDENTIALS|outcome.*FAILURE.*okta|user\\.session\\.start.*FAILURE|okta.*login.*fail|okta.*authentication.*fail|okta.*invalid.*password)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "Okta Authentication Failure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Duo MFA Bypass or Fraud Detected",
    description: "Detects Duo MFA fraud events where users have marked authentication as fraudulent.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(result.*FRAUD|user_marked_fraud|duo.*fraud|duo.*bypass|duo.*push.*fraud|FRAUD.*duo|duo.*denied.*fraud)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Authentication",
    alertTitle: "Duo MFA Fraud or Bypass Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1621"],
  },
  {
    name: "ADFS Authentication Failure",
    description: "Detects failed authentication events from Active Directory Federation Services.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ADFS.*token.*fail|token.*request.*failed|ADFS.*Invalid.*credential|Microsoft-Windows-ADFS.*fail|ADFS.*510|ADFS.*auth.*fail|adfs.*incorrect.*credentials)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "ADFS Authentication Failure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "RADIUS Authentication Failure",
    description: "Detects RADIUS authentication rejections indicating credential failures or brute force.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(radiusd.*Login.*incorrect|Login.*incorrect.*rlm_pap|radius.*authentication.*fail|radius.*access.*reject|Login\\s+incorrect.*radius|radiusd.*reject|rlm_pap.*incorrect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "RADIUS Authentication Failure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Batch 102 – Endpoint Detection & Response ─────────────────────────────
  {
    name: "SentinelOne Threat Detection",
    description: "Detects malicious threat events reported by SentinelOne EDR.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(agentDetectedAt|sentinelone.*threat|confidenceLevel.*malicious|threatInfo.*malicious|sentinelone.*malware|classification.*Malware.*sentinelone)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "SentinelOne Malicious Threat Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Carbon Black Critical Alert",
    description: "Detects critical security alerts from VMware Carbon Black EDR.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CB_ANALYTICS|alert_type.*CB_ANALYTICS|carbonblack.*critical|carbon.*black.*defense.*evasion|carbon.*black.*credential.*access|watchlist_id.*CB_ANALYTICS)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Endpoint",
    alertTitle: "Carbon Black Critical Security Alert",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055"],
  },
  {
    name: "CylancePROTECT Threat Detection",
    description: "Detects threats quarantined or blocked by Cylance AI-based endpoint protection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CylancePROTECT.*ThreatFound|Cylance.*threat.*quarantine|Cylance.*Status=Quarantined|cylance.*malicious|cylance.*Score=1[0-9][0-9]|CylancePROTECT.*Status=Quarantined)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "CylancePROTECT Threat Quarantined",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },
  {
    name: "CrowdStrike Identity Threat Detected",
    description: "Detects identity-based threats reported by CrowdStrike Falcon Identity Protection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(IdentityProtectionEvent|event_type.*IdentityProtect|CrowdStrike.*identity.*protect|kerberoasting.*crowdstrike|DetectDescription.*Kerberoasting|CrowdStrike.*Credential.*Access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "CrowdStrike Identity Threat Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1558.003"],
  },

  // ── Batch 103 – Network / Proxy / WAF ────────────────────────────────────
  {
    name: "Proxy Blocked Malicious URL",
    description: "Detects proxy (Zscaler/BlueCoat) blocking access to malicious URLs or threat categories.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(action.*Blocked.*threatname|urlcategory.*Malicious|threat.*blocked.*proxy|zscaler.*Blocked.*threat|proxy.*malicious.*block|threatname.*Trojan|urlcategory.*Malicious.URLs)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Proxy Blocked Malicious URL",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071.001"],
  },
  {
    name: "WAF Attack Blocked",
    description: "Detects web application firewall (Akamai/F5/ModSecurity) blocking an attack.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(akamai_siem|attackData.*rule|ruleMessage.*SQL.*Inject|WAF.*block.*attack|waf.*rule.*triggered|akamai.*waf.*block|httpMessage.*attackData)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Web Attack",
    alertTitle: "WAF Attack Blocked",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Cloudflare Security Event",
    description: "Detects Cloudflare WAF/firewall security events including blocked requests.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(RayID.*Action.*block|cloudflare.*waf.*block|cloudflare.*blocked|Action.*block.*Source.*waf|EdgeResponseStatus.*403.*Action|cloudflare.*security.*event)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Web Attack",
    alertTitle: "Cloudflare Security Event Triggered",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Proxy Tunneling / CONNECT Method",
    description: "Detects suspicious CONNECT tunneling through proxy which may indicate C2 or data exfiltration.",
    ruleType: "pattern_match",
    conditions: [
            // `TCP_TUNNEL.*CONNECT` matched EVERY HTTPS request through the proxy — the
      // single highest-volume event in a proxied network — and raised a medium on
      // each. Found by adding one benign template: an ordinary CONNECT to
      // teams.microsoft.com, which fired it 100/100.
      //
      // A CONNECT is not suspicious. What is suspicious is a tunnel to a
      // NON-STANDARD PORT (something other than HTTPS being carried over the
      // proxy — SSH on 22, a C2 on 9001) or to a RAW IP with no hostname. Those
      // are what this matches now. Tunnels to named hosts on 443/8443 — which is
      // essentially all legitimate traffic — stay quiet, and the C2 and DoH rules
      // still cover the destination-based cases on 443.
      { field: "message", operator: "regex", value: "(?i)CONNECT\\s+[a-z0-9.-]{1,80}:(?!443\\b|8443\\b)\\d{2,5}|CONNECT\\s+\\d{1,3}[\\d.]{5,13}:\\d+|proxy[^\\n]{0,30}CONNECT[^\\n]{0,30}(non-?standard|unusual)[^\\n]{0,10}port|SSL[^\\n]{0,10}bump[^\\n]{0,20}CONNECT[^\\n]{0,30}(fail|error|bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Command and Control",
    alertTitle: "Proxy CONNECT Tunneling Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1572"],
  },

  // ── Batch 104 – NIDS (Suricata / Snort / Zeek) ───────────────────────────
  {
    name: "Exploit Kit Traffic",
    description: "Detects exploit kit landing pages and traffic patterns from Suricata or Snort signatures.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ET\\s+EXPLOIT_KIT|EXPLOIT_KIT.*Landing|exploit.*kit.*landing.*page|angler.*exploit.*kit|Fallout.*EK|Spelevo.*exploit|nuclear.*pack.*exploit|ET.*EXPLOIT)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Exploit Kit Traffic Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1189"],
  },


  // ── Batch 105 – Cloud Platforms ───────────────────────────────────────────
  {
    name: "AWS IAM Access Key Created",
    description: "Detects creation of new AWS IAM access keys which may enable persistent access.",
    ruleType: "pattern_match",
    conditions: [
      // A root access key raised FOUR criticals/highs: this rule, the root-specific
      // one, "AWS Root Account Usage Detected", and the cloud pack's own copy.
      // "Someone created an access key" and "someone created an access key FOR
      // ROOT" are not two findings — the second is strictly more specific and
      // owns the event. This one now steps aside for it.
      { field: "message", operator: "regex", value: "(?i)(CreateAccessKey|eventName.*CreateAccessKey|iam.*create.*access.*key|aws.*iam.*key.*creat|CreateAccessKey.*backdoor)" },
      { field: "message", operator: "not_contains", value: ":root" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "AWS IAM Access Key Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.001"],
  },
  {
    name: "Azure AD Risky Sign-In",
    description: "Detects Azure AD sign-ins flagged as high-risk by Identity Protection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(riskLevelDuringSignIn.*high|riskState.*atRisk|azure.*risky.*sign|SignInLogs.*risk.*high|riskDetail.*risk.*policy|riskState.*confirmedCompromised)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Authentication",
    alertTitle: "Azure AD High-Risk Sign-In Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.004"],
  },

  // ── Batch 106 – Privileged Access Management ──────────────────────────────
  {
    name: "CyberArk Privileged Session Initiated",
    description: "Detects CyberArk privileged account retrieval or session initiation events.",
    ruleType: "pattern_match",
    conditions: [
      // `CyberArk.*session` fired on EVERY CyberArk line containing the word
      // 'session' — including the recording-tamper event, which has its own
      // rule, so one event raised two alerts and the second said a session had
      // STARTED when what happened was that its recording was switched off.
      // Narrowing it to retrievals then exposed the deeper problem: ONE engineer
      // checking out ONE password against a ticket is what a PAM vault is FOR,
      // and the clean corpus holds exactly that line. So the rule now reads the
      // ABNORMAL shapes — a bulk retrieval, a break-glass account, or a checkout
      // with no ticket and no reason — and the routine checkout stays quiet.
      { field: "message", operator: "regex", value: "(?i)((CyberArk|CPM|PSM|PVWA|vault)[^\\n]{0,120}(retriev|checkout|check-out|get password)[^\\n]{0,40}\\b([5-9]|\\d{2,})\\s{0,2}(password|account|credential|secret)s?\\b|(CyberArk|CPM|PSM|PVWA|vault)[^\\n]{0,120}(break[\\s_-]?glass|fire[\\s_-]?call|emergency[\\s_-]?access|dual[\\s_-]?control[^\\n]{0,20}(bypass|overrid))|(CyberArk|PSM|PVWA)[^\\n]{0,120}(retriev|checkout|session\\s*start)[^\\n]{0,80}(no ticket|without[^\\n]{0,4}ticket|reason=.?(none|n/a)))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Privileged Access",
    alertTitle: "CyberArk Privileged Session Initiated",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078.001"],
  },
  {
    name: "BeyondTrust Privileged Access Session",
    description: "Detects BeyondTrust privileged session starts for sensitive target systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(BeyondTrust.*session_start|PBSM.*session|beyondtrust.*privileged.*session|BeyondTrust.*SSH.*session|type=session_start.*BeyondTrust|BeyondTrust.*privileged.*session.*started)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Privileged Access",
    alertTitle: "BeyondTrust Privileged Session Started",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078.001"],
  },

  // ── Batch 107 – Database Security ────────────────────────────────────────
  {
    name: "Database Brute Force Attack",
    description: "Detects repeated database login failures indicating a brute force attack.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Login failed for user.*\\[CLIENT|mssql.*login.*fail.*client|sql.*brute.*force|sa.*login.*fail|Login\\s+failed.*sa.*CLIENT|MSSQL.*auth.*fail.*203\\.)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Authentication",
    alertTitle: "Database Brute Force Login Attack",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
  {
    name: "MongoDB Unauthorized Access",
    description: "Detects MongoDB authentication failures indicating unauthorized access attempts.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(atype.*authenticate.*result.*18|mongodb.*auth.*fail|authenticate.*result.*18|MongoDB.*auth.*reject|result.*18.*authenticate|\"atype\":\"authenticate\".*\"result\":18)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Authentication",
    alertTitle: "MongoDB Unauthorized Access Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
  {
    name: "Redis Unauthorized Command Execution",
    description: "Detects unauthorized Redis commands including SLAVEOF, CONFIG SET for persistence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SLAVEOF.*command.*CONFIG|Redis.*CONFIG.*SET.*dir.*cron|redis.*unauthorized.*SLAVEOF|Redis.*SLAVEOF.*unauthorized|CONFIG.*SET.*dir.*cron|redis.*config.*rewrite.*unauthorized)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Redis Unauthorized Command Execution",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1505"],
  },

  // ── Batch 108 – Linux System Security ────────────────────────────────────
  {
    name: "Linux Reverse Shell Execution",
    description: "Detects bash reverse shell execution via /dev/tcp or similar techniques in auditd.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\/dev\\/tcp.*bash|bash.*-i.*\\/dev\\/tcp|a0.*bash.*a2.*\\/dev\\/tcp|execve.*bash.*-i.*dev.tcp|bash.*>&.*\\/dev\\/tcp|a2.*>\\/dev\\/tcp)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Linux Reverse Shell Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.004"],
  },
  {
    name: "Sensitive File Access or Modification",
    description: "Detects access or modification of sensitive Linux files like /etc/passwd, /etc/shadow.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(name=.*\\/etc\\/passwd|PATH.*\\/etc\\/shadow|auditd.*\\/etc\\/passwd|name=.*\\/etc\\/sudoers|\\/etc\\/passwd.*nametype|item.*\\/etc\\/passwd.*NORMAL)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Sensitive System File Accessed",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.008"],
  },
  {
    name: "Privilege Escalation via su",
    description: "Detects successful su command escalation to root on Linux systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Successful su for root|su[^\\n]{0,80}root[^\\n]{0,80}success|su\\[[^\\]]*\\][^\\n]{0,80}Successful su for root|pam_unix[^\\n]{0,80}su[^\\n]{0,80}session[^\\n]{0,80}root|su[^\\n]{0,80}session[^\\n]{0,80}opened[^\\n]{0,80}root)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Privilege Escalation via su to Root",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.003"],
  },
  {
    name: "SSH Authorized Key Added",
    description: "Detects addition of SSH authorized keys which may enable persistent backdoor access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(authorized_keys.*SSH.*key.*added|sshd.*authorized_keys.*added|SSH.*key.*added.*authorized|authorized_keys.*modif|Accepted publickey.*authorized_keys)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "SSH Authorized Key Added",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.004"],
  },
  {
    name: "AppArmor Security Policy Violation",
    description: "Detects AppArmor profile violations where denied operations indicate policy bypass attempts.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(apparmor.*DENIED|AppArmor.*denied.*exec|audit.*apparmor.*denied|APPARMOR.*violation|apparmor=\"DENIED\"|type=1400.*apparmor.*DENIED)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "AppArmor Security Policy Violation",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Batch 109 – Vulnerability Management ─────────────────────────────────
  {
    name: "Critical Vulnerability Detected",
    description: "Detects critical severity vulnerabilities (CVSS 9.5+) from scanner outputs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(severity.*Critical.*CVE|CVSS.*9\\.[5-9]|CVSS.*10\\.0|log4shell|Log4Shell|EternalBlue.*CVE|critical.*vulnerability.*CVE|plugin.*critical.*log4j|cvss.*base.*score.*9\\.[5-9])" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Vulnerability",
    alertTitle: "Critical Vulnerability Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Batch 110 – CI/CD & DevOps Security ──────────────────────────────────
  {
    name: "Secrets Exposed in CI/CD Pipeline",
    description: "Detects exposure of secrets (API keys, passwords) in CI/CD build logs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AWS_SECRET_ACCESS_KEY.*exposed|export.*AWS_SECRET_ACCESS_KEY|secrets.*exposed.*build.*log|CI.*CD.*secret.*print|pipeline.*secret.*access.*key|build.*log.*secret.*access|github.*actions.*secret.*expose)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Secrets Exposed in CI/CD Build Log",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "Git Repository Admin Access",
    description: "Detects administrative operations on git repositories from unusual IPs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(admin.*token.*delete.*project|gitlab.*root.*admin.*delete|git.*repo.*admin.*external|admin.*token.*external.*IP|git.*admin.*access|github.*admin.*external)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Unauthorized Access",
    alertTitle: "Git Repository Admin Operation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Batch 111 – Collaboration / Productivity Tools ───────────────────────
  {
    name: "Jira/Confluence Admin Privilege Change",
    description: "Detects changes to Jira/Atlassian administrator groups or permissions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(jira.*admin.*changed|jira-administrators.*modif|jira.*permission.*admin|atlassian.*admin.*privilege|jira.*admin.*group.*change|eventType.*jira.*admin)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Jira/Confluence Admin Privilege Change",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098"],
  },
  {
    name: "Slack DLP: Sensitive Data Shared",
    description: "Detects Slack DLP violations where sensitive data (PII, credit cards) was shared.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DLP.*violation.*slack|slack.*dlp|credit.*card.*DLP|SSN.*shared.*channel|slack.*PII.*sensitive|dlp_violation.*slack|type.*dlp_violation)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Data Loss Prevention",
    alertTitle: "Slack DLP Sensitive Data Violation",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Zoom Recording Downloaded",
    description: "Detects Zoom meeting recordings being downloaded which may indicate data exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(zoom.*recording.*download|recording.*download.*zoom|zoom.*board.*meeting.*recording|Zoom.*recording.*sensitive|zoom.*rec.*exfil|recording.*trashed.*zoom|event.*recording.*zoom)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Data Loss Prevention",
    alertTitle: "Zoom Recording Downloaded",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },

  // ── Batch 112 – Email Security ────────────────────────────────────────────
  {
    name: "Phishing Email Detected",
    description: "Detects phishing emails classified by email security gateways like Proofpoint.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(phishing.*email.*detect|proofpoint.*phish|email.*classified.*phish|classification.*phish|phish.*score.*high|CEO.*impersonation.*phish|phishing.*classification.*detect|type.*message.*phish)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Phishing",
    alertTitle: "Phishing Email Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1566.001"],
  },

  // ── Batch 113 – SIEM / SOC Tooling ───────────────────────────────────────
  {
    name: "Critical Security Event",
    description: "Detects critical-severity events from SIEM collectors including ArcSight CEF format.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CEF.*Critical.*Security|credential.*dumping.*attack|Critical.*Security.*Violation|ArcSight.*critical|CEF.*severity.*10|cef.*critical.*blocked.*credential)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Security Event",
    alertTitle: "Critical Security Event Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003"],
  },
  {
    name: "SIEM Alert - High Priority",
    description: "Detects high-priority SIEM offense events from QRadar and other correlation engines.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(qradar.*offense|qradar_offense_id|SIEM.*Alert.*high.*priority|offense.*magnitude.*[7-9]|offense_description.*brute.*force|SIEM.*offense.*high|severity.*9.*status.*OPEN)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Security Alert",
    alertTitle: "SIEM High-Priority Alert",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
  {
    name: "Threat Intelligence Feed Hit",
    description: "Detects matches against threat intelligence IOCs (IP, domain, hash) from threat feeds.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(threat.*intel.*hit|IOC.*match|indicator.*of.*compromise.*match|cobalt.*strike.*IOC|threat.*feed.*hit|threat.*intelligence.*feed|malware.*families.*IOC)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Threat Intelligence",
    alertTitle: "Threat Intelligence IOC Match",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1590"],
  },

  // ── Batch 114 – Containers & Kubernetes ──────────────────────────────────
  {
    name: "Kubernetes Secret Accessed",
    description: "Detects access to Kubernetes secrets which may expose credentials and API keys.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(objectRef.*secrets.*get|k8s.*secret.*get|namespaces.*secrets.*credentials|kubectl.*get.*secrets|resource.*secrets.*verb.*get|requestURI.*\\/secrets\\/)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Kubernetes Secret Accessed",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.007"],
  },
  {
    name: "Docker Privileged or Host-Mount Container",
    description: "Detects Docker containers started with host filesystem mounts or privileged mode.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(docker.*\\/:\\s*\\/host|container.*host.*filesystem.*mount|docker.*host.*mount.*\\/host|docker.*run.*-v.*\\/:\\/host|host.*filesystem.*mount.*docker|docker.*privileged.*host)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Docker Host-Mount or Privileged Container",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },
  {
    name: "Container Image Critical Vulnerability",
    description: "Detects container images with critical CVE vulnerabilities from Aqua or Trivy scans.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(aqua.*security.*critical|container.*scan.*block.*critical|image.*scan.*critical.*CVE|container.*image.*critical.*vuln|aqua.*block.*critical|type.*scan_result.*critical)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Vulnerability",
    alertTitle: "Container Image Critical Vulnerability",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Batch 115 – Network Infrastructure ───────────────────────────────────
  {
    name: "Rogue DHCP Server",
    description: "Detects unauthorized DHCP server activity that may enable man-in-the-middle attacks.",
    ruleType: "pattern_match",
    conditions: [
            // Found by tools/rule-vocabulary-audit.mjs: every alternative needed the
      // word "rogue" or "unauthorized" IN the log. A switch does not know a DHCP
      // server is rogue — it knows the OFFER arrived on an untrusted port, and it
      // says so: `%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: … DHCPOFFER …`.
      // That is the observable, and it is what a small business with managed
      // switches actually has. Measured SILENT on exactly that line; normal
      // DHCPACK/DHCPREQUEST traffic stays quiet.
      { field: "message", operator: "regex", value: "(?i)(rogue[^\\n]{0,20}dhcp|dhcp[^\\n]{0,20}rogue|DHCP_SNOOPING[^\\n]{0,60}(untrusted|drop)|dhcp[^\\n]{0,20}snooping[^\\n]{0,40}(untrusted|violation|drop)|unauthoriz[^\\n]{0,20}dhcp|DHCPOFFER[^\\n]{0,60}(untrusted|rogue|unauthoriz)|dhcp[^\\n]{0,20}server[^\\n]{0,20}(spoof|impersonat))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Network Attack",
    alertTitle: "Rogue DHCP Server Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557"],
  },
  {
    name: "BGP Neighbor State Change",
    description: "Detects BGP neighbor adjacency changes which may indicate routing attacks or misconfigurations.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(BGP.*ADJCHANGE.*Down|BGP.*neighbor.*state.*Down|BGP-5-ADJCHANGE.*Down|BGP.*peer.*down|bgp.*neighbor.*state.*change|BGP.*ADJCHANGE.*neighbor)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Network",
    alertTitle: "BGP Neighbor State Change",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498"],
  },
  {
    name: "Intrusion Detection Alert",
    description: "Detects IDS/IPS alerts from Meraki, Cisco, or other network security devices.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ids_alerted|meraki.*ids.*alert|security_event.*ids|IDS.*signature.*detect|intrusion.*detection.*alert|ids.*alert.*signature.*backdoor|type=ids_alerted)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion Detection",
    alertTitle: "Intrusion Detection System Alert",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "TACACS+ Authentication Failure",
    description: "Detects TACACS+ authentication failures for network device access control.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(TACACS.*Authentication.*Failure|TACACS.*FailedAuthentication|TACACS\\+.*fail.*auth|TACACS.*5200.*fail|FailedAuthentication.*NOTICE.*5200|TACACS.*login.*fail)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "TACACS+ Authentication Failure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Web Server RCE Attempt",
    description: "Detects remote code execution attempts against web servers via known CVEs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CVE-2019-0232|CVE-2017-12149|jboss.*deserialization.*RCE|jboss.*exploit.*detect|tomcat.*RCE|web.*server.*RCE.*attempt|jboss.*\\/invoker\\/readonly|deserialization.*RCE.*java)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Web Server RCE Attempt Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Backup Job Failed",
    description: "Detects backup job failures which may indicate ransomware activity or system issues.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(backup.*job.*fail|BackupJobFailed|veeam.*backup.*fail|EventType.*BackupJobFailed|backup.*job.*status.*fail|backup.*error.*production)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Backup",
    alertTitle: "Backup Job Failed",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490"],
  },

  // ── Batch 116 – Windows Security Events ──────────────────────────────────
  {
    name: "Windows Event 4771 - Kerberos Pre-Authentication Failed",
    description: "Detects Kerberos pre-authentication failures (EventID 4771) indicating password spray or brute force.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4771\\b|4771.*Kerberos.*pre.*auth|TargetUserName.*FailureCode.*0x18|4771.*KDC_ERR_PREAUTH|EventID=4771)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "Windows Kerberos Pre-Auth Failure (4771)",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.001"],
  },
  {
    name: "Windows Event 4776 - NTLM Credential Validation",
    description: "Detects NTLM credential validation failures (EventID 4776) indicating pass-the-hash or brute force.",
    ruleType: "pattern_match",
    conditions: [
      // `\b4776\b` (listed TWICE) was a bare number matching any log containing
      // 4776, and it swallowed the rule's own precise branch: a SUCCESSFUL NTLM
      // validation is Error Code 0x0 and is one of the highest-volume events a DC
      // emits, so this alerted on every one of them. The security signal is the
      // FAILURE status — 0xC000006A bad password, 0xC0000064 unknown user,
      // 0xC0000234 locked out — which is what the rule now requires.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4776\\b|4776[^\\n]{0,40}NTLM|MICROSOFT_AUTHENTICATION_PACKAGE)[^\\n]{0,200}(Error\\s*Code\\D{0,4}0xC0{2,6}[0-9A-F]{2,4}|Status\\D{0,4}0xC0{2,6}[0-9A-F]{2,4})" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "Windows NTLM Validation Failure (4776)",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.002"],
  },
  {
    name: "Windows Event 4648 - Logon with Explicit Credentials",
    description: "Detects explicit credential logon events (EventID 4648) used in pass-the-hash or lateral movement.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4648\\b|4648.*explicit.*credential|SubjectUserName.*TargetServerName.*4648|logon.*explicit.*credential|EventID=4648)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "Windows Explicit Credential Logon (4648)",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1550.002"],
  },

  // ── Batch 117 – Windows Security Event IDs ────────────────────────────────
  {
    name: "Failed Login Attempt",
    description: "Detects Windows logon failures (EventID 4625) indicating password guessing or spray.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4625\\b|EventID=4625|FailureReason=Unknown user|Status=0xC000006D|TargetUserName.*4625)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "Windows Logon Failure (4625)",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
  {
    name: "Windows Scheduled Task Created for Persistence",
    description: "Detects scheduled task creation (EventID 4698) used for persistent code execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4698\\b|EventID=4698|TaskContent.*\\.exe|TaskName.*persistence|scheduled.*task.*created)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Windows Scheduled Task Created (4698)",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.005"],
  },
  {
    name: "Account Lockout Detected",
    description: "Detects account lockout events (EventID 4740) indicating brute force attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4740\\b|EventID=4740|CallerComputerName.*TargetUserName.*4740|account.*lockout.*4740)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "Account Locked Out (4740)",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
  {
    name: "Windows Service Installed",
    description: "Detects new Windows service installation (EventID 7045 on the System log, 4697 on Security) which may indicate malware.",
    ruleType: "pattern_match",
    conditions: [
      // 4697 is the SECURITY-log twin of 7045 (System log). Many organisations
      // forward only the Security channel, and for those this rule — and with it
      // every service-installation detection in the library — saw nothing at all.
      // Anchored the same way 7045 always was — a bare `\D` prefix would have let
      // "connectport=4697" and any other four-digit field value light this up.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})(7045|4697)\\b|EventID=7045|ServiceFileName.*Temp|ServiceFileName.*Users.*Public|ServiceName.*7045|sc\\.exe.*create|New-Service|Service.*installed|systemctl.*enable.*now|service.*start.*auto|(?:^|Event\\s?ID\\D{0,4})7045\\b.*service.*install|event.*7045.*new.*service|service.*installed.*7045.*anomaly|windows.*new.*service.*7045|7045.*service.*name.*suspicious|system.*new.*service.*register.*7045)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Windows Service Installed (7045)",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1543.003"],
  },
  {
    name: "Windows Registry Run Key Persistence",
    description:
      "Detects MODIFICATIONS to Windows Run/RunOnce registry keys for persistence. Reading those keys is excluded: enumerating autoruns is what inventory tooling, support scripts and every EDR baseline scan do continuously, and the description always said 'modifications' while the condition matched any mention of the key. That gap was invisible until Carbon Black's `ioc_hit` field started reaching the message and a benign `reg query ...\\CurrentVersion\\Run` began matching — making a field visible turns a latent over-broad rule into a live false positive.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4657\\b|CurrentVersion\\\\Run|TargetObject.*Run|SOFTWARE.*Windows.*CurrentVersion.*Run|HKLM.*CurrentVersion.*Run|Sysmon.*Run.*registry)" },
      // Narrowing only — none of these verbs write anything. Deliberately
      // limited to REGISTRY reads: `Get-ChildItem` was in an earlier draft and
      // removed, because it lists filesystem paths far more often than registry
      // ones, so a single command line doing both recon and persistence would
      // have been excluded — trading a false positive for a false negative on
      // the more dangerous half.
      // A third read form, found the same way the comment above describes: a
      // benign template for Sysmon's own `Registry value queried:` put this rule
      // at 100/100 on clean traffic. `reg query` and Get-ItemProperty were
      // excluded; Sysmon's wording for the identical act was not, and reading
      // the Run key is what every installer and inventory sweep does.
      { field: "message", operator: "not_regex", value: "(?i)(\\b(?:reg(?:\\.exe)?\\s+(?:query|export)|get-itemproperty)\\b|Registry value queried|RegistryEvent[^\\n]{0,40}(QueryValue|EnumerateKey))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Windows Run Key Modified",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.001"],
  },

  // ── Batch 118 – PowerShell Attack Techniques ──────────────────────────────
  {
    name: "PowerShell Download and Execute",
    description: "Detects PowerShell IEX or Invoke-Expression downloading and executing remote payloads.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(IEX.*DownloadString|Invoke-Expression.*Download|New-Object.*WebClient.*Download|IEX.*Net.*WebClient|powershell.*iex.*download|ScriptBlockText.*IEX)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "PowerShell Download and Execute Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.001"],
  },
  {
    name: "AMSI Bypass Attempt Detected",
    description: "Detects PowerShell AMSI bypass techniques that disable malware scanning.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(amsiInitFailed|amsi.*bypass|GetField.*amsiInitFailed|amsiContext.*disable|AMSI.*AmsiUtils.*bypass|amsiScanBuffer.*patch)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "AMSI Bypass Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Batch 119 – Sysmon Event Indicators ──────────────────────────────────
  {
    name: "MSHTA Scriptlet Execution",
    description: "Detects mshta.exe executing remote VBScript or JScript scriptlets (LOLBAS).",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of THREE mshta rules, all T1218.005. Also fixes an ordering bug
      // they shared: an .hta staged under AppData was only matched when the path
      // came AFTER the extension, which is the opposite of how a file-creation
      // event is written.
      { field: "message", operator: "regex", value: "(?i)(mshta(\\.exe)?[^\\n]{0,200}(https?:|ftp:|\\\\\\\\|vbscript:|javascript:|jscript|\\.hta\\b|Execute\\s*\\()|\\.hta\\b[^\\n]{0,80}(AppData|\\\\Temp\\\\|Public|Downloads)|(AppData|\\\\Temp\\\\|Public|Downloads)[^\\n]{0,80}\\.hta\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "MSHTA Scriptlet Execution Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1218.005"],
  },
  {
    name: "Suspicious Outbound Network Connection",
    description: "Detects suspicious outbound TCP connections to known C2 ports or suspicious TLDs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DestinationPort=4444|DestinationHostname.*\\.ru|DestinationHostname.*c2\\.|DestinationPort.*4444.*svchost|EventID=3.*DestinationPort=4444)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Suspicious Outbound Network Connection",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071.001"],
  },
  {
    name: "DLL Injection or Reflective Loading",
    description: "Detects unsigned DLL loading from suspicious paths indicating reflective DLL injection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(reflective[\\s_-]?(dll|load|inject)|manual[\\s_-]?map(ping)?[^\\n]{0,20}dll|(ImageLoaded|Image loaded)[^\\n]{0,200}[\\\\/](Temp|AppData|Users|ProgramData|Public)[\\\\/][^\\n]{0,140}\\.dll[^\\n]{0,200}Signed[:=]?\\s*false|Signed[:=]?\\s*false[^\\n]{0,200}(ImageLoaded|Image loaded)?[^\\n]{0,120}[\\\\/](Temp|AppData|ProgramData)[\\\\/][^\\n]{0,80}\\.dll|(CreateRemoteThread|WriteProcessMemory)[^\\n]{0,120}(LoadLibrary|\\.dll))" },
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
    name: "Webshell File Created",
    description: "Detects web server processes creating script files in web root (webshell drop).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(TargetFilename.*wwwroot.*\\.aspx|w3wp\\.exe.*\\.aspx|TargetFilename.*webroot.*\\.php|webshell.*TargetFilename|w3wp.*TargetFilename.*shell)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Webshell Dropped on Web Server",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1505.003"],
  },
  {
    name: "Cobalt Strike Named Pipe Detected",
    description: "Detects Cobalt Strike default named pipe patterns (MSSE-*) used for inter-process comms.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(PipeName.*MSSE|\\\\MSSE-[0-9]+-server|EventID.*17.*MSSE|cobalt.*strike.*pipe|named.*pipe.*MSSE)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Cobalt Strike Named Pipe Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "DNS Query to Suspicious Domain",
    description: "Detects DNS queries to high-entropy or known malicious TLD domains from Sysmon.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(EventID=22.*QueryName|QueryName.*[a-z0-9]{8,}\\.ru|QueryName.*dga|Sysmon.*dns.*query.*\\.ru|EventID.*22.*QueryName.*\\.ru)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Suspicious DNS Query (Sysmon)",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1568.002"],
  },

  // ── Batch 120 – AWS CloudTrail Extended ──────────────────────────────────
  {
    name: "AWS Console Login Failure",
    description: "Detects failed AWS Console logins which may indicate credential stuffing.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ConsoleLogin.*Failure|ConsoleLogin.*FAIL|responseElements.*Failure.*Console|aws.*console.*login.*fail|eventName.*ConsoleLogin.*Failure)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "AWS Console Login Failure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078.004"],
  },
  {
    name: "AWS Secrets Manager Secret Accessed",
    description: "Detects GetSecretValue API calls from unusual sources indicating credential theft.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(GetSecretValue|aws.*secrets.*manager.*accessed|secretId.*prod|GetSecret.*secretsmanager|eventName.*GetSecretValue)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "AWS Secrets Manager Accessed",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "AWS IAM User Created",
    description: "Detects creation of new IAM users which may be used for persistent backdoor access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(eventName.*CreateUser|CreateUser.*requestParameters|aws.*iam.*CreateUser|CreateUser.*userName)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "AWS IAM User Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136"],
  },

  // ── Batch 121 – Azure AD Extended ────────────────────────────────────────
  {
    name: "Azure AD Conditional Access Policy Modified",
    description: "Detects modifications to Azure Conditional Access policies that may reduce security.",
    ruleType: "pattern_match",
    conditions: [
      // Dropped the `…policy.*disabled` and `newValue.*disabled` branches: the
      // Disabled rule above owns those, and carrying them here meant one policy
      // being switched off raised a "Modified" alert as well. This rule now owns
      // the edits that are NOT a disable — scope, exclusions, grant controls.
      { field: "message", operator: "regex", value: "(?i)((Update|Add)[^\\n]{0,20}conditional[^\\n]{0,10}access[^\\n]{0,10}policy(?![^\\n]{0,200}(disabled|deleted))|operationName[^\\n]{0,40}conditional[^\\n]{0,20}access|conditional[^\\n]{0,10}access[^\\n]{0,10}policy[^\\n]{0,40}(created|added|scope[^\\n]{0,20}chang|exclusion[^\\n]{0,20}(add|chang)|grant[^\\n]{0,20}chang))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Azure Conditional Access Policy Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "Azure AD OAuth Application Consent Granted",
    description: "Detects OAuth application consent grants that may enable persistent access to user data.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Consent.*to.*application|Mail\\.ReadWrite.*consent|Files\\.ReadWrite.*consent|azure.*app.*consent.*grant|operationName.*Consent.*application|Contacts\\.ReadWrite.*consent)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Azure OAuth Application Consent Granted",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1550.001"],
  },
  {
    name: "Azure MFA Registration from Suspicious Location",
    description: "Detects MFA method registration from new countries which may indicate account takeover.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((regist|add|updat)[a-z]{0,4}[^\\n]{0,24}(security\\s?info|strongauthentication|MFA (?:method|device))[^\\n]{0,300}(countryOrRegion|location|ipAddress)|(countryOrRegion|location)[^\\n]{0,300}(regist|add)[a-z]{0,4}[^\\n]{0,24}(security\\s?info|strongauthentication|MFA (?:method|device)))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Account Manipulation",
    alertTitle: "MFA Method Registered from Suspicious Location",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.005"],
  },

  // ── Batch 122 – GCP Extended ──────────────────────────────────────────────
  {
    name: "GCP IAM Policy Modified",
    description: "Detects SetIamPolicy calls that modify GCP project-level IAM bindings.",
    ruleType: "pattern_match",
    conditions: [
      // Fired CRITICAL on ANY setIamPolicy — including granting somebody Reports
      // Reader. A cloud platform emits those constantly, so the rule was a
      // standing page for routine access management. What makes an IAM change
      // worth this severity is the ROLE (owner, editor, anything *Admin, the
      // service-account impersonation pair) or the member being the public.
      //
      // That scoping made "GCP IAM Policy Widened" redundant — its whole pattern
      // was setIamPolicy plus allUsers, owner or editor, which is now a subset of
      // this one. It is retired rather than kept as a second, quieter alert on
      // the same line.
      { field: "message", operator: "regex", value: "(?i)((SetIamPolicy|setIamPolicy)[^\\n]{0,400}(roles/(owner|editor)|allUsers|allAuthenticatedUsers|roles/[a-z]*[Aa]dmin|roles/iam\\.|roles/resourcemanager\\.|serviceAccountUser|serviceAccountTokenCreator)|(allUsers|allAuthenticatedUsers)[^\\n]{0,200}(SetIamPolicy|bindingDeltas)|gcp[^\\n]{0,20}iam[^\\n]{0,20}(owner|admin)[^\\n]{0,20}(grant|bind|add))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "GCP IAM Policy Modified",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098"],
  },

  // ── Batch 123 – Linux auditd Advanced ────────────────────────────────────
  {
    name: "Process Injection via ptrace Detected",
    description: "Detects ptrace syscall (101) usage for debugging or process injection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(syscall=101|ptrace_detect|key=ptrace|comm.*gdb.*syscall.*101|ptrace.*process.*inject|PTRACE.*ATTACH)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "ptrace Process Injection Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055.008"],
  },
  {
    name: "SUID/SGID Bit Set on Binary",
    description: "Detects chmod +s operations that set SUID or SGID bits enabling privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(key=suid_sgid|suid_sgid|chmod.*u\\+s|chmod.*[0-9]*[4][0-9][0-9][0-9].*tmp|SUID.*bit.*set|chmod.*4755)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "SUID/SGID Bit Set",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.001"],
  },
  {
    name: "Kernel Module Loaded",
    description: "Detects insmod/modprobe kernel module loading which may install rootkits.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(syscall=175|KERN_MODULE|key=module_insert|insmod.*\\.ko|module_insert|kernel.*module.*loaded.*insmod|insmod.*rootkit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Kernel Module Loaded (Possible Rootkit)",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.006"],
  },
  {
    name: "Cron Job Created for Persistence",
    description: "Detects crontab modifications or /etc/crontab access used for persistent code execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(key=cron_modify|crontab.*installing.*new|name=.*\\/etc\\/crontab|BEGIN EDIT.*crontab|cron.*modify.*persistence|crontab.*for.*user)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Cron Job Created or Modified",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.003"],
  },
  {
    name: "LD_PRELOAD Hijacking Detected",
    description: "Detects LD_PRELOAD environment variable manipulation for shared library hijacking.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(LD_PRELOAD.*\\/tmp|ld_preload_hijack|key=ld_preload|a2.*LD_PRELOAD|export.*LD_PRELOAD.*\\/tmp|LD_PRELOAD.*evil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "LD_PRELOAD Library Hijack Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1574.006"],
  },
  {
    name: "Execution from Temporary Directory",
    description: "Detects process execution from /tmp or /var/tmp which is suspicious on production systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(exe=\\/tmp\\/|key=tmp_exec|comm.*\\/tmp\\/|exe.*\\/var\\/tmp\\/|execution.*from.*\\/tmp|syscall=59.*\\/tmp)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Binary Executed from Temp Directory",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.004"],
  },

  // ── Batch 124 – Linux auth.log Advanced ──────────────────────────────────
  {
    name: "SSH User Enumeration - Repeated Logins for Nonexistent Accounts",
    description: "One source repeatedly authenticating as accounts that do not exist on the host — the username-discovery sweep that precedes a targeted password attack.",
    ruleType: "threshold",
    conditions: [
      // Was "SSH Brute Force Attack" matching `sshd.*Failed password.*from` at
      // THRESHOLD 1 — so a single mistyped password raised a HIGH alert named
      // "Brute Force", the exact event whose whole meaning is volume (100/100 on
      // the benign one-typo template). It was also strictly redundant: "Brute
      // Force - 5 Failed Logins in 5 Minutes" and its 20-in-10 sibling already
      // count sshd failures grouped by source IP.
      //
      // Retargeted to the thing those generic rules do NOT distinguish: failures
      // against accounts that DO NOT EXIST. A typo is a failure for a real user;
      // a sweep of invalid users is enumeration, and sshd says so explicitly.
      { field: "message", operator: "regex", value: "(?i)(failed password for invalid user|invalid user \\S+ from|illegal user \\S+ from|input_userauth_request: invalid user)" },
    ],
    // A stray invalid-user line happens (a decommissioned account in someone's
    // ~/.ssh/config). Ten from one source in five minutes is a scan.
    ruleLogic: { threshold: 10, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Authentication",
    alertTitle: "SSH User Enumeration From One Source",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.001"],
  },
  {
    name: "Sudo Privilege Escalation Attempt",
    description: "Detects sudo attempts by users not in sudoers file indicating privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(user NOT in sudoers|NOT in sudoers|sudo.*NOT.*sudoers|sudoers.*not.*permitted|sudo.*user.*not.*in.*sudoers)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Unauthorized Sudo Attempt",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.003"],
  },
  {
    name: "Root Login Detected",
    description: "Detects direct root login via SSH password which is a high-risk security event.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Accepted password for root|Accepted.*password.*root.*ssh2|sshd.*Accepted.*root.*password|root.*login.*accepted.*ssh)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Authentication",
    alertTitle: "Direct Root SSH Login",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.001"],
  },
  {
    name: "Root Authentication Failure",
    description: "Detects authentication failures for the root account indicating targeted attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(authentication failure.*user=root|pam_unix.*auth.*failure.*root|pam.*auth.*fail.*root|user=root.*authentication.*failure)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Authentication",
    alertTitle: "Root Account Authentication Failure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
  {
    name: "Privilege Escalation Failure",
    description: "Detects failed su/sudo attempts to escalate privileges.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(FAILED su for root|su.*FAILED.*root|su.*authentication.*failure.*root|pam.*su.*FAILED|su.*fail.*root)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Privilege Escalation",
    alertTitle: "Failed Privilege Escalation via su",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.003"],
  },

  // ── Batch 125 – Zeek / Suricata / Network Protocols ──────────────────────
  {
    name: "Suspicious User-Agent String Detected",
    description: "Detects known malicious or scanning tool user-agents in web/proxy logs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\tcurl\\/[0-9]+\\.[0-9]+|\\tpython-requests\\/|\\tNikto\\/|\\tMasscan\\/|\\tscanlite\\t|\\tGo-http-client\\t|\\twfuzz\\/|useragent.*masscan|useragent.*nikto)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Suspicious User-Agent Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.002"],
  },
  {
    name: "Long-Duration Outbound Connection (C2 Beacon)",
    description: "Detects very long-lived outbound TCP connections typical of C2 beacon keep-alive.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\t8[5-9][0-9]{3}\\.[0-9]+\\t|\\t[0-9]{5,}\\.[0-9]+\\t.*tcp|c2.*beacon.*long|long.*duration.*C2|86400.*tcp\\t)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Long-Duration C2 Beacon Connection",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1571"],
  },
  {
    name: "SSL/TLS Self-Signed Certificate Detected",
    description: "Detects SSL/TLS connections using self-signed certificates which is unusual for legitimate services.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(self signed certificate in certificate chain|validation_status.*self.*signed|ssl.*self.signed.*cert|certificate.*self-signed|self-signed.*tls)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Network",
    alertTitle: "Self-Signed TLS Certificate Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1573"],
  },
  {
    name: "Anonymous FTP Login Detected",
    description: "Detects anonymous FTP logins which expose data to unauthenticated users.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\"user\":\"anonymous\"|ftp.*anonymous.*login|anonymous.*ftp.*login|user.*anonymous.*ftp.*login|ftp.*user=anonymous)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "Anonymous FTP Login Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Suspicious Email Activity",
    description: "Detects suspicious SMTP patterns including wire transfer requests and impersonation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(URGENT.*Wire.*Transfer|Wire.*Transfer.*Required|smtp.*urgent.*wire|BEC.*wire.*transfer|Wire.*Transfer.*Immediately|smtp.*impersonation)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Phishing",
    alertTitle: "Suspicious Email Activity Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1566.001"],
  },
  {
    name: "Cobalt Strike C2 Beacon Detected",
    description: "Detects Cobalt Strike malware beacon signatures from Suricata/Snort IDS.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CobaltStrike.*Beacon|ET.*MALWARE.*CobaltStrike|cobalt.*strike.*beacon.*detected|suricata.*cobalt.*strike|ET.*CobaltStrike)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Cobalt Strike C2 Beacon Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071.001"],
  },
  {
    name: "Tor Network Usage Detected",
    description: "Detects traffic to known Tor relay nodes indicating anonymization attempts.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ET.*TOR.*Known.*Tor|Tor.*Relay.*Traffic|TOR.*node.*traffic|ET TOR|suricata.*Tor.*relay|Tor.*exit.*node)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Tor Network Usage Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1090.003"],
  },

  // ── Batch 126 – Network/Firewall & CEF LOLBins ───────────────────────────
  {
    name: "SMB Lateral Movement Detected",
    description: "Detects SMB (port 445) traffic patterns indicating lateral movement via admin shares.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SMB.*lateral.*movement|DPT=445.*lateral|SMB.*admin.*share.*access|lateral.*movement.*445|smb.*lateral.*movement.*internal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "SMB Lateral Movement Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.002"],
  },
  {
    name: "BITSAdmin Used for Download",
    description: "Detects bitsadmin.exe used for LOLBin file download bypassing security controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(bitsadmin[^\\n]{0,60}(/?transfer|/?download|/?create|/?addfile|/?resume|setnotifycmdline)|New-BitsTransfer|BITS[^\\n]{0,30}job[^\\n]{0,30}(persist|malicious))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "BITSAdmin LOLBin File Download",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1197"],
  },
  {
    name: "Suspicious Script Engine Execution",
    description: "Detects wscript.exe, cscript.exe executing suspicious .js or .vbs files.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wscript.*\\.js|wscript.*vbscript|cscript.*\\.vbs|jscript.*execution.*suspicious|suspicious.*script.*engine.*wscript|wscript.*evil|cscript.*malicious)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Suspicious Script Engine Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.005"],
  },
  {
    name: "LSASS Memory Read Attempt",
    description: "Detects attempts to read LSASS process memory for credential dumping.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(lsass.*PROCESS_VM_READ|OpenProcess.*lsass|LSASS.*memory.*read|credential.*dumping.*lsass|lsass.*memory.*access|cs1=lsass\\.exe)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "LSASS Memory Read (Credential Dumping)",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.001"],
  },

  // ── Batch 127 – Web App Attacks & Database ────────────────────────────────
  {
    name: "XXE Injection Attempt Detected",
    description: "Detects XML External Entity injection attempts in web application requests.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(XXE.*injection|xml.*external.*entity|<!DOCTYPE.*<!ENTITY|ENTITY.*SYSTEM.*etc.*passwd|xxe.*detect|xml.*entity.*injection)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Web Attack",
    alertTitle: "XXE Injection Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Server-Side Template Injection Detected",
    description: "Detects SSTI payloads such as {{7*7}} or ${7*7} in web request parameters.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\{\\{.*\\}\\}|SSTI.*template|server.*side.*template.*inject|\\$\\{7\\*7\\}|template.*inject.*detect|jinja2.*template.*inject|twig.*template.*inject)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Web Attack",
    alertTitle: "Server-Side Template Injection",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Suspicious HTTP Method on Admin Endpoint",
    description: "Detects unusual HTTP methods (DELETE, PUT, PATCH) on admin or sensitive endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DELETE.*\\/admin|DELETE.*\\/api.*admin|PUT.*\\/admin|PATCH.*\\/admin|HTTP.*DELETE.*admin|unauthorized.*DELETE.*admin)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Web Attack",
    alertTitle: "Suspicious HTTP Method on Admin Endpoint",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Web Application Brute Force",
    description: "Detects brute force attacks against web application login endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(POST.*\\/admin\\/login.*401|brute.*force.*admin.*login|\\/admin\\/login.*python-requests|web.*app.*brute.*force|POST.*login.*401.*brute)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "Web Application Login Brute Force",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.004"],
  },
  {
    name: "Webshell Upload Attempt",
    description: "Detects HTTP PUT or POST requests uploading .aspx, .php or .jsp files to web servers.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(PUT.*\\.aspx|PUT.*\\.php|PUT.*\\.jsp|webshell.*upload|webshell.*aspx.*upload|shell\\.aspx.*PUT|\\.aspx.*upload.*PUT)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Webshell Upload Attempt",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1505.003"],
  },
  {
    name: "Database Privilege Escalation",
    description: "Detects database GRANT ALL or privilege escalation commands.",
    ruleType: "pattern_match",
    conditions: [
      // `GRANT.*attacker` was a hardcoded TEST USERNAME in a shipped critical
      // single-event rule, and `.*` let it bridge any distance — so a Windows
      // credential-access event reading
      //   "… grantedAccess=? user=attacker …"
      // raised "Database Privilege Escalation via GRANT" at critical. The word
      // "grant" inside `grantedAccess` is not a SQL GRANT, and the literal name of
      // a red-team account is not a detection. Both alternatives that depended on
      // unbounded `.*` are replaced with the statements the databases actually log
      // (MySQL, PostgreSQL/RDS, MSSQL), bounded so they cannot bridge fields.
      { field: "message", operator: "regex", value: "(?i)(grant all privileges|grant all on all tables|grant[^\\n]{0,60}with grant option|alter (role|user)[^\\n]{0,60}superuser|create user[^\\n]{0,60}with[^\\n]{0,24}(superuser|admin|dba)\\b|alter server role[^\\n]{0,24}sysadmin[^\\n]{0,24}add member|sp_addsrvrolemember[^\\n]{0,48}sysadmin|grant (?:rds_superuser|pg_execute_server_program|db_owner|dba) to|grant[^\\n]{0,40}all[^\\n]{0,20}to public|privilege[^\\n]{0,20}escalation[^\\n]{0,20}database)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Database Privilege Escalation via GRANT",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "MSSQL Linked Server Enumeration",
    description: "Detects sp_linkedservers enumeration used for lateral movement via linked MSSQL servers.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sp_linkedservers|linked.*server.*enumeration|EXEC.*sp_linked|mssql.*linked.*server|sp_linked.*server.*lateral)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "MSSQL Linked Server Enumeration",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1018"],
  },
  {
    name: "MySQL Sensitive File Read Attempt",
    description: "Detects MySQL LOAD DATA INFILE reading sensitive OS files like /etc/passwd.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(LOAD DATA.*\\/etc\\/passwd|LOAD DATA.*INFILE.*etc\\/passwd|mysql.*sensitive.*file.*read|LOAD.*INFILE.*sensitive|LOAD.*\\/etc\\/shadow)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "MySQL Sensitive File Read via LOAD DATA",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.008"],
  },

  // ── Batch 128 – Okta / Proxy / K8s / Email Extended ──────────────────────
  {
    name: "Okta User Account Deactivated",
    description: "Detects Okta account deactivation events which may indicate destructive attacker actions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(user\\.lifecycle\\.deactivate|okta.*user.*deactivat|eventType.*lifecycle.*deactivate|Deactivate.*Okta.*User|account.*deactivated.*okta)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Account Manipulation",
    alertTitle: "Okta User Account Deactivated",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1531"],
  },
  {
    name: "Okta Authentication from New Device",
    description: "Detects Okta MFA authentication from an unknown device or suspicious geolocation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(new device unknown suspicious|device.*Unknown.*geographicalContext|okta.*new.*device|okta.*auth.*unknown.*device|displayMessage.*new.*device.*unknown)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Authentication",
    alertTitle: "Okta Auth from Unknown Device",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Okta API Token Created",
    description: "Detects Okta API token creation which may enable persistent API access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(system\\.api_token\\.create|okta.*api.*token.*creat|api.*token.*create.*okta|system.*api_token.*create|BackdoorToken.*create)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Okta API Token Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098"],
  },
  {
    name: "Bot Activity Detected",
    description: "Detects automated bot traffic identified by Cloudflare Bot Management.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Action.*challenge.*Source.*bm|Source.*bm.*challenge|cloudflare.*bot.*challenge|Bot.*Management.*challenge|Go-http-client.*cloudflare|cloudflare.*bm.*block)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "Bot Traffic Detected (Cloudflare)",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595"],
  },
  {
    name: "Data Loss Prevention Alert",
    description: "Detects DLP violations where sensitive data is transmitted to external destinations.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(dlpdictionaries.*Credit|dlp.*SSN|DLP.*violation.*blocked|zscaler.*dlp.*block|dlpdictionaries.*PCI|dlp.*sensitive.*data.*blocked)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Data Loss Prevention",
    alertTitle: "DLP Sensitive Data Transmission Blocked",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Kubernetes ClusterRole Binding to Admin",
    description: "Detects ClusterRoleBinding to cluster-admin role giving full cluster access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(clusterrolebindings.*cluster-admin|roleRef.*cluster-admin|cluster-admin.*clusterrolebinding|resource.*clusterrolebindings.*cluster.admin|ClusterRole.*cluster-admin)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Kubernetes Cluster-Admin Binding Created",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Kubernetes Namespace Deleted",
    description: "Detects Kubernetes namespace deletion which destroys all resources in the namespace.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(verb.*delete.*resource.*namespaces|delete.*namespace.*production|resource.*namespaces.*verb.*delete|kubernetes.*delete.*namespace|verb.*delete.*namespaces)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Kubernetes Namespace Deleted",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
  },
  {
    name: "Malicious Email Attachment Detected",
    description: "Detects emails with malicious attachments classified by email security gateways.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(classification.*malware.*malwareScore|malwareScore.*[1-9][0-9]|proofpoint.*malware.*attachment|filename.*\\.exe.*malware|classification.*malware.*messageParts)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "Malicious Email Attachment Blocked",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1566.001"],
  },
  {
    name: "Business Email Compromise Detected",
    description: "Detects BEC/impostor emails with spoofed sender identities and wire transfer requests.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(classification.*impostor|impostorScore|BEC.*impostor|business.*email.*compromise.*impostor|replyTo.*gmail.*impostor|impersonation.*wire.*transfer)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Phishing",
    alertTitle: "Business Email Compromise (BEC) Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1566.003"],
  },

  // ── Purple-team coverage closure (backlog #171) ─────────────────────────────
  // Single-event (threshold:1) detections for attack techniques that previously had
  // NO out-of-box rule capable of firing on the purple-team simulator's telemetry
  // shape — leaving those scenarios permanently "missed" and understating coverage.
  // Each regex is a tight, high-fidelity signature keyed on fields the technique's
  // own log carries (RC4 4769, NTLM KeyLength 0, euid=0 SUID syscall, Sysmon 8
  // CreateRemoteThread, MACE-time edits, CLI file upload, mail-to-webmail+attachment,
  // scripted O365 UserLoginFailed). threshold:1 (not groupBy) because the injected
  // telemetry has NULL sourceIp/user, so a grouped-by-entity threshold can never
  // reach count — and each signature is independently alert-worthy on one event.
  {
    name: "Office 365 Password Spray - Repeated Failed Cloud Logins",
    description: "Detects automated/scripted failed Microsoft 365 sign-ins (UserLoginFailed with InvalidPassword from a scripted HTTP client such as python-requests/curl) characteristic of a cloud password-spray tool.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)UserLoginFailed.{0,160}InvalidPassword.{0,160}(python-requests|curl/|go-http|okhttp|libwww|powershell|axios|Faraday)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Attack",
    alertTitle: "Office 365 Password Spray Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.003"],
  },
  {
    name: "Kerberoasting - RC4 Service Ticket Request (Event 4769)",
    description:
      "Detects a Kerberos TGS (Event 4769) service-ticket request using weak RC4 (0x17) encryption for an SPN — the hallmark of a Kerberoasting attack that cracks the extracted ticket offline. Matches both the RAW JSON field names and the NORMALIZED message: a 4769 record does not reach a rule as JSON, because parseWindowsKerberosJson rewrites it to `[EID 4769] ... enc=RC4-HMAC(weak)(0x17)` and conditions read log.message with no access to the raw payload. The original pattern required the literal strings `EventID` and `TicketEncryptionType`, so it matched a hand-written JSON fixture and never fired on a single parsed event.",
    ruleType: "pattern_match",
    conditions: [
      // Two ANDed conditions rather than one `A.{0,200}B` sandwich: the meaning
      // is identical, each half stays linear, and neither depends on the two
      // fields landing within 200 characters of each other in whichever
      // vocabulary the record arrived in.
      { field: "message", operator: "regex", value: "(?i)(?:\"?EventID\"?\\s*[:=]\\s*\"?4769\\b|\\bEID 4769\\b)" },
      { field: "message", operator: "regex", value: "(?i)(?:TicketEncryptionType\"?\\s*[:=]\\s*\"?0x17|enc=RC4-HMAC|\\(0x17\\))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Kerberoasting RC4 Ticket Request",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1558.003"],
  },
  {
    name: "SUID Binary Privilege Escalation to Root (euid=0)",
    description: "Detects a Linux auditd SYSCALL in which a non-root user (uid>0) obtains an effective root context (euid=0), indicating abuse of a misconfigured SUID/setuid binary to escalate to root.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)type=SYSCALL.{0,200}\\buid=[1-9]\\d*\\b.{0,60}\\beuid=0\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "SUID Privilege Escalation to Root",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.001"],
  },
  {
    name: "Timestomping - File Timestamp Modification via PowerShell",
    description: "Detects modification of a file's MACE timestamps (CreationTime/LastWriteTime/LastAccessTime) via PowerShell or SetFileTime — a timestomping anti-forensics technique used to blend malicious files with legitimate ones.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Get-Item|Set-ItemProperty|SetFileTime).{0,120}(CreationTime|LastWriteTime|LastAccessTime)\\s*=\\s*['\"]?\\d" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Timestomping Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.006"],
  },
  {
    name: "Process Injection via CreateRemoteThread (Sysmon Event 8)",
    description: "Detects a cross-process CreateRemoteThread (Sysmon Event 8) where a source process starts a thread at a raw start address inside a different target process — a classic code-injection / process-hollowing primitive.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\"?EventID\"?\\s*[:=]\\s*\"?8\"?.{0,200}SourceImage.{0,200}TargetImage.{0,200}StartAddress" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Process Injection (CreateRemoteThread)",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055.001"],
  },
  {
    name: "Pass-the-Hash - NTLM Network Logon with Zero Key Length",
    description: "Detects an NTLM network logon (Event 4624, LogonType 3) reporting KeyLength 0 — the signature of a pass-the-hash authentication that reuses a stolen NTLM hash rather than the plaintext password.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\"?AuthenticationPackageName\"?\\s*[:=]\\s*\"?NTLM\"?.{0,200}\"?KeyLength\"?\\s*[:=]\\s*\"?0\"?" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "Pass-the-Hash NTLM Logon",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1550.002"],
  },
  {
    name: "Data Exfiltration - Outbound File Upload via curl/wget",
    description: "Detects command-line HTTP(S) file uploads (curl -F/-T, wget --post-file, Invoke-WebRequest/RestMethod) pushing an archive or file to an external endpoint — a common hands-on-keyboard data-exfiltration pattern.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod)\\b.{0,120}(-F\\s+file=@|--upload-file|--data-binary|--post-file|-T\\s|-X\\s+POST).{0,200}(https?://|\\.zip|\\.tar|\\.gz|\\.7z|\\.rar)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Data Exfiltration",
    alertTitle: "Outbound File Upload — Possible Data Exfiltration",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1041"],
  },
  {
    name: "Email Exfiltration - Sensitive Attachments to External Personal Account",
    description: "Detects internal mail sent to an external personal/webmail account (gmail, yahoo, outlook, proton, etc.) carrying attachments — a data-loss / exfiltration-over-email pattern.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SendMail|\"to\"\\s*:).{0,120}@(gmail|yahoo|outlook|hotmail|protonmail|icloud|aol|gmx|mail)\\.(com|ru|net).{0,200}attachment" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Data Exfiltration",
    alertTitle: "Email Exfiltration to External Account",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048.003"],
  },

  // ── ExSIEM agent telemetry that NO other path alerts on ───────────────────
  //
  // WHY THIS SECTION EXISTS. tools/audit-agent-rule-coverage.ts runs every
  // message our own agent can emit past every enabled rule, and found messages
  // no rule reacts to — the agent looked, found the thing, shipped it, stored
  // it, and nothing turned it into an alert.
  //
  // WHY IT IS ONLY FOUR RULES. An agent event has TWO possible routes to an
  // alert, and the audit only measures one of them. Categories listed in
  // AGENT_DETECTION_CATEGORIES (agentDetectionAlerts.ts) are promoted straight
  // to an alert on their category and level, with no correlation rule involved
  // at all — so "no rule matches" does not mean "no alert". Measured with
  // classifyAgentDetection: rootcheck's hidden process and hidden socket, the
  // kernel ptrace attach and the kernel BPF load ALREADY promote. Rules for
  // those raised a second alert for one event, on the four highest-severity
  // signals the agent has. They were written, measured, and removed.
  //
  // The four below survive because their categories — "agent-tamper" and
  // "cloud" — are NOT in that set, so a correlation rule is the only route they
  // have. Each keys on the agent's own wording, which is exact and ours.
  //
  // WHAT IS DELIBERATELY NOT HERE. `kernel setuid:`, `kernel exit:` and bare
  // `kernel image_load:` are also uncovered, and they stay uncovered. Every
  // sudo is a setuid, every process that finishes is an exit, and a healthy
  // Windows host loads unsigned images all day. A rule that fires on all of
  // them is a firehose wearing a detection's name, and the analyst learns to
  // close the whole category — which costs more than the gap did.
  {
    name: "ExSIEM Agent Configuration Modified On The Endpoint",
    description: "The agent detected its own agent-config.json changing on disk outside a server-pushed update. Editing the config locally is the quiet way to blind an endpoint: the service keeps running and keeps reporting healthy, while whichever modules the attacker disabled stop seeing anything. Nothing about the agent's health signal reveals it, which is why the agent watches its own config.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)Agent self-protection: local agent-config\\.json changed" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Endpoint Agent Configuration Changed Locally",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "ExSIEM Agent Stopped Outside Service Management",
    description: "The agent received a stop signal that neither the service manager nor an in-progress upgrade accounts for. The classification happens ON THE ENDPOINT, where the answer is knowable: a managed restart or an upgrade emits the '(managed / expected stop)' wording and is NOT matched by this rule, so an operator restarting the service does not raise a critical alert. Only the unexplained stop does.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)Agent self-protection: received \\S+ stop signal.{0,12}UNEXPECTED" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Endpoint Agent Stopped Unexpectedly — Possible Tamper",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "ExSIEM Agent Previous Run Ended Without Clean Shutdown",
    description: "On start the agent found no clean-shutdown marker from its previous run: kill -9, an OOM kill, a crash, or power loss. On its own this is genuinely ambiguous, which is why it is medium and not high — a reboot produces it too. It earns its place because the ambiguity resolves in context: the same host repeatedly, or one paired with a local config change, is an agent being silenced rather than a machine being rebooted.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)Agent self-protection: previous run terminated unexpectedly.{0,12}no clean-shutdown marker" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Endpoint Agent Did Not Shut Down Cleanly",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Cloud Instance Metadata Reachable Without a Session Token (IMDSv1)",
    description: "The agent found the instance still answering IMDSv1, where any process that can make an HTTP request — including one driven by a server-side request forgery in an application on the host — can read instance metadata and, if a role is attached, mint credentials for it. IMDSv2's token handshake is what breaks that chain. This is posture rather than an in-progress attack, hence medium, but it is the precondition for one of the most-used cloud credential-theft paths there is.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)Cloud posture: .{0,80}IMDSv1 ENABLED" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Credential Access",
    alertTitle: "IMDSv1 Enabled — Instance Metadata Reachable Without a Token",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.005"],
  },
  {
    name: "Endpoint Agent Discarded Security Events",
    description: "An endpoint threw security events away and cannot get them back. The agent counted every drop already, but on three of its four drop paths the number only ever reached the agent's own stdout — the server, and therefore the ingest accounting, never learned those events existed. That matters more than an ordinary health warning: server-side accounting reconciles what ARRIVED, so a loss that happens before the POST is invisible to it, and a soak can report a clean run while endpoints quietly discard events. Fires on all four causes — a spool that could not be written, a full in-memory queue with no spool behind it, the spool cap being reached, and the cap being lowered at runtime — plus the delivery-restored summary, which is the one report guaranteed to arrive because it is sent the moment the link is healthy again.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\\d+ events? (were |was )?discarded and unrecoverable" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Data Integrity",
    alertTitle: "Endpoint Agent Discarded Security Events — Unrecoverable Log Loss",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1565.001"],
  },
  {
    name: "Endpoint Containment Failed — Host Is Not Isolated",
    description: "A containment action reached the endpoint, the agent tried to apply it, and it did not take. The result was recorded in agent_actions and nothing else happened: an analyst reading the offence sees a containment dispatched, with nothing to say the host is still reachable, still talking to its C2, and still able to move laterally. Invariant 681 already forbids the server-side effector from downgrading an unreachable effector to success; this closes the same hole on the agent-executed path, where the outcome comes back from the endpoint rather than from an integration. Anchored on the agent's own wording, and deliberately narrow: only the failed outcome matches, so a containment that worked stays quiet.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)Active response \\S+ -> failed" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Response Failure",
    alertTitle: "Endpoint Containment Failed — the Host Is Still Live",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1489"],
  },
];
