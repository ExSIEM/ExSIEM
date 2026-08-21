/**
 * ExSIEM Out-of-Box Rules — pack 11 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK11: SeedRule[] = [
  // ── Cryptocurrency & Blockchain Security ──────────────────────────────────────
  {
    name: "Crypto Exchange Hot Wallet Drain",
    description: "Detects suspicious bulk transfers from cryptocurrency exchange hot wallets indicating theft or insider attack.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(hot.*wallet.*bulk.*transfer|crypto.*exchange.*drain|wallet.*unauthorized.*transfer.*large|exchange.*hot.*wallet.*anomaly|crypto.*withdrawal.*anomaly.*large|wallet.*drain.*detected)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Financial Crime",
    alertTitle: "Crypto Exchange Hot Wallet Drain Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },
  {
    name: "Smart Contract Reentrancy Attack",
    description: "Detects reentrancy attack patterns against smart contracts that can drain contract funds.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(reentrancy.*attack.*smart.*contract|smart.*contract.*drain.*reentrancy|DeFi.*reentrancy.*exploit|ETH.*smart.*contract.*reentrancy|solidity.*reentrancy.*vulnerability.*exploit|flash.*loan.*reentrancy)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Financial Crime",
    alertTitle: "Smart Contract Reentrancy Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },
  {
    name: "DeFi Flash Loan Attack",
    description: "Detects flash loan attacks against DeFi protocols used to manipulate prices and drain liquidity pools.",
    ruleType: "pattern_match",
    conditions: [
      // Kept the flash-loan wording and added the two things that make it an
      // attack rather than a product feature: the flashLoan( call itself, and
      // oracle or price manipulation against a pool. A flash loan repaid in the
      // same transaction is what the instrument is FOR.
      { field: "message", operator: "regex", value: "(?i)(flash[\\s_-]?loan[^\\n]{0,60}(attack|exploit|drain|manipulat|arbitrage)|(attack|exploit|drain)[^\\n]{0,40}flash[\\s_-]?loan|flashLoan\\(|(oracle|price)[^\\n]{0,30}manipulat\\w{0,4}[^\\n]{0,40}(pool|liquidit|swap))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 2,
    outputSeverity: "critical",
    outputCategory: "Financial Crime",
    alertTitle: "DeFi Flash Loan Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },
  {
    name: "Crypto Wallet Private Key Exposure",
    description: "Detects exposure of cryptocurrency wallet private keys or seed phrases in logs, files, or code repositories.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(private.*key.*wallet.*expose|mnemonic.*seed.*phrase.*expose|crypto.*private.*key.*log|bitcoin.*private.*key.*detect|ethereum.*wallet.*privatekey.*expose|wallet.*seed.*phrase.*log)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Crypto Wallet Private Key Exposure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552"],
  },
  {
    name: "NFT Marketplace Smart Contract Exploit",
    description: "Detects exploitation of NFT marketplace smart contract vulnerabilities for unauthorized asset transfers.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(NFT.*marketplace.*exploit|opensea.*smart.*contract.*exploit|NFT.*unauthorized.*transfer.*bulk|NFT.*contract.*drain|NFT.*signature.*replay|NFT.*marketplace.*vulnerability.*exploit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Financial Crime",
    alertTitle: "NFT Marketplace Smart Contract Exploit",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },

  // ── AI/ML System Security ──────────────────────────────────────────────────────
  {
    name: "ML Model Training Data Poisoning",
    description: "Detects attempts to poison machine learning training data to manipulate model behavior.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(training.*data.*poison|ML.*model.*data.*tamper|dataset.*poisoning.*inject|machine.*learning.*training.*tamper|AI.*model.*backdoor.*inject|training.*set.*manipulate.*anomaly)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Data Manipulation",
    alertTitle: "ML Model Training Data Poisoning Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },
  {
    name: "Adversarial Example Attack Against ML Classifier",
    description: "Detects adversarial input attacks designed to fool ML classifiers, including security controls that use ML.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed "attack", "bypass", "fool" or "evade". The observables
      // are the named methods (FGSM, PGD, Carlini-Wagner, DeepFool), the
      // perturbation itself, model extraction/inversion, and the confidence
      // collapse that accompanies them.
      { field: "message", operator: "regex", value: "(?i)(adversarial[\\s_-]{0,3}(example|input|sample|perturbation|patch|noise)|(fast[\\s_-]?gradient|\\bFGSM\\b|\\bPGD\\b|carlini[\\s_-]?wagner|\\bdeepfool|\\bC&W\\b)[^\\n]{0,30}(\\battack|\\bperturb|\\bcraft)|model[\\s_-]?(evasion|extraction|inversion|stealing)|(\\bconfidence|\\bsoftmax|\\blogit)[^\\n]{0,30}(\\bdrop|\\bcollaps|\\bflip)[^\\n]{0,30}(\\bperturb|adversarial)|query[\\s_-]?budget[^\\n]{0,30}(\\bexhaust|\\bexceed)[^\\n]{0,30}(\\bmodel|\\bclassifier))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Adversarial ML Attack Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "AI Model Inference API Abuse",
    description: "Detects abuse of AI/ML model inference APIs through excessive requests, model extraction, or prompt injection.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AI.*inference.*API.*abuse|LLM.*API.*excessive.*request|model.*extraction.*attack|prompt.*injection.*API|AI.*API.*rate.*limit.*exceed|LLM.*jailbreak.*attempt|GPT.*API.*abuse)" },
    ],
    ruleLogic: { threshold: 1000, groupBy: "src_ip" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Abuse",
    alertTitle: "AI/ML Inference API Abuse Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1596"],
  },
  {
    name: "LLM Prompt Injection Attack",
    description: "Detects prompt injection attacks against LLM-based applications that could bypass security controls or exfiltrate data.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the pair. A prompt that merely mentions the word
      // 'instructions' — 'write installation instructions for the VPN client' —
      // is not an injection; the override phrasing is.
      { field: "message", operator: "regex", value: "(?i)(prompt[\\s_-]?injection|jailbreak[^\\n]{0,20}(\\bprompt|\\bllm|\\bmodel)|(\\bignore|\\bdisregard|\\bforget)[^\\n]{0,40}(\\bprevious|\\bprior|\\babove|\\ball)[^\\n]{0,20}(instruction|\\bprompt|\\bcontext|\\brule)|(\\boverride|\\bbypass)[^\\n]{0,30}(system[\\s_-]?prompt|safety[\\s_-]?guideline|\\bguardrail|content[\\s_-]?polic)|system[\\s_-]?prompt[^\\n]{0,20}(\\bleak|\\bextract|\\breveal|\\boverride|\\bhijack)|\\bDAN\\b[^\\n]{0,20}mode|do anything now)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exploitation",
    alertTitle: "LLM Prompt Injection Attack Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Quantum Computing Threat Preparedness ─────────────────────────────────────
  {
    name: "Harvest Now Decrypt Later (HNDL) Exfiltration",
    description: "Detects large-scale encrypted traffic capture indicating harvest-now-decrypt-later quantum threat operations.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HNDL.*traffic.*capture|harvest.*now.*decrypt.*later|quantum.*threat.*traffic.*record|encrypted.*bulk.*capture.*quantum|large.*scale.*TLS.*capture|nation.*state.*traffic.*harvest)" },
    ],
    ruleLogic: { threshold: 100 },
    timeWindowMinutes: 60,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "Harvest-Now-Decrypt-Later Operation Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1040"],
  },
  {
    name: "Weak Cryptography Downgrade for Future Decryption",
    description: "Detects forced downgrade to weak cryptographic algorithms susceptible to quantum decryption.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(TLS.*downgrade.*weak.*cipher|RSA.*512.*forced|DH.*512.*downgrade|crypto.*downgrade.*weak.*algorithm|SSL.*forced.*weak.*cipher|TLS.*1\\.0.*force.*downgrade)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Cryptographic Downgrade to Quantum-Vulnerable Algorithm",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1600.001"],
  },

  // ── Extended Detection Coverage - Windows Specifics ───────────────────────────
  {
    name: "Windows Subsystem for Linux Network Exfiltration",
    description: "Detects WSL being used to bypass Windows network security controls for data exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(WSL.*network.*exfil|wsl.exe.*curl.*transfer|ubuntu.*windows.*subsystem.*wget.*exfil|WSL2.*bypass.*firewall|linux.*subsystem.*windows.*network.*bypass|wsl.*socat.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "WSL Network Exfiltration Bypass Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Windows Event Log Service Disabled",
    description: "Detects disabling of the Windows Event Log service (wevtsvs/EventLog) to impair security monitoring.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wevtsvc.*disabled|EventLog.*service.*stop|event.*log.*service.*disabled|sc.*stop.*EventLog|net.*stop.*EventLog|service.*wevtsvc.*stop.*cmd|windows.*event.*log.*impair)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Windows Event Log Service Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.002"],
  },
  {
    name: "Windows Installer MSI Abuse",
    description: "Detects abuse of Windows Installer (msiexec) for payload execution or privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(msiexec.*remote.*url.*exec|msiexec.*\\/q.*\\/i.*http|msiexec.*elevation.*bypass|msiexec.*AlwaysInstallElevated|MSI.*transform.*malicious|msiexec.*applocker.*bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Windows Installer (MSI) Abuse for Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1218.007"],
  },
  {
    name: "Windows RDP Shadow Session Hijacking",
    description: "Detects use of RDP shadow sessions to silently monitor or takeover active user sessions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(RDP.*shadow.*session|tscon.*session.*hijack|mstsc.*shadow.*id|remote.*desktop.*shadow.*connect|noConsentPrompt.*shadow.*RDP|RDP.*session.*takeover)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "RDP Shadow Session Hijacking Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1563.002"],
  },
  {
    name: "Active Directory Certificate Services (ADCS) ESC1-8 Abuse",
    description: "Detects exploitation of Active Directory Certificate Services misconfigurations (ESC1-ESC8) for privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      // Was `ADCS.*ESC.*exploit` — no CA writes the word "exploit". Now reads the
      // tooling (certipy, Certify.exe, ForgeCert, PassTheCert), the misconfigured
      // template flags themselves (ENROLLEE_SUPPLIES_SUBJECT,
      // EDITF_ATTRIBUTESUBJECTALTNAME2), the ESC8 relay endpoint certfnsh.asp, and
      // a 4886/4887 request whose SAN names an account the requester is not.
      { field: "message", operator: "regex", value: "(?i)(\\bcertipy\\b|Certify\\.exe|\\bForgeCert\\b|\\bPassTheCert\\b|EDITF_ATTRIBUTESUBJECTALTNAME2|ENROLLEE_SUPPLIES_SUBJECT|msPKI-Certificate-Name-Flag|certfnsh\\.asp|\\bESC[1-8]\\b[^\\n]{0,40}(template|certificat|AD[\\s_-]?CS)|certificate[\\s_-]?request[^\\n]{0,80}\\bSAN\\b[^\\n]{0,60}(administrator|domain[\\s_-]?admin|krbtgt))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "ADCS ESC Certificate Services Abuse",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1649"],
  },

  // ── Linux/Unix Advanced Threats ───────────────────────────────────────────────
  {
    name: "Linux LD_PRELOAD Hijacking",
    description: "Detects use of LD_PRELOAD environment variable to inject malicious shared libraries into processes.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(LD_PRELOAD.*malicious|LD_PRELOAD.*inject|LD_PRELOAD.*hijack|LD_PRELOAD.*\\.so.*suspicious|export.*LD_PRELOAD.*malware|ld_preload.*rootkit))|(?:(LD_PRELOAD.*suspicious|LD_PRELOAD.*malicious.*lib|ld.*preload.*inject.*detect|ld.*preload.*rootkit|LD_PRELOAD.*system.*lib.*override|ld.*preload.*hook.*detect|ld_preload.*hijack))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "LD_PRELOAD Library Injection Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1574.006"],
  },
  {
    name: "Linux SUID Bit Abuse for Privilege Escalation",
    description: "Detects exploitation of SUID/SGID binaries for local privilege escalation on Linux systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SUID.*privilege.*escalation|SGID.*exploit.*root|suid.*binary.*exploit|find.*-perm.*4000.*exec|SUID.*shell.*spawn|GTFObins.*SUID.*exploit|suid.*bit.*privilege.*escalation)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Linux SUID Bit Abuse for Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.001"],
  },
  {
    name: "Linux Cron Job Hijacking",
    description: "Detects modification of cron jobs or crontab files to establish persistence or execute malicious code.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cron.*job.*hijack|crontab.*malicious.*entry|/etc/cron.*unauthorized.*modify|cron.*persistence.*add|crontab.*backdoor|cron.*job.*add.*suspicious|/etc/cron\\.d.*new.*file.*suspicious)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Linux Cron Job Hijacking Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.003"],
  },
  {
    name: "Linux /etc/passwd or /etc/shadow Modification",
    description: "Detects unauthorized modification of /etc/passwd or /etc/shadow files used for local account manipulation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(/etc/passwd.*modified|/etc/shadow.*write|passwd.*file.*unauthorized.*modify|shadow.*file.*tamper|/etc/passwd.*new.*entry|echo.*>>/etc/passwd|adduser.*unauthorized)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Linux /etc/passwd or /etc/shadow Modified",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136.001"],
  },
  {
    name: "Linux Shared Memory Exploitation",
    description: "Detects exploitation of Linux shared memory (shmem/tmpfs) for inter-process communication in malware.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(/dev/shm.*execute|/run/shm.*malicious|shared.*memory.*exploit.*linux|shmem.*shellcode.*exec|tmpfs.*exec.*payload|/dev/shm.*elf.*execute|memfd.*create.*exec)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Linux Shared Memory (shmem) Exploitation",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.004"],
  },

  // ── Mobile Security ───────────────────────────────────────────────────────────
  {
    name: "MDM Policy Bypass Detected",
    description: "Detects attempts to bypass Mobile Device Management policies on corporate devices.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(MDM.*policy.*bypass|MDM.*unenroll.*unauthorized|mobile.*device.*management.*bypass|MDM.*profile.*remove.*unauthorized|corporate.*MDM.*circumvent|device.*management.*bypass.*jailbreak)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "MDM Policy Bypass Attempt Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1629"],
  },
  {
    name: "Mobile App Dynamic Code Loading",
    description: "Detects mobile applications dynamically loading code from remote sources to bypass app store security review.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(mobile.*dynamic.*code.*load|Android.*dynamic.*dex.*load|DexClassLoader.*remote.*url|iOS.*JSPatch.*dynamic.*patch|mobile.*app.*code.*inject.*runtime|android.*code.*download.*exec)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Mobile App Dynamic Code Loading Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1407"],
  },
  {
    name: "Android Accessibility Service Abuse",
    description: "Detects Android malware abusing Accessibility Services for screen reading, keylogging, and UI interaction.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(android.*accessibility.*service.*malware|accessibility.*service.*overlay.*attack|android.*keylog.*accessibility|android.*RAT.*accessibility|android.*banking.*trojan.*accessibility|accessibility.*service.*screen.*read.*malicious)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Android Accessibility Service Abuse by Malware",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1417.001"],
  },

  // ── Threat Intelligence Integration Rules ─────────────────────────────────────
  {
    name: "Known Tor Exit Node Communication",
    description: "Detects network communications to/from known Tor exit nodes indicating anonymized activity.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(tor.*exit.*node.*connect|known.*tor.*IP.*traffic|onion.*routing.*exit.*node|tor.*anonymization.*detect|TOR.*relay.*communication|known.*tor.*network.*IP)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Communication via Tor Exit Node Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1090.003"],
  },
  {
    name: "Bulletproof Hosting Provider Communication",
    description: "Detects network connections to known bulletproof hosting providers commonly used for C2 and malware distribution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(bulletproof.*hosting.*connect|BPH.*provider.*C2|bulletproof.*IP.*communication|known.*BPH.*ASN.*connect|rogue.*hosting.*provider.*traffic|bulletproof.*ISP.*malware)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Bulletproof Hosting Provider Connection Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1583.003"],
  },
  {
    name: "Threat Intel - IOC Hash Match",
    description: "Detects execution of files matching known malware hashes from threat intelligence feeds.",
    ruleType: "pattern_match",
    conditions: [
      // Most branches waited for a product to state a conclusion, so the rule's
      // real coverage was a fraction of its name. Rewritten on what the system
      // records; the verdict branches stay, because a product that genuinely
      // does say it is real evidence.
      { field: "message", operator: "regex", value: "(?i)((sha256|sha1|\\bmd5\\b)[^\\n]{0,80}(match|hit|listed|known[\\s_-]?bad|blocklist|IOC|MISP|VirusTotal)|(VirusTotal|VT)[^\\n]{0,40}\\d{1,3}\\s*/\\s*\\d{2,3}|hash[^\\n]{0,30}(reputation|verdict)[^\\n]{0,30}(malicious|known[\\s_-]?bad)|(MISP|OTX|OpenCTI|ThreatFox)[^\\n]{0,40}(hash|sha256|md5)[^\\n]{0,20}match)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "Threat Intel IOC Hash Match Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },
  {
    name: "Threat Intel - Malicious Domain Resolution",
    description: "Detects DNS resolution of domains matching threat intelligence malicious domain feeds.",
    ruleType: "pattern_match",
    conditions: [
      // Most branches waited for a product to state a conclusion, so the rule's
      // real coverage was a fraction of its name. Rewritten on what the system
      // records; the verdict branches stay, because a product that genuinely
      // does say it is real evidence.
      { field: "message", operator: "regex", value: "(?i)(sinkhole|\\bRPZ\\b|response[\\s_-]?policy[\\s_-]?zone)[^\\n]{0,60}(query|domain|rewrit|block|match)|(query|resolv)[^\\n]{0,40}(blocklist|blacklist|denylist|threat[\\s_-]?feed|IOC)[^\\n]{0,30}(match|hit|block)|(domain|FQDN)[^\\n]{0,30}(matched|listed)[^\\n]{0,30}(feed|intel|IOC|MISP|OTX)|NXDOMAIN[^\\n]{0,30}sinkhol" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Threat Intel Malicious Domain Resolved",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071.004"],
  },
  {
    name: "Threat Intel - Known C2 IP Communication",
    description: "Detects network connections to IP addresses identified as active C2 infrastructure in threat intelligence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(known.*C2.*IP.*connect|threat.*intel.*C2.*IP.*match|IOC.*IP.*C2.*connection|C2.*infrastructure.*IP.*threat.*feed|command.*control.*IP.*blacklist.*match|threat.*feed.*C2.*IP.*traffic)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Known C2 IP Communication via Threat Intel",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },

  // ── Container Orchestration Advanced ─────────────────────────────────────────
  {
    name: "Kubernetes API Server Anonymous Authentication",
    description: "Detects unauthenticated requests to the Kubernetes API server indicating anonymous authentication may be enabled.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(k8s.*API.*anonymous.*auth|kubernetes.*anonymous.*request|k8s.*anonymous.*user.*API.*call|system:anonymous.*API.*server|kubectl.*anonymous.*allowed|kubernetes.*API.*no.*auth)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Misconfiguration",
    alertTitle: "Kubernetes API Server Anonymous Authentication",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Helm Chart Deploy from Untrusted Registry",
    description: "Detects Helm chart deployments from untrusted or external container registries indicating supply chain risk.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(helm.*install.*untrusted.*registry|helm.*chart.*external.*registry|helm.*deploy.*unauthorized.*source|helm.*pull.*unknown.*repo|helm.*chart.*unverified.*source|helm.*install.*public.*registry.*anomaly)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Supply Chain",
    alertTitle: "Helm Chart Deployed from Untrusted Registry",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195"],
  },

  // ── Network Detection Advanced ────────────────────────────────────────────────
  {
    name: "Network Beaconing Pattern Detection",
    description: "Detects regular periodic network connections characteristic of C2 beaconing behavior.",
    ruleType: "aggregation",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(beacon.*interval.*detect|C2.*beacon.*periodic|regular.*interval.*connect.*C2|malware.*beacon.*pattern|network.*beacon.*jitter.*detect|consistent.*interval.*outbound.*connect)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "dst_ip" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Network C2 Beaconing Pattern Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "Low and Slow Network Scan",
    description: "Detects low-and-slow reconnaissance scans designed to evade rate-based detection by spreading probes over time.",
    ruleType: "aggregation",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(slow.*scan.*detect|low.*rate.*port.*scan|stealthy.*recon.*scan|evasive.*scan.*slow|low.*frequency.*port.*probe|slow.*scan.*evade.*detect)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "src_ip" },
    timeWindowMinutes: 1440,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Low-and-Slow Network Reconnaissance Scan",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.001"],
  },
  {
    name: "Peer-to-Peer Protocol Used for C2",
    description: "Detects use of P2P protocols (BitTorrent DHT, IPFS, Freenet) for command and control communications.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(P2P.*C2.*detect|bittorrent.*C2.*channel|DHT.*C2.*command|IPFS.*C2.*malware|peer.*to.*peer.*C2|torrent.*protocol.*C2.*detect|P2P.*botnet.*command)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "P2P Protocol Used for C2 Communication",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1090"],
  },
  {
    name: "Multicast DNS (mDNS) Abuse for Discovery",
    description: "Detects abuse of mDNS/Bonjour for network host discovery in environments where it should be disabled.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(mDNS.*discovery.*scan|bonjour.*recon|mdns.*host.*enum|_services.*_dns-sd.*UDP.*5353|mDNS.*lateral.*discovery|avahi.*daemon.*recon)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "mDNS/Bonjour Network Discovery Abuse",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1046"],
  },

  // ── API Security Advanced ─────────────────────────────────────────────────────
  {
    name: "REST API Mass Assignment Vulnerability Exploitation",
    description: "Detects exploitation of mass assignment vulnerabilities in REST APIs to set unauthorized fields.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(mass.*assignment.*exploit|API.*isAdmin.*true.*inject|role.*privilege.*API.*inject.*body|API.*unauthorized.*field.*set|REST.*mass.*assign.*privesc|API.*body.*admin.*field.*inject)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "REST API Mass Assignment Exploitation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "gRPC Service Enumeration",
    description: "Detects enumeration of gRPC service definitions using reflection or brute-force method discovery.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(grpc.*reflection.*query|grpc.*service.*enum|grpc.*method.*discover|grpc.*list.*services|grpc.*reflection.*API.*abuse|grpc.*server.*reflection.*brute)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "gRPC Service Enumeration Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595"],
  },

  // ── Ransomware-Specific Detection ─────────────────────────────────────────────
  {
    name: "LockBit Ransomware Indicators",
    description: "Detects LockBit ransomware indicators including file extension changes and ransom note creation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(lockbit.*ransomware|\\.lockbit.*extension|LockBit.*ransom.*note|lockbit.*affiliate.*detect|lockbit.*3\\.0.*indicator|lockbit.*black.*indicator|lockbit.*encrypt)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "LockBit Ransomware Activity Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "ALPHV/BlackCat Ransomware Indicators",
    description: "Detects ALPHV (BlackCat) ransomware indicators including the Rust-based payload and triple extortion tactics.",
    ruleType: "pattern_match",
    conditions: [
      // Dropped `.alphv.*extension`: BlackCat randomises the extension per
      // victim, so that branch could never fire. What is constant is the
      // --access-token argument the binary refuses to run without, and the
      // RECOVER-<random>-FILES ransom note.
      { field: "message", operator: "regex", value: "(?i)(\\balphv\\b|blackcat|\\bnoberus\\b|RECOVER-[A-Za-z0-9]{3,12}-FILES|--access-token=[A-Za-z0-9]{20,}|sys\\.exe[^\\n]{0,40}--access-token)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "ALPHV/BlackCat Ransomware Activity Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "Cl0p Ransomware / MOVEit Campaign Indicators",
    description: "Detects Cl0p ransomware indicators including the GoAnywhere and MOVEit exploit-based mass exfiltration campaign.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cl0p.*ransomware|clop.*ransomware.*indicator|cl0p.*MOVEit.*campaign|clop.*GoAnywhere.*exploit|cl0p.*data.*exfil.*leak|\\.cl0p.*file.*extension|clop.*mass.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Cl0p Ransomware Campaign Indicators",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1657"],
  },
  {
    name: "Play Ransomware Indicators",
    description: "Detects Play ransomware indicators targeting Exchange servers and using custom exfiltration tools.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(play.*ransomware.*detect|\\.play.*file.*extension|play.*ransomware.*exchange|play.*ransomware.*indicator|PlayCrypt.*ransomware|play.*group.*exfil.*tool)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Play Ransomware Activity Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "Royal Ransomware Indicators",
    description: "Detects Royal ransomware indicators including callback phishing delivery and partial encryption technique.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(royal.*ransomware.*detect|\\.royal.*file.*extension|royal.*callback.*phish|royal.*ransomware.*indicator|royal.*partial.*encrypt|royal.*cobalt.*strike.*dropper)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Royal Ransomware Activity Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "Ransomware Pre-Deployment Reconnaissance",
    description: "Detects pre-ransomware-deployment reconnaissance activities including shadow copy enumeration and backup identification.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(vssadmin.*list.*shadows|Get-ItemProperty.*backup|net.*use.*backup.*server|wmic.*shadowcopy.*query|wbadmin.*list.*backup|vssadmin.*delete.*shadows|bcdedit.*recovery.*delete)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Pre-Ransomware Deployment Reconnaissance",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1490"],
  },
  {
    name: "Mass File Encryption in Progress",
    description: "Detects ongoing mass file encryption activity indicative of ransomware execution in progress.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(mass.*file.*encrypt|rapid.*file.*extension.*change|bulk.*file.*rename.*encrypt|ransomware.*file.*encrypt.*in.*progress|mass.*\\.enc.*extension|rapid.*file.*modify.*bulk.*encrypt)" },
    ],
    ruleLogic: { threshold: 100 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Mass File Encryption In Progress - Ransomware",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },

  // ── Email Security Advanced ───────────────────────────────────────────────────
  {
    name: "Email Account Takeover - Rule Creation Post-Login",
    description: "Detects email account takeover indicators where inbox rules are immediately created after unusual login.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(email.*login.*unusual.*location.*rule.*create|mailbox.*rule.*post.*unauthorized.*login|email.*account.*compromise.*inbox.*rule|outlook.*rule.*create.*anomalous.*login|ATO.*email.*inbox.*rule)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Account Takeover",
    alertTitle: "Email Account Takeover - Inbox Rule Created Post-Login",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1564.008"],
  },
  {
    name: "Email Auto-Forward to External Domain",
    description: "Detects email auto-forwarding rules configured to external domains, often used in BEC and espionage.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(email.*auto.*forward.*external|mailbox.*forward.*external.*domain|auto-forward.*rule.*outside.*org|email.*redirect.*external.*anomaly|Set-Mailbox.*ForwardingAddress.*external|inbox.*rule.*forward.*personal.*email)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Email Auto-Forward to External Domain Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1114.003"],
  },
  {
    name: "Email Header Spoofing Detection",
    description: "Detects emails with forged headers failing SPF, DKIM, and DMARC checks, indicating spoofing.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SPF.*fail.*DKIM.*fail.*DMARC.*reject|email.*header.*spoof.*detect|from.*header.*domain.*spoof|DMARC.*reject.*spoof|SPF.*softfail.*DKIM.*fail|email.*spoofing.*SPF.*DKIM.*check)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Email Header Spoofing - SPF/DKIM/DMARC Failure",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },
  {
    name: "HTML Smuggling Email Attachment",
    description: "Detects HTML smuggling techniques in email attachments used to bypass email security gateways.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HTML.*smuggling.*attach|html.*email.*blob.*decode|email.*html.*attachment.*smuggle|html.*base64.*blob.*download|HTML.*msSaveOrOpenBlob.*email|html.*smuggl.*payload.*email)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "HTML Smuggling Email Attachment Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1027.006"],
  },

  // ── Physical & Facility Security ─────────────────────────────────────────────
  {
    name: "Unauthorized Data Center Physical Access",
    description: "Detects unauthorized physical access attempts to data centers, server rooms, or restricted areas.",
    ruleType: "pattern_match",
    conditions: [
      // Most branches waited for a product to state a conclusion, so the rule's
      // real coverage was a fraction of its name. Rewritten on what the system
      // records; the verdict branches stay, because a product that genuinely
      // does say it is real evidence.
      // The tailgating branches are deliberately gone. Tailgating anywhere is
      // already one alert from the tailgating rule; a second alert that says the
      // same thing happened at the data centre is a severity opinion, not new
      // evidence. What remains is what this rule alone can see: a REFUSED
      // credential or a FORCED door at a data centre, server room, MDF/IDF or
      // cage.
      { field: "message", operator: "regex", value: "(?i)((badge|card|credential)[^\\n]{0,30}(denied|rejected|invalid|expired|revoked)[^\\n]{0,40}(data[\\s_-]?cent(er|re)|server[\\s_-]?room|\\bMDF\\b|\\bIDF\\b|cage|colo)|(door|access)[^\\n]{0,20}(forced|held[\\s_-]?open|propped|ajar)[^\\n]{0,40}(data[\\s_-]?cent|server[\\s_-]?room|cage))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Physical Security",
    alertTitle: "Unauthorized Data Center Physical Access",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1200"],
  },

  // ── Incident Response Automation Triggers ─────────────────────────────────────
  {
    name: "Critical System Data Destruction Initiated",
    description: "Detects initiation of destructive operations against critical business systems requiring immediate IR response.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(critical.*system.*delete.*bulk|production.*database.*drop.*all|core.*system.*wipe.*initiated|business.*critical.*data.*destroy|production.*data.*delete.*unauthorized|DR.*failover.*triggered.*attack)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 2,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "CRITICAL: Business Data Destruction Initiated",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
  },
  {
    name: "Active Intrusion Confirmed Multi-Stage",
    description: "Detects confirmed active intrusion based on multi-stage attack progression across multiple MITRE tactics.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(initial.*access.*confirmed.*AND.*lateral.*movement|credential.*dump.*AND.*persistence.*establish|privilege.*escalation.*confirmed.*AND.*C2.*active|multi.*stage.*attack.*confirmed|APT.*chain.*confirmed.*active)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "CONFIRMED: Active Multi-Stage Intrusion",
    mitreTactics: ["TA0001", "TA0004", "TA0006", "TA0011"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Ransomware Deployment Kill Switch",
    description: "Detects rapid combination of shadow copy deletion, network share encryption, and ransom note creation.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(vssadmin.*delete.*shadows.*AND.*encrypt|shadow.*copy.*delete.*AND.*ransom.*note|backup.*delete.*AND.*mass.*encrypt|ransom.*note.*create.*AND.*share.*encrypt|wbadmin.*delete.*AND.*mass.*file.*change)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "CRITICAL: Ransomware Kill Switch Sequence Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490", "T1486"],
  },

  // ── SOAR Playbook Trigger Rules ────────────────────────────────────────────────
  {
    name: "Phishing Email Confirmed - Auto-Remediation Trigger",
    description: "Triggers SOAR phishing remediation playbook when a phishing email is confirmed via user report and URL analysis.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(phishing.*email.*confirmed|user.*report.*phishing.*confirmed|email.*URL.*malicious.*confirmed|phishing.*link.*clicked.*user|email.*sandbox.*detonation.*malicious|phishing.*verdict.*positive)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Phishing",
    alertTitle: "SOAR: Phishing Email Confirmed - Trigger Remediation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.001"],
  },
  {
    name: "Malware Infection Confirmed - Isolation Trigger",
    description: "Triggers SOAR endpoint isolation playbook when malware infection is confirmed on an endpoint.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(malware.*confirmed.*endpoint|EDR.*malware.*detect.*confirmed|AV.*positive.*malware.*confirmed|malware.*execution.*confirmed|endpoint.*infection.*confirmed|malware.*sandbox.*detonation.*confirmed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "SOAR: Malware Confirmed - Trigger Endpoint Isolation",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },
  {
    name: "Account Compromise Confirmed - Force Reset Trigger",
    description: "Triggers SOAR account remediation playbook for confirmed account compromises.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(account.*compromise.*confirmed|credential.*theft.*confirmed.*user|account.*takeover.*confirmed|user.*account.*breach.*confirmed|ATO.*confirmed.*credential|compromised.*account.*activity.*confirmed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "critical",
    outputCategory: "Account Takeover",
    alertTitle: "SOAR: Account Compromise - Trigger Force Password Reset",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Data Exfiltration Detected - Block and Investigate Trigger",
    description: "Triggers SOAR data exfiltration containment playbook when confirmed exfiltration is detected.",
    ruleType: "pattern_match",
    conditions: [
      // Was six phrasings of `exfiltration.*confirmed` — the word "confirmed" is
      // an analyst's conclusion, not something a DLP writes. What a DLP writes is
      // an action and a policy: Forcepoint, Netskope, Digital Guardian and
      // Purview all emit block/quarantine next to the policy that fired. An
      // ALLOWED upload under the same policy is the normal case and stays quiet.
      { field: "message", operator: "regex", value: "(?i)((\\bDLP\\b|forcepoint|symantec[\\s_-]?dlp|netskope|digital[\\s_-]?guardian|\\bCASB\\b|purview)[^\\n]{0,80}(action[\\s:=\"']{1,4}(block|quarantine|prevent)|\\bblocked\\b|quarantined)[^\\n]{0,80}(polic|classif|sensitiv|confidential|\\bPII\\b|\\bPCI\\b|\\bPHI\\b)|(exfiltrat\\w{0,4}|data[\\s_-]?loss)[^\\n]{0,40}(block|prevent|quarantin)\\w{0,3})" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "SOAR: Data Exfiltration - Trigger Containment",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1041"],
  },
  {
    name: "Unauthorized Privileged Access - Revoke Trigger",
    description: "Triggers SOAR privileged access revocation playbook for unauthorized privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(unauthorized.*privilege.*escalation.*confirmed|admin.*access.*unauthorized.*confirmed|privilege.*abuse.*confirmed.*revoke|unauthorized.*sudo.*root.*confirmed|privesc.*confirmed.*action.*required)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "SOAR: Unauthorized Privilege Escalation - Revoke Access",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Deception Technology ──────────────────────────────────────────────────────
  {
    name: "Honeypot Credentials Used in Production",
    description: "Detects use of honeypot/canary credentials in production systems indicating credential theft.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(honeypot.*credential.*used|canary.*token.*triggered|honey.*credential.*access.*production|deception.*credential.*active|canary.*file.*accessed|honey.*account.*login.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Honeypot/Canary Credential Used - Active Attacker",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Honeynet Traffic - Internal Attacker Detected",
    description: "Detects traffic to internal honeypots from internal network indicating insider threat or lateral movement.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(honeypot.*traffic.*internal|internal.*honeynet.*probe|honey.*system.*internal.*connect|deception.*asset.*internal.*probe|honeynet.*lateral.*movement.*detect|honeypot.*scan.*internal.*host)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "Internal Honeypot Traffic - Lateral Movement Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1018"],
  },
  {
    name: "DNS Canary Token Resolution",
    description: "Detects resolution of DNS canary tokens embedded in documents, email, or code to detect exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      // Was `DNS.*canary.*token.*resolve`. A canary token is a domain: seeing
      // canarytokens.com or a .canary.tools name in a DNS query IS the event, and
      // no further wording is needed. That is the whole point of the control.
      { field: "message", operator: "regex", value: "(?i)(canarytokens?\\.(com|org|net|io)|\\.canary\\.tools\\b|(canary|honey)[\\s_-]?token[^\\n]{0,40}(resolv|trigger|query|fired|alert))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "DNS Canary Token Triggered - Document/Code Opened",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1071.004"],
  },
  {
    name: "Honeyfile Access Detected",
    description: "Detects access to honeyfiles (fake decoy files) placed in sensitive directories to detect unauthorized access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(honeyfile.*accessed|decoy.*file.*open|honey.*document.*access.*detect|fake.*credential.*file.*open|decoy.*sensitive.*file.*access|honey.*data.*file.*open.*alert)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "high",
    outputCategory: "Unauthorized Access",
    alertTitle: "Honeyfile Accessed - Unauthorized File Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Extended Windows Event ID Coverage ────────────────────────────────────────
  {
    name: "Windows EventID 4624 Unusual Logon Type",
    description: "Detects unusual logon types in Event ID 4624 including network clear-text (type 8) and cached interactive (type 11) logons.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\b4624\\b.*LogonType.*8|\\b4624\\b.*LogonType.*11|event.*4624.*network.*cleartext|logon.*type.*8.*cleartext.*network|event.*4624.*cached.*interactive|windows.*logon.*type.*8.*anomaly)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Unusual Windows Logon Type Detected (EventID 4624)",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Windows EventID 4698 Scheduled Task Created",
    description: "Detects creation of scheduled tasks via Event ID 4698, used for persistence and lateral movement.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4698\\b.*scheduled.*task|event.*4698.*task.*create|scheduled.*task.*created.*4698|windows.*task.*scheduler.*new.*task.*event|4698.*task.*register)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Scheduled Task Created (Windows EventID 4698)",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.005"],
  },
  {
    name: "Windows EventID 4720/4722 Account Created and Enabled",
    description: "Detects rapid account creation and enabling sequences via Event IDs 4720 and 4722, indicating unauthorized account creation.",
    ruleType: "sequence",
    conditions: [
      // This rule claims something SHARPER than "an account was created": created
      // and enabled in one go. Its first branch matched a bare 4720, so it fired
      // alongside the plain account-creation rule on every account ever made and
      // the distinction was lost. It now requires both halves to be present.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4720\\b[^\\n]{0,400}\\b4722\\b|\\b4722\\b[^\\n]{0,400}(?:^|Event\\s?ID\\D{0,4})?4720\\b|4720[^\\n]{0,200}(\\baccount|\\buser)[^\\n]{0,200}(\\benabled|4722)|user[^\\n]{0,20}account[^\\n]{0,20}create[^\\n]{0,40}enable)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "User Account Created and Immediately Enabled (4720/4722)",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136.001"],
  },
  {
    name: "Windows EventID 4767 User Account Unlocked",
    description: "Detects repeated user account unlocking via Event ID 4767 which may indicate credential stuffing aftermath.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\b4767\\b.*account.*unlock|event.*4767.*user.*unlocked|account.*unlocked.*4767.*anomaly|windows.*account.*unlock.*repeated|4767.*unlock.*frequency.*high)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Credential Access",
    alertTitle: "Repeated Account Unlocking Detected (EventID 4767)",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
  {
    name: "Windows EventID 4779 Terminal Server Session Disconnected",
    description: "Detects suspicious patterns in RDP session disconnect events (EventID 4779) indicating session hijacking.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\b4779\\b.*session.*disconnect|event.*4779.*RDP.*disconnect.*anomaly|terminal.*server.*session.*4779.*hijack|RDP.*session.*disconnect.*4779.*suspicious|4779.*reconnect.*different.*user)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Lateral Movement",
    alertTitle: "RDP Session Disconnect Anomaly (EventID 4779)",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1563.002"],
  },
  {
    name: "Windows EventID 5145 Network Share Access Anomaly",
    description: "Detects mass network share access events (EventID 5145) indicating lateral movement or data collection.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\b5145\\b.*share.*access|event.*5145.*network.*share|file.*share.*access.*5145.*bulk|5145.*share.*object.*access.*anomaly|network.*share.*access.*5145.*rapid)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Mass Network Share Access Detected (EventID 5145)",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1039"],
  },

  // ── Virtualization & Hypervisor Security ──────────────────────────────────────
  {
    name: "Hypervisor Escape Attempt",
    description: "Detects attempts to escape from virtual machine hypervisor isolation using VM escape vulnerabilities.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(hypervisor.*escape|VM.*escape.*exploit|VMware.*escape.*detect|KVM.*hypervisor.*exploit|QEMU.*escape.*guest|hypervisor.*guest.*host.*escape|VirtualBox.*escape.*CVE)" },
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
    name: "Virtual Machine Snapshot Abuse for Data Access",
    description: "Detects unauthorized creation or export of VM snapshots that may contain sensitive data.",
    ruleType: "pattern_match",
    conditions: [
            // Needed "unauthorized" or "anomaly" in the log. AWS writes CreateSnapshot
      // and then AttachVolume; VMware writes an export. Neither says the operator
      // lacked authority — that is the SIEM's job. Reading a production disk by
      // snapshotting it and mounting the copy elsewhere leaves exactly that trail,
      // and a nightly backup snapshot with no attach or share stays quiet.
      { field: "message", operator: "regex", value: "(?i)((CreateSnapshot|CopySnapshot|CreateImage|ModifySnapshotAttribute)[^\\n]{0,300}(AttachVolume|createVolumePermission|\"add\"|\\bshared|\\brestore)|VM[^\\n]{0,20}snapshot[^\\n]{0,30}(\\bexport|\\bunauthoriz|\\bcopy)|(\\bvSphere|\\bVMware)[^\\n]{0,20}(\\bsnapshot|\\bVMDK)[^\\n]{0,30}(\\bexport|\\bclone|\\bdownload)|ModifySnapshotAttribute|snapshot[^\\n]{0,20}(\\bmounted|\\battached)[^\\n]{0,30}(\\bdifferent|\\banother|\\bforeign))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Unauthorized VM Snapshot Created or Exported",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "vSphere/ESXi Ransomware Targeting",
    description: "Detects ransomware targeting VMware vSphere and ESXi hypervisors for mass VM encryption.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ESXi.*ransomware|vSphere.*encrypt.*VMs|ESXiArgs.*ransomware|vmware.*ESXi.*mass.*encrypt|ESXi.*vmdk.*encrypt.*ransomware|esxcli.*shutdown.*vm.*bulk.*ransomware)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "ESXi/vSphere Ransomware Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },

  // ── Wireless Security Advanced ────────────────────────────────────────────────
  {
    name: "Rogue Access Point - Evil Twin Attack",
    description: "Detects evil twin rogue access points broadcasting the same SSID as legitimate corporate APs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(evil.*twin.*AP.*detect|rogue.*AP.*same.*SSID|duplicate.*SSID.*different.*BSSID|evil.*twin.*attack.*wireless|WLAN.*SSID.*clone.*detect|rogue.*access.*point.*SSID.*match)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Evil Twin Rogue Access Point Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1557.003"],
  },
  {
    name: "Wi-Fi Deauthentication Attack",
    description: "Detects Wi-Fi deauthentication floods used to force clients to reconnect, enabling credential capture.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(802\\.11.*deauth.*flood|wireless.*deauthentication.*attack|WiFi.*deauth.*frame.*flood|WLAN.*deauth.*DoS|aircrack.*deauth.*detect|wireless.*client.*disconnect.*flood)" },
    ],
    ruleLogic: { threshold: 50 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Network Attack",
    alertTitle: "Wi-Fi Deauthentication Flood Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499"],
  },
  {
    name: "WPA3 Downgrade Attack (Dragonblood)",
    description: "Detects downgrade attacks against WPA3 networks forcing fallback to vulnerable WPA2.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(WPA3.*downgrade.*WPA2|dragonblood.*attack|WPA3.*SAE.*downgrade|802\\.11.*WPA3.*force.*WPA2|wireless.*WPA3.*downgrade.*detect|WPA3.*handshake.*downgrade)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Network Attack",
    alertTitle: "WPA3 Downgrade Attack (Dragonblood) Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1600.001"],
  },
  {
    name: "Bluetooth Low Energy (BLE) Attack",
    description: "Detects BLE attacks including KNOB attacks, spoofing, and unauthorized BLE device pairing.",
    ruleType: "pattern_match",
    conditions: [
      // Most branches waited for a product to state a conclusion, so the rule's
      // real coverage was a fraction of its name. Rewritten on what the system
      // records; the verdict branches stay, because a product that genuinely
      // does say it is real evidence.
      { field: "message", operator: "regex", value: "(?i)(\\bBlueBorne\\b|\\bKNOB\\b[^\\n]{0,20}attack|\\bBLURtooth\\b|\\bSweyntooth\\b|\\bBIAS\\b[^\\n]{0,20}(bluetooth|BLE)|\\bBrakTooth\\b|(BLE|bluetooth)[^\\n]{0,40}(just[\\s_-]?works|pairing[^\\n]{0,20}(no|without)[^\\n]{0,20}MITM|entropy[^\\n]{0,20}(1|2|3)[\\s_-]?byte|key[\\s_-]?negotiation[^\\n]{0,20}downgrade)|(BLE|bluetooth)[^\\n]{0,30}(spoof|impersonat|relay)[^\\n]{0,30}(device|peripheral|beacon))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Network Attack",
    alertTitle: "Bluetooth Low Energy Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1200"],
  },

  // ── Log Source Integrity ──────────────────────────────────────────────────────
  {
    name: "Syslog Source IP Mismatch",
    description: "Detects syslog messages arriving from unexpected IP addresses that may indicate source spoofing.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(syslog.*source.*IP.*mismatch|syslog.*unexpected.*sender|log.*source.*IP.*change|syslog.*sender.*anomaly|log.*source.*not.*registered|unexpected.*syslog.*source)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Log Integrity",
    alertTitle: "Syslog Source IP Mismatch Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.006"],
  },
  {
    name: "Log Forwarding Agent Stopped",
    description: "Detects when log forwarding agents (Filebeat, Fluentd, NXLog) stop sending logs indicating potential tampering.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(filebeat.*stopped|fluentd.*agent.*down|nxlog.*service.*stop|log.*forwarder.*offline|syslog.*agent.*not.*sending|log.*collection.*agent.*failure|winlogbeat.*stopped)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Log Integrity",
    alertTitle: "Log Forwarding Agent Stopped - Visibility Lost",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.006"],
  },
  {
    name: "Audit Log Sequence Gap Detected",
    description: "Detects gaps in audit log sequences indicating log deletion, tampering, or collection failure.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(audit.*log.*sequence.*gap|log.*sequence.*missing|event.*sequence.*gap.*detect|audit.*record.*missing.*gap|log.*continuity.*break|sequence.*number.*gap.*audit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Log Integrity",
    alertTitle: "Audit Log Sequence Gap - Possible Tampering",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.006"],
  },

  // ── Zero Trust Architecture Violations ───────────────────────────────────────
  {
    name: "Zero Trust - Device Posture Check Failed",
    description: "Detects access attempts from devices failing zero trust device posture checks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(device.*posture.*check.*fail|zero.*trust.*device.*posture.*fail|endpoint.*compliance.*check.*fail.*access|device.*health.*attestation.*fail|ZTNA.*device.*posture.*denied|zero.*trust.*device.*non-compliant)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Zero Trust Device Posture Check Failed",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Zero Trust - Micro-Segmentation Boundary Violation",
    description: "Detects traffic crossing zero trust micro-segmentation boundaries without authorization.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(micro.*segment.*boundary.*violation|zero.*trust.*segment.*cross.*unauthorized|ZTNA.*policy.*violation.*segment|micro-segmentation.*deny.*log|workload.*segment.*lateral.*deny|zero.*trust.*segment.*breach)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Zero Trust Micro-Segmentation Boundary Violation",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021"],
  },

  // ── Application Security - OWASP Top 10 Extensions ────────────────────────────
  {
    name: "Insecure Direct Object Reference (IDOR) Attack",
    description: "Detects IDOR attacks where users attempt to access other users' resources by manipulating object IDs.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(IDOR.*attack|insecure.*direct.*object.*reference|unauthorized.*object.*ID.*access|user.*ID.*tamper.*access|object.*reference.*bypass.*authorization|BOLA.*broken.*object.*level.*auth)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exploitation",
    alertTitle: "Insecure Direct Object Reference (IDOR) Attack",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Prototype Pollution Attack in JavaScript",
    description: "Detects prototype pollution attacks against Node.js or client-side JavaScript applications.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(prototype.*pollution.*attack|__proto__.*inject|constructor.*prototype.*tamper|Object\\.prototype.*pollution|prototype.*chain.*inject.*attack|nodejs.*prototype.*pollution.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exploitation",
    alertTitle: "Prototype Pollution Attack Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Cloud-Native Advanced ─────────────────────────────────────────────────────
  {
    name: "AWS Lambda Function Code Injection",
    description: "Detects code injection into AWS Lambda functions to establish persistence or execute malicious code.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(lambda.*function.*code.*inject|AWS.*lambda.*update.*code.*unauthorized|lambda.*function.*malicious.*layer|lambda.*environment.*variable.*inject|AWS.*lambda.*unauthorized.*update|lambda.*trigger.*unauthorized.*add)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "AWS Lambda Function Code Injection",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1525"],
  },
  {
    name: "Azure Function App Compromise",
    description: "Detects unauthorized modifications to Azure Function Apps that could enable persistent code execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(azure.*function.*app.*unauthorized.*deploy|azure.*function.*code.*modify.*anomaly|function.*app.*malicious.*extension|azure.*function.*RBAC.*escalate|function.*app.*trigger.*unauthorized)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Azure Function App Compromise Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1525"],
  },
  {
    name: "GCP Cloud Run Serverless Container Abuse",
    description: "Detects abuse of GCP Cloud Run for malicious compute or as a C2 endpoint.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cloud.*run.*unauthorized.*deploy|GCP.*cloud.*run.*malicious.*image|cloud.*run.*C2.*endpoint|GCP.*cloud.*run.*abuse|cloud.*run.*crypto.*mine|cloud.*run.*unauthorized.*image.*deploy)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "GCP Cloud Run Serverless Abuse Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1610"],
  },
  {
    name: "AWS EC2 Instance Metadata Service v1 Abuse",
    description: "Detects exploitation of EC2 IMDSv1 (without IMDSv2 token requirement) for credential theft via SSRF.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(IMDSv1.*SSRF.*exploit|169\\.254\\.169\\.254.*credential.*steal|EC2.*metadata.*SSRF.*attack|instance.*metadata.*service.*v1.*exploit|aws.*IMDS.*credential.*via.*SSRF|metadata.*endpoint.*credential.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "EC2 IMDSv1 SSRF Credential Theft Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.005"],
  },
  {
    name: "Cloud API Key Exposed in Public Repository",
    description: "Detects exposure of cloud API keys or access tokens in public code repositories.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AWS.*access.*key.*public.*repo|cloud.*API.*key.*github.*expose|azure.*client.*secret.*public.*repo|GCP.*service.*account.*key.*github|cloud.*credential.*leak.*public.*git|API.*key.*exposed.*stackoverflow)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Cloud API Key Exposed in Public Repository",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },

  // ── Database Security Advanced ────────────────────────────────────────────────
  {
    name: "Database Connection from Unexpected Subnet",
    description: "Detects database connection attempts from IP ranges not in the approved whitelist.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(database.*connect.*unexpected.*subnet|DB.*access.*unauthorized.*IP.*range|database.*connection.*non-whitelisted|SQL.*connect.*from.*external.*IP|database.*firewall.*denied.*unexpected|DB.*access.*policy.*violation.*IP)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Unauthorized Access",
    alertTitle: "Database Connection from Unexpected Network",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Redis/Memcached Unauthorized Exposure",
    description: "Detects access to Redis or Memcached instances exposed without authentication, enabling data theft or RCE.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(redis.*no.*auth.*access|redis.*unauthorized.*access|memcached.*exposed.*no.*auth|redis.*FLUSHALL.*unauthorized|redis.*config.*set.*unauthorized|redis.*slaveof.*C2|redis.*exposed.*internet)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Unauthorized Access",
    alertTitle: "Redis/Memcached Unauthorized Access Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── MITRE Pre-ATT&CK / Reconnaissance Extended ────────────────────────────────
  {
    name: "Certificate Transparency Log Mining",
    description: "Detects automated mining of certificate transparency logs to discover organization's subdomains and infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(certificate.*transparency.*mine|CT.*log.*subdomain.*harvest|crt\\.sh.*bulk.*query|certstream.*monitor.*domain|CT.*log.*recon.*subdomain|certificate.*log.*domain.*enum)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "Certificate Transparency Log Mining Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1596.003"],
  },
  {
    name: "Shodan/Censys Infrastructure Scanning",
    description: "Detects evidence that organizational infrastructure has been indexed by Shodan, Censys, or similar internet scanners.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(shodan.*scan.*detect|censys.*scan.*org|shodan.*IP.*index|masscan.*internet.*scan|shodan.*banner.*grab|censys.*TLS.*scan.*org|zoomeye.*scan.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "Internet Scanner (Shodan/Censys) Activity Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.002"],
  },
  {
    name: "Job Posting Intelligence Gathering",
    description: "Detects competitor or threat actor monitoring of job postings to gather intelligence on target technology stack.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(job.*posting.*tech.*stack.*OSINT|career.*page.*scrape.*technology|job.*listing.*monitor.*attacker|tech.*stack.*recon.*job.*board|job.*description.*infrastructure.*intel)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "Job Posting Intelligence Gathering Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1591"],
  },

  // ── Compliance & Regulatory Monitoring ────────────────────────────────────────
  {
    name: "SOX Financial Data Unauthorized Access",
    description: "Detects unauthorized access to financial systems or data regulated by the Sarbanes-Oxley Act (SOX).",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed the log to state a CONCLUSION, so the rule could not
      // fire on a real estate however the attack went. The verdict branches stay
      // — a product that genuinely says this is real evidence — and what the
      // system actually records is added alongside.
      { field: "message", operator: "regex", value: "(?i)((general[\\s_-]?ledger|journal[\\s_-]?entr|\\bBKPF\\b|\\bBSEG\\b|GL_JE_(HEADERS|LINES)|trial[\\s_-]?balance|financial[\\s_-]?statement)[^\\n]{0,60}(unauthoriz|direct[\\s_-]?(update|delete)|\\bDML\\b|modif|deleted|export|bypass)|(direct[\\s_-]?(update|delete)|\\bDML\\b|unauthoriz)[^\\n]{0,40}(BKPF|BSEG|GL_JE_|general[\\s_-]?ledger|journal[\\s_-]?entr)|(SOX|financial)[^\\n]{0,30}(data|record)[^\\n]{0,30}unauthoriz|segregation[\\s_-]?of[\\s_-]?duties[^\\n]{0,24}(violat|conflict))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Compliance",
    alertTitle: "SOX Financial Data Unauthorized Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "FERPA Student Education Record Access Violation",
    description: "Detects unauthorized access to student education records protected by FERPA.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed the log to state a CONCLUSION, so the rule could not
      // fire on a real estate however the attack went. The verdict branches stay
      // — a product that genuinely says this is real evidence — and what the
      // system actually records is added alongside.
      { field: "message", operator: "regex", value: "(?i)((PowerSchool|Ellucian|Blackbaud|Infinite[\\s_-]?Campus|Skyward|Canvas|Blackboard)[^\\n]{0,40}(transcript|gradebook|student[\\s_-]?record)[^\\n]{0,40}(unauthoriz|bulk|export|\\d{3,}|without)|(transcript|gradebook|student[\\s_-]?record|education[\\s_-]?record)[^\\n]{0,50}(unauthoriz|bulk[\\s_-]?export|without[\\s_-]?consent|FERPA)|FERPA[^\\n]{0,30}(violat|breach|unauthoriz))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Compliance",
    alertTitle: "FERPA Student Record Unauthorized Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "NERC CIP Critical Infrastructure Protection Violation",
    description: "Detects violations of NERC CIP requirements for bulk electric system cybersecurity.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed the log to state a CONCLUSION, so the rule could not
      // fire on a real estate however the attack went. The verdict branches stay
      // — a product that genuinely says this is real evidence — and what the
      // system actually records is added alongside.
      { field: "message", operator: "regex", value: "(?i)(CIP-0*(00[2-9]|01[0-4])\\b[^\\n]{0,60}(violat|non-?compliance|fail)|(electronic[\\s_-]?security[\\s_-]?perimeter|\\bESP\\b|BES[\\s_-]?Cyber[\\s_-]?(System|Asset)|\\bEACMS\\b|\\bPACS\\b)[^\\n]{0,50}(violat|unauthoriz|breach|bypass|undocumented)|NERC[\\s_-]?CIP[^\\n]{0,40}(violat|non-?compliance))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Compliance",
    alertTitle: "NERC CIP Critical Infrastructure Violation",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },
  {
    name: "CMMC Cybersecurity Maturity Model Violation",
    description: "Detects activities violating CMMC controls required for defense contractor cybersecurity compliance.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CMMC.*control.*violation|controlled.*unclassified.*info.*breach|CUI.*unauthorized.*access|CMMC.*maturity.*control.*bypass|defense.*contractor.*CUI.*exfil|DFARS.*CUI.*unauthorized)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Compliance",
    alertTitle: "CMMC CUI Handling Violation Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1041"],
  },

  // ── Threat Actor Malware Tools Extended ─────────────────────────────────────
  {
    name: "Cobalt Strike Beacon HTTP/S Communication",
    description: "Detects Cobalt Strike beacon C2 communication patterns over HTTP and HTTPS.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cobalt.*strike.*beacon.*HTTP|CS.*beacon.*profile|malleable.*C2.*profile.*detect|cobalt.*strike.*HTTP.*C2|beacon.*pipe.*cs.*artifact|cobalt.*strike.*teamserver)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Cobalt Strike Beacon HTTP C2 Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071.001"],
  },
  {
    name: "Cobalt Strike Named Pipe Communication",
    description: "Detects Cobalt Strike beacon communication via named pipes used for SMB lateral movement.",
    ruleType: "pattern_match",
    conditions: [
      // The pipe names ARE the signature — that is the whole point of naming
      // them — but every branch demanded the words "cobalt strike" beside them,
      // which only a threat-intel report ever writes. Sysmon writes
      // `PipeName: \postex_ssh_a4f2` and nothing else. Matched now with one or
      // two backslashes, because collectors disagree about escaping.
      { field: "message", operator: "regex", value: "(?i)(cobalt[^\\n]{0,20}strike[^\\n]{0,40}(named\\s?)?pipe|\\\\{1,2}(pipe\\\\{1,2})?(msagent_|postex_|status_|MSSE-|mojo_7\\d{3})|PipeName:?\\s*\\\\{1,2}(msagent_|postex_|status_|MSSE-)|beacon[^\\n]{0,20}named[^\\n]{0,10}pipe|\\bsmb[^\\n]{0,10}beacon\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Cobalt Strike Named Pipe SMB Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.002"],
  },
  {
    name: "Metasploit Meterpreter Session Detected",
    description: "Detects Metasploit Meterpreter session activity including reverse TCP shells and post-exploitation modules.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(meterpreter.*session|metasploit.*reverse.*tcp|msf.*payload.*exec|msfvenom.*payload|meterpreter.*migrate|metasploit.*post.*module.*exec|meterpreter.*getsystem)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Metasploit Meterpreter Session Active",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Empire PowerShell Post-Exploitation",
    description: "Detects PowerShell Empire post-exploitation framework activity on endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(powershell.*empire.*agent|empire.*framework.*detect|empire.*stager.*powershell|BC-Security.*empire|empire.*listener.*connect|powershell.*empire.*module.*exec)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "PowerShell Empire Post-Exploitation Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1059.001"],
  },
  {
    name: "Havoc C2 Framework Detected",
    description: "Detects Havoc open-source C2 framework indicators on endpoints or network traffic.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(havoc.*C2.*detect|havoc.*framework.*daemon|havoc.*agent.*implant|havoc.*teamserver|havoc.*C2.*beacon|HavocFramework.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Havoc C2 Framework Activity Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },

  // ── Network Traffic Analysis Advanced ────────────────────────────────────────
  {
    name: "DNS-over-HTTPS (DoH) Abuse",
    description: "Detects abuse of DNS-over-HTTPS to bypass DNS security controls and perform covert C2 or exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DNS.*over.*HTTPS.*bypass|DoH.*DNS.*security.*bypass|1\\.1\\.1\\.1.*DoH.*C2|8\\.8\\.8\\.8.*DoH.*bypass.*filter|DNS.*over.*HTTPS.*anomaly|encrypted.*DNS.*bypass.*corporate)" },
    ],
    ruleLogic: { threshold: 10 },
    timeWindowMinutes: 15,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "DNS-over-HTTPS Used to Bypass DNS Monitoring",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1071.004"],
  },
  {
    name: "HTTP Proxy Chain Detected",
    description: "Detects multi-hop HTTP proxy chains used to obscure attacker origin or bypass network controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(proxy.*chain.*multi-hop|X-Forwarded-For.*multiple.*proxy|HTTP.*proxy.*chain.*detect|Via.*header.*multiple.*proxy|multi.*hop.*proxy.*C2|proxy.*chain.*anonymize)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Multi-Hop HTTP Proxy Chain Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1090.001"],
  },
  {
    name: "Fast-Flux DNS Infrastructure Detected",
    description: "Detects fast-flux DNS techniques where many IP addresses rapidly rotate, indicating botnet or C2 infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(fast.*flux.*DNS.*detect|DNS.*rapid.*IP.*change.*anomaly|DNS.*TTL.*very.*low.*multiple.*IP|fast.*flux.*botnet.*infrastructure|DNS.*record.*rapid.*rotate.*C2|domain.*fast.*flux.*network)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Fast-Flux DNS C2 Infrastructure Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1568.001"],
  },
  {
    name: "ICMP Tunneling Data Exfiltration",
    description: "Detects data exfiltration via ICMP tunneling where payloads are encoded in ping packets.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ICMP.*tunnel.*detect|icmp.*data.*exfil|ping.*tunnel.*large.*payload|ICMP.*exfiltration|icmp.*non-standard.*payload|ptunnel.*ICMP.*detect|ICMP.*tunnel.*C2)" },
    ],
    ruleLogic: { threshold: 100 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "ICMP Tunneling Data Exfiltration Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "TCP/IP Covert Channel via Flag Manipulation",
    description: "Detects covert channels embedded in TCP header flags or IP header fields for steganographic communication.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(TCP.*covert.*channel.*flag|TCP.*RST.*covert|IP.*ID.*field.*covert|TCP.*urgent.*pointer.*covert|packet.*header.*steganography|TCP.*option.*covert.*channel)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "TCP/IP Header Covert Channel Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Network Traffic Spike to Single Destination",
    description: "Detects sudden traffic volume spikes to a single destination indicating DDoS amplification or bulk exfiltration.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(traffic.*volume.*spike.*single.*dest|bandwidth.*spike.*anomaly|outbound.*traffic.*volume.*anomaly|network.*flow.*spike.*destination|egress.*traffic.*spike.*alert)" },
    ],
    ruleLogic: { threshold: 10000 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Anomalous Activity",
    alertTitle: "Network Traffic Spike to Single Destination",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },

  // ── Endpoint Detection Advanced ───────────────────────────────────────────────
  {
    name: "Process Injection via QueueUserAPC",
    description: "Detects process injection using QueueUserAPC for asynchronous procedure call injection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(QueueUserAPC.*inject|APC.*inject.*process|NtQueueApcThread.*inject|QueueUserAPC.*shellcode|APC.*injection.*detect|earlybird.*APC.*inject)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "QueueUserAPC Process Injection Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055.004"],
  },
  {
    name: "Process Doppelgänging Detected",
    description: "Detects process doppelgänging technique which uses NTFS transactions to evade file scanning.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of 2 rules that all fired on each other's records.
      // A library-wide multiplicity sweep found them: the alert-multiplicity
      // bench only sees rules a SCENARIO reaches, and none of these had one, so
      // 2 rules for one signal cost nothing until the signal arrived. This is
      // the union of the family, at the highest severity any member carried.
      { field: "message", operator: "regex", value: "(?i)(?:(process.*doppelgang|NTFS.*transaction.*process.*inject|transacted.*hollow.*process|NtCreateTransaction.*inject|doppelgang.*evade.*AV|process.*ghosting.*inject))|(?:(process.*doppelgang|NtCreateTransaction.*malicious|NTFS.*transaction.*hollow|doppelgang.*TxF.*inject|process.*doppel.*evade))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Process Doppelgänging Technique Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055.013"],
  },
  {
    name: "Kernel Driver Exploitation (BYOVD)",
    description: "Detects Bring Your Own Vulnerable Driver (BYOVD) attacks loading signed vulnerable drivers for kernel-level access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(BYOVD.*attack|bring.*your.*own.*vulnerable.*driver|vulnerable.*driver.*load.*signed|kernel.*driver.*exploit.*signed|LOLDriver.*exploit|signed.*driver.*exploit.*kernel|gdrv.*sys.*exploit|mhyprot.*exploit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Bring Your Own Vulnerable Driver (BYOVD) Attack",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1068"],
  },
  {
    name: "Windows Token Impersonation/Theft",
    description: "Detects token impersonation and theft used to run processes with stolen user privileges.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(token.*impersonation.*steal|SeImpersonatePrivilege.*exploit|ImpersonateLoggedOnUser.*malicious|token.*theft.*privilege|potato.*attack.*token|PrintSpoofer.*token|juicy.*potato.*token)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Windows Token Impersonation/Theft Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1134"],
  },
  {
    name: "Antivirus Process Tampering",
    description: "Detects attempts to terminate, suspend, or tamper with antivirus/EDR processes to disable security tooling.",
    ruleType: "pattern_match",
    conditions: [
      // The three concrete alternatives named the VENDOR ("taskkill crowdstrike"),
      // but a kill command names the BINARY — `taskkill /F /IM CSFalconService.exe`
      // — so probing a real Sysmon process-create for exactly that matched nothing,
      // here or in any other rule. Killing the EDR agent is the step that makes the
      // rest of an intrusion unobservable, and it was uncovered.
      //
      // Listed by the process/service names the agents actually run under, across
      // the kill verbs an operator has available (taskkill, PowerShell
      // Stop-Process/Stop-Service, sc stop/delete, net stop, wmic … delete).
      // The three concrete alternatives named the VENDOR ("taskkill crowdstrike"),
      // but a kill command names the BINARY — `taskkill /F /IM CSFalconService.exe`
      // — so probing a real Sysmon process-create for exactly that matched nothing,
      // here or in any other rule. Killing the EDR agent is the step that makes the
      // rest of an intrusion unobservable, and it was uncovered.
      //
      // Listed by the process/service names the agents actually run under, across
      // the kill verbs an operator has. Kept under the runtime shape gate's 500-char
      // ceiling on purpose: a first draft ran to 734 chars, which isSafeRegexShape
      // REJECTS, and a rejected regex compiles to nothing — the rule would have
      // shipped enabled and inert, the exact failure this edit set out to fix.
      { field: "message", operator: "regex", value: "(?i)((?:\\btaskkill|stop-(?:\\bprocess|\\bservice)|sc (?:\\bstop|\\bdelete|\\bconfig)|net stop|\\bpskill)[^\\n]{0,120}(?:\\bcsfalcon|\\bcsagent|sentinelagent|\\bcylancesvc|\\bcbdefense|carbonblack|\\bxagt|\\bwindefend|\\bmsmpeng|\\bmssense|\\bsophos|\\bsavservice|\\bmcshield|\\bekrn|\\btmccsf|elastic-agent|\\bosqueryd|\\bwazuh)|EDR.*process.*terminate|antivirus.*service.*stop.*force|security.*process.*tamper)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Antivirus/EDR Process Tampering Attempt",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Endpoint Memory Forensic Evasion",
    description: "Detects techniques to evade memory forensics including heap encryption and string obfuscation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(memory.*forensic.*evade|heap.*encrypt.*malware|string.*obfuscat.*runtime.*decrypt|memory.*scan.*evade.*technique|PE.*header.*erase.*memory|reflective.*load.*erase.*header)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Memory Forensics Evasion Technique Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027"],
  },

  // ── Credential Harvesting Techniques ─────────────────────────────────────────
  {
    name: "Browser Cookie Theft",
    description: "Detects theft of browser session cookies for session hijacking attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(browser.*cookie.*steal|chrome.*cookie.*decrypt.*malware|firefox.*cookie.*theft|chromium.*cookie.*copy.*unauthorized|browser.*session.*cookie.*exfil|cookie.*hijack.*chrome.*file)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Browser Session Cookie Theft Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1539"],
  },
  {
    name: "Windows Credential Manager Dump",
    description: "Detects dumping of Windows Credential Manager stored credentials.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(credential.*manager.*dump|cmdkey.*list.*credential|vaultcmd.*list.*cred|windows.*vault.*dump|CredEnumerate.*API.*call|DPAPI.*credential.*decrypt|credential.*manager.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Windows Credential Manager Dump Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555.004"],
  },
  {
    name: "Password Manager Database Theft",
    description: "Detects attempts to steal password manager databases (KeePass, 1Password, Bitwarden) from endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(keepass.*database.*copy|1password.*vault.*steal|bitwarden.*database.*theft|\\.kdbx.*file.*access.*unauthorized|password.*manager.*db.*copy|lastpass.*vault.*steal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Password Manager Database Theft Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555"],
  },
  {
    name: "SSH Key Theft from Filesystem",
    description: "Detects bulk access to SSH private key files indicating credential theft.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\.ssh.*id_rsa.*copy.*unauthorized|ssh.*private.*key.*steal|\\.ssh.*id_ecdsa.*exfil|ssh.*key.*theft|\\.ssh.*authorized_keys.*bulk.*read|private.*key.*pem.*exfil.*ssh)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "SSH Private Key Theft from Filesystem",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.004"],
  },
  {
    name: "OAuth Token Theft via Authorization Code Interception",
    description: "Detects OAuth authorization code interception and token theft attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(OAuth.*code.*intercept|OAuth.*authorization.*code.*steal|PKCE.*bypass.*OAuth|OAuth.*token.*replay|OAuth.*redirect.*URI.*hijack|OAuth.*implicit.*flow.*token.*steal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "OAuth Authorization Code Interception Attack",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1528"],
  },
];
