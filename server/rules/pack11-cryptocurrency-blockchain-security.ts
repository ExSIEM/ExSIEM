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
      // Rewritten on real evidence. A hot wallet is drained by ordinary-looking
      // transactions, so the observables are the ones a custody platform computes:
      // an outflow it calls anomalous, a destination address created minutes ago, or
      // the multisig threshold being lowered first -- which is the step that makes
      // the drain possible and the one worth catching.
      { field: "message", operator: "regex", value: "(?i)((hot[\\s_-]?wallet|treasury|exchange[\\s_-]?wallet)[^\\n]{0,60}(drain|swept|emptied|outflow)[^\\n]{0,50}(unusual|anomal|unexpected|[0-9,.]{5,})|(withdraw|transfer)[^\\n]{0,50}hot[\\s_-]?wallet[^\\n]{0,60}(newly[\\s_-]?created|fresh|unknown)[^\\n]{0,30}address|(multisig|multi-?sig)[^\\n]{0,40}(threshold|signer)[^\\n]{0,40}(lower|remov|chang)|private[\\s_-]?key[^\\n]{0,40}(hot[\\s_-]?wallet|custody)[^\\n]{0,40}(export|extract|compromis))" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. A secret scanner states its rule id or detector type. gitleaks writes `rule=ethereum-private-key` and stops.
      { field: "message", operator: "regex", value: "(?i)(private.*key.*wallet.*expose|mnemonic.*seed.*phrase.*expose|crypto.*private.*key.*log|wallet.*seed.*phrase.*log|(?:rule|detector|type|DetectorType)[\\s:=\\\"]{1,4}[^\\n]{0,24}(?:ethereum|bitcoin|solana|crypto)[\\s_-]?(?:wallet[\\s_-]?)?(?:private[\\s_-]?key|seed[\\s_-]?phrase)|CRYPTO_WALLET_SEED_PHRASE|BEGIN[\\s_](?:EC|RSA|OPENSSH)[\\s_]PRIVATE[\\s_]KEY[^\\n]{0,90}(?:wallet|keystore))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Crypto Wallet Private Key Exposure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552"],
  },

  // ── AI/ML System Security ──────────────────────────────────────────────────────
  {
    name: "ML Model Training Data Poisoning",
    description: "Detects attempts to poison machine learning training data to manipulate model behavior.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten, and absorbs "ML Model Poisoning Attack" -- two rules whose
      // patterns shared the branch "training .* data .* poison" verbatim and
      // differed in nothing that mattered. The rewrite keeps the vocabulary but
      // drops the unbounded bridges, adds a backdoored model to the poison
      // targets because the retired rule looked for one, and adds the half that
      // was missing entirely: poisoning is done by writing to a dataset or
      // feature store, so an unauthorised write or a checksum mismatch in
      // MLflow, Weights & Biases, DVC or a SageMaker feature store is the
      // event, well before anyone has the word poison to describe it.
      { field: "message", operator: "regex", value: "(?i)((training[\\s_-]?(data|set|corpus)|dataset|labels?)[^\\n]{0,44}(poison|tamper|backdoor|mislabel|label[\\s_-]?flip|adversarial[\\s_-]?inject|unauthori[sz]ed[\\s_-]?(modif|write|overwrit))|(poison|backdoor)[^\\n]{0,30}(training[\\s_-]?(data|set)|dataset|corpus|classifier|model)|(mlflow|wandb|weights[\\s_-]?(and|&)[\\s_-]?biases|\\bdvc\\b|feature[\\s_-]?store)[^\\n]{0,48}(unauthori[sz]ed|tamper|checksum[\\s_-]?mismatch|hash[\\s_-]?mismatch|overwritten)|data[\\s_-]?poisoning)" },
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
      // Extended while absorbing "Model Inversion Attack Attempt" and
      // "Adversarial Input Attack on ML Model". Model inversion and evasion
      // were already here; membership inference and shadow-model training were
      // not, and they are the two named academic attacks that a defender is
      // most likely to see written out in a research-flavoured alert. Cloning
      // joins the model-verb list for the same reason -- steal, extract and
      // clone are three words for taking the same thing.
      { field: "message", operator: "regex", value: "(?i)(adversarial[\\s_-]{0,3}(example|input|sample|perturbation|patch|noise)|(fast[\\s_-]?gradient|\\bFGSM\\b|\\bPGD\\b|carlini[\\s_-]?wagner|\\bdeepfool|\\bC&W\\b)[^\\n]{0,30}(\\battack|\\bperturb|\\bcraft)|model[\\s_-]?(evasion|extraction|inversion|stealing|clon)|membership[\\s_-]?inference|shadow[\\s_-]?model[^\\n]{0,20}(attack|train)|(\\bconfidence|\\bsoftmax|\\blogit)[^\\n]{0,30}(\\bdrop|\\bcollaps|\\bflip)[^\\n]{0,30}(\\bperturb|adversarial))" },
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
    name: "LLM Prompt Injection Attack",
    description: "Detects prompt injection attacks against LLM-based applications that could bypass security controls or exfiltrate data.",
    ruleType: "pattern_match",
    conditions: [
      // Extended while absorbing "AI Safety Filter Bypass Attempt" and
      // "Adversarial AI Prompt Injection in Business Application". Two gaps
      // came out of that: the jailbreak branch demanded the words prompt, llm
      // or model nearby, so the commonest phrasing of all -- jailbreak followed
      // by a product name -- fell straight through; and the bypass branch knew
      // guardrail and content policy but not the two terms the vendors actually
      // print in a refusal, safety filter and content filter.
      { field: "message", operator: "regex", value: "(?i)(prompt[\\s_-]?injection|jailbreak[^\\n]{0,20}(\\bprompt|\\bllm|\\bmodel|\\bgpt|\\bclaude|\\bgemini|\\bcopilot|\\bai\\b)|(\\bignore|\\bdisregard|\\bforget)[^\\n]{0,40}(\\bprevious|\\bprior|\\babove|\\ball)[^\\n]{0,20}(instruction|\\bprompt|\\bcontext|\\brule)|(\\boverride|\\bbypass)[^\\n]{0,30}(system[\\s_-]?prompt|(safety|content)[\\s_-]?(guideline|filter|polic)|\\bguardrail)|system[\\s_-]?prompt[^\\n]{0,20}(\\bleak|\\bextract|\\breveal|\\boverride|\\bhijack)|\\bDAN\\b[^\\n]{0,20}mode|do anything now)" },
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
  // "Harvest Now Decrypt Later (HNDL) Exfiltration" was WITHDRAWN here. Six wildcard
  // prose chains at critical severity, every one of which required a log to announce
  // an adversary's INTENTION and its time horizon: `harvest.*now.*decrypt.*later`,
  // `quantum.*threat.*traffic.*record`, `nation.*state.*traffic.*harvest`. Nothing
  // emits those words, and nothing could: whether captured ciphertext is being stored
  // against a future cryptanalytic break is not a property of any event. The threshold
  // said 100 in sixty minutes, which is 100 of a record that does not exist.
  //
  // The observable part — somebody copying traffic — is real, and it is two other
  // rules' job. Both were measured in this release and both were failing at it:
  // `Unauthorized Network Tap Detected` asked the switch to call its own mirror
  // session unauthorised, and `Network Sniffer or Packet Capture Running` described a
  // capture by its side effects instead of its command line. A rule for the motive
  // cannot be fixed; those two could be, and were.
  //
  // Declared in RETIRED_RULE_NAMES so the existing rows are withdrawn, not orphaned.
  {
    name: "Weak Cryptography Downgrade for Future Decryption",
    description: "Detects forced downgrade to weak cryptographic algorithms susceptible to quantum decryption.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Schannel states the version and that a downgrade was negotiated; the rule wanted the word forced.
      { field: "message", operator: "regex", value: "(?i)(TLS[^\\n]{0,20}downgrade[^\\n]{0,20}weak|RSA[^\\n]{0,10}512[^\\n]{0,20}forc|DH[^\\n]{0,10}512[^\\n]{0,20}downgrade|crypto[^\\n]{0,20}downgrade[^\\n]{0,20}weak|SSL[^\\n]{0,20}forc[^\\n]{0,20}weak|(?:TLS[\\s_]?1\\.0|SSL[\\s_]?3\\.0)[^\\n]{0,170}(?:downgrade|negotiated)|EXPORT[\\s_](?:cipher|grade))" },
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
      { field: "message", operator: "regex", value: "(?i)(WSL.*network.*exfil|wsl.exe.*curl.*transfer|ubuntu.*windows.*subsystem.*wget.*exfil|WSL2.*bypass.*firewall|linux.*subsystem.*windows.*network.*bypass|wsl.*socat.*exfil|cmd=[^\\n]{0,60}\\bwsl\\b[^\\n]{0,80}\\b(?:curl|wget|scp|rsync|nc|ncat)\\b[^\\n]{0,300}(?:https?://|\\w@[\\w.-]{1,80}:))" },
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
      // Disabling the service, not clearing the log -- 'Log Clearing Detected' already owns event IDs 104/1100/1102, so none of them appear here or the two rules would be one. What is left is service control (sc/net/Set-Service against eventlog or wevtsvc), the start type going to 4, and event 7040 naming the Windows Event Log service. Event 7040 is matched as a bare number rather than behind an "Event ID" prefix, because the Service Control Manager line that carries it does not write one; requiring the service name within 90 characters is what keeps a four-digit number from matching anything else.
      { field: "message", operator: "regex", value: "(?i)((?:sc(?:\\.exe)?[^\\n]{0,20}(?:config|stop|delete)|net(?:\\.exe)?[^\\n]{0,10}stop|Stop-Service|Set-Service)[^\\n]{0,60}\\b(?:eventlog|wevtsvc|Windows Event Log)\\b|\\b(?:eventlog|wevtsvc)\\b[^\\n]{0,50}start(?:up)?[\\s_=-]{0,4}(?:type[\\s_=-]{0,4})?(?:disabled|\\b4\\b)|Services\\\\EventLog[^\\n]{0,40}\\bStart\\b[^\\n]{0,30}(?:0x4|\\b4\\b)|\\b704[05]\\b[^\\n]{0,90}(?:Windows Event Log|EventLog|wevtsvc))" },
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
      // WHAT THIS REPLACED: six prose chains that each needed the log to name
      // the technique — `RDP.*session.*takeover`, `tscon.*session.*hijack`,
      // `noConsentPrompt.*shadow.*RDP`. Sysmon writes a command line, and a
      // command line does not describe itself.
      //
      // ALL THREE REAL FORMS WERE MEASURED MISS against the whole library:
      //
      //   tscon 2 /dest:rdp-tcp#1            attach somebody else's disconnected
      //                                      session — running as SYSTEM this
      //                                      needs no password at all, which is
      //                                      what makes it the classic hijack
      //   mstsc.exe /shadow:3 /noConsentPrompt /control
      //                                      watch and then drive a LIVE session
      //                                      without asking its owner
      //   …\Terminal Services\Shadow = 2      the policy that permits the above
      //                                      without consent: the step before
      //
      // `\\{1,2}` on the registry path because a record that arrives as JSON has
      // its backslashes escaped once more by the time a rule sees the message,
      // and a path written for one spelling misses the other.
      //
      // `mstsc /v:server01` — an ordinary remote desktop connection — and
      // `query session`, which administrators run constantly, are asserted quiet.
      { field: "message", operator: "regex", value: "(?i)(\\btscon(?:\\.exe)?\\b[^\\n]{0,40}/dest:|\\bmstsc(?:\\.exe)?\\b[^\\n]{0,60}/shadow:|/noConsentPrompt\\b|Terminal Services\\\\{1,2}Shadow[^\\n]{0,60}(?:0x0{0,7}[24]\\b|DWORD \\(0x0{0,7}[24]\\)))" },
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
      // EDITF_ATTRIBUTESUBJECTALTNAME2) — in BOTH spellings, because the
      // underscored form is the msPKI constant while certutil, the Certification
      // Authority console and event 4899 ("a Certificate Services template was
      // updated") all write it CamelCase as `EnrolleeSuppliesSubject`. Requiring
      // the underscores meant the rule read the flag's name in documentation and
      // not in the event that turns the flag on, which is the ESC1 SETUP —
      // replayed a 4899 enabling it: MISS. The separators are optional now.
      // the ESC8 relay endpoint certfnsh.asp, and
      // a 4886/4887 request whose SAN names an account the requester is not.
      // Survivor of THREE ADCS rules. "ESC1 - ADCS Template Privilege Escalation"
      // and "ESC8 - ADCS Web Enrollment NTLM Relay" each covered one technique
      // this rule already spanned. Folded in what they had and this did not:
      // PetitPotam coercion, ntlmrelayx against certsrv, and a SubjectAltName
      // carrying a UPN. The ESC8 rule also carried a typo — `[^\n}]` — that
      // silently excluded a closing brace from a gap it never needed to.
      // The `san:upn=` attribute form is folded in explicitly. Matching only
      // `SubjectAltName ... upn=` looked equivalent and was not: a 4886 event
      // writes the lowercase attribute spelling, and the efficacy gate caught the
      // scenario going dark the moment the ESC1 rule was retired.
      { field: "message", operator: "regex", value: "(?i)(\\bcertipy\\b|Certify\\.exe|\\bForgeCert\\b|\\bPassTheCert\\b|\\bPetitPotam\\b|ntlmrelayx[^\\n]{0,30}(adcs|certsrv|http)|EDITF[_\\s-]?ATTRIBUTESUBJECTALTNAME2|ENROLLEE[_\\s-]?SUPPLIES[_\\s-]?SUBJECT|msPKI-Certificate-Name-Flag|certfnsh\\.asp|\\bESC[1-8]\\b[^\\n]{0,40}(template|certificat|AD[\\s_-]?CS|relay|enroll)|certificate[\\s_-]?request[^\\n]{0,80}\\bSAN\\b[^\\n]{0,60}(administrator|domain[\\s_-]?admin|krbtgt)|\\bsan:(upn|dns)=|SubjectAltName[^\\n]{0,40}(upn|userPrincipalName)=)" },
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
    name: "Linux SUID Bit Abuse for Privilege Escalation",
    description: "Detects exploitation of SUID/SGID binaries for local privilege escalation on Linux systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SUID.*privilege.*escalation|SGID.*exploit.*root|suid.*binary.*exploit|find.*-perm.*4000.*exec|SUID.*shell.*spawn|GTFObins.*SUID.*exploit|suid.*bit.*privilege.*escalation|a0=\\\"find\\\"[^\\n]{0,120}\\\"-perm\\\" a\\d=\\\"[-/]?(?:4000|6000|2000|u=s)\\\")" },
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
    name: "Linux Shared Memory Exploitation",
    description: "Detects exploitation of Linux shared memory (shmem/tmpfs) for inter-process communication in malware.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(/dev/shm[^\\n]{0,100}execute|/run/shm[^\\n]{0,100}malicious|shared[^\\n]{0,100}memory[^\\n]{0,100}exploit[^\\n]{0,100}linux|shmem[^\\n]{0,100}shellcode[^\\n]{0,100}exec|tmpfs[^\\n]{0,100}exec[^\\n]{0,100}payload|/dev/shm[^\\n]{0,100}elf[^\\n]{0,100}execute|memfd[^\\n]{0,100}create[^\\n]{0,100}exec|syscall=59 success=yes[^\\n]{0,300}exe=\\\"/(?:dev|run)/shm/)" },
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
      { field: "message", operator: "regex", value: "(?i)(MDM.*policy.*bypass|MDM.*unenroll.*unauthori[sz]ed|mobile.*device.*management.*bypass|MDM.*profile.*remove.*unauthori[sz]ed|corporate.*MDM.*circumvent|device.*management.*bypass.*jailbreak)" },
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
      { field: "message", operator: "regex", value: "(?i)(sinkhole|\\bRPZ\\b|response[\\s_-]?policy[\\s_-]?zone)[^\\n]{0,60}(query|domain|rewrit|block|match)|(query|resolv)[^\\n]{0,40}(blocklist|blacklist|denylist|threat[\\s_-]?feed|IOC)[^\\n]{0,30}(match|hit|block)|(domain|FQDN)[^\\n]{0,30}(matched|listed)[^\\n]{0,30}(feed|intel|IOC|MISP|OTX)|NXDOMAIN[^\\n]{0,30}sinkhol|^\\[Umbrella DNS\\] Blocked [^\\n]{1,255} \\[[^\\]\\n]{0,120}(?:Malware|Command and Control|Phishing|Cryptomining|Newly Seen Domains|Dynamic DNS|DNS Tunneling)" },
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
    description: "A threat-feed integration on the network path matched a destination against an IP blocklist and said so — pfBlockerNG on pfSense, Zeek's intel framework, or a PAN-OS external dynamic list. This is the IP leg of the same trio as `Threat Intel - IOC Hash Match` and `Threat Intel - Malicious Domain Resolution`: the device supplies the verdict, because a firewall record on its own cannot know an address is bad.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED. Six chains that each required the log to narrate
      // the whole finding in English — `known…C2…IP…connect`,
      // `threat…intel…C2…IP…match`, `command…control…IP…blacklist…match`. No
      // product writes a sentence like that, and the rule stood UNTESTED at
      // CRITICAL.
      //
      // IT CANNOT READ ExSIEM'S OWN IOC MATCHER, and that is worth recording
      // because it is the obvious idea. `correlateIOCsWithLogs` in
      // server/threatIntelHub.ts writes an alert row DIRECTLY —
      // `Threat Intel Match: <ip>` — and emits no log event, so nothing in the
      // correlation path ever sees it. The only thing a rule can read here is a
      // device that carried out the lookup itself.
      //
      // SCOPED TO THE INTEGRATIONS NOTHING ELSE CATCHES, deliberately. Probed
      // against six real feed-block lines, `Connection to Known Malware C2
      // Infrastructure` already raised Cisco Firepower's Security Intelligence
      // event, Umbrella's "Command and Control Callback" and a squid deny that
      // names its feed — and raised nothing on these three, which name a LIST
      // rather than a signature or a category:
      //
      //   pfBlockerNG: block,em0,203.0.113.9,443,…,Feodo_Tracker_IPBL,DNSBL,1
      //   zeek: Intel::ADDR … seen.indicator=203.0.113.9 matched=Intel::ADDR
      //   PAN-OS THREAT … "malicious-ip-edl" … block-ip
      //
      // pfSense is the firewall a small business actually runs and pfBlockerNG
      // is how it gets threat feeds at all, so this was a hole in the middle of
      // the product's own market.
      { field: "message", operator: "regex", value: "(?i)(pfblockerng|Intel::(ADDR|SUBNET)|seen\\.indicator|external-dynamic-list|[\"'\\s,=-]edl\\b|\\bEDL[\\s_-]?(block|match|list))" },
      // A VERDICT, not merely the integration's name. This is what separates a
      // match from the same product PASSING traffic on an allow list
      // (`pass,…,Corp_Allowlist,Permit`) and from the Zeek intel file being
      // LOADED rather than matched (`Intel::read_entry … loaded 5000
      // indicators`) — both real lines, both quiet, and both rejected here
      // rather than by a negation.
      { field: "message", operator: "regex", value: "(?i)(\\bblock(ed|ing)?\\b|block-ip|\\bmatch(ed|es)?\\b|\\bdeny\\b|\\bdenied\\b|\\bdrop(ped)?\\b|\\bDNSBL\\b|\\balert\\b)" },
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
    name: "Helm Chart Deploy from Untrusted Registry",
    description: "Detects Helm chart deployments from untrusted or external container registries indicating supply chain risk.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(helm.*install.*untrusted.*registry|helm.*chart.*external.*registry|helm.*deploy.*unauthori[sz]ed.*source|helm.*pull.*unknown.*repo|helm.*chart.*unverified.*source|helm.*install.*public.*registry.*anomaly)" },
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
      { field: "message", operator: "regex", value: "(?i)(slow.*scan.*detect|\\blow\\b.*rate.*\\bport\\b.*scan|stealthy.*recon.*scan|evasive.*scan.*slow|\\blow\\b.*frequency.*\\bport\\b.*probe|slow.*scan.*evade.*detect)" },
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
      { field: "message", operator: "regex", value: "(?i)(P2P[^\\n]{0,100}C2[^\\n]{0,100}detect|bittorrent[^\\n]{0,100}C2[^\\n]{0,100}channel|DHT[^\\n]{0,100}C2[^\\n]{0,100}command|IPFS[^\\n]{0,100}C2[^\\n]{0,100}malware|peer[^\\n]{0,100}to[^\\n]{0,100}peer[^\\n]{0,100}C2|torrent[^\\n]{0,100}protocol[^\\n]{0,100}C2[^\\n]{0,100}detect|P2P[^\\n]{0,100}botnet[^\\n]{0,100}command)" },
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
      // Rewritten. This one counts -- threshold 10 grouped by source -- so the
      // condition has to match a single ordinary event or the counter never
      // advances, and the old chain matched no event at all. It deliberately
      // does NOT match every mDNS query: a Mac emits hundreds an hour and the
      // rule would be noise. The meta-query _services._dns-sd._udp.local is the
      // discriminator, because it asks a network to enumerate every service
      // type it offers and normal clients ask for the one service they want.
      { field: "message", operator: "regex", value: "(?i)(_services\\._dns-sd\\._udp\\.local|(mdns|bonjour|zeroconf|avahi)[^\\n]{0,36}(enumerat|reconnaissance|\\brecon\\b|host[\\s_-]?discovery|service[\\s_-]?scan|sweep)|(nmap|zmap|masscan|bettercap|netdiscover)[^\\n]{0,40}(mdns|dns-sd|5353)|dns-sd[\\s_-]{1,3}-B[\\s_-]{1,3}_services)" },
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
    name: "Play Ransomware Indicators",
    description: "Detects Play ransomware indicators targeting Exchange servers and using custom exfiltration tools.",
    ruleType: "pattern_match",
    conditions: [
      // `play.*ransomware.*detect` and `.play.*file.*extension` waited for a
      // sentence; an endpoint agent writes a path. This reads what Play actually
      // leaves behind: the `.play` extension in a file event, the PlayCrypt name,
      // and Grixba, the group's own information stealer. `.play` is required to
      // sit beside file-event or encryption vocabulary so that `summer.playlist`
      // — where the word boundary after "play" already fails — and any prose
      // about a playbook stay out.
      { field: "message", operator: "regex", value: "(?i)(PlayCrypt|\\bGrixba\\b|Play[\\s_-]?ransomware|\\.play\\b[^\\n]{0,40}(encrypt|renam|extension|ransom)|(encrypt|renam|extension|TargetFilename|FileCreate)[^\\n]{0,60}\\.play\\b)" },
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
      // Rewritten on real evidence, and absorbs "Royal Ransomware Network Discovery" --
      // two prose chains for one family. The observable is the extension appended to
      // every encrypted file and the flags the binary is run with; Royal's partial
      // encryption is driven by -ep, which is why the same run leaves large files
      // only fractionally encrypted. BlackSuit is the same code rebranded.
      //
      // The family name is qualified throughout: a threat-feed catalogue lists it,
      // and so does every bank whose name begins with the word.
      { field: "message", operator: "regex", value: "(?i)(\\.royal(_w)?\\b[^\\n]{0,60}(extension|encrypt|renam|append)|(royal|blacksuit)[^\\n]{0,40}ransom|royal[^\\n]{0,30}\\.exe[^\\n]{0,40}(-id\\b|-ep\\b|-path\\b)|callback[\\s_-]?phish[^\\n]{0,50}royal|royal[^\\n]{0,40}(partial[\\s_-]?encrypt|leak[\\s_-]?site|README\\.TXT))" },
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
    description: "Three shadow-copy enumerations, destructions or backup-share maps inside thirty minutes, from an interactive or unknown parent. A backup product (Veeam, Backup Exec, Acronis, Commvault, NetBackup, the Windows backup engine) and a scheduled task (taskeng/svchost parent) enumerate shadow copies and map the backup share as a matter of routine; counted tenant-wide, three such lines in thirty minutes fired this critical on an attack-free day (threshold false-positive benchmark, 2026-10-13). Those parents are excluded when they run from their installed location — a copy dropped in a user or temp directory is not. Their DESTRUCTIVE commands are still caught by Shadow Copy Deletion and the recovery-destruction rules. Backup IDENTIFICATION is deliberately not read: asking which backups exist is how an administrator checks them.",
    ruleType: "sequence",
    conditions: [
      // TWO SESSIONS FOUND THIS RULE ON THE SAME DAY, FROM THE SAME BENCH FINDING, and
      // this is the merge of both answers. The parent-process exclusion below is the
      // other session's and is kept verbatim, because it is stricter than the one this
      // branch had: it requires the backup product or the task engine to be running
      // FROM ITS INSTALLED LOCATION (Program Files, System32), so a copy of
      // VeeamAgent.exe dropped in a temp directory is not excused. The two branches
      // removed here are this branch's contribution, and both were measured:
      //
      //   Get-ItemProperty.*backup   ANY registry read whose path mentions backup. A
      //                              monitoring script asking when the last backup ran
      //                              matched it — and a PowerShell transcript carries no
      //                              parent at all, so the exclusion below cannot reach
      //                              it. Proven on a parentless record.
      //   wbadmin.*list.*backup      matches no real invocation. Windows Server Backup's
      //                              subcommands are `get versions`, `get items` and
      //                              `get status` — never `list` — so the branch could
      //                              not fire on the product it names, and the spelling
      //                              that WOULD fire is an administrator checking
      //                              backups from a prompt.
      //
      // `net use … backup-server` is KEPT, where an earlier revision of this branch
      // removed it: mapping the backup share from an unknown parent is real
      // reconnaissance, and the routine case carries the task engine as its parent,
      // which the exclusion reads. Removing it would have thrown away a detection the
      // other session had just made sound.
      { field: "message", operator: "regex", value: "(?i)(vssadmin[^\\n]{0,24}list[^\\n]{0,24}shadows|net[^\\n]{0,8}use[^\\n]{0,40}backup[\\s_.-]{0,2}server|wmic[^\\n]{0,24}shadowcopy[^\\n]{0,24}query|vssadmin[^\\n]{0,24}delete[^\\n]{0,24}shadows|bcdedit[^\\n]{0,40}recovery[^\\n]{0,24}delete)" },
      { field: "message", operator: "not_regex", value: "(?i)(?:ParentImage\\W{0,4}|parent=)[A-Za-z]:\\\\(?:Windows\\\\System32\\\\(?:taskeng|svchost|wbengine)|Program Files(?: \\(x86\\))?\\\\[^\\r\\n:\"=]{0,160}\\\\(?:VeeamAgent|Veeam\\.Backup\\.\\w+|VeeamBackupSvc|BackupExec|beremote|Acronis\\w*|cvd|bpbkar|NetBackup\\w*))\\.exe" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Pre-Ransomware Deployment Reconnaissance",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1490"],
  },

  // ── Email Security Advanced ───────────────────────────────────────────────────
  {
    name: "Tenant-Wide External Auto-Forwarding Enabled",
    description:
      "The ORGANISATION-LEVEL switch that permits every mailbox to auto-forward mail outside the company was turned on. Microsoft ships it off, and Google warns about it, because business email compromise uses it: one setting, no inbox rule in anybody's Outlook, and the attacker receives a copy of the whole company's mail. Its sibling 'Email Forwarding Rule Created to External Domain' covers the per-mailbox case; this one is the switch above it.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: six prose chains — `email.*auto.*forward.*external`,
      // `mailbox.*forward.*external.*domain`, `auto-forward.*rule.*outside.*org`
      // — which is analyst vocabulary, not anything a mail platform writes.
      //
      // MEASURED, against the whole library, on the three records that perform
      // this change:
      //
      //   Set-RemoteDomain -Identity Default -AutoForwardEnabled $true
      //   Set-HostedOutboundSpamFilterPolicy -AutoForwardingMode On
      //   CHANGE_EMAIL_SETTING setting=EMAIL_FORWARDING_OUT_OF_DOMAIN value=true
      //
      // The first two raised NOTHING anywhere — not this rule, not the inbox-rule
      // sibling, not the transport-rule rule, which reads `New/Set-TransportRule`
      // and is a different mechanism. The tenant-wide switch was unwatched.
      //
      // The third DID raise an alert, and it was the wrong one: the sibling
      // matched on the bare token `email_forwarding_out_of_domain`, which Google
      // writes both for a USER changing their own forwarding (applicationName
      // `user_accounts`) and inside an ADMIN changing the tenant setting
      // (`CHANGE_EMAIL_SETTING`). An estate-wide policy change was reported as one
      // person's inbox rule. The sibling now excludes the admin form and this rule
      // takes it, so one event raises one alert that names what happened.
      { field: "message", operator: "regex", value: "(?i)((Set-RemoteDomain|Set-TransportConfig|Set-HostedOutboundSpamFilterPolicy|Set-OrganizationConfig)[^\\n]{0,200}AutoForward\\w{0,8}[=:\\s\"']{1,4}\\$?(true|on|automatic|1)\\b|AutoForward(Enabled|ingMode)[=:\\s\"']{1,4}\\$?(true|on|automatic|1)\\b|CHANGE_EMAIL_SETTING[^\\n]{0,100}(EMAIL_FORWARDING_OUT_OF_DOMAIN|AUTOMATIC_FORWARDING)[^\\n]{0,60}(true|enabled|allow)|ENABLE_AUTOMATIC_FORWARDING)" },
      // The DISABLE is the remediation, not the attack, and it is written with
      // the same parameter name. Without this the alert fires on the fix.
      // `NEW_?VALUE` in both spellings, and that underscore is the whole point:
      // Google's JSON writes the parameter as `NEW_VALUE` and this product's
      // parser renders it `newValue`, so a negation written for one spelling is
      // absent for the other — the same escaping-shape trap as the extension
      // rule's backslashes last release, one layer up. Measured on the rendered
      // form, which is what a rule sees.
      { field: "message", operator: "not_regex", value: "(?i)(AutoForward\\w{0,8}[=:\\s\"']{1,4}\\$?(false|off|0|disabled)\\b|Remove-RemoteDomain|NEW[_-]?VALUE[\"':=\\s]{1,4}\"?(false|0)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "Tenant-Wide External Auto-Forwarding Enabled",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1114.003"],
  },
  {
    name: "Email Header Spoofing Detection",
    description: "Detects emails with forged headers failing SPF, DKIM, and DMARC checks, indicating spoofing.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: six prose chains wanting SPF, DKIM and DMARC to
      // appear in one fixed word order with the conclusion attached —
      // `email.*header.*spoof.*detect`, `SPF.*fail.*DKIM.*fail.*DMARC.*reject`.
      // A mail server writes an `Authentication-Results:` header, which states
      // the three results as fields in whatever order the checker ran them:
      //
      //   spf=fail (sender IP is 203.0.113.7) smtp.mailfrom=ceo@contoso.com;
      //   dkim=none header.d=contoso.com; dmarc=fail action=quarantine
      //
      // Measured MISS against the whole library. Three separate conditions
      // rather than one chain, because they are three independent facts and
      // the order is the checker's business.
      //
      // ALL THREE ARE REQUIRED, and that is the discrimination rather than
      // caution. A DMARC failure alone is ordinary: FORWARDED mail breaks SPF
      // while DKIM survives, and a MAILING LIST rewrites the body so DKIM
      // breaks while its own SPF passes. Both are asserted quiet in the gate.
      // Mail that fails all three is mail with no authenticated relationship to
      // the domain it claims — which is what a spoof is.
      { field: "message", operator: "regex", value: "(?i)\\bdmarc\\s*=\\s*fail\\b" },
      { field: "message", operator: "regex", value: "(?i)\\bspf\\s*=\\s*(fail|softfail|none)\\b" },
      { field: "message", operator: "regex", value: "(?i)\\bdkim\\s*=\\s*(fail|none)\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Email Header Spoofing - SPF/DKIM/DMARC Failure",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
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
      // Six prose chains, one of which -- DR.*failover.*triggered.*attack --
      // needed a disaster-recovery system to name the attack that caused it.
      // The SQL branches a first draft added are gone again for two reasons.
      // `Database - Bulk DELETE or DROP Statement` already reads DROP and
      // TRUNCATE, so they would have double-alerted; and they carried the
      // boundary bug this session keeps producing -- \bprod\b does not match
      // prod_customers, because the underscore after prod is a word character,
      // so `DROP DATABASE prod_customers` matched nothing. What is left is the
      // infrastructure destruction nothing else covers, and
      // SkipFinalSnapshot=true is the best branch in the rule: it is the flag
      // that turns a recoverable teardown into an unrecoverable one, and nobody
      // sets it by accident on a production cluster.
      { field: "message", operator: "regex", value: "(?i)(SkipFinalSnapshot[\"'\\s:=]{1,4}true|\\brm\\s+-[rf]{1,2}\\s+/(?:var/lib/(?:mysql|postgresql|mongodb)|data|srv|opt/\\w{1,20}/data)\\b|(?:DeleteDBCluster|DeleteDBInstance|DeleteFileSystem|DeleteBackupVault|DeleteRecoveryPoint|DeleteBucket)\\b[^\\n]{0,90}(?:\\bprod|production)|(?:\\bprod|production)[^\\n]{0,90}(?:DeleteDBCluster|DeleteDBInstance|DeleteFileSystem|DeleteBackupVault|DeleteRecoveryPoint)\\b|(?:DisableKey|ScheduleKeyDeletion)\\b[^\\n]{0,80}(?:\\bprod|PendingWindowInDays))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 2,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "CRITICAL: Business Data Destruction Initiated",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
  },

  // ── SOAR Playbook Trigger Rules ────────────────────────────────────────────────
  {
    name: "Phishing Email Confirmed - Auto-Remediation Trigger",
    description: "Triggers SOAR phishing remediation playbook when a mail security product records a phishing verdict or an automatic purge.",
    ruleType: "pattern_match",
    conditions: [
      // Five of the six branches ended in `confirmed` or `positive` — an
      // analyst's conclusion, not a string any mail product writes. What the
      // products DO write is a verdict field and a remediation action:
      // Defender for Office 365 emits ZAP (zero-hour auto purge) and
      // DeliveryAction, Proofpoint TAP emits a phish verdict,
      // ThreatsAndTypes carries the classification. `.*` chains across all six
      // also made the rule an ordering assertion no vendor honours.
      //
      // A verdict with no action stays quiet on purpose — `ThreatsAndTypes:
      // None` on a delivered message is the normal case, and the phrase
      // "phishing awareness training" is not a detection.
      { field: "message", operator: "regex", value: "(?i)(\\bZAP\\b[^\\n]{0,40}(quarantin|purge|remov)|zero[\\s_-]?hour[\\s_-]?auto[\\s_-]?purge|ThreatsAndTypes[\\s:=\"']{1,4}[^\\n]{0,20}Phish|\\bTAP\\b[^\\n]{0,30}verdict[\\s:=\"']{1,4}phish|verdict[\\s:=\"']{1,4}phish|DeliveryAction[\\s:=\"']{1,4}(Blocked|Quarantine)|phish[\\s_]?confidence[\\s_]?level)" },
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
    description: "Triggers SOAR endpoint isolation playbook when an endpoint security product names a malware family AND records the action it took.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch required the literal word `confirmed`, which no AV or EDR
      // writes. Microsoft Defender's actual line is
      // `Microsoft Defender Antivirus took action ... ThreatName:
      // Trojan:Win32/Wacatac.B!ml Action: Quarantine` — and its
      // `Family:Platform/Name` naming convention matched NOTHING anywhere in
      // the library, so the single most widely deployed endpoint AV was
      // invisible. Confirmed by replaying both Defender formats through the
      // live pipeline: both missed.
      //
      // The coverage could not be folded into `Named Malware Family Reported
      // by Endpoint Security` (pack06): that pattern is already 425 of the 500
      // characters isSafeRegexShape allows, and the naming branch is 167 more.
      //
      // Two ANDed conditions, both about the SAME event: the product NAMED a
      // threat, and the product ACTED. A name with no action is a sandbox
      // opinion (`sandbox verdict=malicious` on a detonation host is routine);
      // an action with no name is a definition update. Only together do they
      // mean an endpoint needs isolating.
      { field: "message", operator: "regex", value: "(?i)(\\b(Trojan|Ransom|Backdoor|Worm|TrojanDownloader|TrojanSpy|VirTool|HackTool|Exploit|PWS|Spyware):(Win32|Win64|MSIL|Script|O97M|HTML|JS|VBS|PowerShell|Linux|AndroidOS)/|threat[\\s_]?name[\\s:=\"']{1,4}\\S|:\\s*\\S{3,60}\\s+FOUND\\b|confidence[\\s_]?level[\\s:=\"']{1,4}malicious|verdict[\\s:=\"']{1,4}malicious)" },
      { field: "message", operator: "regex", value: "(?i)(quarantin|\\bremov(e|ed|al)\\b|\\bclean(ed)?\\b|\\bblocked\\b|mitigat|contained|\\bdeleted\\b|process[\\s_-]?killed|remediat|\\bisolat)" },
      // A HUMAN HAS ALREADY RULED ON THIS ONE. SentinelOne carries
      // analystVerdict alongside threatName and mitigationStatus, and a
      // heuristic detection an analyst marked false_positive still satisfies
      // both lanes above — the FP bench caught exactly that, on a decoy written
      // for a different rule. Isolating an endpoint over a dismissed detection
      // is the worst kind of noise: it is loud, disruptive, and provably wrong
      // at the moment it fires. Benign/suppressed/allow-listed verdicts get the
      // same treatment for the same reason.
      { field: "message", operator: "not_regex", value: "(?i)((analyst|user)?[\\s_]?verdict[\\s:=\"']{1,4}(false[\\s_-]?positive|benign|undefined)|\\bfalse[\\s_-]?positive\\b|marked[\\s_-]?benign|suppress\\w{0,3}|allow[\\s_-]?list\\w{0,2}|exclusion[\\s_-]?match)" },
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
      // All six branches ended in the word confirmed, so the rule asked the log
      // to have already reached the conclusion it exists to reach. Relaying a
      // VERDICT is not always wrong -- it is wrong when no product emits it.
      // These ones do: Azure AD Identity Protection writes riskState
      // confirmedCompromised as a literal field value, Okta writes
      // user.account.report_suspicious_activity and its ThreatInsight
      // decisions, and both are authoritative about their own tenant. So the
      // rule now reads those fields rather than an English sentence nothing
      // writes.
      { field: "message", operator: "regex", value: "(?i)(riskState[\"'\\s:=]{1,4}confirmedCompromised|riskDetail[\"'\\s:=]{1,4}adminConfirmedUserCompromised|riskLevel\\w{0,12}[\"'\\s:=]{1,4}high[^\\n]{0,100}riskState[\"'\\s:=]{1,4}(?:atRisk|confirmedCompromised)|user\\.account\\.report_suspicious_activity|security\\.threat\\.detected|ThreatInsight[^\\n]{0,60}(?:\\bblock|\\bdeny|malicious)|(?:account[\\s_-]?takeover|\\bATO\\b)[^\\n]{0,50}(?:confirm|verified)\\w{0,4})" },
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
  // `Unauthorized Privileged Access - Revoke Trigger` was retired here.
  //
  // The other four SOAR triggers survive because a product emits a verdict of
  // its own that the trigger can read: Azure AD writes riskState
  // confirmedCompromised, a DLP writes an action next to its policy, Defender
  // writes ThreatName plus Action. There is no equivalent for privileged
  // access — no OS or IdP emits "this sudo was unauthorised", because that
  // judgement needs context the log line does not carry. All five branches
  // required the literal word `confirmed`, so the rule asked the log to have
  // already reached the conclusion the rule exists to reach.
  //
  // The evidence is not lost: `Sudo Privilege Escalation Attempt` (pack14) and
  // `User Added to Admin Group` (pack01) fire on the events themselves. No
  // playbook loses a binding either — checked, and no playbook's `ruleNames`
  // referenced any `SOAR:` title, this one included.

  // ── Deception Technology ──────────────────────────────────────────────────────
  // WITHDRAWN: "Honeynet Traffic - Internal Attacker Detected". Every branch
  // needed a log to say both `honeypot`/`honeynet` AND `internal`, in one of six
  // word orders — `honeypot.*traffic.*internal`, `honeynet.*lateral.*movement.*detect`.
  // Nothing composes that sentence. A firewall line carrying the honeynet as a
  // rule comment (`DENY … DPT=445 comment="honeynet segment"`) was measured
  // against the whole library: it raised "Port Scan - Single Source Hitting Many
  // Destination Ports" and "Firewall Deny Burst From One Source" — both real,
  // both about the traffic — and nothing from this rule. Where the honeypot
  // itself reports the touch, "Honeypot / Canary Token Triggered" owns it at
  // CRITICAL. The internal-versus-external distinction this rule was for is a
  // property of the source address, which every alert already carries.
  {
    name: "DNS Canary Token Resolution",
    description: "Detects resolution of DNS canary tokens embedded in documents, email, or code to detect exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      // Was `DNS.*canary.*token.*resolve`. A canary token is a domain: seeing
      // canarytokens.com or a .canary.tools name in a DNS query IS the event, and
      // no further wording is needed. That is the whole point of the control.
      // NARROWED TO DNS. `(canary|honey)token … (trigger|fired|alert)` is not DNS
      // evidence — it is any canarytoken firing by any channel — so this rule and
      // "Honeypot / Canary Token Triggered" both raised an alert on a single
      // `Canarytoken triggered:` line, measured in one probe run. Two alerts for
      // one event, one of them named for a resolution that never happened. The
      // verbs left are the ones a RESOLVER writes; the token domains stay,
      // because seeing one in a query IS the event and needs no further wording.
      { field: "message", operator: "regex", value: "(?i)(canarytokens?\\.(com|org|net|io)|\\.canary\\.tools\\b|(canary|honey)[\\s_-]?token[^\\n]{0,40}(resolv|\\bquery|\\blookup|\\bdns\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 1,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "DNS Canary Token Triggered - Document/Code Opened",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1071.004"],
  },
  // WITHDRAWN: "Honeyfile Access Detected" — a third rule for the decoy file,
  // beside "Honey File Accessed" in pack03 and "Canary File Accessed - Data
  // Exfiltration Alert" in pack07, all six branches prose. Nothing here was
  // live: not one of them fired on the Windows 4663 against a decoy file that
  // the pack03 rule's literal filename caught. "Honeypot / Canary Token
  // Triggered" is the survivor of all of them.

  // ── Extended Windows Event ID Coverage ────────────────────────────────────────
  {
    name: "Windows EventID 4624 Unusual Logon Type",
    description: "Detects unusual logon types in Event ID 4624 including network clear-text (type 8) and cached interactive (type 11) logons.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\b4624\\b[^\\n]{0,100}LogonType[^\\n]{0,100}8|\\b4624\\b[^\\n]{0,100}LogonType[^\\n]{0,100}11|event[^\\n]{0,100}4624[^\\n]{0,100}network[^\\n]{0,100}cleartext|logon[^\\n]{0,100}type[^\\n]{0,100}8[^\\n]{0,100}cleartext[^\\n]{0,100}network|event[^\\n]{0,100}4624[^\\n]{0,100}cached[^\\n]{0,100}interactive|windows[^\\n]{0,100}logon[^\\n]{0,100}type[^\\n]{0,100}8[^\\n]{0,100}anomaly)" },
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
      { field: "message", operator: "regex", value: "(?i)(\\b4779\\b[^\\n]{0,100}session[^\\n]{0,100}disconnect|event[^\\n]{0,100}4779[^\\n]{0,100}RDP[^\\n]{0,100}disconnect[^\\n]{0,100}anomaly|terminal[^\\n]{0,100}server[^\\n]{0,100}session[^\\n]{0,100}4779[^\\n]{0,100}hijack|RDP[^\\n]{0,100}session[^\\n]{0,100}disconnect[^\\n]{0,100}4779[^\\n]{0,100}suspicious|4779[^\\n]{0,100}reconnect[^\\n]{0,100}different[^\\n]{0,100}user)" },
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
      { field: "message", operator: "regex", value: "(?i)(\\b5145\\b[^\\n]{0,100}share[^\\n]{0,100}access|event[^\\n]{0,100}5145[^\\n]{0,100}network[^\\n]{0,100}share|file[^\\n]{0,100}share[^\\n]{0,100}access[^\\n]{0,100}5145[^\\n]{0,100}bulk|5145[^\\n]{0,100}share[^\\n]{0,100}object[^\\n]{0,100}access[^\\n]{0,100}anomaly|network[^\\n]{0,100}share[^\\n]{0,100}access[^\\n]{0,100}5145[^\\n]{0,100}rapid)" },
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
            // Survivor of a name-collision pair found by `npm run rules:names`. The
      // union keeps every alternative both sides had; the twin is retired so one
      // event raises one alert.
      // Absorbed 'VM Escape Attempt Detected', which covered the same technique
      // (T1611, critical, same category) with five prose chains — `vm.*escape`,
      // `hypervisor.*exploit`, `qemu.*exploit`. This rule was already the better
      // build: it reads VMware's real advisory-ID format (VMSA-YYYY-NNNN) and
      // pairs a CVE with hypervisor context instead of hoping for word order.
      // Two things came across in the merge. `exploit` joins escape/breakout as
      // a verb, because a hypervisor advisory says "exploit attempt" far more
      // often than "escape" — without it, retiring the other rule would have
      // cost the `qemu process exploit attempt` shape its only match. And ESXi
      // joins the product list; it is the product name that actually appears in
      // vmkernel logs, where "VMware" frequently does not.
      { field: "message", operator: "regex", value: "(?i)(hypervisor[^\\n]{0,30}(escape|breakout|exploit)|\\bVM[^\\n]{0,20}escape|guest[^\\n]{0,20}to[^\\n]{0,20}host[^\\n]{0,20}escape|(VMware|vSphere|ESXi|KVM|QEMU|VirtualBox|Hyper-V)[^\\n]{0,40}(escape|breakout|exploit)|VMSA-\\d{4}-\\d{4}|CVE-\\d{4}-\\d{4,7}[^\\n]{0,40}(hypervisor|vm[\\s_-]?escape))" },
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
      // THE BARE `ModifySnapshotAttribute` ALTERNATIVE IS GONE. It matched the event
      // name alone, so this rule fired on every permission change on every snapshot
      // — including `createVolumePermission.remove[].group="all"`, somebody taking a
      // public share BACK. Measured, three ModifySnapshotAttribute records (an
      // external grant, a grant to the whole world, and the revocation) fired this
      // rule identically, which is the remediation-false-positive class the healthy-
      // state audit exists for; it could not see it, because the parser surfaced no
      // direction for it to read.
      //
      // The AWS permission change now belongs to `A Disk Image Was Shared Outside
      // This AWS Account`, which reads the direction and the grantee. What stays here
      // is what no other rule covers: a snapshot taken and then MOUNTED somewhere
      // else, and the VMware/vSphere export path, which is the same attack on
      // hardware the small businesses this product serves actually run.
      { field: "message", operator: "regex", value: "(?i)((CreateSnapshot|CopySnapshot|CreateImage)[^\\n]{0,300}(AttachVolume|createVolumePermission|\"add\"|\\bshared|\\brestore)|VM[^\\n]{0,20}snapshot[^\\n]{0,30}(\\bexport|\\bunauthori[sz]|\\bcopy)|(\\bvSphere|\\bVMware)[^\\n]{0,20}(\\bsnapshot|\\bVMDK)[^\\n]{0,30}(\\bexport|\\bclone|\\bdownload)|snapshot[^\\n]{0,20}(\\bmounted|\\battached)[^\\n]{0,30}(\\bdifferent|\\banother|\\bforeign))" },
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
      // WHAT THIS REPLACED. Six prose chains — `ESXi.*ransomware`,
      // `vmware.*ESXi.*mass.*encrypt`, `esxcli.*shutdown.*vm.*bulk.*ransomware`
      // — each waiting for vmkernel or an ESXi shell to narrate a ransomware
      // campaign in English. Probed against four real ESXiArgs-shaped lines, it
      // matched NONE of them, and neither did anything else in the library:
      // one of the most damaging ransomware campaigns of recent years was
      // entirely undetected.
      //
      // The replacement reads the artefacts. `.args` beside a `.vmdk` is the
      // ESXiArgs encryptor's own file; `/vmfs/volumes` with encryption is the
      // datastore being walked; the campaign names are unambiguous on their own.
      //
      // The two shell commands are NOT unambiguous, and that is why they carry a
      // qualifier. `vim-cmd vmsvc/power.off` on one VM and `esxcli vm process
      // kill --type=soft` on a hung guest are what an administrator does on a
      // Tuesday; the attack is doing it to ALL of them, so the branch requires
      // "all", "every", or a two-digit VM count beside the command.
      // AND THE ENCRYPTION STEP ITSELF, which none of the above read. ESXi ships no
      // package manager and no toolchain, so the crews use what is already on the host:
      // `openssl enc` against the flat VMDK, in place. Probed against the real shape —
      // `openssl enc -aes-256-cbc -in /vmfs/volumes/datastore1/prod-dc01/
      // prod-dc01-flat.vmdk -out …/prod-dc01.vmdk.crypt` — and it reached NOTHING, here
      // or anywhere else in the library. The existing artefact branches look close but
      // miss it: the command says `enc`, not `encrypt`, and the output extension is
      // `.crypt` rather than `.args`, 41 characters past the `.vmdk` the branch anchors
      // on.
      //
      // Two things are read now, and both are artefacts rather than judgements: a
      // crypto tool named beside a VMFS path or a virtual disk, and a virtual disk with
      // a ransom extension appended. Nothing legitimate encrypts a running estate's
      // flat disks in place — vSphere's own VM encryption is a vCenter operation that
      // never shells out to openssl, and the host's certificate work (`openssl req`,
      // `openssl x509`) names no datastore, which is what keeps the benign decoy quiet.
      //
      // The mass POWER-OFF loop is deliberately still not read, and this is the second
      // session to decide that. `for v in $(vim-cmd vmsvc/getallvms …); do vim-cmd
      // vmsvc/power.off $v; done` is also exactly how an administrator evacuates a host
      // before patching it, which is why the qualifier below requires "all"/"every" in
      // words and why `Hypervisor Mass Forced VM Termination` counts only `--type=force`
      // kills. Adding `getallvms` as a qualifier at threshold 1 CRITICAL would alert on
      // every maintenance window. What makes the power-off an attack is the encryption
      // that follows, and that is now the thing being read.
      { field: "message", operator: "regex", value: "(?i)(ESXiArgs|Cheerscrypt|/vmfs/volumes/[^\\n]{0,70}(encrypt|\\.args\\b)|\\.vmdk[^\\n]{0,40}(encrypt|\\.args\\b)|encrypt\\w{0,4}[^\\n]{0,40}\\.vmdk\\b|(?:openssl|gpg|7za?|\\bccrypt)\\s[^\\n]{0,60}(?:/vmfs/|\\.vmdk\\b)|\\.vmdk[\\w.]{0,12}\\.(?:crypt|locked|encrypted|enc|ezcrypt|vmdkk)\\b|(esxcli[^\\n]{0,40}vm[\\s_-]?process[\\s_-]?kill|vim-cmd[^\\n]{0,20}vmsvc/power\\.off)[^\\n]{0,60}(\\ball\\b|\\bevery\\b|\\d{2,}[^\\n]{0,12}(VM|virtual))|(ESXi|vSphere)[^\\n]{0,40}ransomware)" },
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
      // Absorbed 'Audit Log Forwarding Stopped', which was the same rule with a
      // different noun. Rewritten on what stops a service rather than a
      // sentence about one: systemd's own Stopped/Main process exited lines,
      // Windows event 7036 naming the agent, and rsyslog announcing its exit.
      // The point of this rule is that an attacker silencing telemetry looks
      // exactly like an agent crashing, so it reads the stop and leaves the
      // intent to a responder.
      { field: "message", operator: "regex", value: "(?i)((?:Stopped|Stopping|Failed to start|Main process exited|Deactivated successfully)[^\\n]{0,80}\\b(?:filebeat|winlogbeat|metricbeat|auditbeat|fluentd|fluent-bit|nxlog|rsyslogd?|syslog-ng|splunkd|SplunkForwarder|wazuh-agent|osqueryd|vector)\\b|\\b(?:filebeat|winlogbeat|fluentd|fluent-bit|nxlog|rsyslogd?|syslog-ng|splunkd|wazuh-agent|osqueryd)\\b[^\\n]{0,70}(?:stopped|exiting on signal|shutting down|service stopped|terminated)|\\b7036\\b[^\\n]{0,80}(?:nxlog|splunk|beat|wazuh|osquery)[^\\n]{0,40}stopped)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Log Integrity",
    alertTitle: "Log Forwarding Agent Stopped - Visibility Lost",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.006"],
  },
  // NOT A RULE: "Audit Log Sequence Gap Detected" was WITHDRAWN in 2.1309.0
  // because its premise cannot be served by a pattern rule at all, which is a
  // different finding from a badly written one.
  //
  // A sequence GAP is not an event. It is an absence, computed by whatever is
  // collecting the logs when it notices a number missing — so no device emits
  // `audit log sequence gap`, and all six branches waited for one to
  // (`log.*continuity.*break`, `sequence.*number.*gap.*audit`). It stood
  // UNTESTED at HIGH.
  //
  // The adjacent things that ARE events are already covered: the log being
  // CLEARED by `Log Clearing Detected` (Windows 1102), the collector stopping by
  // `Linux Auditd Stopped or Disabled`, and the log being shrunk so it rolls
  // over by `Windows Audit Policy Disabled or Weakened`, which gained that
  // branch in the same release. Detecting a genuine gap would mean the ingest
  // pipeline tracking per-source sequence numbers and emitting its own event —
  // real work, and not something a regex over a message can stand in for.
  // See RETIRED_RULE_NAMES.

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
      { field: "message", operator: "regex", value: "(?i)(micro.*segment.*boundary.*violation|zero.*trust.*segment.*cross.*unauthori[sz]ed|ZTNA.*policy.*violation.*segment|micro-segmentation.*deny.*log|workload.*segment.*lateral.*deny|zero.*trust.*segment.*breach)" },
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
      // Survivor of THREE rules for one technique -- IDOR is what OWASP called
      // it before the API Top 10 renamed it BOLA, and the library had a rule
      // for each name plus one more. It counts, so it matches ONE refused
      // object access: a request to a resource path ending in an id, answered
      // 401 or 403. That shape is what probing sequential ids looks like from
      // an access log, and ten of them from one source is the finding.
      { field: "message", operator: "regex", value: "(?i)((?:GET|PUT|PATCH|DELETE)[^\\n]{0,80}/(?:api/)?[a-z_-]{2,24}/(?:[0-9]{1,12}|[0-9a-f]{8}-[0-9a-f]{4})[^\\n]{0,60}\"?\\s{1,2}(?:401|403)\\b|(?:object|resource|record)[\\s_-]?(?:level[\\s_-]?)?authori[sz]ation[^\\n]{0,30}(?:fail|denied|error)|\\bBOLA\\b|\\bIDOR\\b|forbidden[^\\n]{0,40}(?:not the owner|does not (?:own|belong))|(?:user|account|tenant)[\\s_-]?mismatch[^\\n]{0,40}(?:resource|object|record))" },
    ],
    ruleLogic: { threshold: 10, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exploitation",
    alertTitle: "Insecure Direct Object Reference (IDOR) Attack",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Cloud-Native Advanced ─────────────────────────────────────────────────────
  {
    name: "Azure Function App Compromise",
    description: "Detects unauthorized modifications to Azure Function Apps that could enable persistent code execution.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten, and absorbs "Azure Function App Code Injection" -- two rules
      // for one event, both prose, one critical and one high. A Function App is
      // a place to run code with a managed identity attached, which makes
      // overwriting its code a privilege-escalation primitive rather than a
      // deployment. The ARM operations are what the Activity Log carries. Two
      // of them are the interesting ones and neither reads as an attack:
      // listing publishing credentials hands over the deployment password, and
      // enabling SCM basic-auth publishing re-opens the FTP and Kudu path that
      // Microsoft now disables by default. Kudu itself -- the /api/vfs and
      // /api/zipdeploy endpoints on the scm hostname -- is how code is written
      // to one of these without a pipeline anywhere in the picture.
      { field: "message", operator: "regex", value: "(?i)(Microsoft\\.Web/sites/(config/list|publishxml|extensions|functions)[^\\n]{0,20}(action|write|delete)|listPublishingCredentials|publishingCredentialsPolicies[^\\n]{0,30}(write|scm|ftp)|\\.scm\\.azurewebsites\\.net[^\\n]{0,60}(api/(vfs|zipdeploy|command)|DebugConsole)|(function[\\s_-]?app|azure[\\s_-]?function)[^\\n]{0,50}(code|deploy|extension)[^\\n]{0,40}(unauthori[sz]|unexpected|inject|overwrit|tamper))" },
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
      { field: "message", operator: "regex", value: "(?i)(cloud.*run.*unauthori[sz]ed.*deploy|GCP.*cloud.*run.*malicious.*image|cloud.*run.*C2.*endpoint|GCP.*cloud.*run.*abuse|cloud.*run.*crypto.*mine|cloud.*run.*unauthori[sz]ed.*image.*deploy)" },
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
    name: "Cloud API Key Exposed in Public Repository",
    description: "Detects exposure of cloud API keys or access tokens in public code repositories.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. Secret scanners emit a finding with the credential
      // PREFIX in it, and those prefixes are fixed by the issuing provider -- AKIA
      // for an AWS long-term key, ghp_ for a GitHub personal token, xoxb- for a
      // Slack bot token. Matching the prefix shape is what makes this fire on the
      // scanner's output AND on the raw key appearing in a build log.
      // THE BARE AWS KEY-ID BRANCHES ARE GONE, and this is the second rule they
      // broke. `\bAKIA[0-9A-Z]{16}\b` fired on `userIdentity.accessKeyId`, which AWS
      // writes into EVERY CloudTrail event made with a long-term key — and `ASIA…`
      // into every event made with a temporary one. Measured, a plain
      // `DescribeInstances` raised this rule and "Cloud API Keys Exposed in Logs"
      // together: two CRITICALS on a customer's most ordinary cloud record, one of
      // them telling them a key was in a public repository when no repository was
      // involved at all. GuardDuty findings name the key id too, so every IAM
      // finding raised the same pair.
      //
      // The key id is the username half of the credential and is published by
      // design. What belongs in a rule named for a PUBLIC REPOSITORY is evidence
      // that a repository was involved: a secret scanner's finding, or the words of
      // an exposure report. The other prefixes stay bare because they ARE secrets —
      // `ghp_` is a GitHub token, `xoxb-` a Slack bot token, `AIza…` a Google key.
      { field: "message", operator: "regex", value: "(?i)(AIza[0-9A-Za-z_-]{35}|(ghp|gho|ghs|ghu|github_pat)_[0-9A-Za-z_]{22,}|xox[baprs]-[0-9A-Za-z-]{10,}|(secret[\\s_-]?scanning|gitleaks|trufflehog|detect-secrets|git[\\s_-]?secrets)[^\\n]{0,80}(\\bAKIA|aws|azure|\\bgcp\\b|api[\\s_-]?key|token|credential)|(public|external|open)[\\s_-]?(repo\\w{0,7}|gist|bucket)[^\\n]{0,60}(credential|api[\\s_-]?key|secret|access[\\s_-]?key)[^\\n]{0,40}(expos|leak|commit|publish))" },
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
    name: "Database Accepted a Connection from the Public Internet",
    description:
      "A database server authorised a connection whose peer address is on the public internet. A database should be reachable from the application and nothing else; when it answers the open internet, the only thing between the data and everyone is the password. PostgreSQL, MySQL, SQL Server and MongoDB all name the peer in the line where they accept it.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED, and why the rename. Six prose chains —
      // `database.*connection.*non-whitelisted`,
      // `DB.*access.*policy.*violation.*IP` — premised on the log knowing which
      // subnets are approved. NOTHING a SIEM receives knows that: there is no
      // whitelist in a PostgreSQL line, and this product ingests no asset
      // inventory that would supply one. The rule's own premise was unavailable
      // to it, and it fired on nothing.
      //
      // What every one of these servers DOES state is the peer, in the line where
      // the connection is accepted:
      //
      //   postgres: connection authorized: user=app database=payroll host=203.0.113.9
      //   mysqld:   Connect  app@203.0.113.9 on payroll
      //   mongod:   connection accepted ... remote=203.0.113.9:44000
      //   mssql:    Login succeeded for user 'app'. CLIENT: 203.0.113.9
      //
      // MEASURED against the whole library: every one of those raised NOTHING. The
      // only database record that raised anything at all was the FAILED login
      // (`Access denied for user 'root'@'203.0.113.9'`), which `Database Brute
      // Force Attack` took — so an attacker who guessed wrong was detected and one
      // who guessed right was not.
      //
      // The mongod line needed the parser fixed in the same commit: `connection
      // accepted` was composed as those two words alone, with the peer reaching
      // the SQL column but never the message.
      { field: "message", operator: "regex", value: "(?i)(connection authorized[^\\n]{0,80}host=|connection accepted[^\\n]{0,60}remote=|\\bConnect\\b[^\\n]{0,20}@|Login succeeded[^\\n]{0,60}CLIENT[:=\\s]|(?:mysql|mariadb|postgres|mongod|sqlservr)[^\\n]{0,40}(?:accepted|authorized|connected)[^\\n]{0,40}\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})" },
      { field: "message", operator: "regex", value: "(?:\\d{1,3}\\.){3}\\d{1,3}" },
      // The same externality test the exposed-management-interface rule uses: RFC
      // 1918, loopback, link-local and the carrier-grade NAT block (where every
      // mesh VPN also lives) are not the internet. A negation rather than a guess
      // at which public addresses the customer owns, because a record cannot say.
      { field: "message", operator: "not_regex", value: "(?:host=|remote=|CLIENT[:=\\s]|@|\\s)(10\\.|127\\.|192\\.168\\.|169\\.254\\.|100\\.6[4-9]\\.|100\\.[7-9]\\d\\.|100\\.1[01]\\d\\.|100\\.12[0-7]\\.|172\\.(1[6-9]|2\\d|3[01])\\.)" },
      // THERE IS NO "REFUSED CONNECTION" NEGATION, and that is deliberate. One was
      // written — excluding `access denied`, `no pg_hba.conf entry`, `login failed`
      // — and removing it again left the whole suite green: every branch of the
      // positive keys on the server ACCEPTING the connection (`connection
      // authorized`, `connection accepted`, `Login succeeded`), so a refusal never
      // reaches it. A condition that cannot be shown to change an outcome is
      // decoration. The refused-connection decoys stay in the gate, where they now
      // prove the positive alone is enough.
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Unauthorized Access",
    alertTitle: "Database Answered the Public Internet",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Redis/Memcached Unauthorized Exposure",
    description: "Detects access to Redis or Memcached instances exposed without authentication, enabling data theft or RCE.",
    ruleType: "pattern_match",
    conditions: [
      // Redis reports its own exposure. "Possible SECURITY ATTACK detected" is the literal line it logs on a cross-protocol request, and DENIED ... protected mode means a non-loopback client reached an instance with no password. A bare NOAUTH is deliberately NOT here: an application with a stale Redis password produces it all day, and this rule is critical.
      { field: "message", operator: "regex", value: "(?i)(Possible SECURITY ATTACK detected[^\\n]{0,90}(?:POST|Host:)[^\\n]{0,60}Redis|\\bDENIED\\b[^\\n]{0,80}protected mode|(?:redis|memcached)[^\\n]{0,50}\\b(?:6379|11211)\\b[^\\n]{0,60}(?:exposed to the internet|publicly (?:exposed|reachable|accessible)|unauthenticated|open to 0\\.0\\.0\\.0|amplif|reflect)|memcached[^\\n]{0,50}\\b(?:stats|get)\\b[^\\n]{0,40}\\bUDP\\b[^\\n]{0,40}amplif)" },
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
      // Absorbs "SOX Financial Record Tampering", a critical prose chain over
      // ground this rule already held on the real artifact. BKPF and BSEG are
      // SAP's journal header and line tables, GL_JE_HEADERS and GL_JE_LINES are
      // Oracle EBS's, and direct DML against any of them is somebody writing to
      // the ledger around the application that is supposed to control who can.
      // One branch of the retired rule had no home and is the most SOX-specific
      // signal there is: a journal entry posted to a CLOSED or already-reported
      // period. Nothing about that line is unauthorised in the access-control
      // sense -- the user has the right, the system permits it -- and it is
      // exactly what restating a filed quarter looks like. Three trims paid for
      // it against the shape gate's 500-character cap, none of them costing a
      // match: GL_JE_ is a prefix that already covers both Oracle tables,
      // back-dating stays in the forward branch only, and segregation of duties
      // is written with spaces by every tool that reports it. A fourth trim
      // removed the bare verb bypass, which the SOX-or-financial branch below
      // already carries in context.
      { field: "message", operator: "regex", value: "(?i)((general[\\s_-]?ledger|journal[\\s_-]?entr|\\bBKPF\\b|\\bBSEG\\b|GL_JE_|trial[\\s_-]?balance|financial[\\s_-]?statement)[^\\n]{0,60}(unauthori[sz]|direct[\\s_-]?(update|delete)|\\bDML\\b|modif|deleted|export|back[\\s_-]?dat|closed[\\s_-]?period|off[\\s_-]?cycle)|(direct[\\s_-]?(update|delete)|\\bDML\\b|unauthori[sz])[^\\n]{0,40}(BKPF|BSEG|GL_JE_|general[\\s_-]?ledger|journal[\\s_-]?entr)|(SOX|financial)[^\\n]{0,30}(data|record)[^\\n]{0,30}(unauthori[sz]|tamper)|segregation of duties[^\\n]{0,24}(violat|conflict))" },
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
      // 2.1141.0: Jenzabar, Workday Student and Campus Nexus arrived from
      // "Student Information System Unauthorized Access", retired in the same
      // release. That rule was rewritten on product names first and only then
      // measured against this one, which already did the same thing — the
      // scenario written for it fired both. Three vendors is what it was worth.
      { field: "message", operator: "regex", value: "(?i)((PowerSchool|Ellucian|Blackbaud|Infinite[\\s_-]?Campus|Skyward|Canvas|Blackboard|Jenzabar|Workday[\\s_-]?Student|Campus[\\s_-]?Nexus)[^\\n]{0,40}(transcript|gradebook|student[\\s_-]?record)[^\\n]{0,40}(unauthori[sz]|bulk|export|\\d{3,}|without)|(transcript|gradebook|student[\\s_-]?record|education[\\s_-]?record)[^\\n]{0,50}(unauthori[sz]|bulk[\\s_-]?export|without[\\s_-]?consent|FERPA)|FERPA[^\\n]{0,30}(violat|breach|unauthori[sz]))" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. The 60-character bound cut the real record in half and the qualifier had to follow the noun. A compliance tool writes NON-COMPLIANT, and CyberArk writes 'undocumented account' BEFORE naming the perimeter.
      { field: "message", operator: "regex", value: "(?i)(CIP-0*(00[2-9]|01[0-4])\\b[^\\n]{0,120}(violat|non-?complian|fail)|(electronic[\\s_-]?security[\\s_-]?perimeter|\\bESP\\b|BES[\\s_-]?Cyber[\\s_-]?(System|Asset)|\\bEACMS\\b|\\bPACS\\b)[^\\n]{0,90}(violat|unauthori[sz]|breach|bypass|undocumented|non-?complian)|(violat|unauthori[sz]ed|undocumented|non-?complian\\w{0,4})[^\\n]{0,90}(electronic[\\s_-]?security[\\s_-]?perimeter|\\bESP-|BES[\\s_-]?Cyber)|NERC[\\s_-]?CIP[^\\n]{0,60}(violat|non-?complian))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Compliance",
    alertTitle: "NERC CIP Critical Infrastructure Violation",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },

  // ── Threat Actor Malware Tools Extended ─────────────────────────────────────
  {
    name: "Empire PowerShell Post-Exploitation",
    description: "Detects PowerShell Empire post-exploitation framework activity on endpoints.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. Empire's agent does not log its own name. Its
      // default C2 profile does though -- the stager and tasking URIs are fixed
      // strings in the framework, and they show up in proxy and web logs. The
      // module invocations are the other half, since an operator running
      // Invoke-Mimikatz through Empire leaves the cmdlet name in script-block logs.
      // 2.1135.0 absorbed "Empire/PowerSploit Post-Exploitation", a dead prose
      // chain that nonetheless named a whole toolkit this rule did not read.
      // Empire ships PowerSploit and the two are used together, so the cmdlet
      // names belong beside the C2 URIs rather than in a second rule that
      // would fire on the same intrusion. Invoke-Mimikatz, Get-GPPPassword and
      // PowerView are exact function names, which is why they need no context.
      { field: "message", operator: "regex", value: "(?i)(\\bInvoke-Empire\\b|\\bEmpireProject\\b|BC[\\s_-]?Security[^\\n]{0,24}Empire|Empire[\\s_-]?(stager|launcher|listener|agent)\\b|\\/admin\\/get\\.php|\\/news\\.php[^\\n]{0,50}(session|SESSIONID)|\\/login\\/process\\.php|(DownloadString|DownloadData)[^\\n]{0,80}(\\/admin\\/get\\.php|\\/login\\/process\\.php|\\/news\\.php)|\\bPowerSploit\\b|\\bInvoke-(?:Mimikatz|TokenManipulation|Shellcode|UserHunter|ReflectivePEInjection)\\b|\\bGet-GPPPassword\\b|\\bPowerView\\b|\\bPowerUp\\b[^\\n]{0,40}(?:escalat|privesc|Invoke-AllChecks))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "PowerShell Empire Post-Exploitation Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1059.001"],
  },

  // ── Network Traffic Analysis Advanced ────────────────────────────────────────
  {
    name: "HTTP Proxy Chain Detected",
    description: "Detects multi-hop HTTP proxy chains used to obscure attacker origin or bypass network controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(proxy[^\\n]{0,100}chain[^\\n]{0,100}multi-hop|X-Forwarded-For[^\\n]{0,100}multiple[^\\n]{0,100}proxy|HTTP[^\\n]{0,100}proxy[^\\n]{0,100}chain[^\\n]{0,100}detect|Via[^\\n]{0,100}header[^\\n]{0,100}multiple[^\\n]{0,100}proxy|multi[^\\n]{0,100}hop[^\\n]{0,100}proxy[^\\n]{0,100}C2|proxy[^\\n]{0,100}chain[^\\n]{0,100}anonymize)" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. The API name alone is the finding, and an EDR writes 'injection via QueueUserAPC' — the rule required QueueUserAPC first.
      // DET-18: QueueUserAPC is ordinary async-completion plumbing inside one process. The API name now
      // counts only aimed at another process (into/target/remote) or beside an injection verdict.
      { field: "message", operator: "regex", value: "(?i)((?:QueueUserAPC|NtQueueApcThread(?:Ex)?)[^\\n]{0,80}(?:\\binto\\b|inject|target(?:ed)?[\\s_]process|remote[\\s_](?:thread|process))|inject[^\\n]{0,40}(?:QueueUserAPC|NtQueueApcThread)|early[\\s_-]?bird[^\\n]{0,30}APC|APC[^\\n]{0,30}inject|inject[^\\n]{0,40}\\bAPC\\b)" },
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
      // Rewritten on real evidence, and the machine-made union of two identical
      // definitions written out by hand. The technique IS the NTFS transaction API
      // sequence -- create a transaction, write the payload into a transacted file,
      // map a SEC_IMAGE section from it, roll the transaction back so nothing ever
      // touched disk. Those API names appear in EDR telemetry; "doppelgang.*evade
      // .*AV" appears nowhere.
      { field: "message", operator: "regex", value: "(?i)(process[\\s_-]?doppelg[\\xe4a]ng|process[\\s_-]?ghosting|NtCreateTransaction|CreateFileTransacted[AW]?|NtRollbackTransaction|NtCreateSection[^\\n]{0,90}SEC_IMAGE|SEC_IMAGE[^\\n]{0,60}(transact|TxF)|\\bTxF\\b[^\\n]{0,30}(inject|hollow|load|section))" },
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
      // Survivor of a pair with "Kernel Driver Exploitation". The union is the
      // driver list: gdrv, dbutil_2_3, mhyprot, RTCore64, WinRing0, iqvw64e,
      // Truesight, viragt64, aswArPot — the signed-but-vulnerable drivers actually
      // used in the wild. A WHQL-signed graphics driver loading stays quiet.
      { field: "message", operator: "regex", value: "(?i)(\\bBYOVD\\b|bring[\\s_-]?your[\\s_-]?own[\\s_-]?vulnerable[\\s_-]?driver|\\bLOLDriver|(gdrv|dbutil_2_3|mhyprot2?|RTCore64|WinRing0|iqvw64e|Truesight|viragt64|aswArPot)\\.sys|vulnerable[\\s_-]?driver[^\\n]{0,40}(load|sign|escalat|exploit)|kernel[\\s_-]?driver[^\\n]{0,40}exploit)" },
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
    description: "Something that is not a browser touched a browser's cookie or saved-password store. A stolen session cookie is the modern way past multi-factor authentication entirely — the attacker never sees the password and never answers a prompt — and every commodity stealer takes the same handful of files.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: six wildcard prose chains, every one of them waiting
      // for the log to state the conclusion — `browser.*cookie.*steal`,
      // `firefox.*cookie.*theft`, `chromium.*cookie.*copy.*unauthorised`,
      // `cookie.*hijack.*chrome.*file`. Sysmon writes an image path and a target
      // filename. It does not write the word "theft", and the rule stood
      // UNTESTED.
      //
      // Read the FILES instead, because the files are the whole technique and
      // they are the same across every stealer: the cookie store, `Local State`
      // (which holds the DPAPI key that decrypts it, and is useless to take
      // without), the saved-password store, and Firefox's key database.
      { field: "message", operator: "regex", value: "(?i)(User Data[\\\\/][^\\n]{0,40}Cookies|[\\\\/]Network[\\\\/]Cookies|cookies\\.sqlite|[\\\\/]Login Data\\b|[\\\\/]Local State\\b|logins\\.json|key[34]\\.db|webappsstore\\.sqlite)" },
      // AND THE WHOLE DISCRIMINATION IS HERE. A browser writes its own cookie
      // store constantly — Sysmon logs a FileCreate for it every session — so
      // the path alone would alert on Chrome being Chrome, all day. What makes
      // it an incident is the image NOT being the browser. A command line that
      // copies the file has no `Image:` at all and so passes this, which is
      // correct: `esentutl /y … Cookies` is nobody's browser.
      { field: "message", operator: "not_regex", value: "(?i)Image:[^\\n]{0,140}[\\\\/](chrome|msedge|firefox|brave|opera|vivaldi|iexplore|chrome_proxy)\\.exe" },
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
      // Rewritten on real evidence. "keepass.*database.*copy" needed those three words
      // in that order; a file-access event writes a PATH, and the vault file names are
      // fixed -- .kdbx for KeePass, .opvault and .agilekeychain for 1Password.
      //
      // The BROWSER credential stores are deliberately not here. logins.json, key4.db
      // and Chromium's "Login Data" belong to "Browser Credential Theft", which reads
      // them alongside the browser name; a first draft claimed them too and the two
      // rules fired together on the same stealer. A browser is not a password manager
      // and the remediation differs -- one is a profile reset, the other is a master
      // password and every secret behind it.
      { field: "message", operator: "regex", value: "(?i)((\\.kdbx|\\.kdb\\b|\\.opvault|\\.agilekeychain|\\.psafe3|Enpass[^\\n]{0,20}\\.walletx?)[^\\n]{0,90}(copy|copied|exfil|upload|archiv|staged|TargetFilename|read by|opened by)|(copy|xcopy|robocopy|Copy-Item|\\btype\\b|curl|scp)\\b[^\\n]{0,90}(\\.kdbx|\\.opvault|\\.psafe3)|(keepass|1password|lastpass|dashlane|enpass|keeper)[^\\n]{0,50}(vault|database)[^\\n]{0,40}(copy|copied|exfil|steal|dump|export))" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. auditd states the watched path and the key the administrator named. A private key being READ is the finding; the rule wanted the words `copy unauthorised`.
      // DET-21: the SSH client reading the user's own key IS an approved login. A read whose kernel-reported
      // exe is ssh / ssh-agent / ssh-add / ssh-keygen / sshd is excluded; any other reader still alerts.
      { field: "message", operator: "regex", value: "(?i)(key[\\s:=\\\"]{1,4}[\\\"']?ssh_key_read|name[\\s:=\\\"]{1,4}[^\\n]{0,3}/[^\\n]{0,60}/\\.ssh/id_(?:rsa|ecdsa|ed25519)\\b|\\.ssh/id_(?:rsa|ecdsa|ed25519)[^\\n]{0,60}(?:exfil|steal|copi|copy|upload)|(?:cat|cp|scp|base64|tar|curl)[^\\n]{0,40}\\.ssh/id_(?:rsa|ecdsa|ed25519)\\b|ssh[^\\n]{0,20}private[^\\n]{0,20}key[^\\n]{0,20}(?:theft|steal|exfil))" },
      { field: "message", operator: "not_regex", value: "(?i)\\bexe[\\s:=]{1,3}\\\"?/usr/(?:local/)?s?bin/(?:ssh|ssh-agent|ssh-add|ssh-keygen|sshd)\\\"?(?:[\\s;,]|$)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "SSH Private Key Theft from Filesystem",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.004"],
  },
  // "OAuth Token Theft via Authorization Code Interception" was WITHDRAWN here, and it
  // is the clearest case of the class: six unbounded chains naming an ATTACK TECHNIQUE
  // — `OAuth.*code.*intercept`, `PKCE.*bypass.*OAuth`, `OAuth.*redirect.*URI.*hijack`,
  // `OAuth.*implicit.*flow.*token.*steal`. An authorization code is intercepted in the
  // browser or on the wire, between two parties neither of which writes a log line to
  // this product; the identity provider sees a successful code redemption and nothing
  // else. There is no record to read, so there is no rule to write.
  //
  // What IS observable, and already owned: a redemption the provider itself flags —
  // `riskEventType: anomalousToken`, `tokenIssuerAnomaly`, `invalid_grant` on a reused
  // refresh token — which `OAuth Token Abuse - Refresh Token Reuse` reads. Deliberately
  // NOT replaced with a rule on `AADSTS50011` (redirect URI mismatch): that is what a
  // developer sees all day while configuring an app, and it would be an alert cannon.
  // Declared in RETIRED_RULE_NAMES.
];
