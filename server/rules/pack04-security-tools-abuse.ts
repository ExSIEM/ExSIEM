/**
 * ExSIEM Out-of-Box Rules — pack 04 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK04: SeedRule[] = [
  // ── Security Tools Abuse ───────────────────────────────────────────────────
  {
    name: "Legitimate Security Tool Abused for Recon",
    description: "Detects legitimate security tools (Sysinternals, Process Hacker, Wireshark) being used by unexpected processes or users for reconnaissance.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(procdump\\.exe|ProcExp\\.exe|procmon\\.exe|Wireshark\\.exe|tcpdump.*suspicious.*user|NetworkMiner|Process.*Hacker.*unusual)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Security Tool Executed by Suspicious User",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1057"],
  },
  {
    name: "Password Cracking Tool Detected",
    description: "Detects execution of password cracking tools including Hashcat, John the Ripper, and Hydra on endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bhashcat|john.*the.*ripper|hydra.*password|medusa.*brute|THC-Hydra|\\bophcrack|\\bfcrackzip|crack.*password.*tool)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Password Cracking Tool Executed",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.002"],
  },
  {
    name: "Network Sniffer or Packet Capture Running",
    description: "Detects unauthorized network sniffers or packet capture tools running on endpoints.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: `tcpdump.*promiscuous`, `tshark.*capture.*interface`,
      // `wireshark.*live.*capture.*unauthori[sz]ed`, `packet.*sniffer.*detected`,
      // `interface.*promiscuous.*mode`. Three of those five wait for a word no
      // product writes ("unauthorised", "sniffer detected"), and the other two
      // describe a process by its SIDE EFFECTS rather than by its command line. An
      // auditd EXECVE record for a capture does not mention promiscuous mode and does
      // not use the word capture:
      //
      //   type=EXECVE argc=6 a0="tcpdump" a1="-i" a2="eth0" a3="-w" a4="/tmp/cap.pcap"
      //   Process Create: CommandLine: pktmon start --etw -f C:\Users\Public\trace.etl
      //
      // Measured, both reached NOTHING anywhere in the library. The promiscuous
      // artefact, which is real, is already owned by `Unauthorized Network Tap
      // Detected` — so this rule now reads what it is named for: the TOOL, with an
      // argument that means it is actually capturing.
      //
      // `pktmon` and `netsh trace` are in the list because they ship WITH Windows:
      // an attacker on a modern Windows estate does not need to bring a sniffer, and
      // a rule that only knows the third-party tools misses the ones already there.
      { field: "message", operator: "regex", value: "(?i)((\\btcpdump|\\btshark|\\bdumpcap|\\bwindump|\\braw[\\s_-]?cap|\\bnetsniff|\\bngrep)[^\\n]{0,120}(-w\\s|--write|-i\\s|--interface|\\bport\\b|\\bhost\\b|\\bsrc\\b|\\bdst\\b)|\\bpktmon[\\s_-]+(start|filter)|netsh[\\s_-]+trace[\\s_-]+start|\\bWinPcap\\b|\\bnpcap\\b[^\\n]{0,40}(install|load)|\\bwireshark\\b[^\\n]{0,60}(-k\\b|--capture|-i\\s))" },
      // The records that are the tool being ASKED ABOUT rather than run. `tcpdump
      // --version` is what a configuration-management run and every build script
      // does, and it satisfied the clause above on the tool name alone before this
      // was added. A capture that writes nowhere and reads no interface is not a
      // capture.
      { field: "message", operator: "not_regex", value: "(?i)(--version|\\bversion\\b[^\\n]{0,10}$|\\s-h\\b|--help|\\bwhich\\s|\\bwhereis\\s|\\bapt[\\s_-]?(get[\\s_-]?)?install|\\byum[\\s_-]install|\\bdpkg[\\s_-]|\\brpm[\\s_-]-q|man[\\s_-]tcpdump|\\bnot[\\s_-]found)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Unauthorized Network Sniffer Running",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1040"],
  },

  // ── Healthcare IT Specific ─────────────────────────────────────────────────
  {
    name: "HL7 / FHIR API Unauthorized Access",
    description: "Detects unauthorized access to healthcare interoperability APIs (HL7, FHIR) which expose patient health records.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(FHIR[^\\n]{0,100}unauthori[sz]ed|HL7[^\\n]{0,100}access[^\\n]{0,100}denied|patient[^\\n]{0,100}record[^\\n]{0,100}api[^\\n]{0,100}unauthori[sz]ed|FHIR[^\\n]{0,100}bulk[^\\n]{0,100}export[^\\n]{0,100}unauthori[sz]ed|EHR[^\\n]{0,100}api[^\\n]{0,100}anomal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Healthcare API Unauthorized Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1530"],
  },

  // ── Geopolitical / Nation State Indicators ────────────────────────────────
  {
    name: "LOTL Attack Pattern - High Confidence",
    description: "Detects high-confidence Living-off-the-Land (LOTL) attack chains combining multiple native tools in a suspicious sequence.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bwmic|\\bmshta|\\bregsvr32|\\bcertutil|\\bbitsadmin|\\bmsiexec|\\bodbcconf|\\bpcalua)" },
      { field: "message", operator: "regex", value: "(?i)(http.*download|base64.*decode|encoded.*command|\\bIEX|Invoke-Expression|download.*execute)" },
    ],
    ruleLogic: { threshold: 1, sequenceMaxGapMinutes: 5 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "High-Confidence LOTL Attack Chain",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218"],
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
    name: "Threat Actor Attribution Reported by Intelligence Source",
    description: "Detects communication with IP ranges and domains attributed to nation-state threat actors by government and commercial threat intelligence.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed and rewritten, and it absorbs "APT Threat Actor TTP Pattern
      // Detected" -- a rule whose name promised tradecraft and whose pattern
      // was a list of actor NAMES, which is the same thing this one does. Two
      // rules reading bare actor names is one too many, and the new name says
      // what both were actually for: an intelligence source attributing
      // something to a named actor. The old chain here asked for "nation .*
      // state .* ip", which no product writes. What products DO write is the
      // advisory identifier and the actor name. CISA numbers its alerts
      // AA25-nnna, and that is matched as a SHAPE rather than a list, so next
      // year's advisories work without an edit; the same trick covers TA505 and
      // its siblings as TA-plus-three-digits. Actor names are the most reliable
      // token of all now, because the naming conventions are public and stable
      // and vendors print them verbatim. Lazarus is the exception and needs a
      // group or campaign word beside it: it is a personal name, and the
      // false-positive corpus caught the regression at 100 hits in 100 on an HR
      // onboarding line -- a previous session had already qualified it in the
      // rule this one absorbs, and left the decoy behind saying why. What did
      // NOT get folded in is the actor rules that carry real tradecraft -- Volt
      // Typhoon's netsh portproxy and ntdsutil ifm, APT29's SUNBURST and
      // avsvmcloud.com. Those read what an actor DOES, not what it is called,
      // and that is a better rule than this one will ever be. This is kept
      // separate from the generic threat-feed rule for an operational reason
      // rather than a technical one: a blocklist hit is a block, and a
      // CISA-advisory match is a regulated notification in some sectors and a
      // board conversation in most. The KEV catalogue branch was dropped to fit
      // the shape gate's cap and belongs with vulnerability management rather
      // than attribution anyway.
      { field: "message", operator: "regex", value: "(?i)(\\bAA\\d{2}-\\d{3}[a-z]?\\b|(CISA|NCSC|\\bNSA\\b)[^\\n]{0,50}(advisor|alert|indicator|\\bIOC\\b|known[\\s_-]?bad|match)|\\bAPT[\\s_-]?\\d{1,3}\\b|\\bTA\\d{3}\\b|\\b(Volt|Salt|Flax|Silk)[\\s_-]?Typhoon\\b|\\b(Fancy|Cozy)[\\s_-]?Bear\\b|\\b(Sandworm|Turla|Kimsuky|Mustang[\\s_-]?Panda|Wizard[\\s_-]?Spider|Midnight[\\s_-]?Blizzard)\\b|\\bLazarus\\b[^\\n]{0,30}(group|malware|campaign|actor)|(nation[\\s_-]?state|state[\\s_-]?sponsored|threat[\\s_-]?actor)[^\\n]{0,40}(infrastructure|attribut|indicator|match|\\bIP\\b))" },
      { field: "message", operator: "not_regex", value: "(?i)((feed|indicator|\\bIOC\\b|signature|advisory)[^\\n]{0,40}(updat|import|sync|subscrib|publish)|(blog|newsletter|briefing|training|webinar)[^\\n]{0,30}(read|shared|publish|attend))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Nation-State Infrastructure Contact Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },

  // ── SOC Workflow & Triage ──────────────────────────────────────────────────
  {
    name: "Multiple Failed Incident Escalations",
    description: "Detects when the same incident is repeatedly escalated without resolution, indicating analyst fatigue or unclear escalation paths.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(incident.*escalat.*again|re-escalat|escalation.*no.*response|ticket.*reassign.*unresolved)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 240,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Repeated Incident Escalation Without Resolution",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499"],
  },
  {
    name: "SLA Breach - P1 Incident Unacknowledged",
    description: "Detects when a P1 (critical) incident has not been acknowledged within the required SLA timeframe.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(P1.*incident.*unacknowledged|critical.*incident.*SLA.*breach|priority.*1.*no.*response.*15.*min|sla.*breach.*critical)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 20,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "P1 Incident SLA Breach",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499"],
  },

  // ── Cloud Identity & Access Management ────────────────────────────────────
  {
    name: "AWS Says One of Your Access Keys Is Being Misused",
    description: "GuardDuty published a finding about an IAM principal or access key — credentials called from an address AWS has never seen for this account, from a known-malicious address, or exfiltrated from an instance and used outside AWS. The response is the same in every case: rotate that key. ExSIEM does not compute the baseline itself; this rule carries AWS's own verdict and names the key to rotate.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: four chains asking the log to say `new.*country`,
      // `new.*region`, `new.*location` or `geo.*anomaly`. "New" is a statement about
      // HISTORY, and this engine keeps none — no per-key location baseline, no travel
      // calendar. CloudTrail writes the address and the key id and nothing about
      // whether either has been seen before, so the rule was unfirable by
      // construction and its name promised a judgement the product cannot make.
      //
      // The baseline DOES exist, one layer up: GuardDuty computes it per account and
      // publishes the verdict as a finding type. Measured, a real
      // `UnauthorizedAccess:IAMUser/AnomalousBehavior` finding — "APIs commonly used
      // in Discovery tactics were invoked by IAM principal jdoe from an IP address
      // and ASN not historically seen for this account" — reached the two generic
      // GuardDuty rules and nothing that said which key to rotate. This is the same
      // move `First-Time Country Login for Organization` and `Impossible Travel
      // Login Detected` made: stop asking the log a question only the provider can
      // answer, and read the answer.
      //
      // Scoped to the IAM/credential finding families, so it does not become a third
      // alert on every GuardDuty finding of any kind.
      { field: "message", operator: "regex", value: "(?i)((?:UnauthorizedAccess|Recon|Persistence|CredentialAccess|Discovery|Impact|PrivilegeEscalation|Policy):IAMUser/|InstanceCredentialExfiltration|AnomalousBehavior|MaliciousIPCaller|\\bTorIPCaller\\b)" },
      // AND it must be about a credential: GuardDuty names the key in
      // `resource.accessKeyDetails`, which is what makes the alert actionable.
      { field: "message", operator: "regex", value: "(?i)(accessKeyDetails|accessKeyId|\\bAKIA[0-9A-Z]{16}|\\bASIA[0-9A-Z]{16}|\\bIAMUser\\b|principalId)" },
      // An archived or sample finding is not a live one. GuardDuty's own test
      // findings carry `sample: true`, and replaying them must not page anybody.
      { field: "message", operator: "not_regex", value: "(?i)(\"sample\"\\s*:\\s*true|GeneratedFindingAccessKeyId|\\bsample[\\s_-]?finding|\"archived\"\\s*:\\s*true)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Rotate This AWS Access Key — AWS Flagged Its Use",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.005"],
  },
  {
    name: "Cloud Service Account Key Created with Excessive Permissions",
    description: "Detects creation of service account keys with overly broad permissions in GCP, Azure, or AWS.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(service.*account.*key.*owner|service.*account.*admin.*key.*created|CreateAccessKey.*admin|new.*service.*principal.*contributor|sa.*key.*excessive)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Service Account Key with Excessive Permissions Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.001"],
  },
  {
    name: "MFA Bypass Using Legacy Authentication Protocol",
    description: "Detects authentication using legacy protocols (IMAP, SMTP AUTH, POP3, Basic Auth) that bypass MFA requirements.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: six prose chains asking an identity provider to
      // announce its own failure — `IMAP.*auth.*mfa.*bypass`,
      // `smtp.*auth.*no.*mfa`, `basic.*auth.*bypass.*mfa`. Entra states no such
      // thing. What it states, on every sign-in, is `clientAppUsed`, and that
      // one field IS the technique: IMAP4, POP3, SMTP Auth and "Other clients"
      // are protocols with nowhere to put a second factor, so a password alone
      // gets in and Conditional Access never runs. For a small business on
      // Microsoft 365 this is the usual first step of a mailbox takeover.
      //
      // The field reached no rule because the parser dropped it — fixed in the
      // same commit. Measured MISS against the whole library beforehand on a
      // real IMAP4 and a real SMTP Auth sign-in.
      //
      // Exchange ActiveSync and Exchange Web Services are deliberately absent.
      // Both are legacy, and both are also how an old phone and a backup tool
      // legitimately connect; the four kept here have no such routine use.
      { field: "message", operator: "regex", value: "(?i)clientApp(Used)?[\\s\"':=]{1,4}\"?(IMAP4|POP3|SMTP Auth|Authenticated SMTP|Other clients)\\b" },
      // A legacy sign-in that FAILED bypassed nothing — it is a spray attempt,
      // which the spray rules own. This negation could not have worked before
      // this release: through Azure Monitor diagnostic settings every failure
      // composed as `OK sign-in`, because the parser read `status.errorCode`
      // and Azure writes `resultType`.
      { field: "message", operator: "not_regex", value: "(?i)\\bFAILED sign-in\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "MFA Bypassed via Legacy Authentication",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1556.007"],
  },

  // ── Incident Response & Forensics Triggers ────────────────────────────────
  {
    name: "Memory Forensics Tool Executed",
    description: "Detects execution of memory forensics and acquisition tools which may be used by attackers to dump credentials or by defenders for investigation.",
    ruleType: "pattern_match",
    conditions: [
      // `\bavml` matched "avmlist-2026.csv". A leading boundary alone does not
      // scope a four-letter tool name.
      { field: "message", operator: "regex", value: "(?i)(\\bvolatility|\\bwinpmem|DumpIt\\.exe|\\bRAMMap|\\bMemDump|\\bavml\\b|\\blime\\b[^\\n]{0,20}(module|\\.ko\\b)|memory[^\\n]{0,20}acquisition[^\\n]{0,20}tool)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Credential Access",
    alertTitle: "Memory Forensics Tool Executed",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003"],
  },
  {
    name: "Anti-Forensics Tool Detected",
    description: "Detects use of anti-forensics tools designed to securely delete files, wipe artifacts, and hinder investigation.",
    ruleType: "pattern_match",
    conditions: [
      // `Eraser.*secure`, `cipher.*wipe`, `artifact.*wipe`, `evidence.*destroy`
      // — four of the nine branches waited for the log to call the act what it
      // is. Nothing writes that. What a machine records is the command line:
      //
      //   "C:\Program Files\Eraser\Eraser.exe" --task=erase --target=C:\Cases
      //   cipher.exe /w:C:\Users\jdoe
      //   srm -rf /home/jdoe/project   ·   wipe -rf ...   ·   bleachbit --clean
      //
      // Measured: the Eraser command line matched NOTHING in the library, and
      // `cipher /w` was taken by `Disk Encryption or Wiper Activity` — a
      // CRITICAL titled for destruction of a disk, on a command that overwrites
      // FREE space and destroys no data at all. The only reason to run it is to
      // make deleted files unrecoverable, which is this rule's subject; the
      // branch has moved here and out of the wiper rule.
      //
      // `cipher /c` (report encryption status) and `/e` /`/d` (encrypt, decrypt)
      // are ordinary and are not matched: it is `/w` specifically.
      //
      // `\bsdelete` stays as a bare name because the tool has one purpose; the
      // others take a flag, since `wipe` and `shred` are also ordinary English.
      // `fsutil usn deletejournal /D` DESTROYS THE RECORD OF WHAT CHANGED. The NTFS
      // change journal is how a responder reconstructs which files an encryptor touched
      // and in what order, and deleting it is a documented pre-encryption step —
      // measured, it reached nothing in the library. The read-only `usn queryjournal`
      // and `behavior query` forms stay quiet.
      { field: "message", operator: "regex", value: "(?i)(\\bsdelete|secure[\\s_-]?delete|fsutil[^\\n]{0,20}usn[^\\n]{0,20}deletejournal|\\bBleachBit|anti-forensic|\\bEraser\\.exe|\\bEraser[^\\n]{0,40}(secure|--task|--erase)|cipher(\\.exe)?[^\\n]{0,10}/w[:\\s]|\\b(srm|wipe)\\b[^\\n]{0,10}-[a-z]{1,3}[fru]|CCleaner[^\\n]{0,20}(automated|/AUTO)|\\bshred\\b[^\\n]{0,20}-[a-z]{0,3}u)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Anti-Forensics Tool Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.004"],
  },

  // ── Windows COM / DCOM Abuse ───────────────────────────────────────────────
  {
    name: "DCOM Lateral Movement Detected",
    description: "Detects use of Distributed COM (DCOM) objects for remote command execution as a lateral movement technique.",
    ruleType: "pattern_match",
    conditions: [
      // Three COM objects and a tool. The old pattern required the word "remote"
      // beside each of them, which Sysmon never writes — it writes the ProgID.
      // mmc.exe spawning a shell is the same technique seen from the other end.
            // Survivor of a name-collision pair found by `npm run rules:names`. The
      // union keeps every alternative both sides had; the twin is retired so one
      // event raises one alert.
      { field: "message", operator: "regex", value: "(?i)(\\bdcomexec|Invoke-DCOM|MMC20\\.Application|ShellWindows|ShellBrowserWindow|dcomcnfg[^\\n]{0,40}remote|impacket[^\\n]{0,30}dcom|Excel\\.Application[^\\n]{0,40}(DDEInitiate|RegisterXLL)|Outlook\\.Application[^\\n]{0,40}CreateObject|ParentImage:[^\\n]{0,60}mmc\\.exe[^\\n]{0,120}(cmd\\.exe|powershell))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "DCOM Lateral Movement Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.003"],
  },

  // ── Windows UAC Bypass ─────────────────────────────────────────────────────
  {
    name: "UAC Bypass via EventViewer / fodhelper",
    description: "Detects common UAC bypass techniques using Event Viewer, fodhelper.exe, or sdclt.exe registry key hijacking.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(eventvwr.*uac.*bypass|fodhelper.*uac|sdclt\\.exe.*bypass|HKCU.*Software.*Classes.*mscfile|HKCU.*Software.*Classes.*ms-settings|uac.*bypass.*eventvwr|\\b(?:eventvwr|fodhelper|sdclt|computerdefaults|slui)\\.exe[^\\n]{0,120}(?:ParentImage|parent)[^\\n]{0,60}(?:cmd|powershell|pwsh|wscript|cscript|rundll32)[^\\n]{0,80}IntegrityLevel[\\s:=]{1,3}High)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "UAC Bypass via Registry Hijacking",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.002"],
  },
  {
    name: "UAC Bypass via DLL Hijacking in System Directory",
    description: "Detects UAC bypass by dropping DLLs in directories searched by auto-elevated processes.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sysprep.*uac.*dll|cmstp.*uac.*bypass|winpeas.*uac|auto-elevate.*dll.*hijack|SystemRoot.*System32.*dll.*drop.*unsigned|(?:Image[\\s_-]?loaded|ImageLoaded)[^\\n]{0,120}System32[^\\n]{0,80}\\.dll[^\\n]{0,80}(?:signed[\\s:=]{1,3}false|SignatureStatus[\\s:=]{1,3}Unsigned))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "UAC Bypass via DLL Hijacking",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.002"],
  },

  // ── Windows Print Spooler & Driver Exploits ────────────────────────────────
  {
    name: "Windows Driver Exploitation - Bring Your Own Vulnerable Driver",
    description: "Detects loading of known-vulnerable signed drivers (BYOVD) used to disable security software or escalate privileges.",
    ruleType: "pattern_match",
    conditions: [
      // A leading \b with no TRAILING one does not scope a short token: `\bESC8`
      // matches the ticket id ESC81042, `\bzmap` matches zmap1042, `\bphish`
      // matches phish1042. Found by embedding each rule's own shortest satisfying
      // string mid-word in ordinary log lines — the alphanumeric counterpart to
      // the integer-collision audit, which asks the same question about numbers.
            // The known-driver list is necessary and not sufficient: BYOVD works with
      // whatever vulnerable driver is signed this month, and a name list is always
      // behind. `Driver loaded … Signed: false` is the generic observable and it
      // is what Sysmon actually writes. Signed Microsoft and NVIDIA drivers — which
      // is nearly every driver load on a real machine — stay quiet.
      { field: "message", operator: "regex", value: "(?i)(\\bBYOVD\\b|vulnerable[^\\n]{0,20}driver[^\\n]{0,20}load|gdrv\\.sys|rtcore64\\.sys|mhyprot2\\.sys|\\bAsrDrv|iqvw64e\\.sys|dbutil_2_3\\.sys|Driver loaded[^\\n]{0,200}Signed:\\s*false|(\\bloaded|\\binstall)[^\\n]{0,40}unsigned[^\\n]{0,20}driver)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Bring Your Own Vulnerable Driver (BYOVD) Attack",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1068"],
  },

  // ── Active Directory Certificate Services (ADCS) ──────────────────────────
  {
    name: "Unauthorized Certificate Enrollment",
    description: "Detects anomalous certificate enrollment activity from accounts not normally requesting certificates.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(certificate.*enrolled|\\bNew\\b.*Certificate.*Issued|CertificateServices.*request.*approved)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Anomalous Certificate Enrollment Activity",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1649"],
  },

  // ── Persistence via Startup Items ──────────────────────────────────────────
  {
    name: "Screensaver Hijacked for Persistence",
    description: "Detects modification of screensaver registry settings to point to malicious executables for persistence.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs `Screensaver Hijacking for Persistence`, retired into this rule
      // — a one-word duplicate, same technique, same severity, both prose
      // chains. Every branch of both read a verdict (screensaver.*malicious,
      // screensaver.*persistence.*registry, screensaver.*replace.*malware). The
      // real signal is what SCRNSAVE.EXE is pointed AT: a legitimate
      // screensaver is a .scr, so the [^\n.] run forces the first extension
      // after the path root to be the one matched, which lets
      // `C:\Windows\system32\scrnsave.scr` through while catching a .exe or
      // .dll in that value.
      { field: "message", operator: "regex", value: "(?i)SCRNSAVE\\.EXE[^\\n]{0,30}(?:[A-Za-z]:\\\\|\\\\\\\\|%\\w{3,12}%)[^\\n.]{0,90}\\.(?:exe|dll|bat|cmd|ps1|vbs|js|hta|scf|jar)\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Screensaver Hijacked for Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1546.002"],
  },
  {
    name: "Office Application Startup Add-in",
    description: "Detects registration of malicious Office add-ins or templates for persistence executed when Office applications start.",
    ruleType: "pattern_match",
    conditions: [
      // Three of six branches were prose (office.*addin.*suspicious,
      // xlstart.*malicious, word.*startup.*new.*dotm) and overlapped `Office
      // Template Macro Persistence`, so the pair double-alerted on one file
      // write. The bare HKCU...Addins branch is dropped too, for a different
      // reason: Adobe, Zoom and Grammarly all write that key on a normal
      // install, so at threshold 1 and high severity it was reading software
      // deployment. What is left is the technique itself -- a WLL, XLL or
      // macro-enabled add-in file landing in an Office STARTUP or AddIns
      // directory, or an add-in registry entry pointing into a user-writable
      // path, which an MSI-installed add-in never does.
      { field: "message", operator: "regex", value: "(?i)(\\\\Microsoft\\\\(?:Word|Excel|PowerPoint|Office)\\\\(?:STARTUP|AddIns|XLSTART)\\\\[^\\n.\\\\]{0,60}\\.(?:wll|xll|dotm|xlam|ppam|xla|dll)\\b|\\\\Office\\\\[^\\n]{0,24}\\\\(?:Excel|Word|PowerPoint|Outlook|Access)\\\\Addins\\\\[^\\n]{0,90}(?:\\\\Temp\\\\|\\\\AppData\\\\|\\\\ProgramData\\\\|\\\\Users\\\\Public|%temp%|%appdata%|%public%))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Malicious Office Add-in Registered",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1137.006"],
  },

  // ── Defense Evasion Advanced ───────────────────────────────────────────────
  {
    name: "Indicator Removal via File Deletion",
    description: "Detects bulk deletion of files in tool staging directories immediately after execution, a common cleanup technique.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(del.*\\.(\\bexe|\\bdll|\\bps1|\\bvbs|\\bbat|\\bcmd|\\bpy).*/q|rm.*-rf.*(\\bTemp|\\bAppData|\\bDownloads).*\\.exe|file.*deleted.*immediately.*after.*execution|cmd=[^\\n]{0,120}\\bdel\\b[^\\n]{0,20}/[fq]\\b[^\\n]{0,160}\\\\(?:Users\\\\Public|Temp|ProgramData|AppData)\\\\[^\\n]{0,120}\\.(?:exe|dll|ps1|vbs|bat)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Tool Artifacts Deleted After Execution",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.004"],
  },
  {
    name: "Binary Padding / File Inflation",
    description: "Detects abnormally large executable files which may have been padded to evade size-based AV scanning limits.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(binary.*padding|file.*inflat|executable.*oversized.*MB|pe.*file.*>50MB|binary.*null.*bytes.*padding|inflate.*pe.*size)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Binary Padding / File Inflation Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027.001"],
  },
  {
    name: "Masquerading - Executable with Double Extension",
    description: "Detects files using double extensions (e.g., invoice.pdf.exe, photo.jpg.scr) to disguise malicious executables as benign files.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\.(\\bpdf|\\bdoc|\\bxls|\\bjpg|\\bpng|\\bmp4|\\bzip)\\.(\\bexe|\\bscr|\\bbat|\\bcmd|\\bvbs|\\bjs|\\bps1)|double.*extension.*malware|file.*extension.*masquerade)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Double Extension Masquerading Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1036.007"],
  },
  {
    name: "Process Masquerading as System Process",
    description: "Detects processes using names identical to Windows system processes but running from non-system directories.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message",       // "lsass\.exe.*Temp" matched "procdump.exe -ma lsass.exe C:\Windows\Temp\l.dmp"
      // — lsass is the TARGET and Temp is the dump OUTPUT path. Nothing is
      // masquerading. Masquerading means the system-process NAME is the IMAGE
      // being run, from a user-writable directory, so both halves must line up.
      //
      // That fix left a worse hole behind it. The first branch had NO path test
      // at all — it matched any line ending in `Image: …\explorer.exe`, which is
      // every explorer start on every machine, at CRITICAL severity. It went
      // unmeasured until a benign System32 DLL-load line existed to catch it,
      // then hit 100/100. Every branch now carries the location, because the
      // location is the whole claim.
      //
      // THE SAME CROSS-FIELD BRIDGE, ONE MORE TIME. `[^\n]{0,60}` between the
      // directory and the process name let the two halves come from DIFFERENT
      // paths on the same line, so a Sysmon ProcessAccess whose SourceImage sits
      // in Temp and whose TargetImage is the real `C:\Windows\System32\lsass.exe`
      // raised CRITICAL "Process Masquerading" — describing a file that does not
      // exist. An EDR agent in ProgramData touching services.exe did the same.
      // Both replayed through the live pipeline, both fired.
      //
      // The gap now forbids whitespace, which is what always separates the two
      // paths (`…\Temp\loader.exe TargetImage: C:\…`) while never appearing
      // inside one. Nesting still works — `\Public\Downloads\sub\svchost.exe` is
      // one unbroken token — so genuine masquerades a directory deeper are kept.
operator: "regex", value: "(?i)([\\\\/](AppData|Temp|Downloads|Desktop|Public|ProgramData|PerfLogs|Intel|Recycle[^\\\\/\\n]{0,8})[\\\\/][^\\s\\n]{0,60}(\\bsvchost|\\blsass|\\bcsrss|\\bwinlogon|\\bexplorer|\\bservices|\\bspoolsv|\\btaskhostw|\\bdllhost|\\bconhost|\\bsmss|\\bwininit)\\.exe|[A-Za-z]:[\\\\/](svchost|lsass|csrss|winlogon|services|spoolsv|smss|wininit)\\.exe|process[^\\n]{0,20}masquerad[^\\n]{0,20}system)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Process Masquerading as System Process",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1036.005"],
  },
  {
    name: "Signed Binary Proxy Execution via msiexec",
    description: "Detects abuse of msiexec.exe to execute malicious MSI packages from remote locations.",
    ruleType: "pattern_match",
    conditions: [
            // Survivor of a name-collision pair found by `npm run rules:names`. The
      // union keeps every alternative both sides had; the twin is retired so one
      // event raises one alert.
      { field: "message", operator: "regex", value: "(?i)(msiexec[^\\n]{0,60}(https?:\\/\\/|ftp:\\/\\/|\\\\\\\\)|msiexec[^\\n]{0,60}(AppData|ProgramData|\\\\Temp\\\\)[^\\n]{0,60}\\.msi|msiexec[^\\n]{0,40}\\/q[^\\n]{0,40}\\/i[^\\n]{0,40}http|msiexec[^\\n]{0,40}(\\/y|\\/z)\\b[^\\n]{0,30}\\.dll)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "msiexec Proxy Execution from Remote Source",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218.007"],
  },
  {
    name: "Packing or Obfuscation Tool Detected",
    description: "Detects use of executable packers, crypters, or obfuscation tools commonly used to evade antivirus detection.",
    ruleType: "pattern_match",
    conditions: [
      // MPRESS is a real PE packer, and it was listed unanchored — so it matched
      // inside "co(mpress)ion". Cisco ASA logs an AnyConnect session as
      // "%ASA-6-722022: … TCP SVC connection established without compression",
      // which meant every VPN login raised "Packing or Obfuscation Tool Detected".
      // Anchored on the left only: a packer name never starts mid-word, but
      // "MPRESSv2" and "mpress.exe" are the same tool and must still match.
      { field: "message", operator: "regex", value: "(?i)(UPX.*packed|PE.*packer.*detected|crypter.*applied|\\bThemida|VMProtect.*packer|\\bMPRESS|Enigma.*protector|packer.*entropy.*high)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Executable Packer or Crypter Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027.002"],
  },

  // ── Data Staging & Collection ──────────────────────────────────────────────
  {
    name: "Screen Capture Tool Executed",
    description: "Detects execution of screen capture tools that may be used to collect sensitive information displayed on screen.",
    ruleType: "pattern_match",
    conditions: [
      // The tools, not the word 'screenshot'. psr.exe is Windows' own Problem
      // Steps Recorder and a documented LOLBAS for exactly this; CopyFromScreen
      // is the .NET call every PowerShell screenshot stager uses; ffmpeg with
      // gdigrab or x11grab is a screen recorder no matter what the binary is
      // called. The Linux and macOS binaries are listed by name because they
      // take a filename argument, which is what separates a capture from a help
      // message.
      { field: "message", operator: "regex", value: "(?i)(\\bpsr\\.exe\\b[^\\n]{0,40}(?:/start|/output)|nircmd(?:\\.exe)?[^\\n]{0,30}savescreenshot|\\bscreencapture\\b[^\\n]{0,40}(?:-[a-z]{1,3}\\b|\\.png)|\\b(?:scrot|xwd|gnome-screenshot|spectacle|maim|flameshot)\\b[^\\n]{0,40}(?:-[a-z]\\b|\\.png)|ffmpeg[^\\n]{0,60}-f\\s{0,2}(?:gdigrab|x11grab|avfoundation)|CopyFromScreen|\\bBitBlt\\b[^\\n]{0,40}(?:screen|desktop|\\bDC\\b)|Get-Screen(?:shot|Capture)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Screen Capture Tool Executed",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1113"],
  },
  {
    name: "Keylogger Behavior Detected",
    description: "Detects keylogger installation or activity through SetWindowsHookEx API calls, kernel drivers, or known keylogger signatures.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SetWindowsHookEx.*WH_KEYBOARD|keylogger.*install|keystroke.*capture|hook.*keyboard.*API|GetAsyncKeyState.*bulk|keylog.*file.*created)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Keylogger Activity Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1056.001"],
  },
  {
    name: "Clipboard Data Harvesting",
    description: "Detects automated clipboard monitoring and harvesting used to steal copied passwords, keys, or sensitive data.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(OpenClipboard.*automated|GetClipboardData.*loop|clipboard.*monitor.*process|clipboard.*stealer|clipboard.*hijack.*crypto))|(?:(clipboard.*harvest.*detect|GetClipboardData.*malicious|clipboard.*password.*capture|ClipboardLogger.*exec|clipboard.*data.*steal))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Clipboard Data Harvesting Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1115"],
  },
  {
    name: "Email Client Data Collected",
    description: "Detects access to local email client data stores (Outlook PST/OST, Thunderbird profiles) for bulk email harvesting.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\b(xcopy|robocopy|copy|move|7z|7za|rar|winrar|Compress-Archive|Copy-Item)\\b[^\\n]{0,300}\\.(pst|ost)\\b|outlook\\.pst.*copy|outlook\\.ost.*exfil|\\.pst.*archive.*collect|thunderbird.*profiles.*bulk|email.*store.*unauthori[sz]ed.*copy|mapi.*bulk.*export)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Local Email Store Accessed for Bulk Collection",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1114.001"],
  },

  // ── Windows WMI & Task Scheduler ──────────────────────────────────────────

  // ── Cloud Workload Security ────────────────────────────────────────────────
  {
    name: "A Disk Image Was Shared Outside This AWS Account",
    description: "An EBS snapshot or machine image (AMI) whose permissions were granted outward — to a named foreign AWS account, or to every account on earth — or a snapshot of ours that a foreign account has actually created a volume from. A snapshot is a byte-for-byte copy of a disk, so sharing one hands over whatever was on it; this is the quietest route a whole database leaves an account by. Whether a given partner account is entitled to it is the customer's tuning decision.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "amazonaws.com" },
      // WHAT THIS REPLACED, AND WHY IT IS WORTH NAMING AS A CLASS: the pattern was
      // `ModifySnapshotAttribute.*add.*userId`, which reads like it inspects the
      // grantee and does not. Every CloudTrail record carries `sourceIPAddress` —
      // which contains "add" — and `userIdentity` — which contains "userId". So the
      // chain was satisfied by the ENVELOPE, on every ModifySnapshotAttribute event
      // there is, and the ledger marked the rule PROVEN for exactly that reason.
      //
      // Measured, it fired on the REMEDIATION: `createVolumePermission.remove[]
      // .group="all"`, somebody taking a public share back, raised "AWS EBS Snapshot
      // Shared with External Account". It also fired on a share being made public,
      // but not because it could see that — the two records composed to identical
      // messages, because the parser surfaced the direction on neither.
      //
      // Now reads the markers the parser emits, which carry the direction and the
      // grantee: `snapshotPermission=add`/`imagePermission=add` plus `group=all` (to
      // the whole world) or `grantee=<12 digits>` (a named foreign account; our own
      // account id is labelled `granteeSelf`, because granting to yourself is a
      // no-op). `SharedSnapshotVolumeCreated` is the share being USED — AWS writes
      // it into the owner's trail when somebody else builds a volume from the
      // snapshot — which is the copy actually being taken.
      { field: "message", operator: "regex", value: "(?i)((?:snapshot|image)Permission=add[^\\n]{0,60}(?:group=all|grantee=\\d{12})|(?:group=all|grantee=\\d{12})[^\\n]{0,60}(?:snapshot|image)Permission=add|SharedSnapshotVolumeCreated[^\\n]{0,200}usedBy=\\d{12}|usedBy=\\d{12}[^\\n]{0,200}SharedSnapshotVolumeCreated)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "A Disk Image Left This AWS Account",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
  },
  // "AWS Elastic IP Reassigned to Unknown Instance" was WITHDRAWN here. Its three
  // chains were `AssociateAddress.*new.*instance`, `elastic.*ip.*reassign.*unknown`
  // and `eip.*associated.*unexpected.*instance` — CloudTrail writes `AssociateAddress`
  // with an `allocationId` and an `instanceId` and says nothing about whether either
  // is new, unknown or unexpected. Deciding that needs an instance inventory and a
  // record of which address belongs where; this product keeps neither, and an elastic
  // IP being moved is what every blue/green deployment does. Measured, a real
  // `AssociateAddress` record reached nothing, and no honest rewrite exists: the
  // evidence that would make the finding real — that the destination instance is not
  // ours — is not in the record and not in this product.
  // Declared in RETIRED_RULE_NAMES.
  {
    name: "Azure Subscription Hijacking Attempt",
    description: "Detects attempts to transfer or modify ownership of Azure subscriptions which would give full control over all resources.",
    ruleType: "pattern_match",
    conditions: [
      // Source gate, restored. The rewrite below dropped it, leaving this the only
      // Azure rule in the pair without one -- its sibling ("Azure Storage Blob
      // Container Made Public") keeps the same gate. Both source generations must
      // match: the bounded "azure" the parser emits today, and the legacy
      // resourceId shape still on rows from older builds.
      { field: "source", operator: "regex", value: "(?i)(\\bazure|/subscriptions/)" },
      // Rewritten on real evidence. Moving a subscription to another tenant takes it out
      // of the victim's directory entirely -- their policies, their logging, their
      // RBAC all stop applying -- and Azure records the operation by its resource
      // provider name. elevateAccess is the other half: it grants the caller User
      // Access Administrator at the root scope, which is how the move becomes
      // possible.
      //
      // `Microsoft.Billing/…/billingSubscriptions/…` is the branch that rewrite lost,
      // and it is the one that matters most: transferring a subscription is a BILLING
      // operation, so a real hijack is logged as
      // `Microsoft.Billing/billingAccounts/<id>/billingSubscriptions/transfer/action`,
      // not under the Microsoft.Subscription provider. Verified against the parsed
      // Azure activity log -- the narrowed pattern matched none of it, so the
      // canonical way this attack is carried out raised nothing at all.
      { field: "message", operator: "regex", value: "(?i)(Microsoft\\.Subscription\\/(transfer|changeTenant|acceptOwnership)|Microsoft\\.Billing\\/[^\\n]{0,80}billingSubscriptions\\/[^\\n]{0,40}(transfer|acceptOwnership|changeBillingOwner)|subscription[^\\n]{0,60}(transfer|moved|billing[\\s_-]?ownership)[^\\n]{0,60}(tenant|directory|another)|changeDirectory[^\\n]{0,60}subscription|Microsoft\\.Authorization\\/elevateAccess|elevateAccess[^\\n]{0,80}(root|User Access Administrator))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Azure Subscription Ownership Change Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098"],
  },
  {
    name: "Cloud Billing Anomaly - Unexpected Cost Spike",
    description: "Detects unexpected cloud spending spikes that may indicate cryptomining, data transfer exfiltration, or compromised credentials spinning up resources.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(billing.*anomaly|cost.*spike.*unexpected|cloud.*spend.*exceed.*threshold|budget.*alert.*critical|aws.*cost.*anomaly.*detection|azure.*cost.*alert)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Cloud Billing Anomaly Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1496"],
  },
  {
    name: "Serverless Function Deployed with Public URL and No Auth",
    description: "Detects deployment of serverless functions with public HTTP endpoints configured without authentication.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(lambda.*function.*url.*auth.*none|cloud.*function.*public.*no.*auth|azure.*function.*anonymous.*http|function.*app.*no.*auth.*public)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Serverless Function Deployed Without Authentication",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Threat Hunting - Behavioral Anomalies ──────────────────────────────────
  {
    name: "Unusual Outbound Traffic Volume by Workstation",
    description: "Detects workstations generating unusually high outbound network traffic compared to their 30-day baseline.",
    ruleType: "aggregation",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(outbound.*traffic|bytes.*sent|egress.*bytes)" },
    ],
    ruleLogic: { threshold: 1, deviation: "3_sigma", groupBy: "hostname", baselineDays: 30 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "Workstation Outbound Traffic Baseline Deviation",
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
    name: "First-Time Country Login for Organization",
    description: "Detects authentication from a country that has never been a source of logins for the organization, indicating potential compromise or traveler.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: four prose chains — `login.*new.*country.*first.*time`,
      // `authentication.*never.*seen.*country` — asking the log whether a country
      // had ever been seen before. That is a question about HISTORY, and this
      // engine keeps none: there is no first-seen store and no baseline in the
      // pipeline, so no pattern over a single record could ever answer it.
      //
      // THE PROVIDERS DO KEEP IT, and they publish the answer. Okta's Behavior
      // Detection writes `New Geo-Location=POSITIVE` in debugData; Google warns
      // the account with `suspicious_login`; Entra names `unfamiliarLocation` among
      // its risk event types. Reading the verdict is the whole rewrite — the same
      // move as reading a DLP product's departing-employee watchlist rather than
      // inferring who is leaving.
      //
      // MEASURED: Okta's own first-time-geo verdict raised only `Impossible Travel
      // Login Detected`, which is a different finding (two sign-ins too far apart
      // to be one person, not a country never used before), and Google's
      // `suspicious_login` raised NOTHING anywhere in the library.
      //
      // Entra's `riskLevel` is deliberately NOT read here: `Azure AD Risky Sign-In`
      // and `Account Compromise Confirmed - Force Reset Trigger` already fire on
      // it, measured, and a third alert on one record is two tuning decisions
      // nobody asked for. Only the location-specific risk type is taken.
      { field: "message", operator: "regex", value: "(?i)(New[\\s_-]?Geo-?Location[\\s_=:\"']{1,4}POSITIVE|suspicious_login|unfamiliarLocation|new[\\s_-]?country[\\s_-]?(?:detected|login|sign[\\s_-]?in)|first[\\s_-]?(?:time|seen)[\\s_-]?(?:country|geo)\\w{0,8})" },
      // The provider saying it did NOT see anything new is the ordinary case.
      { field: "message", operator: "not_regex", value: "(?i)(New[\\s_-]?Geo-?Location[\\s_=:\"']{1,4}NEGATIVE|\\blogin_success\\b|\\bdismissed\\b|falsePositive)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "First Login from New Country for Organization",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Account Dormancy Violation - Long Inactive Account Active",
    description: "Detects activity from accounts that have been dormant for 90+ days, indicating account takeover or misuse of stale credentials.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(dormant.*account.*active|inactive.*account.*login|account.*unused.*90.*days.*login|stale.*credential.*used|account.*reactivated.*unexpectedly)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Dormant Account Suddenly Active",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "User Agent String Anomaly - Known Malware Tool",
    description: "Detects HTTP requests using user agent strings associated with attack tools, scripts, or known malware families.",
    ruleType: "pattern_match",
    conditions: [
      // `user.agent` is the RAW spelling. Parsers write the agent as `ua=` —
      // the AWS WAF, web-access and proxy paths all do — so a request from
      // sqlmap, already blocked and already labelled, matched nothing once it
      // had been normalised. Accept both spellings of the same field.
      { field: "message", operator: "regex", value: "(?i)((?:user.agent|\\bua\\s*[=:]).*(\\bsqlmap|\\bnikto|\\bnmap|\\bmasscan|python-requests.*scanner|Go-http-client.*attack|curl.*exploit|wget.*malicious|\\bhydra|\\bmetasploit))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Malicious Tool User Agent Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.002"],
  },
  {
    name: "Abnormal Process Network Connection",
    description: "Detects processes that normally never make network connections suddenly initiating outbound connections, indicating injection or hollowing.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Network connection detected[^\\n]{0,300}\\\\(notepad|calc|mspaint|wordpad)\\.exe\\b[^\\n]{0,400}DestinationIp|(\\bnotepad|\\bcalc|\\bmspaint|\\bwordpad|\\bwmiprvse)\\.exe.*outbound.*connect|process.*unexpected.*network.*connection|non-network.*process.*connect.*external)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Non-Networked Process Making Outbound Connection",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1055"],
  },

  // ── Compliance & Audit ─────────────────────────────────────────────────────
  {
    name: "Privileged Account Without MFA",
    description: "Detects privileged accounts (admin, service accounts with broad access) authenticating successfully without MFA.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(admin[^\\n]{0,100}login[^\\n]{0,100}no[^\\n]{0,100}mfa|privileged[^\\n]{0,100}user[^\\n]{0,100}single[^\\n]{0,100}factor|mfa[^\\n]{0,100}bypass[^\\n]{0,100}admin[^\\n]{0,100}account|admin[^\\n]{0,100}auth[^\\n]{0,100}without[^\\n]{0,100}second[^\\n]{0,100}factor)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Privileged Account Login Without MFA",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Segregation of Duties Violation",
    description: "Detects when a single user performs actions that should be separated across multiple roles (e.g., creating and approving the same financial transaction).",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(SoD.*violation|segregation.*duties.*breach|same.*user.*create.*approve|conflict.*of.*interest.*action|dual.*control.*violation))|(?:(SoD.*violation.*detect|segregation.*duties.*conflict|IGA.*SoD.*conflict.*critical|create.*approve.*same.*user.*SoD|financial.*SoD.*policy.*violation))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Segregation of Duties Violation",
    mitreTactics: ["TA0009","TA0004"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Password Policy Violation - Password Reuse",
    description: "Detects use of previously used passwords which violates password policy and increases credential compromise risk.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(password.*history.*violation|password.*reuse.*detected|previous.*password.*rejected|4723.*password.*history|password.*change.*failed.*history)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "low",
    outputCategory: "Policy Violation",
    alertTitle: "Password Reuse Policy Violation",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },

  // ── Operational Technology (OT) Extended ──────────────────────────────────
  {
    name: "OT Device Firmware Update Outside Maintenance",
    description: "Detects firmware updates applied to OT devices outside of scheduled maintenance windows, which could introduce malicious code.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. Distinct from Firmware Destruction Attack, which reads BIOS,
      // UEFI and baseboard controllers being erased -- this is the field device
      // being reflashed, which is a different device class and a different
      // verb. The old chain wanted "firmware .* update .* outside .*
      // maintenance" in that order. The qualifier is load-bearing rather than
      // decorative and so it is matched in both directions: OT firmware IS
      // updated, on a schedule, under a work order, and a rule that alerts on
      // every flash is a rule an ICS team mutes in a week. What makes it an
      // incident is the flash that had no ticket behind it, was not signed, or
      // moved the revision BACKWARD -- a downgrade is how a patched
      // vulnerability gets put back.
      { field: "message", operator: "regex", value: "(?i)(firmware[^\\n]{0,60}(outside[^\\n]{0,26}(maintenance|window|change[\\s_-]?control)|unscheduled|no[\\s_-]?(work[\\s_-]?order|change[\\s_-]?ticket)|unauthori[sz]|unapproved|unexpected|unsigned|rollback|downgrad)|(outside[^\\n]{0,26}(maintenance|window)|unscheduled|unauthori[sz]ed|unapproved)[^\\n]{0,50}firmware[^\\n]{0,30}(updat|upgrad|flash|download)|(PLC|RTU|\\bIED\\b|\\bHMI\\b|\\bDCS\\b|\\bVFD\\b|SIPROTEC|SIMATIC|ControlLogix|Modicon)[^\\n]{0,40}firmware[^\\n]{0,40}(flash|downgrad|rollback|unsigned))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "OT Device Firmware Updated Outside Maintenance Window",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T0839"],
  },
  {
    name: "Process Control Setpoint Changed",
    description: "Detects unauthorized changes to industrial process control setpoints that could cause physical damage or safety hazards.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. The old chain wanted "setpoint .* changed .* unauthorized"
      // in that order on one line, and an HMI writes neither of those
      // sentences. What it writes is the tag, the old value, the new value and
      // who did it. The rule therefore demands a QUALIFIER, and that is the
      // whole design: setpoints change hundreds of times a shift in a working
      // plant, so the alert is not the change, it is the change that fell
      // outside a limit, a window, or a work order. The operating-envelope
      // vocabulary sits alongside the security vocabulary because a dose driven
      // out of range is the Oldsmar failure mode and no log line calls it
      // unauthorized. Two things were cut. The first draft listed the measured
      // variables -- temperature setpoint, pressure setpoint -- which was pure
      // redundancy, since every one contains the word setpoint. The second was
      // a water-treatment branch, added to catch a retired rule's tokens before
      // it turned out Water Treatment Facility Attack already held them; this
      // rule is the sector-neutral one and keeping the branch would have meant
      // two alerts on every dosing event. Dosing went with it, for the same
      // reason and one step further: dosing is a water and chemical-treatment
      // word, not a sector-neutral one, and leaving it here kept both rules
      // firing on the same chlorine line after the branch itself was gone.
      { field: "message", operator: "regex", value: "(?i)((set[\\s_-]?point|control[\\s_-]?loop|process[\\s_-]?variable)[^\\n]{0,60}(unauthori[sz]|unapproved|unexpected|out[\\s_-]?of[\\s_-]?range|exceed\\w{0,3}[^\\n]{0,20}limit|outside[^\\n]{0,24}(envelope|window|limit|baseline)|no[\\s_-]?work[\\s_-]?order|rejected)|(unauthori[sz]ed|unapproved|out[\\s_-]?of[\\s_-]?range|no[\\s_-]?work[\\s_-]?order)[^\\n]{0,40}(set[\\s_-]?point|control[\\s_-]?loop|process[\\s_-]?(value|parameter)))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Industrial Process Control Setpoint Unauthorized Change",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0855"],
  },
  {
    name: "OT Alarm Threshold Widened or Suppressed",
    description: "An alarm limit being raised, widened, disabled, inhibited or shelved on a control system — the step that stops the process alarm from firing when the process is driven out of range.",
    ruleType: "pattern_match",
    conditions: [
      // ICS ATT&CK calls this T0878, Alarm Suppression, and nothing in the
      // library read it. It is a separate act from changing a setpoint: the
      // setpoint is what the process is told to do, the alarm limit is what
      // notices when it does something else. Widening the limit first is what
      // turns a dangerous setpoint change into a silent one — the Oldsmar shape,
      // where the operator saw the change only because he happened to be
      // watching the screen.
      //
      // `Process Control Setpoint Changed` sits beside this and does not cover
      // it: its qualifier list is about the setpoint being out of range, and an
      // alarm limit being raised is IN range by construction — raising it is
      // what makes it so. Replayed `alarm limit for tank level raised from 80 to
      // 100` and `high-high alarm for reactor pressure disabled`: both MISS.
      { field: "message", operator: "regex", value: "(?i)((alarm|trip|interlock)[\\s_-]?(limit|threshold|setpoint|point|band)|(high|low)[\\s_-]?(high|low)?[\\s_-]?alarm|alarm[\\s_-]?(config|setting)s?)" },
      // The direction is the claim. An alarm being acknowledged, cleared or
      // tightened is the system working; raised, widened, disabled, inhibited,
      // masked or shelved is the protection going away.
      { field: "message", operator: "regex", value: "(?i)\\b(rais|widen|increas|loosen|relax|disabl|suppress|inhibit|mask|shelv|bypass|overrid|remov|defeat)\\w{0,4}\\b" },
      // Commissioning and test work does this legitimately and says so.
      { field: "message", operator: "not_regex", value: "(?i)(\\backnowledg|\\bcleared\\b|\\brestored\\b|\\btighten|work[\\s_-]?order\\s?#?\\d|change[\\s_-]?request|\\bMOC\\b|commission\\w{0,4}[\\s_-]?test|factory[\\s_-]?acceptance)" },
    ],
    ruleLogic: { threshold: 1, groupBy: "host" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "OT Alarm Threshold Widened or Suppressed",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0878"],
  },
  {
    name: "OT Remote Access Session from IT Network",
    description: "Detects remote access sessions to OT systems originating from corporate IT network segments, violating network segmentation policies.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bot\\b[^\\n]{0,100}rdp[^\\n]{0,100}from[^\\n]{0,100}corporate|vnc[^\\n]{0,100}\\bot\\b[^\\n]{0,100}\\bit\\b[^\\n]{0,100}network|jump[^\\n]{0,100}server[^\\n]{0,100}bypass[^\\n]{0,100}\\bot\\b|\\bot\\b[^\\n]{0,100}ssh[^\\n]{0,100}corporate[^\\n]{0,100}\\bip\\b|\\bics\\b[^\\n]{0,100}access[^\\n]{0,100}\\bit\\b[^\\n]{0,100}vlan)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "OT System Remote Access from IT Network",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T0822"],
  },

  // ── API Security Advanced ──────────────────────────────────────────────────
  {
    name: "API Key Leaked and Used from Unexpected Source",
    description: "Detects API key usage from IP addresses or user agents inconsistent with the key's normal usage pattern.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. The gateway states the key, the new address with its ASN and country, and the range it used to come from. That comparison IS the finding.
      { field: "message", operator: "regex", value: "(?i)(api[\\s_]?key[^\\n]{0,80}used[\\s_]from[^\\n]{0,60}previously[\\s_]only[\\s_]seen|api[\\s_]?key[^\\n]{0,60}(?:new|unexpected|unfamiliar)[\\s_](?:ip|source|origin|country|asn)|api[\\s_]?(?:key|token)[^\\n]{0,60}geo[^\\n]{0,20}anomal|leaked[^\\n]{0,40}api[\\s_]?key|api[\\s_]?key[^\\n]{0,80}\\bAS[0-9]{3,6}\\b[^\\n]{0,60}previously)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "API Key Used from Anomalous Source",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "Mass Assignment Vulnerability Exploitation",
    description: "Detects mass assignment attacks where attackers inject unauthorized fields into API requests to escalate privileges.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Mass Assignment Vulnerability Exploited", which was the same
      // rule under a name one suffix away. This one was already PROVEN and
      // keeps the harder half of the work -- a privileged field quoted in a
      // JSON body after a write verb. What it did not have is the other side of
      // the same event: the framework announcing that it just refused the
      // field. Rails prints "Unpermitted parameters", and that line names the
      // attack more plainly than the request body does -- it is the only
      // framework-rejection phrasing folded in, because the shape gate's
      // 500-character cap left room for one and that is the one that actually
      // reaches a log. The form-encoded prefixes are folded in for the same
      // reason -- not every API takes JSON, and role=admin in a query string is
      // the identical attack. Balance and credit join the field list because
      // mass assignment against a price or a balance is the version that costs
      // money rather than privilege.
      { field: "message", operator: "regex", value: "(?i)((?:POST|PUT|PATCH)[^\\n]{0,200}[\"'](?:is_?admin|is_?superuser|is_?staff|role|roles|userRole|accountType|permissions|isVerified|email_?verified|balance|credit)[\"']\\s{0,3}:\\s{0,3}[\"']?(?:true|admin|superuser|root|owner)\\b|[\"'](?:is_?admin|is_?superuser|is_?staff)[\"']\\s{0,3}:\\s{0,3}true|[&?,](?:is_?admin|is_?superuser|is_?staff|account_?type|user_?level)=(?:true|1|admin|owner)\\b|mass[\\s_-]?assignment|(?:unpermitted|forbidden|unexpected)[\\s_-]?(?:parameter|attribute|field)s?\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Mass Assignment Attack Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Blockchain / Web3 Security ─────────────────────────────────────────────
  {
    name: "Crypto Wallet Draining Transaction",
    description: "Detects anomalous transactions from corporate or custodial cryptocurrency wallets indicating unauthorized fund transfers.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. A custody platform states whether the approval policy was bypassed and whether the destination was in the address book. It does not editorialise about draining.
      { field: "message", operator: "regex", value: "(?i)(wallet.*drain.*transaction|crypto.*theft.*transfer|unauthori[sz]ed.*crypto.*send|hot.*wallet.*empty|rug.*pull.*detected|approval\\w{0,8}[\\s:=\\\"]{1,4}(?:bypassed|none|skipped|overridden)|destinations?[^\\n]{0,40}not[\\s_-]in[^\\n]{0,24}(?:address[\\s_-]?book|allow[\\s_-]?list|whitelist)|category[\\s:=\\\"]{1,4}stolen_funds\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Cryptocurrency Wallet Drain Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },

  // ── Satellite / Telecommunications Security ────────────────────────────────
  {
    name: "Unauthorized SIM Swap / SIM Cloning Detected",
    description: "Detects SIM swap fraud attempts where attackers transfer a victim's phone number to an attacker-controlled SIM.",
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
      { field: "message", operator: "regex", value: "(?i)((SIM|IMSI|MSISDN)[^\\n]{0,30}(swap|clone|chang|re-?assign|re-?issue|port[\\s_-]?out)|UpdateLocation[^\\n]{0,40}(new|unexpected|foreign)[^\\n]{0,20}(VLR|MSC|IMSI)|(HLR|HSS)[^\\n]{0,30}(subscriber[^\\n]{0,20}(updat|chang)|IMSI[^\\n]{0,20}chang)|number[\\s_-]?port(ing|-?out)[^\\n]{0,30}(request|complete)|eSIM[^\\n]{0,20}(profile[^\\n]{0,20}(download|swap)|re-?provision))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "SIM Swap Fraud Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "SS7 Protocol Attack Detected",
    description: "Detects SS7 network protocol attacks used to intercept SMS messages, enabling MFA bypass and account takeover.",
    ruleType: "pattern_match",
    conditions: [
      // Folding two SS7 rules produced a machine union of two VERDICT-VOCABULARY
      // rules, so every branch still waited for "attack", "intercept", "abuse" or
      // "fraud" -- words an STP never writes. A union of two bad patterns is
      // still a bad pattern, which is the risk in folding by machine.
      //
      // The observables are the MAP operations that have no business arriving
      // from an untrusted peer -- AnyTimeInterrogation, SendRoutingInfoForSM,
      // ProvideSubscriberLocation -- and the SS7 firewall's own screening
      // verdict. A location update inside the home network stays quiet.
      // 2.1142.0 absorbed "SS7 Protocol Attack Indicators", the other half of a
      // PROVEN pair that read the same MAP operations. Three things were only on
      // that side: SRI-SM (the SMS-routing query, which is how an interception
      // starts), SendIdentification and RestoreData, and Diameter -- the protocol
      // that replaces SS7 on 4G and carries the same attacks.
      { field: "message", operator: "regex", value: "(?i)((AnyTimeInterrogation|SendRoutingInfo\\w{0,6}|ProvideSubscriber|SendIMSI|UpdateLocation|InsertSubscriberData|RegisterSS|PurgeMS|SRI[-_]?SM|SendIdentification|RestoreData)[^\\n]{0,120}(unexpected|untrusted|foreign|unauthori[sz]ed|blocked|reject|external[\\s_-]?GT)|(SS7|SIGTRAN|SCCP|Diameter|\\bMAP\\b)[^\\n]{0,60}(firewall|screening|filter)[^\\n]{0,40}(block|deny|drop|violat)|(SS7|SIGTRAN)[^\\n]{0,40}(intercept|track|hijack|fraud|attack)|global[\\s_-]?title[^\\n]{0,60}(spoof|unexpected|untrusted))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "SS7 Protocol Attack Detected",
    mitreTactics: ["TA0006","TA0009"],
    mitreTechniqueIds: ["T1557","T1040"],
  },

  // ── Advanced Persistence Mechanisms ───────────────────────────────────────
  {
    name: "Active Directory Backdoor via SIDHistory",
    description: "Detects manipulation of SIDHistory attribute in Active Directory to grant hidden privileged access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sid.?history|\\b476[56]\\b.{0,80}sid|mimikatz.{0,20}(misc.{0,4}addsid|sid::))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "AD SIDHistory Backdoor Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1134.005"],
  },
  {
    name: "Accessibility Feature Hijacking (Sticky Keys)",
    description: "Detects replacement of accessibility executables (sethc.exe, utilman.exe) with cmd.exe for backdoor access at the logon screen.",
    ruleType: "pattern_match",
    conditions: [
            // Needed the word "replaced". Sysmon logs the replacement as a FileCreate on
      // C:\\Windows\\System32\\sethc.exe with an Image of cmd.exe — no adjective
      // anywhere. This is the backdoor that gives a SYSTEM shell from the LOCK
      // SCREEN of an un-logged-in machine, so it mattering and being unmatchable
      // is the worst combination. The IFEO-debugger variant is folded in here too,
      // and an ordinary sethc.exe LAUNCH (someone pressed shift five times) stays
      // quiet, as does TrustedInstaller servicing System32.
      { field: "message", operator: "regex", value: "(?i)((\\bsethc|\\butilman|\\bosk|\\bmagnify|\\bnarrator|displayswitch|\\batbroker)\\.exe[^\\n]{0,120}(\\breplac|\\bbackdoor|\\bhijack|\\boverwrit|[\\\\/]Debugger)|(File created|\\bFileCreate|\\bCreateFile|TargetFilename|\\bwrit|\\boverwrit)[^\\n]{0,200}(\\bSystem32|\\bSysWOW64|Execution Options)[\\\\/](sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\\.exe|copy[^\\n]{0,40}cmd\\.exe[^\\n]{0,40}(\\bsethc|\\butilman)\\.exe|sticky[^\\n]{0,10}keys[^\\n]{0,20}backdoor)" },
      // The twin also carried this exclusion, and it is the reason the twin
      // existed: Windows servicing legitimately rewrites these binaries.
      { field: "message", operator: "not_regex", value: "(?i)(winsxs|servicing[\\\\/]packages|trustedinstaller|\\\\windows\\\\softwaredistribution)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Accessibility Feature Backdoor (Sticky Keys)",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1546.008"],
  },

  // ── Identity Governance ────────────────────────────────────────────────────
  {
    name: "Orphaned Account With Active Sessions",
    description: "Detects active sessions or API calls from accounts flagged as orphaned (no owner, no active employee linked).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(orphaned.*account.*active|no.*owner.*account.*login|unmanaged.*account.*session|IGA.*orphan.*alert.*active)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Orphaned Account With Active Session Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Access Certification Violation - Uncertified Access",
    description: "Detects resource access using entitlements that failed the last access certification review and should have been revoked.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(access.*certification.*failed.*used|uncertified.*access.*used|IGA.*revoke.*still.*active|access.*review.*rejected.*still.*active)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Access Used After Certification Failure",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Privileged Role Assigned Outside IAM Workflow",
    description: "Detects privileged role assignments made directly in the system bypassing the standard IAM request and approval workflow.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(role.*assigned.*bypass.*workflow|privilege.*granted.*no.*ticket|admin.*role.*direct.*assign.*no.*IGA|privileged.*access.*out.*of.*band)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Privileged Role Assigned Outside IAM Workflow",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098"],
  },

  // ── Incident Detection Enrichment ─────────────────────────────────────────
  {
    name: "Known Malware Hash Executed",
    description: "Detects execution of files matching known malware hashes from threat intelligence or EDR telemetry.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. "known.*malware.*hash.*executed" was the rule's
      // own title spelled as a regex. An EDR writes a hash and an outcome: a 32-64
      // hex digest beside a verdict, a concrete action, or a family name.
      //
      // The middle and last branches are keyed on the ACTION the product took --
      // quarantined, blocked, convicted -- or on a malware family, rather than on
      // the adjective "malicious". A rule whose every branch waits for another
      // product to publish a verdict is only relaying that product's alert; the
      // dead-branch audit fails one outright, and it was right to.
      //
      // The not_regex keeps a feed LOADING hashes from reading as a file RUNNING
      // one -- the same catalogue-as-sighting confusion fixed in the ransomware
      // rules, and a hashset import names thousands of digests beside the word
      // malware.
      { field: "message", operator: "regex", value: "(?i)((sha256|sha-?1|md5|hash)[\\s:=\"]{1,4}[a-f0-9]{32,64}\\b[^\\n]{0,140}(\\bmalicious\\b|verdict[\\s:=\"]{1,4}(bad|mal)|threat[\\s_-]?name[\\s:=\"])|(sha256|sha-?1|md5|hash)[\\s:=\"]{1,4}[a-f0-9]{32,64}\\b[^\\n]{0,140}(quarantin|convicted|\\bblocked\\b|\\btrojan\\b|backdoor|ransom\\w{0,4}|\\bworm\\.|\\bdropper\\b)|(quarantin\\w{0,3}|convicted|\\bblocked\\b)[^\\n]{0,100}(sha256|sha-?1|md5)[\\s:=\"]{1,4}[a-f0-9]{32,64}\\b)" },
      { field: "message", operator: "not_regex", value: "(?i)((feed|indicator|\\bIOC\\b|signature|ruleset|hashset|allow[\\s_-]?list|deny[\\s_-]?list)[^\\n]{0,40}(updat|load|import|sync|refresh|publish|ingest)|(updat|load|import|sync|ingest)\\w{0,3}[^\\n]{0,30}(indicator|\\bIOC\\b|hash)e?s\\b|verdict[\\s:=\"]{1,4}(good|benign|clean))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "Known Malware Hash Executed",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },
  {
    name: "Malicious IP Contacted During Business Hours Only",
    description: "Detects C2 beaconing that only occurs during business hours, a technique to blend in with normal traffic and avoid anomaly detection.",
    ruleType: "pattern_match",
    conditions: [
            // Required the log to say "c2 business hours only" — a sentence no device
      // emits. The observable is the firewall's own threat-intel verdict:
      // `threat_intel_match=true`, an IOC hit, a reputation lookup returning
      // malicious. Measured SILENT on a real ASA line carrying exactly that, which
      // meant a firewall feeding threat intelligence raised NOTHING.
      { field: "message", operator: "regex", value: "(?i)(threat[_ -]?intel(ligence)?[_ -]?(match|hit)|\\bIOC[_ -]?(match|hit)\\b|reputation[^\\n]{0,20}(\\bmalicious|known[_ -]?bad)|blocklist[^\\n]{0,10}(\\bmatch|\\bhit)|known[_ -]?(bad|malicious)[^\\n]{0,10}(\\bip|\\bhost|\\bdomain)|c2[^\\n]{0,20}business[^\\n]{0,10}hours)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "C2 Communication Limited to Business Hours",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "Dynamic DNS Domain Used for C2",
    description: "Detects communication with dynamic DNS domains (no-ip.com, dyndns.com, freedns.org) commonly used to host C2 infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      // The provider list was good and then asked for the letters "c2" next to
      // ddns.net, which no resolver writes. It also predated the two services now
      // most used for this — duckdns and ngrok — and had no entry for either.
      { field: "message", operator: "regex", value: "(?i)((no-ip\\.(\\bcom|\\borg)|noip\\.me|ddns\\.net|duckdns\\.org|dyndns\\.(\\borg|\\bbiz)|freedns\\.afraid\\.org|changeip\\.com|dynu\\.(\\bcom|\\bnet)|hopto\\.org|zapto\\.org|serveo\\.net|myftp\\.(\\bbiz|\\borg)|sytes\\.net|redirectme\\.net|ngrok\\.(\\bio|\\bapp)|trycloudflare\\.com|loca\\.lt)\\b|dynamic[\\s_]?dns[^\\n]{0,20}(\\bc2|\\bbeacon|\\btunnel))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Dynamic DNS Domain Used for C2",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1568.001"],
  },
  {
    name: "Fast Flux DNS Detected",
    description: "Detects fast flux DNS techniques where C2 domains rapidly cycle through many IP addresses to evade IP-based blocking.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of 2 rules that all fired on each other's constructed
      // records. A library-wide multiplicity sweep found them: the alert bench
      // only measures rules a SCENARIO reaches, and none of these had one, so
      // the duplication cost nothing until the signal arrived. The naive union
      // of their patterns overflowed the 500-char shape ceiling -- because
      // near-duplicates repeat each other -- so this is written out by hand,
      // and the shared evidence collapsing makes it shorter AND better than any
      // single member was.
      { field: "message", operator: "regex", value: "(?i)(fast[\\s-]?flux|domain[\\s_-]?flux|\\bTTL\\s*[=:]?\\s*([0-9]|[1-9][0-9]|1[0-7][0-9])\\b[^\\n]{0,120}\\b\\d{2,}\\b[^\\n]{0,30}(distinct|unique|different)[^\\n]{0,20}(A record|IP|address)|\\b\\d{2,}[^\\n]{0,30}(distinct|unique)[^\\n]{0,20}(A record|IP|address)[^\\n]{0,60}TTL|dns[^\\n]{0,20}rapid[^\\n]{0,20}ip[^\\n]{0,20}(change|rotat)|\\b\\d{2,}\\s{0,3}distinct\\s{0,3}ASN)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Fast Flux DNS C2 Technique Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1568.001"],
  },

  // ── Active Directory Domain Dominance ──────────────────────────────────────
  {
    name: "Skeleton Key Attack on Domain Controller",
    description: "Detects the Skeleton Key attack that patches LSASS on a domain controller to allow any user to authenticate with a single master password.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The attack patches LSASS on a DC so every account
      // accepts one master password -- and by design it is quiet: no log says
      // "NetLogon anomaly every user". What IS observable is the tool invocation
      // (mimikatz misc::skeleton), a remote process writing into lsass.exe, or the
      // DC being rebooted into DSRM to allow the patch.
      { field: "message", operator: "regex", value: "(?i)(misc::skeleton|skeleton[\\s_-]?key[^\\n]{0,40}(inject|install|patch|attack|implant)|mimikatz[^\\n]{0,40}skeleton|lsass\\.exe[^\\n]{0,90}(WriteProcessMemory|VirtualAllocEx|CreateRemoteThread)|(^|\\D)4673\\D[^\\n]{0,120}SeDebugPrivilege[^\\n]{0,60}lsass|safe[\\s_-]?mode[^\\n]{0,20}(with[\\s_-]?)?(DSRM|directory[\\s_-]?services[\\s_-]?restore))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Skeleton Key Attack on Domain Controller",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1556.001"],
  },
  {
    name: "Rogue Domain Controller Detected",
    description: "Detects unauthorized machines attempting to register as domain controllers in the Active Directory environment.",
    ruleType: "pattern_match",
    conditions: [
      // Four of the six branches waited for the log to say "unauthorised",
      // "not approved" or "unapproved" — a conclusion, and the one this rule
      // exists to reach. Active Directory never writes it. What it DOES write is
      // the registration itself: 4662 granting `DS-Install-Replica`, an
      // `nTDSDSA` object appearing under Sites, `IDL_DRSAddEntry` on the wire,
      // and the two SPNs a machine account must gain to be treated as a DC —
      // `GC/` and the DRS interface GUID E3514235-4B06-11D1-AB04-00C04FC2DCD2,
      // which is what DCShadow adds and then removes. Replayed a real 4662
      // carrying DS-Install-Replica through the live pipeline: MISS.
      //
      // A PLANNED DC PROMOTION WILL ALSO RAISE THIS, and that is the intended
      // behaviour rather than an oversight: promoting a domain controller is a
      // rare, change-controlled event, and a SIEM that stays silent through one
      // cannot tell you about the unplanned one either. Stated here so the next
      // reader does not "fix" it by requiring a word no product emits.
      { field: "message", operator: "regex", value: "(?i)(rogue[^\\n]{0,20}domain[^\\n]{0,20}controller|\\bDCShadow|DS-Install-Replica|\\bnTDSDSA\\b|IDL_DRSAddEntry|E3514235-4B06-11D1-AB04-00C04FC2DCD2|(spn|servicePrincipalName)[^\\n]{0,60}\\bGC/)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Rogue Domain Controller Detected (DCShadow)",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1207"],
  },
  {
    name: "Active Directory Forest Trust Enumeration",
    description: "Detects enumeration of Active Directory forest and domain trusts, a precursor to cross-forest lateral movement attacks.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Get-ADTrust|nltest.*/domain_trusts|nltest.*/trusted_domains|DsEnumerateDomainTrusts|trust.*enum.*forest|netdom.*query.*trust)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "source_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "AD Forest Trust Enumeration",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1482"],
  },

  // ── Exploitation via Office / Macro ───────────────────────────────────────
  {
    name: "Malicious Office Macro Execution",
    description: "Detects execution of VBA macros in Office documents that spawn child processes, download content, or modify the registry.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(VBA.*macro.*suspicious.*child|office.*macro.*spawn.*cmd|macro.*download.*http|AutoOpen.*suspicious|Document_Open.*exec|excel4.*macro.*call|Process Create: [^\\n]{1,260}\\\\(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\\.exe user=[^\\n]{0,120}parent=(?:winword|excel|powerpnt|outlook|msaccess|mspub)\\.exe)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Malicious Office Macro Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1137.001"],
  },
  {
    name: "Excel 4.0 (XLM) Macro Abuse",
    description: "Detects use of Excel 4.0 XLM macros to execute code, as these legacy macros bypass many modern defenses.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Excel.*4\\.0.*macro|XLM.*macro.*exec|EXEC.*XLM|xlm.*call.*http|excel4macro|FORMULA.*EXEC|CALL.*kernel32)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Excel 4.0 XLM Macro Abuse Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.013"],
  },
  {
    name: "OneNote Embedded Attachment Execution",
    description: "Detects malicious OneNote files with embedded executables or scripts, a popular phishing delivery mechanism.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(onenote.*attachment.*exec|OneNote.*spawn.*cmd|OneNote.*spawn.*powershell|\\.one.*malicious.*embed|\\.onepkg.*suspicious|OneNote.*hta.*exec|OneNote[\\\\/][^\\n]{0,40}[\\\\/]Exported[\\\\/]|(?:ParentImage|parent)[\\s:=]{1,3}[^\\n]{0,80}ONENOTE\\.EXE)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Malicious OneNote Embedded Attachment Executed",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1566.001"],
  },

  // ── Web Server Specific Attacks ────────────────────────────────────────────
  {
    name: "Nginx / Apache Config File Modified",
    description: "Detects unauthorized modifications to web server configuration files which could enable malicious redirects or expose sensitive paths.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(nginx\\.conf.*modified|apache.*httpd\\.conf.*changed|\\.htaccess.*suspicious.*write|vhost.*config.*unauthori[sz]ed.*change|web.*server.*config.*tampered|(?:name|path)[\\s:=]{1,3}[^\\n]{0,3}/etc/(?:nginx|apache2|httpd)/[^\\n]{0,60}(?:key|perm)[\\s:=]{1,3}|CONFIG_CHANGE[^\\n]{0,80}/etc/(?:nginx|apache2|httpd)/)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Web Server Configuration Modified",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1505.004"],
  },
  {
    name: "IIS Short File Name Enumeration",
    description: "Detects exploitation of the IIS 8.3 short filename enumeration vulnerability to discover hidden files and directories.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(iis.*tilde.*enum|~1.*iis.*exploit|8\\.3.*filename.*scan|IIS.*short.*filename.*fuzz)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "source_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "IIS Short Filename Enumeration",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1083"],
  },
  {
    name: "Open Redirect Exploitation",
    description: "Detects exploitation of open redirect vulnerabilities to redirect users to phishing or malware sites.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of three definitions under three different tactics. The
      // observable is a redirect parameter carrying an ABSOLUTE off-site URL —
      // `?next=/dashboard` is the normal case and stays quiet.
      { field: "message", operator: "regex", value: "(?i)(open[\\s_-]?redirect|unvalidated[\\s_-]?redirect|[?&](redirect(_?uri|_?url|_?to)?|return(_?url|_?to)?|next|dest(ination)?|continue|url|u|goto|target)=(https?(%3A|:)|//)[^\\n\\s\"]{0,120}|redirect[\\s_-]?(uri|url)[^\\n]{0,40}(\\bexternal|off[\\s_-]?site|\\battacker))" },
      // A REDIRECT TO A PRIVATE ADDRESS IS NOT AN OPEN REDIRECT. The request
      // shapes are genuinely identical — `?url=http://…` is how both an open
      // redirect and an SSRF are written, and no request line can tell you
      // whether the server redirected the browser or fetched the URL itself. What
      // CAN be told apart is the destination: an open redirect exists to send a
      // person somewhere attacker-controlled and convincing, and nobody phishes a
      // user to 169.254.169.254. So `?url=http://169.254.169.254/latest/
      // meta-data/iam/security-credentials/` raised "Open Redirect Exploitation"
      // beside the three SSRF and IMDS rules that had it right, and the analyst
      // got a phishing verdict on a cloud-credential theft.
      //
      // Link-local, loopback and RFC1918 targets are excluded here and owned by
      // `Server-Side Request Forgery (SSRF)` and `Cloud Instance Metadata Service
      // (IMDS) Abuse`, both of which fired on this line already. Nothing is lost:
      // a redirect a phishing campaign could use has a routable destination.
      { field: "message", operator: "not_regex", value: "(?i)(169\\.254\\.|metadata\\.google\\.internal|\\blocalhost\\b|127\\.0\\.0\\.|\\[::1\\]|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.|172\\.(1[6-9]|2\\d|3[01])\\.)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Phishing",
    alertTitle: "Open Redirect Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.002"],
  },
  {
    name: "Slowloris / Slow HTTP DoS Attack",
    description: "Detects slow HTTP denial-of-service attacks that hold connections open with partial requests to exhaust server resources.",
    ruleType: "threshold",
    conditions: [
      // Survivor of THREE slowloris rules. It counts, so it has to match one
      // held-open connection: nginx writes 'client timed out while reading
      // client request headers', Apache's mod_reqtimeout writes AH01382,
      // HAProxy writes the cR termination state, and a 408 on a request that
      // never finished is the same fact from the access log. The attack is
      // invisible in any single one of those -- a hundred from one source in
      // the window is the finding.
      { field: "message", operator: "regex", value: "(?i)(client timed out[^\\n]{0,60}(?:reading client request header|while reading)|\\bAH013(?:82|83)\\b|mod_reqtimeout[^\\n]{0,50}(?:timeout|exceeded)|request header read timeout|\\bslowloris\\b|\\bslowhttptest\\b|\"[A-Z]{3,7} [^\"\\n]{0,70}\"\\s{1,2}408\\b|termination_state[\\s:=\"']{1,3}cR\\b)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "source_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Denial of Service",
    alertTitle: "Slow HTTP DoS Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499.002"],
  },

  // ── Database Advanced Attacks ──────────────────────────────────────────────
  {
    name: "NoSQL Injection Attack (MongoDB / CouchDB)",
    description: "Detects NoSQL injection attacks targeting document databases using operator injection patterns.",
    ruleType: "pattern_match",
    conditions: [
            // Survivor of three NoSQL rules. Union of all three operator forms and
      // phrasings; an ordinary Mongo query with no injection operator stays quiet.
      { field: "message", operator: "regex", value: "(?i)(\\$where.{0,20}(\\bjavascript|\\bfunction|\\binject)|\\$ne.{0,10}null.{0,10}(\\bbypass|\\binject)|\\$gt.{0,20}(\\$lt.{0,10}inject|nosql.{0,10}bypass|\"\".{0,10}inject)|\\{\\s*\\$gt\\s*:\\s*\"\"\\s*\\}|\\{.{0,20}\\$regex.{0,30}injection|nosql.{0,20}(\\binject|authentication.{0,10}bypass|operator.{0,10}injection)|mongo(db|ose).{0,20}inject|couchdb.{0,10}view.{0,10}inject)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "NoSQL Injection Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Data Store Answered an Unauthenticated Request",
    description:
      "A search cluster or database served a request that carried no credentials — the request SUCCEEDED. This is the shape of nearly every open-datastore breach: nobody exploited anything, the store simply answered. Elasticsearch and OpenSearch write it as an audit record granting access to `_anonymous`; Cassandra and MongoDB announce it at startup, as AllowAllAuthenticator or authorization disabled.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: five prose chains — `elasticsearch.*no.*auth.*access`,
      // `cassandra.*no.*auth`, `_cat.*indices.*unauthori[sz]ed` — and it fired on
      // none of them, because no cluster writes that sentence.
      //
      // THE MEASUREMENT THAT MATTERS IS WHICH WAY ROUND THE LIBRARY HAD IT. Three
      // rules claimed this technique, and against real Elasticsearch audit records:
      //
      //   access_granted   user.name=_anonymous  GET /_cat/indices   → NOTHING fired
      //   anonymous_access_denied                GET /customers/_search → TWO CRITICALS
      //
      // The denial is the cluster's security WORKING. The grant is the open cluster,
      // and it was invisible — which is exactly backwards, and it is how an exposed
      // cluster stays exposed while an analyst tunes out the alerts from the one
      // that is configured properly. This rule takes the grant; the two rules that
      // took the denial now exclude the audit actions that name a refusal.
      //
      // Cassandra and MongoDB do not log per-request anonymity at all: an open
      // instance is a CONFIGURATION, and both state it once, at startup, in a line
      // an operator can act on. That is what the second half reads.
      { field: "message", operator: "regex", value: "(?i)((?:access_granted|authentication_success)[^\\n]{0,120}\"?_anonymous|\"?_anonymous\"?[^\\n]{0,120}(?:access_granted|authentication_success)|user\\.?name[\"':=\\s]{1,4}\"?_anonymous|AllowAll(?:Authenticator|Authorizer)|(?:authorization|authentication)[\"':=\\s]{1,4}\"?disabled|--noauth\\b|security[\\s_.-]?enabled[\"':=\\s]{1,4}\"?false)" },
      // The DENIAL, in every spelling the products use, is the control working and
      // belongs to nothing here.
      { field: "message", operator: "not_regex", value: "(?i)(_denied\\b|access[\\s_-]?denied|authentication[\\s_-]?failed|security_exception)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Data Store Answered an Unauthenticated Request",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Database Linked Server Abuse",
    description: "Detects use of SQL Server linked server connections for lateral movement to other database servers.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(EXEC[^\\n]{0,80}AT[^\\n]{0,80}linked[^\\n]{0,80}server|sp_executesql[^\\n]{0,80}linked|OPENQUERY[^\\n]{0,80}lateral|linked[^\\n]{0,80}server[^\\n]{0,80}xp_cmdshell|EXEC[^\\n]{0,80}\\[[^\\]]*\\]\\.[^\\n]{0,80}\\.dbo)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "SQL Linked Server Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1210"],
  },

  // ── Endpoint Behavioral Anomalies ──────────────────────────────────────────
  {
    name: "Web or Application Server Spawned a Shell",
    description: "Detects suspicious parent-child process relationships like browsers spawning PowerShell or Adobe Reader spawning cmd.exe.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed from "Child Process Spawned from Unusual Parent" and narrowed
      // to the half of its old pattern that nothing else covers. The document
      // half moved to Suspicious Child Process of Document Application, which
      // is critical and now owns that lineage; what is left is a web or
      // application server spawning a command interpreter, which is web-shell
      // EXECUTION rather than upload -- the library has five rules for a web
      // shell reaching disk and none for one running. The old name described a
      // shape, and a rule named for a shape is one nobody can triage: unusual
      // to whom, compared with what. Three things the drafts got wrong, each
      // caught by running them rather than reading them. The Unix shell paths
      // sit OUTSIDE the leading word boundary, because \b between a space and a
      // slash is not a boundary at all and the first draft could never have
      // matched /bin/sh. java and node appear only in the branch requiring an
      // explicit ParentImage marker: a build log names them beside shell
      // commands all day, while an EDR naming one as the PARENT of a shell is
      // Log4Shell-shaped. And curl and wget are gone from the child list
      // entirely -- curl is a User-Agent string on a large share of the web
      // requests nginx logs, so `nginx ... curl` matched an ordinary upload. A
      // downloader under a web server was never the signal here; an interpreter
      // is.
      { field: "message", operator: "regex", value: "(?i)((w3wp|httpd|apache2|nginx|tomcat|catalina|php-fpm|gunicorn|uwsgi|weblogic|jboss|websphere|coldfusion)(\\.exe)?[^\\n]{0,70}(\\b(cmd\\.exe|powershell(\\.exe)?|pwsh|whoami|net1?\\.exe)\\b|/bin/(ba|z|k|da)?sh\\b|/bin/busybox)|(\\b(cmd\\.exe|powershell|pwsh|whoami)\\b|/bin/(ba)?sh\\b)[^\\n]{0,200}(Parent\\w{0,14}|ppid_name)[^\\n]{0,80}(w3wp|httpd|nginx|tomcat|php-fpm|java|node))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "PDF Reader Spawning Shell Process",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Executable Dropped and Immediately Executed from Download Folder",
    description: "Detects executables downloaded and run from the Downloads folder within seconds, a common malware delivery pattern.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(file[^\\n]{0,100}created[^\\n]{0,100}Downloads[^\\n]{0,100}\\.exe|file[^\\n]{0,100}written[^\\n]{0,100}Downloads[^\\n]{0,100}\\.exe)" },
      // `process` and `start` are adjacent in the identifier this fires on
      // (CrowdStrike's `ProcessStartTime`), so that gap needs no room; the two
      // after it span a whole JSON record and do.
      { field: "message", operator: "regex", value: "(?i)(process[^\\n]{0,40}start[^\\n]{0,400}Downloads[^\\n]{0,80}\\.exe|execution[^\\n]{0,400}Downloads[^\\n]{0,80}\\.exe)" },
    ],
    ruleLogic: { threshold: 1, sequenceMaxGapMinutes: 2 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Executable Downloaded and Immediately Run",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204.002"],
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
    name: "System Binary Replaced by Malicious Copy",
    description: "Detects when core system binaries (cmd.exe, powershell.exe, notepad.exe) are replaced or overwritten by non-Microsoft signed files.",
    ruleType: "pattern_match",
    conditions: [
      // On Linux the host's own integrity monitor says this first and says WHICH
      // file — aide, tripwire, wazuh and osquery all report a path and a hash that
      // no longer matches. The rule read none of them; it covered Windows only,
      // and only if something wrote the word "overwritten".
      //
      // Scoped deliberately to the binaries an attacker backdoors — the shells,
      // sshd, sudo, su, login, passwd — and NOT to every file the monitor watches.
      // A package update rewrites libraries constantly; alerting on those would
      // bury the one case that matters under every patch Tuesday.
      { field: "message", operator: "regex", value: "(?i)((aide|tripwire|ossec|wazuh|osquery|samhain|integrity[^\\n]{0,16}check)[^\\n]{0,200}/[a-z/]{0,5}bin/(sshd?|sudo|su|login|passwd|bash|dash|zsh)\\b|/[a-z/]{0,5}bin/(sshd?|sudo|su|login|passwd|bash)\\b[^\\n]{0,120}(SHA256|sha1|md5|checksum|hash)[^\\n]{0,40}(was|changed|mismatch|differs)|(cmd|powershell|notepad|calc|regedit|sethc|utilman)\\.exe[^\\n]{0,60}(overwritten|replaced)|system32[^\\n]{0,40}\\.exe[^\\n]{0,60}not[^\\n]{0,20}(microsoft|trusted)[^\\n]{0,20}signed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "System Binary Replaced with Malicious Copy",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1036.003"],
  },
  {
    name: "Hollow Process - Memory Region Permissions Changed",
    description: "Detects process hollowing through VirtualProtect calls changing memory regions from RW to RX, a hallmark of shellcode injection.",
    ruleType: "pattern_match",
    conditions: [
      // Kept the VirtualProtect core and added what process hollowing actually
      // does: NtUnmapViewOfSection on a suspended child, and the
      // WriteProcessMemory -> SetThreadContext -> ResumeThread sequence. A JIT
      // reserving heap stays quiet.
      { field: "message", operator: "regex", value: "(?i)(VirtualProtect[^\\n]{0,60}(PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|0x20\\b|0x40\\b)|NtProtectVirtualMemory[^\\n]{0,60}(PAGE_EXECUTE|exec)|(RW|PAGE_READWRITE)[\\s_-]{0,3}(to|->|=>)[\\s_-]{0,3}(RX|PAGE_EXECUTE)|NtUnmapViewOfSection|WriteProcessMemory[^\\n]{0,60}SetThreadContext|SetThreadContext[^\\n]{0,60}ResumeThread)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Memory Injection via VirtualProtect Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055.012"],
  },

  // ── Network Detection ──────────────────────────────────────────────────────
  {
    name: "Internal Network Port Scan",
    description: "Detects SYN or connect scans from internal hosts against multiple internal IP addresses, indicating lateral movement preparation.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SYN.*scan.*internal|\\bport\\b.*scan.*internal.*host|nmap.*internal.*network|connect.*scan.*multiple.*hosts)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "source_ip", uniqueField: "destination_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Internal Network Port Scan Detected",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1046"],
  },
  {
    name: "Outbound Connection to Bulletproof Hosting",
    description: "Detects connections to IP ranges associated with bulletproof hosting providers commonly used to host malware and C2 infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of THREE rules for one idea. Naming specific ASNs was
      // considered and rejected: a bulletproof host's registration changes
      // faster than a release cycle, so a hardcoded list is stale detection
      // dressed as precision. What is stable is the ENRICHMENT -- an as_owner,
      // threat class or reputation field that a feed has already labelled -- so
      // this reads the label rather than trying to be the feed. The abuse-score
      // branch is the one exception, and it needs the score to be 90 or above.
      { field: "message", operator: "regex", value: "(?i)((?:asn?[\\s_-]?(?:org|owner|name|desc)|autonomous[\\s_-]?system)[\"'\\s:=]{1,4}\"?[^\\n]{0,60}bulletproof|bulletproof[\\s_-]?(?:host(?:ing|er)?|provider|isp)\\b|\\bBPH\\b[^\\n]{0,30}(?:host|provider|\\bASN?\\b|\\bC2\\b)|(?:category|threat_?class|reputation)[\"'\\s:=]{1,4}\"?[^\\n]{0,40}bulletproof|\\bAS[0-9]{3,6}\\b[^\\n]{0,50}(?:bulletproof|abuse[\\s_-]?score[\\s:=]{1,3}(?:9[0-9]|100)\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Connection to Bulletproof Hosting Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1583.003"],
  },
  {
    name: "Protocol on Non-Standard Port (Protocol Anomaly)",
    description: "Detects well-known protocols running on unexpected ports, commonly used for C2 communication to evade port-based firewall rules.",
    ruleType: "pattern_match",
    conditions: [
      // Three of the five branches were broken beyond tuning. `SSH.*port.*[^2][^2].?$`
      // tried to express "port is not 22" as two non-'2' characters, which matches
      // almost any sshd line — and worse, the port in "Accepted publickey … port
      // 54321" is the CLIENT'S EPHEMERAL SOURCE PORT, which is random by design, so
      // the rule was reading the wrong number entirely (72/100 benign key logons
      // alerted). `DNS.*port.*(?!53)` is a negative lookahead that can always
      // succeed one character later, so it never excluded anything. Now the rule
      // keys only on explicit DESTINATION-port phrasing against an enumerated set
      // of suspicious ports — no attempt to infer "non-standard" from free text.
      // Only EXPLICIT destination-port phrasing. An earlier attempt also allowed a
      // bare `:` or `->` before the port, which re-introduced the same class of
      // bug: an ephemeral SOURCE port of 1080 in "10.0.0.5:1080" matched. If the
      // log does not say which side the port belongs to, this rule must not guess.
      { field: "message", operator: "regex", value: "(?i)(\\bdport|\\bdpt|dst[\\s_-]?port|destination[\\s_-]?port)\\s*[=:]?\\s*(4444|1337|31337|9090|8443|4443|9443|6667|1080)\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Command and Control",
    alertTitle: "Protocol Running on Non-Standard Port",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1571"],
  },
  {
    name: "Multicast DNS (mDNS) Poisoning",
    description: "Detects mDNS poisoning attacks used to intercept local network traffic and capture credentials.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. Kept separate from "Multicast DNS (mDNS) Abuse for
      // Discovery" on purpose: answering a query with a lie and asking a lot of
      // questions are different acts with different responses, and folding them
      // would have cost the severity difference. The old chain wanted "mDNS .*
      // poison" in one line. Match the tools instead -- Responder and Inveigh
      // are the two things that do this, they name themselves in their own
      // output, and neither has a benign use on a corporate network.
      { field: "message", operator: "regex", value: "(?i)((mdns|bonjour|zeroconf|avahi|llmnr|nbt-ns)[^\\n]{0,40}(poison|spoof|hijack|forged?[\\s_-]?(response|reply|answer)|rogue[\\s_-]?(response|responder)|cache[\\s_-]?poison)|(poison|spoof|forged)[^\\n]{0,30}(mdns|bonjour|_tcp\\.local|_udp\\.local)|\\bResponder\\.py\\b|\\bResponder\\b[^\\n]{0,30}(mdns|llmnr|nbt-ns|poison)|\\bInveigh\\b|\\b5353\\b[^\\n]{0,40}(spoof|poison|forged|rogue))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "mDNS Poisoning Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557"],
  },
  {
    name: "Large Number of Half-Open TCP Connections",
    description: "Detects SYN flood attacks characterized by a large number of half-open TCP connections exhausting server resources.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SYN.*flood|half.*open.*tcp.*connection.*exceed|tcp.*SYN_RECV.*state.*flood|connection.*table.*exhausted)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 2,
    outputSeverity: "high",
    outputCategory: "Denial of Service",
    alertTitle: "SYN Flood Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498.001"],
  },

  // ── Ransomware Advanced ────────────────────────────────────────────────────
  {
    name: "Ransomware Network Drive Enumeration",
    description: "Detects enumeration of mapped network drives and shares, used by ransomware to identify additional encryption targets.",
    ruleType: "threshold",
    conditions: [
      // `net.*use` matches the letters "net" followed by "use" ANYWHERE -- "network
      // ... user=", "internet ... used", "GigabitEthernet ... user". Thirty-three
      // spliced pairs of BENIGN records fired it, more than any other rule in the
      // library. `net use` is a command with a space in it, and the enumeration
      // APIs have names.
      { field: "message", operator: "regex", value: "(?i)(\\bnet(\\.exe)?\\s{1,3}use\\b|\\bnet(\\.exe)?\\s{1,3}view\\b[^\\n]{0,40}(\\\\\\\\|/domain)|WNetOpenEnum|WNetEnumResource|GetLogicalDriveStrings|NetShareEnum|\\bfsutil\\s{1,3}fsinfo\\s{1,3}drives|Get-PSDrive[^\\n]{0,40}FileSystem|Get-SmbMapping|(\\bmapped|\\bnetwork)[\\s_-]drive[^\\n]{0,20}(\\benumerat|\\bdiscover))" },
    ],
    ruleLogic: { threshold: 10, groupBy: "host" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Mass Network Drive Enumeration (Ransomware Prep)",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1135"],
  },

  // ── Cryptographic Attacks ──────────────────────────────────────────────────
  {
    name: "TLS Certificate Transparency Log Anomaly",
    description: "Detects newly issued certificates for corporate domains that were not requested through official channels, possibly for phishing or MITM.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(certificate.*transparency.*new.*domain|CT.*log.*unexpected.*cert|new.*certificate.*corporate.*domain.*unauthori[sz]ed|cert.*issued.*not.*in.*system)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Unauthorized Certificate Issued for Corporate Domain",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1553.004"],
  },
  {
    name: "Weak Cryptographic Algorithm in Use",
    description: "Detects use of cryptographically weak algorithms (MD5, SHA1 for signatures, DES, 3DES, RC4) in security-sensitive contexts.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the pair. Keys on the negotiated cipher suite and the
      // certificate's signature algorithm, both of which are named constants —
      // so running `md5sum` on a package no longer reports weak crypto in use.
      { field: "message", operator: "regex", value: "(?i)((\\bTLS|\\bSSL)_[A-Z0-9_]{0,40}(RC4|DES_CBC|NULL|EXPORT|MD5)[A-Z0-9_]{0,30}|signature[\\s_-]?algorithm[^\\n]{0,30}(\\bmd5|\\bsha1)(WithRSA|withRSA|RSA)?|(\\bcipher|\\bnegotiated)[^\\n]{0,40}(\\bRC4|3?DES|\\bEXPORT|\\bNULL)\\b|\\b(SSLv2|SSLv3|TLSv?1\\.0|TLSv?1\\.1)\\b[^\\n]{0,60}(\\bnegotiat|\\baccept|\\benabl|\\bhandshake)|RSA[^\\n]{0,12}(512|1024)[^\\n]{0,20}bit|weak[\\s_-]?(cipher|crypto|algorithm)[^\\n]{0,20}(\\bnegotiat|\\bdetect|in use))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Weak Cryptographic Algorithm Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1600"],
  },

  // ── Container & Image Security ─────────────────────────────────────────────
  {
    name: "Docker Socket Exposed or Mounted in Container",
    description: "Detects containers with the Docker socket mounted, allowing full control of the Docker host and enabling container escape.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of 2 rules that all fired on each other's records.
      // A library-wide multiplicity sweep found them: the alert-multiplicity
      // bench only sees rules a SCENARIO reaches, and none of these had one, so
      // 2 rules for one signal cost nothing until the signal arrived. This is
      // the union of the family, at the highest severity any member carried.
      // Survivor of a pair, and tightened while merging. Both sides matched a bare
      // `docker.sock`, which appears in every daemon start-up line, and
      // `--privileged.*docker`, which is an ordinary privileged run. The rule now
      // needs the socket to be MOUNTED, bound, exposed or spoken to directly.
      { field: "message", operator: "regex", value: "(?i)((mount|volume|bind|hostPath|-v\\s)[^\\n]{0,60}\\/var\\/run\\/docker\\.sock|\\/var\\/run\\/docker\\.sock[^\\n]{0,60}(mount|volume|bind|expos)|docker[\\s_-]?socket[^\\n]{0,40}(mount|expos|escape)|(curl|wget)[^\\n]{0,40}docker\\.sock|docker-in-docker[^\\n]{0,40}socket)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Docker Socket Mounted in Container",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },
  {
    name: "Writable Host Path Mounted in Container",
    description: "Detects containers with sensitive host paths mounted as writable volumes, enabling host filesystem modification.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, then narrowed by its own decoy. A Kubernetes
      // admission or audit record carries the volume spec as JSON --
      // "hostPath":{"path":"/etc"} with "readOnly":false -- not the phrase
      // "volume host path /etc rw".
      //
      // The sensitive-path branch first stood alone and alerted at critical on a
      // READ-ONLY mount of /usr/share/zoneinfo, which half the cluster does for
      // timezone data. The rule is named for a WRITABLE mount, so writability is now
      // required throughout -- expressed as a negation because Kubernetes defaults
      // hostPath to read-write: a spec with no readOnly key at all IS writable, and
      // demanding the literal "readOnly":false would miss exactly that case.
      //
      // The docker socket is deliberately outside the qualifier. Mounting it is a
      // full host takeover whether or not it is read-only, since the daemon on the
      // other end will happily start a privileged container.
      { field: "message", operator: "regex", value: "(?i)(hostPath[^\\n]{0,140}\\\"?readOnly\\\"?[\\s:=\\\"]{1,4}false|\\\"?readOnly\\\"?[\\s:=\\\"]{1,4}false[^\\n]{0,140}hostPath|hostPath[^\\n]{0,90}\\\"?path\\\"?[\\s:=\\\"]{1,4}\\\"?\\/(etc|root|var|usr|bin|sbin|boot|proc|sys)?[\\\"\\/,}]|(-v|--volume|--mount)[^\\n]{0,20}\\/var\\/run\\/docker\\.sock|docker\\.sock[^\\n]{0,40}(:\\/|mount|volume)|(-v|--volume)\\s{1,3}\\/:\\/)" },
      { field: "message", operator: "not_regex", value: "(?i)(\\\"?readOnly\\\"?[\\s:=\\\"]{1,4}true|:ro\\b|,ro[,\\s\\\"}]|\\bread-only\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Sensitive Host Path Writable in Container",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },

  // ── SCADA / ICS Communication ──────────────────────────────────────────────
  {
    name: "DNP3 Unsolicited Response Attack",
    description: "Detects spoofed DNP3 unsolicited responses injected into SCADA communications to falsify sensor data.",
    ruleType: "pattern_match",
    conditions: [
      // Was `DNP3.*unsolicited.*spoof`. An unsolicited response is a normal DNP3
      // feature, so the rule needs what makes one an attack: it arrives from an
      // outstation not configured for it, is spoofed or replayed, or the secure
      // authentication that should protect it failed. Unsolicited responses
      // enabled BY DESIGN stay quiet.
      { field: "message", operator: "regex", value: "(?i)(DNP3[^\\n]{0,50}unsolicited[^\\n]{0,40}(spoof|unexpected|not[\\s_-]?configured|flood|replay)|unsolicited[^\\n]{0,30}response[^\\n]{0,40}(spoof|unexpected|rogue|replay)|DNP3[^\\n]{0,40}(secure[\\s_-]?auth\\w{0,10}[^\\n]{0,20}fail|authentication[^\\n]{0,20}fail|replay))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "DNP3 Data Injection / Spoofing Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0815"],
  },
  {
    name: "ICS Network Reconnaissance Scan",
    description: "Detects active scanning of the OT/ICS network using tools like Redpoint, s7scan, or PLCScan targeting industrial protocols.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(redpoint.*\\bics\\b|\\bs7scan|\\bPLCScan|\\bICS\\b.*network.*scan|EtherScan.*\\bOT\\b|Nmap.*\\bICS\\b.*script|ot-scan.*detected)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "ICS Network Reconnaissance Scan Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T0846"],
  },

  // ── Threat Intelligence Advanced ──────────────────────────────────────────
  {
    name: "Darkweb Mention of Company Assets",
    description: "Detects threat intelligence alerts indicating corporate credentials, data, or infrastructure mentioned on darkweb forums or markets.",
    ruleType: "pattern_match",
    conditions: [
      // Deliberately scoped AWAY from credentials, which "Corporate Credentials
      // Found on Dark Web" already owns. This rule is for the other half of the
      // underground economy: an access broker advertising RDP or VPN into the
      // estate, a database dump or source tree listed for sale. A combo-list
      // finding stays with the credential rule and raises ONE alert, not two.
      { field: "message", operator: "regex", value: "(?i)((dark[\\s_-]?web|darknet|\\.onion|underground[\\s_-]?forum|access[\\s_-]?broker)[^\\n]{0,80}(source[\\s_-]?code|repositor|database[\\s_-]?dump|customer[\\s_-]?(list|data)|network[\\s_-]?access|for[\\s_-]?sale|auction|listing)|access[\\s_-]?broker[^\\n]{0,60}(listing|advertis|sale))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "critical",
    outputCategory: "Reconnaissance",
    alertTitle: "Company Assets Mentioned on Darkweb",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1597"],
  },
  {
    name: "Credential Stuffing List Match",
    description: "Detects logins using credentials found in known public breach databases, indicating credential stuffing attacks.",
    ruleType: "pattern_match",
    conditions: [
      // The one rule in the credential-stuffing cluster that is not password spraying by another name. Spray and stuffing look identical in an authentication log -- many usernames failing from one source -- and 'Password Spray - Failed Logins to Multiple Accounts' already counts that, PROVEN, with uniqueField user. What distinguishes STUFFING is that the password was already known to be breached, so this rule reads the systems that say so: Entra ID Protection's leakedCredentials risk event, Okta's Breached Credential Protection, Auth0's pwd_leak, an HIBP lookup.
      { field: "message", operator: "regex", value: "(?i)(\\bleakedCredentials\\b|riskEventType[\"'\\s:=]{1,4}\"?leakedCredentials|(?:password|credential)[^\\n]{0,40}(?:found|detected|appears|identified)[^\\n]{0,40}(?:breach|leak|third[\\s_-]?party)|breached[\\s_-]?(?:password|credential)[^\\n]{0,40}(?:detected|blocked|rejected|used)|\\bpwd_leak\\b|haveibeenpwned|pwnedpasswords|password[^\\n]{0,30}(?:is |was )?compromis\\w{0,4}[^\\n]{0,40}(?:sign[\\s_-]?in|login|logon|block))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Breached Credential Used for Login",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1110.004"],
  },

  // ── Incident Response & Forensic Artifacts ────────────────────────────────
  {
    name: "Suspicious PowerShell History File Access",
    description: "Detects access or modification of PowerShell ConsoleHost_history.txt file to read or clear command history.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ConsoleHost_history\\.txt.*read|PSReadLine.*history.*access|PowerShell.*history.*clear|AppData.*PSReadLine.*history.*copy|cmd=[^\\n]{0,200}(?:\\btype\\b|get-content|\\bcat\\b|\\bcopy\\b|\\bmore\\b)[^\\n]{0,200}consolehost_history\\.txt)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "PowerShell Command History Accessed or Cleared",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.003"],
  },
  {
    name: "Bash History Cleared or Disabled",
    description: "Detects clearing or disabling of bash command history to hide attacker activity on Linux/Unix systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(history.*-c|unset.*HISTFILE|HISTSIZE=0|HISTFILESIZE=0|export HISTFILE=/dev/null|cat /dev/null > ~/.bash_history|rm.*\\.bash_history)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Bash History Cleared or Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.003"],
  },
  {
    name: "Recycle Bin Used to Stage Files Before Deletion",
    description: "Detects large numbers of files moved to the Recycle Bin in bulk, potentially as part of data destruction or evidence elimination.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\$Recycle\\.Bin[^\\n]{0,100}bulk[^\\n]{0,100}move|RECYCLER[^\\n]{0,100}mass[^\\n]{0,100}delete|recycle[^\\n]{0,100}bin[^\\n]{0,100}large[^\\n]{0,100}count|SHFileOperation[^\\n]{0,100}DELETE[^\\n]{0,100}bulk)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Bulk Files Moved to Recycle Bin",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.004"],
  },
];
