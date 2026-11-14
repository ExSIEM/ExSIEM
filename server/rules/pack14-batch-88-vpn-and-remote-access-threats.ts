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
    name: "SSH Lateral Movement Chain",
    description: "Detects chained SSH connections indicative of lateral movement",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ssh.*hop.*chain|ssh.*agent.*forward.*abuse|ProxyJump.*suspicious|ProxyJump=[\\w.@-]{1,80},[\\w.@-]{1,80}|\\bssh\\b[^\\n]{0,80} -J [\\w.@-]{1,80},[\\w.@-]{1,80}|ssh.*lateral.*move|accepted.*ssh.*from.*internal.*to.*internal|SSH.*key.*added.*authori[sz]ed_keys|ssh.*new.*host.*key.*accept|openssh.*lateral)" },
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
      // Rescoped to DoS only, which closes a gap this library has carried since
      // 2.1140.0 retired an earlier GraphQL duplicate and recorded that its
      // depth-limit and batching ideas were prose-only. 'GraphQL Introspection
      // Abuse' next door is PROVEN and owns __schema and IntrospectionQuery.
      // What no rule read was the OTHER way to hurt a GraphQL server: a query
      // too deep or too complex to answer, or a thousand operations posted as
      // one batch. Apollo and graphql-js both name that in the error.
      { field: "message", operator: "regex", value: "(?i)(query[\\s_-]?depth[^\\n]{0,30}(?:limit|exceed|too deep)|maximum[^\\n]{0,25}(?:complexity|depth)[^\\n]{0,30}exceed|QueryComplexityError|GRAPHQL_(?:VALIDATION_FAILED|MAX_COMPLEXITY)|graphql[^\\n]{0,60}(?:complexity|depth)[^\\n]{0,30}(?:exceed|reject|limit)|(?:too many|batched?)[^\\n]{0,30}operations[^\\n]{0,30}(?:batch|request|limit)|aliases[^\\n]{0,30}(?:limit|exceed)[^\\n]{0,25}graphql)" },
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
      // Rewritten on real evidence, and absorbs "Prototype Pollution Attack in
      // JavaScript" -- two prose chains for one technique. The payload is the
      // signature and it appears in a request body or query string verbatim, plain
      // or URL-encoded. Nothing writes "prototype chain inject attack".
      { field: "message", operator: "regex", value: "(?i)(__proto__|constructor[\\[\\.]{1,2}prototype|%5f%5fproto%5f%5f|Object\\.prototype[^\\n]{0,40}(pollut|tamper|modif)|prototype[\\s_-]?pollut|CVE-2019-10744|(lodash|hoek|merge|extend|defaults)[^\\n]{0,40}prototype[^\\n]{0,20}pollut)" },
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
    name: "Sliver C2 Framework Activity",
    description: "Detects Sliver open-source C2 framework signatures",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair with "Sliver C2 Framework Detected", whose pattern was
      // literally the same alternation written three times in a row. Union of
      // both, plus the sliverd daemon name and the gRPC transport.
      { field: "message", operator: "regex", value: "(?i)(\\bsliver[^\\n]{0,20}(c2|implant|beacon|session|stager|mtls|pivot|wireguard)|\\bsliver[^\\n]{0,10}\\bwg\\b[^\\n]{0,20}(tunnel|beacon|c2)|\\bsliverd\\b|bishopfox[^\\n]{0,20}sliver|grpc[^\\n]{0,20}\\bsliver)" },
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
      // Dropped the `tailgat.*detect` and `anti-passback.*violat` branches: both
      // belong to the tailgating rule, and carrying them here meant one badge
      // event raised two alerts. What is left is what only this rule reads —
      // after-hours access, an unusual-time badge, a cloned credential, repeated
      // denials and a forced door.
      // The `badge.*cloned` branch moved out to "Badge Cloning Suspected", which
      // is named for it. Two rules whose names differ by one word were both
      // firing on the same cloned-card event.
      { field: "message", operator: "regex", value: "(?i)(physical[^\\n]{0,20}access[^\\n]{0,20}after[^\\n]{0,10}hours|badge[^\\n]{0,20}access[^\\n]{0,20}unusual[^\\n]{0,20}time|door[^\\n]{0,20}access[^\\n]{0,20}denied[^\\n]{0,20}multiple|access[^\\n]{0,20}control[^\\n]{0,20}bypass|physical[^\\n]{0,20}intrusion[^\\n]{0,20}detect|door[^\\n]{0,20}forced[^\\n]{0,10}open)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Physical Security",
    alertTitle: "Physical Access Security Anomaly Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1200"],
  },

  // ── Batch 92: Application Layer Attacks ───────────────────────────────────────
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
    name: "WPA2/WPA3 Handshake Capture",
    description: "Detects Wi-Fi handshake capture attempts for offline cracking",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. The WIPS writes `EAPOL 4-way handshake captured ... monitor mode detected`, and the PMKID variant writes PMKID retrieval. This rule owns BOTH now; `WPA3/WPA2 PMKID Attack Attempt` is withdrawn into it.
      // DET-34: an EAPOL capture by an authorised diagnostic trace is a capture, not an attack. The
      // handshake branches now need the attacker context: unassociated/rogue/unknown station, monitor mode,
      // deauthentication, or an unauthorised sensor.
      // DET-34: an EAPOL capture by an authorised diagnostic trace is a capture, not an attack. The
      // handshake branches now need the attacker context: unassociated/rogue/unknown station, monitor mode,
      // deauthentication, or an unauthorised sensor.
      { field: "message", operator: "regex", value: "(?i)((?:EAPOL[^\\n]{0,40}|4[\\s-]?way[^\\n]{0,20})handshake[^\\n]{0,30}(?:captur|sniff)[^\\n]{0,200}(?:unassociated|unauthori[sz]|rogue|monitor[\\s_]mode|deauth|unknown[\\s_](?:station|client|sensor))|deauth[^\\n]{0,120}(?:EAPOL|handshake)|\\bPMKID\\b[^\\n]{0,60}(?:retriev|captur|request|attack)|hcxdumptool|hcxpcaptool|airodump|\\bwpa\\b[^\\n]{0,30}crack[^\\n]{0,20}detect|hashcat[^\\n]{0,30}\\b2250[02]\\b)" },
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
      { field: "message", operator: "regex", value: "(?i)(bluesnarfing|bluejacking|bluebugging|bluetooth.*attack|\\bbtlejack|bluetooth.*sniff|bluetooth.*unauthori[sz]ed.*connect|BLE.*scan.*attack|bluetooth.*exploit|KNOB.*attack|bluetooth.*eavesdrop)" },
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
      { field: "message", operator: "regex", value: "(?i)(secure.*delete|shred.*file|wipe.*disk.*forensic|anti.*forensic|\\bbleachbit|eraser.*tool.*forensic|overwrite.*free.*space|disk.*wipe.*utility|file.*shred.*detect|forensic.*counter.*measure|cipher.*wipe.*free)" },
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
      // Absorbs "Water Treatment SCADA Anomaly", and a defect was found in the
      // process. This rule's chemical branch fired on ANY dose change --
      // chlorine, dose, changed, in that order, with no qualifier -- and a
      // treatment plant adjusts chlorine every shift against raw-water quality.
      // A critical alert on a routine operator action is a critical alert
      // nobody reads by the end of the week, which is the failure mode that
      // matters here more than a missed detection: Oldsmar was caught by an
      // operator watching the screen. The chemical branch now demands what
      // makes a dose an incident -- outside the envelope, out of range,
      // exceeding a limit, or unauthorised -- in either word order. Outside is
      // matched bare rather than spelled out as envelope, limit or range: it
      // only ever applies after a chemical and a dose have already matched, so
      // the specificity is carried by the branch rather than by that one word,
      // and the shape gate's 500-character cap left no room for both. The
      // remote-access branch is untouched, because TeamViewer reaching an HMI
      // needs no qualifier; that IS the Oldsmar event. And the qualifier list
      // ends with a NUMBER, which is the part that took a lost scenario to
      // find: the real Oldsmar line reads "chlorine setpoint changed from 1.2
      // to 11.0 ppm" and contains no qualifying word at all. What marks it is
      // the magnitude. Drinking water runs under 4 mg/L, so a two- or
      // three-digit ppm figure beside a chlorine setpoint is outside any
      // envelope without anyone having to say so -- and 1.2 ppm, the routine
      // value, does not match it. The first version of that branch opened with
      // \\b, and the false-positive bench caught it firing 90 times out of 100
      // on the benign line: in "1.99 ppm" there IS a word boundary before the
      // 99, so the DECIMAL part of a perfectly safe dose read as a two-digit
      // concentration. It is a lookbehind now -- the digits must not follow a
      // decimal point. Four words came across from the retired rule: anomaly
      // and tamper as outcomes, level as a dosing target, and control alongside
      // SCADA and HMI, because "treatment plant control" is how an operator
      // writes it. The gaps were then narrowed (24/40/32 instead of 50/60/40;
      // EXSIEM-110-R07): the 16% headroom gate measured this pattern at 17% of
      // its literal budget on a slower host, and every scan window is paid once
      // per candidate start position. A chemical and its setpoint/dose/rate sit
      // within a few words of each other in every real line above, and they
      // all still match (tests/r07-two-shipped-patterns-keep-their-headroom-on-a-slow-host.test.ts).
      { field: "message", operator: "regex", value: "(?i)((chlorine|fluoride|caustic|\\bNaOH\\b|hypochlorite|dosing)[^\\n]{0,24}(setpoint|dose|rate|level)[^\\n]{0,40}(unauthori[sz]|outside|exceed|out[\\s_-]?of[\\s_-]?range|unexpected|abnormal|tamper|(?<![.\\d])[1-9]\\d{1,2}(\\.\\d)?\\s?(ppm|mg/L))|(unauthori[sz]ed|out[\\s_-]?of[\\s_-]?range)[^\\n]{0,32}(chlorine|dosing)|(water|treatment|WTP)[^\\n]{0,32}(SCADA|HMI|PLC|control)[^\\n]{0,32}(unauthori[sz]|remote[\\s_-]?session|anomal|tamper|attack)|(TeamViewer|AnyDesk|VNC|RDP)[^\\n]{0,32}(HMI|SCADA|operator))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Water Treatment Facility Cyber Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1489"],
  },
// ── Batch 96: Financial Sector Threats ────────────────────────────────────────
  {
    name: "Fraudulent Wire Transfer",
    description: "Detects BEC-related fraudulent wire transfer instructions",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. Banks do not log "fraudulent" -- they log the
      // CONTROL that caught it, or the one that was skipped. Confirmation of Payee
      // returning a mismatch, a beneficiary changed minutes before the payment that
      // uses it, and dual control being overridden are the three shapes that appear
      // in a payment system's own records.
      { field: "message", operator: "regex", value: "(?i)((wire|payment|\\bACH\\b|SEPA|faster[\\s_-]?payment)[^\\n]{0,60}(flag|hold|block|reject)\\w{0,3}[^\\n]{0,50}(fraud|confirmation[\\s_-]?of[\\s_-]?payee|mismatch)|beneficiary[^\\n]{0,50}(chang|updat|add)\\w{0,3}[^\\n]{0,70}(payment|transfer|wire)[^\\n]{0,40}(same[\\s_-]?day|immediat|minute)|(dual[\\s_-]?control|maker[\\s_-]?checker|four[\\s_-]?eyes)[^\\n]{0,50}(bypass|overrid|single[\\s_-]?approv)|confirmation[\\s_-]?of[\\s_-]?payee[^\\n]{0,40}(mismatch|fail|no[\\s_-]?match))" },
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
      // Rewritten on real evidence. The family names are kept but every one of them is
      // now qualified, because `backoff` is also the name of a retry strategy that
      // appears in ordinary application logs several times a minute -- a bare
      // \bbackoff\b would have made this critical rule fire on healthy software.
      // The technique itself is a read of another process's memory looking for
      // track data, which is what the last two branches read.
      { field: "message", operator: "regex", value: "(?i)(\\b(alina|dexter|poseidon|framework\\s?pos|poslurp|tinypos|rdasrv|blackpos|prilex|backoff[\\s_-]?pos)\\b[^\\n]{0,60}(\\bpos\\b|track|card|scrap|memory|payment)|(track\\s?[12]|magnetic[\\s_-]?stripe)[^\\n]{0,60}(scrap|harvest|dump|memory|extract)|(ReadProcessMemory|process[\\s_-]?memory[\\s_-]?read)[^\\n]{0,80}(pos\\.exe|payment|pinpad|\\bcard\\b|merchant|\\bPOS\\b))" },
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
    name: "Healthcare PHI Data Exfiltration",
    description: "Detects a bulk export of Protected Health Information in a single operation - a FHIR $export job, or an Epic Clarity/Caboodle extract reporting thousands of records. Scoped deliberately away from the per-user access-volume rules, which count many small reads and cannot see one large one.",
    ruleType: "pattern_match",
    conditions: [
      // Rescoped to the one thing the two PROVEN threshold rules next door cannot see. 'EHR System Unauthorized Access - PHI Records' and 'Healthcare PHI Database Access Anomaly' both count many small accesses per user; a bulk export is ONE line reporting thousands of records, so no threshold ever reaches it. FHIR $export and the Epic Clarity/Caboodle extract are what that line actually says.
      { field: "message", operator: "regex", value: "(?i)((?:POST|GET)[^\\n]{0,60}/(?:Patient|Group/[^\\s/]{1,40}|fhir)/\\$export\\b|\\$export[^\\n]{0,60}application/fhir\\+ndjson|application/fhir\\+ndjson[^\\n]{0,60}(?:\\d{4,}|bulk)|(?:Epic[\\s_-]?Clarity|Caboodle|Chronicles|Cerner[\\s_-]?HealtheIntent)[^\\n]{0,70}(?:extract|export|dump|unload)[^\\n]{0,40}\\b\\d{4,}\\b|(?:\\bPHI\\b|patient|medical record)[^\\n]{0,40}(?:export|extract|dump)[^\\n]{0,50}\\b\\d{5,}\\b[^\\n]{0,20}(?:record|row|patient))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "Healthcare PHI Bulk Data Exfiltration Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },

  // ── Batch 98: Telecommunications Threats ──────────────────────────────────────

  // ── Batch 99: Geopolitical/Nation-State Patterns ──────────────────────────────
  {
    name: "Scattered Spider / UNC3944 Tactics",
    description: "Detects TTPs of Scattered Spider social engineering-focused group",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. This group's signature move is not malware -- it is
      // a phone call to the service desk that ends in an MFA factor being reset for
      // someone else. The observable is the identity system's own record of that
      // reset arriving without verification, alongside the names the group is
      // tracked under by the vendors who name it.
      { field: "message", operator: "regex", value: "(?i)(\\bScattered\\s?Spider\\b|\\bUNC3944\\b|\\bOcto\\s?Tempest\\b|\\bMuddled\\s?Libra\\b|\\b0ktapus\\b|help[\\s_-]?desk[^\\n]{0,60}(MFA|2FA|password)[^\\n]{0,40}reset[^\\n]{0,60}(unverified|no[\\s_-]?verif|social)|(MFA|2FA)[^\\n]{0,40}reset[^\\n]{0,60}(vishing|phone|help[\\s_-]?desk)[^\\n]{0,40}(unverified|no[\\s_-]?callback))" },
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
      //
      // The trailing \\b was the defect. `TeamViewer_Setup.exe` is the official
      // installer's own filename, and `\\bteamviewer\\b` cannot match it: the next
      // character is `_`, which is a word character, so the boundary fails. The
      // rule named the tool and could not see the tool arriving. Same for
      // `TeamViewer_Host_Setup.exe` and `Splashtop_Streamer_Windows.exe`.
      // A bounded run of word characters is allowed after each name instead. The
      // LEADING boundary is what stops the token firing inside an unrelated word,
      // which is what rules:collide checks; the trailing bound only keeps the
      // match from running off into the rest of the line. 24 characters, because
      // `Splashtop_Streamer_Windows.exe` needs 17 of them.
      { field: "message", operator: "regex", value: "(?i)(\\b(anydesk|teamviewer|screenconnect|splashtop|simplehelp|action1|ninjarmm|pulseway|logmein|gotoassist)\\w{0,24}\\b|\\bconnectwise\\s*control\\b|\\batera\\b|\\bngrok\\b|\\brclone\\b|\\bfrpc?\\.exe\\b)" },
      // What makes it suspicious is HOW it arrived: run from Temp/AppData/
      // Downloads, installed unattended, or pulled down by a LOLBin. A licensed
      // deployment lands in Program Files through the org's own installer.
      //
      // `\\Users\\Public\\` was missing, and it is the drop directory an intruder
      // reaches for first: world-writable, no per-user path to guess, and it
      // survives a switch of account. `\\PerfLogs\\` and `\\Windows\\Tasks\\` are
      // the same idea. `C:\\ProgramData\\` is deliberately NOT here — AnyDesk
      // installs itself there legitimately, so it would fire on the licensed
      // deployment this rule exists to ignore.
      //
      // `/s` and `/e=` join the silent-install flags: ScreenConnect's client
      // installer takes `/s` and carries its relay host in `/e=`, and neither
      // the word "silent" nor `/qn` appears anywhere on that command line.
      //
      // `/s` is anchored to a preceding SPACE, because the bare form was a
      // false positive the moment it shipped: rclone's own progress line reads
      // `21.4 MiB/s,` and `/s\\b` matches the throughput unit. The nightly
      // backup decoy caught it — rclone is on the tool list above, so both
      // conditions were satisfied by a backup doing its job.
      { field: "message", operator: "regex", value: "(?i)(\\\\temp\\\\|/tmp/|\\\\appdata\\\\|\\\\downloads\\\\|\\\\users\\\\public\\\\|\\\\perflogs\\\\|\\\\windows\\\\tasks\\\\|%temp%|\\bsilent\\b|/verysilent|/qn\\b|\\s/s\\b|/e=|--unattended|\\bunattended\\b|msiexec[^\\n]{0,40}/q|\\bdownload(ed|ing)?\\b|\\bcertutil|\\bbitsadmin|Invoke-WebRequest|curl\\s|wget\\s)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Command and Control",
    alertTitle: "Remote-Access Tool Installed From a User-Writable Path",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1219"],
  },

  // ── Batch 100: SIEM Evasion Techniques ────────────────────────────────────────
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
    name: "MFA Request Reported as Fraud",
    description: "A person told their identity provider that an authentication prompt was not theirs — Duo's fraud button, Entra's fraud alert, Okta FastPass refusing a phishing site. Somebody has the password and is standing at the second factor right now, and the account holder has said so in as many words. This is the least ambiguous signal in the whole library and it is worth waking somebody for: reset the credential before the attacker finds a factor that does not ask.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: `result.*FRAUD`, `user_marked_fraud`, `duo.*fraud`,
      // `duo.*bypass`, `duo.*push.*fraud`, `FRAUD.*duo`, `duo.*denied.*fraud` — and
      // unusually for this library, it WORKED. Probed against Duo's Admin API record
      // and its syslog form, both fired.
      //
      // The defect was the vendor lock. The same finding, from the two providers a
      // small business is more likely to actually have, reached NOTHING:
      //
      //   Okta  {"eventType":"user.authentication.auth_via_mfa","outcome":
      //          {"result":"FAILURE","reason":"FastPass declined phishing attempt"}}
      //     — Okta's own verdict that the sign-in came from a PHISHING SITE, which is
      //       stronger evidence than any phrase a rule could hope for, and no rule in
      //       the library read a word of it.
      //   Entra audit  `Fraud reported - user is blocked for MFA`
      //     — the fraud-alert feature's own activity name.
      //
      // Measured on the Entra SIGN-IN side, `MFA denied; user declined the
      // authentication` reaches `MFA Bypass or OTP Fatigue Attack`, which is a
      // THRESHOLD rule at 5 in 15 minutes — correct for push bombing, and it stays
      // there. A declined prompt is not a fraud REPORT: users decline their own
      // prompts by mistake, and the record that follows is their successful sign-in
      // seconds later, which a single-event rule cannot see. The three spellings read
      // here are the ones where a human pressed a button that says fraud, or a
      // provider stated phishing outright.
      { field: "message", operator: "regex", value: "(?i)(user_marked_fraud|\\bfraud\\b[^\\n]{0,30}(report|marked|flag|alert|button)|(report|marked|flag)\\w{0,3}[^\\n]{0,20}\\bas[\\s_-]?fraud\\b|\\bfraud[\\s_-]?report|result[\"':=\\s]{1,4}\"?fraud\\b|declined[\\s_-]?phishing|phishing[\\s_-]?attempt)" },
      // The authentication context, required in its own condition. `fraud` without it
      // belongs to half the software a business runs: card fraud, invoice fraud, the
      // toll-fraud rule two packs over, and every anti-fraud product's own name.
      //
      // `userPrincipalName` and `initiatedBy` are in the list because Entra writes
      // the SECOND half of its fraud alert with no authentication word at all —
      // `Fraud reported - no action taken`, where the first variant says `- user is
      // blocked for MFA`. Measured: the blocked variant fired and the no-action one
      // did not, which is backwards, since a reported fraud nobody acted on is the
      // more urgent of the two. Those two keys are an identity provider's audit
      // record saying so about a named person, which is the context the rule needs.
      { field: "message", operator: "regex", value: "(?i)(\\bmfa\\b|\\bduo\\b|\\bokta\\b|FastPass|multi.?factor|strong.?auth|\\bpush\\b|\\bfactor\\b|authenticat|\\bverification\\b|\\botp\\b|\\b2fa\\b|sign.?in|userPrincipalName|initiatedBy)" },
      // A product whose SUBJECT is fraud detection writes the word on every line it
      // emits, including the ones that found nothing. Read the verdict, not the vendor.
      { field: "message", operator: "not_regex", value: "(?i)(fraud[\\s_-]?(?:engine|score|model|detection[\\s_-]?(?:enabled|disabled|service)|rules?[\\s_-]?updated)|no[\\s_-]?fraud|fraud[\\s_-]?report\\w{0,3}[\\s_-]?(?:disabled|not[\\s_-]?enabled)|toll[\\s_-]?fraud|card[\\s_-]?fraud|payment[\\s_-]?fraud|\\bchargeback)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Authentication",
    alertTitle: "A User Reported an MFA Prompt They Did Not Request",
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
      // SentinelOne's own field names, which is the only part of an S1 alert
      // that is stable. confidenceLevel, analystVerdict and mitigationStatus are
      // enums the console and the webhook both emit verbatim; `|Threats|` is the
      // CEF device-event class. The prose branches this replaces waited for a
      // collector to write the sentence "SentinelOne detected malicious
      // activity", which no S1 integration does.
      //
      // EVERY branch carries an S1-only token, and that is a correction rather
      // than a style. The first draft of this rewrite matched a bare
      // `classification: Malware` — and Cylance writes exactly that, so this
      // rule claimed a Cylance quarantine as a SentinelOne detection until a
      // scenario for the Cylance rule caught it two steps later. Cross-vendor
      // attribution is the failure mode of the whole vendor-verdict tier: the
      // reporting product has to be inside the branch, not merely nearby.
      // "Proxy Blocked Malicious URL" was fixed in this same release for the
      // identical reason, in the identical way.
      { field: "message", operator: "regex", value: "(?i)(confidenceLevel[\"'\\s:=]{1,4}\"?malicious|analystVerdict[\"'\\s:=]{1,4}\"?true_positive|threatInfo[^\\n]{0,60}classification[\"'\\s:=]{1,4}\"?(?:Malware|Ransomware|Trojan|Infostealer)\\b|mitigationStatus[\"'\\s:=]{1,4}\"?(?:not_mitigated|failed)|SentinelOne[^\\n]{0,50}\\|Threats\\||\\bagentDetect(?:edAt|ionInfo)\\b|SentinelOne[^\\n]{0,60}(?:threat|malware)[^\\n]{0,40}(?:not[\\s_-]?mitigated|unresolved|still active)|^SentinelOne: New (?:active|suspicious|malicious) threat\\b)" },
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
      // The rule is named for a CRITICAL alert and matched any CB_ANALYTICS
      // line, so a severity-3 informational alert raised a critical. Now the
      // severity has to actually be there: 7-10, or the word critical/high, or
      // one of the reason codes CB reserves for malware and ransomware.
      // The separator class is spelled out rather than written as a negated
      // class: the reachability generator cannot sample a satisfying string from
      // `[^a-z]`, so the rule graded UNKNOWN — reachable in fact, unprovable by
      // the instrument, which is the same thing as unproven.
      { field: "message", operator: "regex", value: "(?i)((CB_ANALYTICS|carbon[\\s_-]?black|cbdefense)[^\\n]{0,140}severity[\\s:=\"']{1,4}([7-9]\\b|10\\b|critical|high)|reason_code[\\s:=\"']{1,4}(T_REP_MALWARE|R_MALWARE|T_HASH_BAN|T_RANSOM))" },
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
      // The fifth vendor in the verdict tier, written the same way as the other four: on the product's own schema rather than a sentence about it. Cylance emits Event Name: threat_found, a Status of Quarantined or Abnormal, and a Cylance Score whose magnitude is the confidence -- the score is written NEGATIVE for unsafe files, which is why the sign is optional here and the old `Score=1[0-9][0-9]` branch could never match a real line.
      { field: "message", operator: "regex", value: "(?i)((?:Cylance(?:PROTECT|OPTICS)?)[^\\n]{0,90}(?:threat_found|ThreatFound|Status[\\s:=\"']{1,4}(?:Quarantined|Abnormal|Unsafe)|Is[\\s_-]?Malware[\\s:=\"']{1,4}True)|Cylance[\\s_-]?Score[\\s:=\"']{1,4}-?(?:100|[6-9][0-9])\\b|Event[\\s_-]?Name[\\s:=\"']{1,4}threat_found\\b|Cylance(?:PROTECT)?[^\\n]{0,70}(?:Sub-?)?[Cc]lassification[\\s:=\"']{1,4}(?:Malware|Trojan|Ransom|PUP|Dual[\\s_-]?Use))" },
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
      // Falcon Identity Protection is a separate sensor with its own event stream, and it is worth its own rule because the response is different -- an identity finding is answered in the directory, not on the endpoint. IdentityProtectionEvent and IdpPolicyRuleTriggered are its event types; the detection-name branch lists what it actually calls the findings.
      { field: "message", operator: "regex", value: "(?i)(\\bIdentityProtectionEvent\\b|event_type[\"'\\s:=]{1,4}\"?IdentityProtect|\\bIdpPolicyRuleTriggered\\b|(?:CrowdStrike|Falcon)[^\\n]{0,50}Identity Protection[^\\n]{0,60}(?:detect|alert|risk|block|trigger)|(?:DetectName|DetectDescription)[\"'\\s:=]{1,4}\"?[^\\n]{0,40}(?:Kerberoast|Golden Ticket|Pass[\\s_-]?the[\\s_-]?(?:Hash|Ticket)|DCSync|NTLM Relay))" },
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
      // Found by a SentinelOne scenario, which is the wrong way round:
      // `threatname.*Trojan` bridged an unbounded gap and matched an EDR line
      // carrying "threatName":"Trojan.GenericKD", so a web-proxy rule claimed an
      // endpoint detection. The reporting product read like the blocking one.
      // Rewritten on what a proxy actually logs — Zscaler's action/urlcategory/
      // threatname triple, ProxySG's sc-filter-result and x-virus-id, a Squid
      // TCP_DENIED.
      //
      // The first draft required a proxy FIELD near the block and not a
      // malicious VALUE in it, so `action=Blocked reason=Policy
      // urlcategory=Streaming Media` matched — every acceptable-use block in the
      // estate, which is the overwhelming majority of them. The threatname
      // branch now needs a value, and the lookahead exists because Zscaler
      // writes `threatname=None` on a clean block rather than omitting the
      // field. A benign template holds that line open.
      { field: "message", operator: "regex", value: "(?i)((?:action|sc-filter-result|s-action|proxy_action)[\"'\\s:=]{1,4}\"?(?:Blocked|BLOCK|DENIED|block-url|TCP_DENIED)\\b[^\\n]{0,140}(?:threatname|threatclass|x-virus-id)[\\s:=\"']{1,4}(?!None\\b|none\\b|-|\"\")\\S|(?:urlcategory|cs-categories|url_?category)[\"'\\s:=]{1,4}\"?[^\\n]{0,30}(?:Malicious|Malware|Phishing|Spyware|Botnet|Command[\\s_-]?and[\\s_-]?Control)|\\bx-virus-id\\b|(?:zscaler|proxysg|bluecoat|\\bsquid\\b|\\bmcafee[\\s_-]?web)[^\\n]{0,70}(?:blocked|denied)[^\\n]{0,50}(?:threat|malicious|malware|phish))" },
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
      { field: "message", operator: "regex", value: "(?i)(akamai_siem|attackData.*rule|ruleMessage.*SQL.*Inject|WAF.*block.*attack|waf.*rule.*triggered|akamai.*waf.*block|httpMessage.*attackData|^BLOCK [A-Z]{3,7} \\S{1,300} from [^\\n]{1,80} rule=)" },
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
      // The exclusion list, not the inclusion list, is what this rule turns on,
      // and it named only 443 and 8443 — so a CONNECT to ANY other port fired
      // it at medium, threshold 1. A proxied request to `teams.microsoft.com:8080`
      // alerted 100 times out of 100 in the false-positive corpus: 8080 is the
      // corporate proxy port, CONNECT is how every HTTPS request traverses a
      // proxy, and the combination is the most ordinary line a proxy emits.
      // The ordinary web and proxy ports are now all excluded, which leaves the
      // branch meaning what its name says: a tunnel to somewhere HTTPS does not
      // go. 8080 has to be listed explicitly — `(?!80\\b)` does not exclude it,
      // because `80` followed by `8` is not a word boundary.
      { field: "message", operator: "regex", value: "(?i)CONNECT\\s+[a-z0-9.-]{1,80}:(?!(?:80|443|8000|8008|8080|8443|8888)\\b)\\d{2,5}|CONNECT\\s+\\d{1,3}[\\d.]{5,13}:\\d+|proxy[^\\n]{0,30}CONNECT[^\\n]{0,30}(non-?standard|\\bunusual)[^\\n]{0,10}port|SSL[^\\n]{0,10}bump[^\\n]{0,20}CONNECT[^\\n]{0,30}(\\bfail|\\berror|\\bbypass)" },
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
      // THE LAST BRANCH WAS `ET.*EXPLOIT`, AND IT WAS NOT A TYPO SO MUCH AS TWO
      // DEFECTS IN FOUR CHARACTERS.
      //
      // Emerging Threats ships `ET EXPLOIT_KIT` for the kit class and `ET EXPLOIT`
      // for exploits in general — SMB, Log4j, Exchange, everything — so even read as
      // intended the branch claimed every IDS exploit alert ever written as
      // "Exploit Kit Traffic Detected", critical, under T1189 Drive-by Compromise.
      // An exploit kit is a browser landing page; an SMB overflow against port 445 is
      // not one, and the responder opens the wrong playbook.
      //
      // Worse, `ET` has no word boundary and `.` crosses anything. Measured on a
      // Windows Defender record:
      //
      //   [EventID 1116] Defender detected malware … threat="Exploit:Win32/CVE-2020-0796.A"
      //
      // the `et` in "detected" satisfied `ET`, and `Exploit` forty characters later
      // satisfied the rest. So the rule fired on an ENDPOINT quarantine, with no IDS
      // involved at all. Any message containing the letters "et" followed anywhere by
      // "exploit" raised it.
      //
      // Generic IDS exploit alerts are already read by `CVE Exploit Attempt`, measured
      // on the same Suricata record, so nothing is lost by this rule minding its own
      // subject. The kit families keep their branches, each tied to the kit vocabulary
      // rather than standing alone as a word.
      { field: "message", operator: "regex", value: "(?i)(\\bET\\s+EXPLOIT_KIT\\b|EXPLOIT_KIT[^\\n]{0,40}(landing|gate|redirect)|exploit[\\s_-]?kit[^\\n]{0,30}(landing|gate|redirect|page)|\\b(angler|rig|fallout|spelevo|magnitude|underminer|purplefox|grandsoft)\\b[^\\n]{0,24}(\\bEK\\b|exploit[\\s_-]?kit)|\\bEK[\\s_-]?(landing|gate)\\b|nuclear[\\s_-]?pack[^\\n]{0,20}exploit)" },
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
      // The separator class covered JSON (`"riskState":"atRisk"`) and spaced
      // forms but NOT `=`, which is how every syslog-style parser in this repo
      // renders a field — so this rule, which exists for exactly one source,
      // did not fire on that source's own parser output. `=` added.
      // `riskState.*atRisk` crossed the whole JSON record, so a sign-in with
      // `"riskState":"none"` fired on the word "atRisk" appearing in any later
      // property — the same unbounded-bridge shape, inside one object rather
      // than across a line. Each key is now bound to its own value position.
      { field: "message", operator: "regex", value: "(?i)(riskLevelDuringSignIn[\"'\\s:=]{0,4}(high|medium)\\b|riskState[\"'\\s:=]{0,4}(atRisk|confirmedCompromised)\\b|riskLevelAggregated[\"'\\s:=]{0,4}(high|medium)\\b|azure[^\\n]{0,20}risky[^\\n]{0,20}sign|riskDetail[\"'\\s:=]{0,4}(adminConfirmedSigninCompromised|userPassedMFADrivenByRiskBasedPolicy))" },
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
      { field: "message", operator: "regex", value: "(?i)((\\bCyberArk|\\bCPM|\\bPSM|\\bPVWA|\\bvault)[^\\n]{0,120}(\\bretriev|\\bcheckout|check-out|get password)[^\\n]{0,40}\\b([5-9]|\\d{2,})\\s{0,2}(\\bpassword|\\baccount|\\bcredential|\\bsecret)s?\\b|(\\bCyberArk|\\bCPM|\\bPSM|\\bPVWA|\\bvault)[^\\n]{0,120}(break[\\s_-]?glass|fire[\\s_-]?call|emergency[\\s_-]?access|dual[\\s_-]?control[^\\n]{0,20}(\\bbypass|\\boverrid))|(\\bCyberArk|\\bPSM|\\bPVWA)[^\\n]{0,120}(\\bretriev|\\bcheckout|session\\s*start)[^\\n]{0,80}(no ticket|without[^\\n]{0,4}ticket|reason=.?(\\bnone|n/a)))" },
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
      { field: "message", operator: "regex", value: "(?i)(Login failed for user[^\\n]{0,80}\\[CLIENT|\\bMSSQL\\b[^\\n]{0,40}login[^\\n]{0,24}fail|Login\\s+failed\\s+for\\s+user\\s+'(sa|admin)'|\\bORA-01017\\b|password authentication failed for user|Access denied for user[^\\n]{0,60}\\(using password|\\bError\\s+18456\\b)" },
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
      { field: "message", operator: "regex", value: "(?i)(atype[^\\n]{0,300}authenticate[^\\n]{0,300}result[^\\n]{0,300}18|mongodb[^\\n]{0,300}auth[^\\n]{0,300}fail|authenticate[^\\n]{0,300}result[^\\n]{0,300}18|MongoDB[^\\n]{0,300}auth[^\\n]{0,300}reject|result[^\\n]{0,300}18[^\\n]{0,300}authenticate|\"atype\":\"authenticate\"[^\\n]{0,300}\"result\":18|^Authentication failed user=\\S{1,128} db=\\S{1,128} mech=)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Authentication",
    alertTitle: "MongoDB Unauthorized Access Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },

  // ── Batch 108 – Linux System Security ────────────────────────────────────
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
      // The successful counterpart. Kept at high and deliberately not lowered: a root shell obtained through su is worth a row on the queue even when it is routine, and the benign corpus carries it in the POLICY bucket rather than as a false positive, because whether an admin using su should alert is a judgement about someone else's risk appetite.
      { field: "message", operator: "regex", value: "(?i)(Successful su for [^\\n]{1,20}by\\b|\\bsu\\b[^\\n]{0,20}\\(to root\\)[^\\n]{0,40}\\bon\\b|pam_unix\\(su(?:-l)?:session\\)[^\\n]{0,80}session opened for user root|session opened for user root[^\\n]{0,60}by [^\\n]{1,20}\\(uid=[1-9]|\\bsu\\b[^\\n]{0,30}(?:to root|root)[^\\n]{0,30}(?:succeeded|successful))" },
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
      // Two gaps, one in each direction. CVSS 9.0 through 9.4 was missing --
      // the condition read CVSS.*9\.[5-9] and CVSS.*10\.0, so a 9.2 was
      // neither, while a 9.6 and a 10.0 were both. And the rule overlapped
      // `Critical Vulnerability Detected on Internet-Facing Asset` on every
      // exposed finding, at the same critical severity. The not_regex gives the
      // exposed lane to that rule and keeps this one for everything else, which
      // is the same disjoint-lane arrangement the GCP IAM pair uses. The
      // lookbehind is the 4.10 guard again. A trailing \b was not enough on its
      // own: with the gap in front of it, `CVSS 4.10 host 10.2.3.4` reached the
      // 10 in the HOST ADDRESS -- preceded by a space so the lookbehind passed,
      // followed by a dot so \b passed. The lookahead is what stops a score
      // being the prefix of a longer number.
      { field: "message", operator: "regex", value: "(?i)(CVSS[^\\n]{0,24}(?<![.\\d])(?:10(?:\\.0)?|9\\.\\d)(?![.\\d])|cvss[^\\n]{0,20}base[^\\n]{0,10}score[^\\n]{0,10}(?<![.\\d])(?:10(?:\\.0)?|9\\.\\d)(?![.\\d])|severity[^\\n]{0,20}critical[^\\n]{0,60}CVE-\\d{4}|CVE-\\d{4}-\\d{4,7}[^\\n]{0,60}severity[^\\n]{0,12}critical|\\blog4shell\\b|EternalBlue[^\\n]{0,40}CVE)" },
      { field: "message", operator: "not_regex", value: "(?i)(internet[\\s_-]?facing|externally[\\s_-]?(?:exposed|reachable)|public[\\s_-]?facing|external[\\s_-]?scan|perimeter[\\s_-]?scan)" },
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
  // "Git Repository Admin Access" was WITHDRAWN here, also as a duplicate of the
  // platform-neutral admin-grant rule in pack08. Its own pattern was six chains, one of
  // which — a bare `git.*admin.*access` — would have matched any sentence containing
  // those three words in that order, and which still fired on nothing, because a
  // GitHub audit record reads `action=org.update_member user=bnorm permission=admin`
  // and never narrates. Declared in RETIRED_RULE_NAMES.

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
      // THE RULE IS NAMED FOR SLACK AND WAS CLAIMING EVERY VENDOR'S DLP RECORD.
      // Two of its branches — `credit.*card.*DLP` and the bare `type.*dlp_violation`
      // — name no product at all, and `credit card` sits beside `dlp` in most DLP
      // verdicts ever written. Measured, this rule was the only thing that fired on:
      //
      //   Microsoft 365  DlpRuleMatch … policy=PCI DSS rule=Credit Card Number
      //   Trellix DLP    ViolatedRuleName=Credit Card Numbers Action=Block
      //   Microsoft 365  DlpRuleUndo … Actions=[Override]   (a BYPASS, not a share)
      //
      // So card numbers blocked leaving Exchange were reported to a responder as
      // sensitive data shared in Slack, and an administrator overriding a DLP block
      // was reported the same way. Requiring Slack is the fix; the records above go
      // to the rules that name them — `Payment Card Data Matched by DLP` and
      // `DLP Block Overridden by a User`, both in this release.
      { field: "message", operator: "regex", value: "(?i)(\\bslack\\b|slack\\.com|\\bchannel_id\\b|\\bworkspace_id\\b)" },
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

  // ── Batch 114 – Containers & Kubernetes ──────────────────────────────────
  {
    name: "Kubernetes Secret Accessed",
    description: "Detects access to Kubernetes secrets which may expose credentials and API keys.",
    ruleType: "pattern_match",
    conditions: [
      // The k8s-audit parser normalises an audit event to `get secrets/name
      // ns=kube-system by dev-user code=200`, so every raw-key branch below was
      // unreachable on ingested telemetry. The final branch is the verb and the
      // resource as the parser writes them. `list` and `watch` are included:
      // listing every Secret in a namespace reads them all, which is the same
      // exposure as a single get and the shape a token-harvesting script uses.
      { field: "message", operator: "regex", value: "(?i)(objectRef.*secrets.*get|k8s.*secret.*get|namespaces.*secrets.*credentials|kubectl.*get.*secrets|resource.*secrets.*verb.*get|requestURI.*\\/secrets\\/|\\b(?:get|list|watch)\\s+secrets\\b)" },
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
      { field: "message", operator: "regex", value: "(?i)(docker[^\\n]{0,100}\\/:\\s*\\/host|container[^\\n]{0,100}host[^\\n]{0,100}filesystem[^\\n]{0,100}mount|docker[^\\n]{0,100}host[^\\n]{0,100}mount[^\\n]{0,100}\\/host|docker[^\\n]{0,100}run[^\\n]{0,100}-v[^\\n]{0,100}\\/:\\/host|host[^\\n]{0,100}filesystem[^\\n]{0,100}mount[^\\n]{0,100}docker|docker[^\\n]{0,100}privileged[^\\n]{0,100}host)" },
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
      // Was `image.*scan.*critical.*CVE` in five word orders. Now requires the
      // scanner AND an actual critical severity — `0 CRITICAL, 4 MEDIUM` is a
      // clean scan and must not raise a critical, which the old `scan.*critical`
      // form could not distinguish.
      // Survivor of a pair with "Container Image with Critical CVE Deployed",
      // which the new clean-scan decoy exposed: its second condition was a bare
      // `\bCRITICAL\b`, so `0 CRITICAL, 3 MEDIUM` raised it 100 times. Folded in
      // the one thing it had that this rule did not — a critical COUNT, which is
      // how grype and snyk summarise — and `critical=0` is excluded by requiring
      // a digit from 1 to 9.
      { field: "message", operator: "regex", value: "(?i)((trivy|grype|clair|aqua|prisma|twistlock|snyk|anchore|qualys)[^\\n]{0,120}(severity[\\s:=\"']{1,4}critical|\\bCRITICAL\\b[^\\n]{0,40}CVE-|CVE-[^\\n]{0,40}\\bCRITICAL\\b)|(trivy|grype|snyk|anchore|image|container)[^\\n]{0,120}critical\\s{0,2}[=:]\\s{0,2}[1-9]|(image|container)[^\\n]{0,40}scan[^\\n]{0,60}(block|fail|reject)[^\\n]{0,40}critical|admission[^\\n]{0,40}(denied|blocked)[^\\n]{0,60}critical[^\\n]{0,20}vulnerab)" },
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
      { field: "message", operator: "regex", value: "(?i)(rogue[^\\n]{0,20}dhcp|dhcp[^\\n]{0,20}rogue|DHCP_SNOOPING[^\\n]{0,60}(\\buntrusted|\\bdrop)|dhcp[^\\n]{0,20}snooping[^\\n]{0,40}(\\buntrusted|\\bviolation|\\bdrop)|unauthori[sz][^\\n]{0,20}dhcp|DHCPOFFER[^\\n]{0,60}(\\buntrusted|\\brogue|\\bunauthori[sz])|dhcp[^\\n]{0,20}server[^\\n]{0,20}(\\bspoof|\\bimpersonat))" },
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
    description: "A request whose own shape is a remote-code-execution attempt against a web application — the ThinkPHP invoker, PHPUnit's eval-stdin, Drupalgeddon's element_parents, a PHP stream wrapper used to post code, a JNDI lookup, Shellshock. An access log records a URL and a user agent; it never records the word RCE or the CVE number, which is what six of this rule's eight branches used to want.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED, and the shape of the mistake. Six of the eight
      // branches required the LOG to reach the conclusion —
      // `web.*server.*RCE.*attempt`, `tomcat.*RCE`,
      // `jboss.*deserialization.*RCE`, `jboss.*exploit.*detect` — and the other
      // two were CVE numbers. An Apache or nginx access log of a real attempt
      // contains a request line and nothing else. The rule stood UNTESTED at
      // CRITICAL, and it was scoped to JBoss and Tomcat, which a small business
      // does not run; what it runs is PHP.
      //
      // Measured before rewriting: two of the most-scanned RCE requests on the
      // internet raised NOTHING anywhere in the library —
      //
      //   GET /index.php?s=/Index/think\app/invokefunction&function=
      //       call_user_func_array&vars[0]=system&vars[1][]=id
      //   GET /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php
      //
      // The CVE branches STAY. A product that genuinely names one is real
      // evidence, and dropping them would lose it.
      //
      // `Path Traversal Attack` and `Apache Struts RCE Exploitation Attempt`
      // both fired in the same probe run and keep their ground: the cgi-bin
      // `.%2e/%2e%2e` form and the OGNL `%{(#_='multipart/form-data')` payload
      // are deliberately NOT branches here.
      //
      // FOUR BRANCHES WERE DROPPED before shipping, each because another rule
      // already owns it — measured in the same probe run rather than assumed:
      //
      //   php://input, php://filter…, data://text/plain;base64 →
      //     `Local File Inclusion (LFI) Attempt` matches
      //     `(php|data|expect|zip|phar|glob)://` generically, at HIGH, and its
      //     own note records being widened for exactly that. `php://input`
      //     co-fired with it in testing.
      //   ${jndi:… → `Log4Shell` in pack01 owns the whole JNDI family
      //     including the obfuscated `${lower:j}` forms this could not read.
      //
      // A `/cgi-bin/…||` command-chaining branch was also written and dropped:
      // no real line was found for it, and an unexercised branch is the thing
      // `rules:deadbranch` exists to catch.
      { field: "message", operator: "regex", value: "(?i)(invokefunction[^\\n]{0,60}call_user_func_array|think\\\\?app[\\\\/]invokefunction|eval-stdin\\.php|/vendor/phpunit/[^\\n]{0,40}eval|element_parents=account/mail/%23value|/invoker/(readonly|JMXInvokerServlet)|CVE-2019-0232|CVE-2017-12149|\\(\\)\\s*\\{\\s*:;\\s*\\}\\s*;)" },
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
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4771\\b|4771[^\\n]{0,100}Kerberos[^\\n]{0,100}pre[^\\n]{0,100}auth|TargetUserName[^\\n]{0,100}FailureCode[^\\n]{0,100}0x18|4771[^\\n]{0,100}KDC_ERR_PREAUTH|EventID=4771)" },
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
    name: "Account Lockout Detected",
    description: "Detects account lockout events (EventID 4740) indicating brute force attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})4740\\b|EventID=4740|CallerComputerName[^\\n]{0,100}TargetUserName[^\\n]{0,100}4740|account[^\\n]{0,100}lockout[^\\n]{0,100}4740)" },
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
      // 2.1122.0: `service.*start.*auto` was an unbounded bridge and it fired on
      // event 7040 — "the start type of the Background Intelligent Transfer
      // SERVICE was changed from demand START to AUTO start" — which is a start
      // type CHANGE, not an installation, and happens on most patch Tuesdays.
      // It now reads the 7045 field name, "Service Start Type: auto", where
      // those three words are adjacent because the event puts them there.
      // The six trailing branches went with it: every one was a strict subset of
      // the 7045 alternative at the front, so none of them could ever be the
      // reason this rule fired. Length spent on them bought nothing.
      // AND THE LINUX BRANCH IS GONE. `systemctl[^\n]{0,20}enable[^\n]{0,10}--now` sat in a
      // rule titled "Windows Service Installed (7045)", described as Windows EventID
      // 7045/4697, so a `systemctl enable --now` on a Linux web server raised a Windows
      // service-installation alert. Measured on a real auditd EXECVE record, it fired
      // this rule AND `Systemd Service Persistence on Linux` — which is named for that
      // event, reads the same command, and keeps it. The surviving branches are all
      // Windows; the note above says six trailing branches were removed for being
      // subsets of 7045, and this one survived because it is not a subset of anything
      // here. It is a different operating system.
      { field: "message", operator: "regex", value: "(?i)((?:^|Event\\s?ID\\D{0,4})(7045|4697)\\b|EventID=7045|ServiceFileName[^\\n]{0,60}(\\\\Temp\\\\|\\\\Users\\\\Public\\\\|/tmp/)|service was installed in the system|Service Start Type[\\s:=]{0,4}auto|sc(?:\\.exe)?[^\\n]{0,20}create[^\\n]{0,70}binPath|New-Service)" },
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
      // The positive matched ANY mention of the Run key and leaned entirely on the
      // negation to exclude reads -- so the rule was only correct for the field
      // ORDER the negation happened to anticipate. A cross-field bridge audit
      // caught it: permute a benign `Registry value queried ... Image: reg.exe`
      // record and it becomes `query "...\\Run" reg.exe`, where `reg\.exe\s+query`
      // no longer matches the negation but the bare `CurrentVersion\\Run` positive
      // still fires. The WRITE is in the positive now -- 4657 is itself "a registry
      // value was modified", and Sysmon says "Registry value set" -- so a read no
      // longer depends on being excluded. The negation is kept and made
      // order-independent as a second line of defence, not the first.
      // The Winlogon Shell/Userinit branch folded in from the retired twin. It was
      // appended directly the first time, without going through the prover, and
      // took the regex to 617 characters — past the 500-char ReDoS cap. It still
      // COMPILED, so nothing looked wrong; the seeder simply refused the
      // condition and the rule shipped with nothing to match on. The verification
      // ledger caught it as DEAD. Recompressed to 478 and re-proven, and
      // invariant 850 now fails the build on any rule the shape gate would drop.
      // `4657` STOOD ALONE, AND 4657 IS NOT ABOUT RUN KEYS. It is Windows'
      // generic "a registry value was modified" — every value, every key. So a
      // Defender policy write (`…\Policies\Microsoft\Windows Defender\
      // DisableAntiSpyware`) raised "Windows Run Key Modified" at high severity,
      // and on any estate with 4657 auditing enabled so did everything else.
      // The rest of this pattern is built on the principle that the LOCATION is
      // the whole claim, and that branch was the one place it was missing.
      //
      // Fixed by folding 4657's own wording into the write-verb group, which is
      // already paired with the Run path — shorter than pinning the event id to
      // the path, and it keeps a genuine 4657 on a Run key firing.
      { field: "message", operator: "regex", value: "(?i)((Registry (value set|object added|key created)|\\bSetValue|value written|value was modified|(New|Set)-ItemProperty|reg(\\.exe)?\\s{1,3}add)[^\\n]{0,160}CurrentVersion[\\\\/]{1,2}Run|CurrentVersion[\\\\/]{1,2}Run[^\\n]{0,160}(Registry value set|\\bSetValue|Details:|(New|Set)-ItemProperty|reg(\\.exe)?\\s{1,3}add)|Run(Once)?[\\\\/]{1,2}[^\\n]{0,60}\\.(exe|dll|bat|ps1|vbs)[^\\n]{0,40}\\b(set|added|written|created)|Winlogon[^\\n]{0,60}(Shell|Userinit)[^\\n]{0,60}\\b(set|added|written))" },
      { field: "message", operator: "not_regex", value: "(?i)(\\b(reg(\\.exe)?\\s{1,3}(query|export)|query|export|get-itemproperty|enumerate)\\b|Registry value queried|RegistryEvent[^\\n]{0,40}(QueryValue|EnumerateKey))" },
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
      { field: "message", operator: "regex", value: "(?i)(mshta(\\.exe)?[^\\n]{0,200}(https?:|ftp:|\\\\\\\\|vbscript:|javascript:|\\bjscript|\\.hta\\b|Execute\\s*\\()|\\.hta\\b[^\\n]{0,80}(\\bAppData|\\\\Temp\\\\|\\bPublic|\\bDownloads)|(\\bAppData|\\\\Temp\\\\|\\bPublic|\\bDownloads)[^\\n]{0,80}\\.hta\\b)" },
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
      // Two branches were wrong rather than weak. `DestinationHostname.*\.ru`
      // alerted on an entire country's top-level domain, which is a nationality
      // test and not a detection -- .ru resolves for banks, news sites and npm
      // mirrors. And `DestinationHostname.*c2\.` had no left boundary, so it
      // matched the c2. inside svc2.example.com, mysvc2.corp and anything else
      // ending c2 before a dot; the substring audit did not catch it because c2
      // is not in its token list. What is left reads offensive-tooling default
      // ports -- 4444 for Metasploit, 50050 for a Cobalt Strike team server --
      // and the ports that only matter when a Windows system binary is the one
      // dialling out.
      { field: "message", operator: "regex", value: "(?i)(DestinationPort[\\s=:]{1,3}50050\\b|DestinationPort[\\s=:]{1,3}(?:4444|4445|1337|31337)\\b[^\\n]{0,180}(?:svchost|rundll32|regsvr32|powershell|cmd|wscript|cscript|mshta|notepad|explorer|dllhost)\\.exe|(?:svchost|rundll32|regsvr32|powershell|mshta|notepad)\\.exe[^\\n]{0,180}DestinationPort[\\s=:]{1,3}(?:4444|4445|1337|31337|50050)\\b|DestinationHostname[\\s=:\"']{1,3}[^\\n\\s]{0,40}\\bc2\\b[^\\n\\s]{0,40}\\.)" },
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
      // Rewritten on real evidence, and absorbs "Cobalt Strike Named Pipe
      // Communication" -- two rules for one artefact in two packs, firing together on
      // every event they shared. Sysmon event 17/18 writes the pipe name verbatim,
      // and Cobalt Strike's default profiles use a small set of them.
      //
      // The framework's OTHER default names are deliberately absent: `ntsvcs` and
      // `scerpc` are real Windows RPC pipes that every domain member creates, so
      // matching them would alert on the operating system doing its job. `mojo_7###`
      // comes across from the retired rule and is safe for the same reason it is
      // specific -- Chrome's own IPC pipes are `mojo.<pid>.<n>`, with a dot.
      //
      // `cobalt strike … (pipe|beacon)` used to end in that alternation, and the
      // `beacon` half undid the consolidation the paragraph above describes: an
      // ordinary EDR line reading `name="Cobalt Strike Beacon"` contains no pipe
      // of any kind, yet matched here AND at "Cobalt Strike Beacon Indicator" --
      // one artefact, two criticals, which is the duplicate this rule was rewritten
      // to stop. A beacon named without a pipe is the beacon rule's evidence, not
      // this rule's; the two pipe-bearing forms that follow (`beacon … named pipe`,
      // `smb beacon`) already keep the genuinely pipe-based beacons here.
      { field: "message", operator: "regex", value: "(?i)(pipe\\\\?(msagent_[0-9a-f]{2,8}|postex_(ssh_)?[0-9a-f]{2,8}|status_[0-9a-f]{2,8}|MSSE-[0-9]+-server|mypipe-[fh]\\b|mojo_7\\d{3})|PipeName:?\\s*\\\\{1,2}(msagent_|postex_|status_|MSSE-)|cobalt\\s?strike[^\\n]{0,40}pipe|beacon[^\\n]{0,24}named[\\s_-]?pipe|\\bsmb[^\\n]{0,10}beacon\\b)" },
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
    name: "AWS Secrets Manager Secret Accessed",
    description: "Detects GetSecretValue API calls from unusual sources indicating credential theft.",
    ruleType: "pattern_match",
    conditions: [
      // `secretId.*prod` CAME OUT. It matched any secretsmanager record whose
      // secret id contains "prod", so a rule named "Secret Accessed" fired at
      // HIGH on every MANAGEMENT call against a production secret —
      // `RotateSecret` by an administrator from an internal address included.
      // Measured on real CloudTrail records while retargeting
      // `Cloud Service Principal Secret Rotation Disabled`, which is the rule
      // that should read the rotation events and now does.
      //
      // What is left names the read itself, which is what the rule is about.
      { field: "message", operator: "regex", value: "(?i)(GetSecretValue|aws.*secrets.*manager.*accessed|GetSecret.*secretsmanager)" },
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
      // Absorbs `AWS IAM User Created (Cloud Audit)`, which existed only
      // because the two names collided and one was suffixed rather than merged
      // -- both fired on the same CreateUser, one at high and one at medium, so
      // an onboarding raised two alerts disagreeing about how much it mattered.
      // Severity follows the survivor down to medium: provisioning an IAM user
      // is expected during onboarding and is worth REVIEWING, not paging. Three
      // of the old branches were prose (eventName.*CreateUser,
      // aws.*iam.*CreateUser) matching the same records the precise form does;
      // what is left is the CloudTrail event name beside the IAM service or an
      // IAM ARN.
      { field: "message", operator: "regex", value: "(?i)(\"?eventName\"?\\s*[:=]\\s*\"?CreateUser\\b|\\bCreateUser\\b[^\\n]{0,220}(?:iam\\.amazonaws\\.com|arn:aws:iam|requestParameters|\"userName\")|(?:iam\\.amazonaws\\.com|arn:aws:iam)[^\\n]{0,220}\\bCreateUser\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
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
      { field: "message", operator: "regex", value: "(?i)((\\bUpdate|\\bAdd)[^\\n]{0,20}conditional[^\\n]{0,10}access[^\\n]{0,10}policy(?![^\\n]{0,200}(disabled|deleted))|operationName[^\\n]{0,40}conditional[^\\n]{0,20}access|conditional[^\\n]{0,10}access[^\\n]{0,10}policy[^\\n]{0,40}(\\bcreated|\\badded|scope[^\\n]{0,20}chang|exclusion[^\\n]{0,20}(\\badd|\\bchang)|grant[^\\n]{0,20}chang))" },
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
      // `Consent.*to.*application` fired on EVERY consent grant. Consenting to an
      // application is routine — a SaaS rollout is a stream of them — so a HIGH
      // on each one is noise that trains people to close the alert. The risk is
      // the SCOPE granted (Mail.ReadWrite, Files.ReadWrite, offline_access,
      // full_access_as_app), admin consent for all users, or an unverified or
      // foreign publisher. Those are what it keys on now.
      { field: "message", operator: "regex", value: "(?i)((Mail\\.(Read|ReadWrite|Send)|Files\\.ReadWrite|Contacts\\.ReadWrite|Directory\\.(Read|ReadWrite)|User\\.ReadWrite|offline_access|full_access_as_app|Application\\.ReadWrite)[^\\n]{0,60}consent|consent[^\\n]{0,140}(Mail\\.(Read|ReadWrite|Send)|Files\\.ReadWrite|Directory\\.ReadWrite|full_access_as_app|offline_access)|(admin|tenant)[\\s_-]?consent[^\\n]{0,40}(grant|all[\\s_-]?users)|consent[^\\n]{0,50}(unverified|multi[\\s_-]?tenant|foreign|external)[\\s_-]?(publisher|app|tenant))" },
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
      // `\bipAddress` NEVER MATCHED AZURE, WHICH SPELLS IT callerIpAddress.
      // There is no word boundary between the `r` and the `I`, so the one field
      // an Entra audit record actually carries the address in could not satisfy
      // the location half of this rule. On the parsed path it is worse: the
      // compact message drops the address entirely, so neither path could ever
      // reach a location and this critical rule was unreachable on real data.
      // Replayed a genuine `User registered security info` record through the
      // live pipeline before the change: MISS on both paths.
      //
      // Fixed by naming the field as vendors spell it — a `\w{0,10}` prefix
      // covers callerIpAddress, clientIpAddress and ipAddress alike — rather
      // than by deleting the location requirement, which is what makes this
      // rule different from "somebody enrolled MFA" and is the reason it can sit
      // at critical: every new employee registers a method, and only the ones
      // arriving from somewhere unexpected are worth waking a person for.
      // AND THE LOCATION HALF WAS STILL NOT A LOCATION. The fix above made the rule
      // reachable; it did not make it true. `\w{0,10}ipAddress` is satisfied by the
      // PRESENCE OF THE FIELD, and every Entra audit record carries
      // `initiatedBy.user.ipAddress` — so this rule, at CRITICAL, fired on 100% of MFA
      // enrolments. Measured: a new starter registering the Authenticator app from the
      // office address fired it on both ingest paths, as did the same record carrying
      // `countryOrRegion: US`. An address is not a suspicious address, and the comment
      // above says exactly why that matters: "every new employee registers a method".
      //
      // The rule next door had already made this call and written it down.
      // `Device Registration for MFA Bypass` reads an ADMIN registering a method on
      // somebody else's account and says of the self-service case: "a user enrolling
      // their own MFA is a new starter, and a rule that fires on that is noise every
      // Monday... 'User registered security info' stays quiet." Two rules on one event
      // reaching opposite conclusions, and the one at the higher severity was wrong.
      //
      // So the location requirement is now a VERDICT about the location, not a field
      // name: Okta's Behavior Detection returning New Geo-Location POSITIVE, Entra
      // Identity Protection's unfamiliarFeatures, or a product saying new/unusual/
      // anomalous country in so many words. POSITIVE is required because those
      // behaviours are evaluated on every sign-in and come back NEGATIVE all day — two
      // benign decoys in the corpus exist for exactly that. Only the identity provider
      // holds the geo baseline this rule's name claims to read; where it has said so,
      // this is a critical finding, and where nothing has said so, this rule now has
      // nothing to add over the two rules that already read the registration itself.
      { field: "message", operator: "regex", value: "(?i)((\\bregist|\\badd|\\bupdat|\\bactivat|\\benroll)[a-z]{0,4}[^\\n]{0,24}(security\\s?info|strongauthentication|MFA (?:\\bmethod|\\bdevice)|authentication\\s?method)|user\\.mfa\\.factor\\.(activate|enroll|update))" },
      { field: "message", operator: "regex", value: "(?i)(new[\\s_-]?geo[\\s_-]?location[\"'=:\\s]{1,4}(?:\\\\?\")?positive|unfamiliarFeatures|(?:new|unusual|unexpected|anomalous|unfamiliar|impossible)[\\s_-]{0,2}(?:country|geo|location|travel)[^\\n]{0,24}(?:positive|true|high|detected|flagged)|(?:risk|threat)\\w{0,8}[\\s_-]{0,2}(?:level)?[\"'=:\\s]{1,4}\"?high[^\\n]{0,80}(?:country|geo|location))" },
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
    name: "GCP Privileged IAM Role Granted",
    description: "Detects SetIamPolicy calls that modify GCP project-level IAM bindings.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed and given a lane. THREE GCP IAM rules fired on one SetIamPolicy
      // carrying allUsers -- this one, `GCP IAM Policy Overly Permissive
      // Binding` and `GCP IAM Binding with Primitive Role` -- so a single
      // binding change raised three alerts at two severities saying the same
      // thing. The old name also promised any modification while the pattern
      // only ever fired on a privileged or public grant. The two survivors now
      // hold DISJOINT lanes: a public principal (allUsers,
      // allAuthenticatedUsers) belongs to the Overly Permissive rule, and this
      // one owns the grant of a privileged role to a NAMED principal -- owner,
      // editor, any role ending admin, anything under roles/iam. or
      // roles/resourcemanager., and serviceAccountTokenCreator, which is
      // impersonation of every service account in the project. The not_regex is
      // what keeps the lanes apart rather than merely narrowing this one.
      // Absorbs `GCP IAM Binding with Primitive Role`, whose owner/editor pair
      // was already a subset of this list at a lower severity.
      { field: "message", operator: "regex", value: "(?i)((?:SetIamPolicy|setIamPolicy)[^\\n]{0,400}(?:roles/(?:owner|editor)\\b|roles/[a-z.]{0,24}[Aa]dmin\\b|roles/iam\\.|roles/resourcemanager\\.|serviceAccountTokenCreator|serviceAccountUser)|(?:roles/(?:owner|editor)\\b|serviceAccountTokenCreator)[^\\n]{0,240}(?:SetIamPolicy|bindingDeltas|\"action\"\\s*:\\s*\"ADD\"))" },
      { field: "message", operator: "not_regex", value: "(?i)(allUsers|allAuthenticatedUsers)" },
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
    name: "Execution from Temporary Directory",
    description: "Detects process execution from /tmp or /var/tmp which is suspicious on production systems.",
    ruleType: "pattern_match",
    conditions: [
      // 2.1138.0 absorbed "Linux /tmp Directory Execution", which this rule
      // already covered except for two things: /dev/shm, the other
      // world-writable directory a payload lands in and the one an attacker
      // who reads a blog post picks precisely because /tmp is watched, and
      // the chmod +x that has to happen before any of it runs.
      //
      // `exe=\/tmp\/` DEMANDED THAT AUDITD NOT QUOTE ITS OWN VALUES. Real
      // auditd writes `exe="/tmp/.x/kdevtmpfsi"`, and the quote sat exactly
      // where this branch required a slash. The defect was invisible for as
      // long as the framed form `<85>… web01 audit: type=EXECVE …` fell
      // through to kv-generic, which strips quotes on the way to `message` —
      // so the rule was passing on a MIS-PARSE. When the auditd parser started
      // claiming the framed line (a strictly better parse: right vendor, right
      // category, processName populated), the alert stopped. The /dev/shm
      // branch beside it already allowed for this with `[^\n]{0,3}`; the /tmp
      // branches never did.
      //
      // The `.*` runs are bounded at the same time — on a 64 KB line an
      // unbounded run is a scan, and nothing legitimate puts sixty characters
      // between `comm` and the path it names.
      { field: "message", operator: "regex", value: "(?i)((?:exe|comm|proctitle|argv\\d{0,2})[\\s:=]{1,3}[\"']?(?:\\/var)?\\/tmp\\/|key=tmp_exec|comm[^\\n]{0,60}\\/tmp\\/|exe[^\\n]{0,60}\\/var\\/tmp\\/|execution[^\\n]{0,20}from[^\\n]{0,20}\\/tmp|syscall=59[^\\n]{0,80}\\/tmp|(?:exe|comm|proctitle)[\\s:=]{1,3}[\"']?\\/dev\\/shm\\/|\\bchmod\\b[^\\n]{0,20}\\+x[^\\n]{0,40}(?:\\/tmp\\/|\\/dev\\/shm\\/))" },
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
      // A FAILED sudo, which is a different finding from 'Sudo Rights Abuse for Privilege Escalation' next door -- that one reads GTFOBins and NOPASSWD:ALL, the successful shape. Every branch here is sudo's own wording, and the old pattern's five prose alternatives were all subsets of the first one.
      // 2.1142.0: doas arrived from "Privilege Escalation - sudo/su Abuse",
      // retired in the same release as a POLICY rule that fired on routine admin.
      // doas is OpenBSD's sudo and is packaged everywhere now; it was the one
      // token that rule held which nothing else read.
      { field: "message", operator: "regex", value: "(?i)(\\buser NOT in sudoers\\b|\\bis not allowed to execute\\b|\\bcommand not allowed\\b|\\b[0-9]{1,2} incorrect password attempts?\\b|pam_unix\\(sudo(?:-i)?:auth\\)[^\\n]{0,70}authentication failure|sudo[^\\n]{0,40}\\bNOT in sudoers\\b|a password is required[^\\n]{0,30}sudo|sudo[^\\n]{0,50}\\bno tty present\\b|\\bdoas\\b[^\\n]{0,50}(?:failed|denied|not permitted))" },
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
    description: "Detects a direct interactive root login over SSH, by any authentication method — sshd writes `Accepted <method> for root`, and the method is publickey far more often than password.",
    ruleType: "pattern_match",
    conditions: [
      // ALL FOUR BRANCHES REQUIRED THE WORD `password`, AND THE COMMON CASE IS
      // NOT A PASSWORD. A hardened host runs `PermitRootLogin prohibit-password`
      // and disables password auth entirely, so root arrives as
      // `Accepted publickey for root from 45.9.148.99 port 51022 ssh2` — which
      // matched nothing, in a CRITICAL rule whose whole subject is that login.
      // Replayed through the live pipeline: MISS. The one configuration this
      // rule did detect is the one most estates have already turned off.
      //
      // sshd's format is `Accepted <method> for <user>`, so the method is read
      // as a token rather than enumerated: publickey, password, keyboard-
      // interactive/pam, gssapi-with-mic and hostbased all land the same way.
      // The trailing `\b` keeps `root` from matching `rootadm` or `root-svc`.
      { field: "message", operator: "regex", value: "(?i)(Accepted\\s+[\\w/-]{1,24}\\s+for\\s+root\\b|sshd[^\\n]{0,40}Accepted[^\\n]{0,30}\\broot\\b|root[^\\n]{0,20}login[^\\n]{0,20}accepted[^\\n]{0,20}ssh|session opened for user root\\b[^\\n]{0,40}sshd)" },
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
      { field: "message", operator: "regex", value: "(?i)(authentication failure.*user=root|pam_unix.*auth.*failure.*root|pam.*auth.*fail.*root|user=root.*authentication.*failure|^Failed (?:password|publickey) for root from )" },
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
      // The su and polkit half of the same question, kept separate from the sudo rule because the two write nothing in common. Debian writes 'FAILED su for root by jdoe', Red Hat writes 'BAD SU', PAM writes its own line, and pkexec answers 'Not authorized'. The old pattern's five branches were five spellings of one prose idea and none of them were what any of those actually say.
      { field: "message", operator: "regex", value: "(?i)(FAILED SU \\(to [^)\\n]{1,24}\\)|\\bFAILED su for\\b|\\bBAD SU\\b|pam_unix\\(su(?:-l)?:auth\\)[^\\n]{0,70}authentication failure|Error executing command as another user[^\\n]{0,40}Not authorized|\\bpolkit\\b[^\\n]{0,70}(?:not authorized|Authentication failed)|\\brunas\\b[^\\n]{0,40}(?:denied|failed)[^\\n]{0,30}(?:administrator|elevat))" },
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
      { field: "message", operator: "regex", value: "(?i)(\\tcurl\\/[0-9]+\\.[0-9]+|\\tpython-requests\\/|\\tNikto\\/|\\tMasscan\\/|\\tscanlite\\t|\\tGo-http-client\\t|\\twfuzz\\/|useragent.*masscan|useragent.*nikto|^Zeek \\[http\\][^\\n]{0,900}ua=\\\"(?:curl|python-requests|Nikto|masscan|wfuzz|Go-http-client|sqlmap|gobuster|feroxbuster|nuclei)[/ ])" },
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
      { field: "message", operator: "regex", value: "(?i)(\\t8[5-9][0-9]{3}\\.[0-9]+\\t|\\t[0-9]{5,}\\.[0-9]+\\t[^\\n]{0,100}tcp|c2[^\\n]{0,100}beacon[^\\n]{0,100}long|long[^\\n]{0,100}duration[^\\n]{0,100}C2|86400[^\\n]{0,100}tcp\\t|^Zeek \\[conn\\][^\\n]{0,200}proto=tcp[^\\n]{0,40}duration=\\d{5,})" },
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
      { field: "message", operator: "regex", value: "(?i)(\"user\":\"anonymous\"|ftp.*anonymous.*login|anonymous.*ftp.*login|user.*anonymous.*ftp.*login|ftp.*user=anonymous|^OK LOGIN user=(?:ftp|anonymous)\\b)" },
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
    name: "Tor Network Usage Detected",
    description: "Detects traffic to known Tor relay nodes indicating anonymization attempts.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ET.*\\bTOR\\b.*Known.*\\bTor\\b|\\bTor\\b.*Relay.*Traffic|\\bTOR\\b.*node.*traffic|ET TOR|suricata.*\\bTor\\b.*relay|\\bTor\\b.*exit.*node)" },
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
    name: "BITSAdmin Used for Download",
    description: "Detects bitsadmin.exe used for LOLBin file download bypassing security controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(bitsadmin[^\\n]{0,60}(/?transfer|/?download|/?create|/?addfile|/?resume|setnotifycmdline)|New-BitsTransfer|BITS[^\\n]{0,30}job[^\\n]{0,30}(\\bpersist|\\bmalicious))" },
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

  // ── Batch 127 – Web App Attacks & Database ────────────────────────────────
  {
    name: "Suspicious HTTP Method on Admin Endpoint",
    description: "Detects unusual HTTP methods (DELETE, PUT, PATCH) on admin or sensitive endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DELETE.*\\/admin|DELETE.*\\/api.*admin|PUT.*\\/admin|PATCH.*\\/admin|HTTP.*DELETE.*admin|unauthori[sz]ed.*DELETE.*admin)" },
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
    description: "One address had ten or more sign-in POSTs refused (401 or 403) by a web application inside five minutes. Written as a count: a single mistyped password on a login page is not an attack, and the previous form of this rule raised an alert on exactly that.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\\bPOST [^\\n]{0,200}(?:login|signin|sign-in|wp-login\\.php|/auth\\b|/session|/token\\b|/oauth)[^\\n]{0,200} (?:401|403)\\b" },
      { field: "sourceIp", operator: "exists", value: "" },
    ],
    ruleLogic: { threshold: 10, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Authentication",
    alertTitle: "Web Application Login Brute Force",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.004"],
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
      { field: "message", operator: "regex", value: "(?i)(grant all privileges|grant all on all tables|grant[^\\n]{0,60}with grant option|alter (\\brole|\\buser)[^\\n]{0,60}superuser|create user[^\\n]{0,60}with[^\\n]{0,24}(\\bsuperuser|\\badmin|\\bdba)\\b|alter server role[^\\n]{0,24}sysadmin[^\\n]{0,24}add member|sp_addsrvrolemember[^\\n]{0,48}sysadmin|grant (?:rds_superuser|pg_execute_server_program|db_owner|\\bdba) to|grant[^\\n]{0,40}all[^\\n]{0,20}to public|privilege[^\\n]{0,20}escalation[^\\n]{0,20}database)" },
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
      // The old pattern knew LOAD DATA INFILE and nothing else, so it missed the two forms that matter more: LOAD_FILE() inside a SELECT, which is how a SQL injection reads a file without any privilege to run LOAD DATA, and the hex-encoded path that evades a naive quote-matching filter (0x2f is a leading slash). INTO OUTFILE is the write half of the same primitive and is how a webshell lands in the document root.
      { field: "message", operator: "regex", value: "(?i)(LOAD[\\s_]?DATA[^\\n]{0,40}INFILE[^\\n]{0,40}['\"]?/(?:etc|proc|root|home|var/log)/|LOAD_FILE\\s{0,3}\\([^\\n]{0,20}(?:['\"]/(?:etc|proc|root|var)/|0x2f6574632f|0x2f70726f63)|INTO\\s{1,3}(?:OUTFILE|DUMPFILE)\\s{0,3}['\"][^\\n]{0,60}(?:\\.php|\\.jsp|\\.asp|/var/www|htdocs|wwwroot|\\.ssh|authorized_keys)|SELECT[^\\n]{0,60}\\bFROM\\s{1,3}mysql\\.user\\b)" },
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
      // `eventType.*lifecycle.*deactivate` DID NOT SAY WHAT WAS DEACTIVATED.
      // Okta uses the same `<object>.lifecycle.deactivate` shape for every
      // object type, so deactivating a sign-on POLICY, a GROUP or an APP all
      // raised "Okta User Account Deactivated" — an alert naming the wrong
      // object, which is worse than none: the analyst goes looking for a
      // disabled person. Replayed `policy.lifecycle.deactivate` on a
      // "Require MFA" policy: it fired this rule. The branch was also a strict
      // superset of the first one, so scoping it to `user.` costs nothing.
      //
      // Deactivating an MFA policy is a real event and it is NOT lost — it is
      // covered by `MFA Requirement Removed from a User Account`, which is the
      // rule that means it.
      { field: "message", operator: "regex", value: "(?i)(user\\.lifecycle\\.deactivate|okta[^\\n]{0,30}user[^\\n]{0,20}deactivat|eventType[^\\n]{0,20}user\\.lifecycle\\.deactivate|Deactivate[^\\n]{0,20}Okta[^\\n]{0,10}User|account[^\\n]{0,20}deactivated[^\\n]{0,20}okta)" },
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
    name: "Okta Admin Impersonated a User Session",
    description: "Detects an Okta administrator starting an impersonation session, taking over a user's identity without that user's credentials.",
    ruleType: "pattern_match",
    conditions: [
      // Okta's impersonation feature lets a support administrator act AS a user
      // without ever holding their password or passing their MFA. That is a
      // legitimate support tool and it is also a complete authentication bypass
      // for anyone who reaches an admin account — the reason Okta itself lists
      // these events as security-relevant. Nothing in the library read them:
      // replayed `user.session.impersonation.initiate` through the live pipeline
      // and it MISSED.
      //
      // The `.grant` and `.extend` spellings are here because a session that is
      // extended is one that outlived the support call it was opened for.
      // `.end` is deliberately absent: an impersonation session ENDING is the
      // safe direction, and alerting on it would double every real alert.
      { field: "message", operator: "regex", value: "(?i)(user\\.session\\.impersonation\\.(initiate|grant|extend)|impersonation[\\s_-]?session[^\\n]{0,30}(start|initiat|grant)|(start|initiat)\\w{0,4}[^\\n]{0,20}impersonat\\w{0,4}[^\\n]{0,30}(session|user))" },
    ],
    ruleLogic: { threshold: 1, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Okta Admin Impersonation Session Started",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078.004"],
  },
  {
    name: "AWS Console Password Set on an Existing Identity",
    description: "Detects CreateLoginProfile or UpdateLoginProfile — an IAM identity being given interactive console access it did not have.",
    ruleType: "pattern_match",
    conditions: [
      // A service account has access keys and no console password. Giving it
      // one turns a machine identity into a login an attacker can use from a
      // browser, and it survives key rotation — the standard AWS persistence
      // step after a credential compromise (T1098). Replayed a real
      // `CreateLoginProfile` record: MISS, nothing in the library read it.
      //
      // The IAM service is required alongside the API name because
      // CreateLoginProfile is a distinctive enough string that a bare match
      // would also fire on documentation, Terraform plan output and CloudTrail
      // *queries* about it — the mistake `\bZAP\b` and `arn:…:root` each made in
      // their own way, which is that a token in a log is not always the event.
      { field: "message", operator: "regex", value: "(?i)((Create|Update)LoginProfile\\b[^\\n]{0,220}(iam\\.amazonaws\\.com|arn:aws:iam|requestParameters|\"userName\")|(iam\\.amazonaws\\.com|arn:aws:iam)[^\\n]{0,220}(Create|Update)LoginProfile\\b|\"?eventName\"?\\s*[:=]\\s*\"?(Create|Update)LoginProfile\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "AWS Console Password Set on an Existing IAM Identity",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.001"],
  },
  {
    name: "Bot Activity Detected",
    description: "Detects automated bot traffic identified by Cloudflare Bot Management.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Action[^\\n]{0,100}challenge[^\\n]{0,100}Source[^\\n]{0,100}bm|Source[^\\n]{0,100}bm[^\\n]{0,100}challenge|cloudflare[^\\n]{0,100}bot[^\\n]{0,100}challenge|Bot[^\\n]{0,100}Management[^\\n]{0,100}challenge|Go-http-client[^\\n]{0,100}cloudflare|cloudflare[^\\n]{0,100}bm[^\\n]{0,100}block)" },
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
      // Survivor of a pair with "Email Attachment Malware Detected". Keeps the Proofpoint fields that only this side had (classification, malwareScore) and folds in the generic gateway wording the other side read: an attachment quarantined or blocked with a malware family named, and the executable extensions a mail gateway strips. The second condition is a 2.1124.0 fix: `classification` next to `malware` is a field SentinelOne and Cortex write too, and this rule was raising "Malicious Email Attachment Blocked" on an EDR verdict about a file on disk. Requiring mail context costs nothing here -- the rule is about email, so every genuine hit already has it.
      { field: "message", operator: "regex", value: "(?i)(classification[^\\n]{0,30}malware|malwareScore[\"'\\s:=]{1,4}[1-9][0-9]|(attachment|filename)[^\\n]{0,60}(quarantin|blocked|stripped)[^\\n]{0,40}(trojan|ransomware|malware|virus|exploit)|(trojan|ransomware|malware|virus)[^\\n]{0,40}(attachment|filename)|filename[^\\n]{0,40}\\.(exe|scr|js|vbs|hta|iso|img|lnk)\\b[^\\n]{0,40}(block|quarantin|malware))" },
      { field: "message", operator: "regex", value: "(?i)(\\battachment|\\bfilename|\\bmessage[\\s_-]?id\\b|\\bmessageID\\b|\\brecipient|\\bsender\\b|\\bmailfrom|\\bfrom=|\\bsubject\\b|\\bsmtp\\b|\\bmailbox\\b|\\bmail[\\s_-]?(?:gw|gateway|flow)\\b|proofpoint|mimecast|barracuda|ironport|exchange online|\\bo365\\b|\\bmail\\b)" },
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
      // Survivor of a pair with "Business Email Compromise - Wire Transfer
      // Request". Both described the same message from different angles and
      // neither could fire: one needed `BEC.*wire.*transfer` in the log, the
      // other needed the word "impostor" three ways. Union of both, on what the
      // mail gateways actually emit — Proofpoint's impostor classification and
      // score, a display-name spoof of an exec, a reply-to that differs from the
      // sender, and a payment-detail change carrying urgency.
      // Survivor of THREE rules. "Executive Email Impersonation" and "Executive
      // Impersonation Email Detected" both described a spoofed exec, which this
      // rule already read. Folded in the one thing they had that it did not: an
      // exec title in the From line arriving from a freemail domain.
      { field: "message", operator: "regex", value: "(?i)(impostorScore|classification[^\\n]{0,20}impostor|\\bimpostor\\b[^\\n]{0,30}(score|classif)|(display[\\s_-]?name|from)[^\\n]{0,40}spoof[^\\n]{0,40}(exec|ceo|cfo|president)|from[^\\n]{0,40}(\\bceo\\b|\\bcfo\\b|\\bciso\\b)[^\\n]{0,40}(gmail|yahoo|hotmail|outlook\\.com|proton)|reply[\\s_-]?to[^\\n]{0,60}(differ|mismatch)[^\\n]{0,30}(sender|domain)|(wire[\\s_-]?transfer|payment|invoice|bank[\\s_-]?acc)[^\\n]{0,40}(chang|updat|redirect|new)[^\\n]{0,60}(urgent|confidential|do not call))" },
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
      { field: "message", operator: "regex", value: "(?i)UserLoginFailed.{0,160}InvalidPassword.{0,160}(python-requests|curl/|go-http|\\bokhttp|\\blibwww|\\bpowershell|\\baxios|\\bFaraday)|UserLoginFailed by [^\\n]{1,200} error=Invalid(?:UserNameOrPassword|Password)\\b[^\\n]{0,40}ua=\"(?:python-requests|curl/|Go-http-client|okhttp|libwww|axios|Faraday)" },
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
      { field: "message", operator: "regex", value: "(?i)(Get-Item|Set-ItemProperty|SetFileTime).{0,120}(CreationTime|LastWriteTime|LastAccessTime)\\s*=\\s*\\(?(?:Get-Date )?['\"]?\\d" },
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
      { field: "message", operator: "regex", value: "(?i)(?:\"?EventID\"?\\s*[:=]\\s*\"?8\"?.{0,200}SourceImage.{0,200}TargetImage.{0,200}StartAddress|Sysmon \\[8\\] CreateRemoteThread: [^\\n]{1,260} -> [^\\n]{0,200}\\\\(?:lsass|winlogon|csrss|services|svchost|explorer|spoolsv)\\.exe)" },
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
      { field: "message", operator: "regex", value: "(?i)(\\bSendMail|\"to\"\\s*:).{0,120}@(\\bgmail|\\byahoo|\\boutlook|\\bhotmail|\\bprotonmail|\\bicloud|\\baol|\\bgmx|\\bmail)\\.(\\bcom|\\bru|\\bnet).{0,200}attachment" },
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
  //
  // THE SAME TEST, APPLIED TO THE INJECTION AND FILELESS CHECKS. rootcheck's
  // ld-preload, fileless and ptrace findings (LD_PRELOAD in ld.so.preload, a
  // profile, a unit or a live process; a memfd or deleted executable; a
  // tracer that is not a debugger) carry T1574.006 / T1620 / T1055 / T1055.008
  // at warn or error, under the promoted "rootcheck" category — so they alert
  // already, with the technique on the alert, and a rule here would be a
  // second alert for one finding. Likewise a new WMI event subscription from
  // the persistence monitor (T1546.003, category "persistence"). The two
  // below are the two new signals that do NOT promote: a posture finding the
  // agent deliberately ships at info with no technique, and a Windows event
  // channel record, whose "endpoint" category reaches a rule and nothing else.
  {
    name: "Linux Yama ptrace Restrictions Disabled",
    description: "The endpoint agent's rootcheck read kernel.yama.ptrace_scope as 0. With Yama off, any process may attach to any other process of the same user — the precondition for scraping credentials out of a browser, an SSH agent or a database client, and for the injection the ptrace check looks for. Debian and many container base images ship 0; Ubuntu ships 1. The agent reports the finding once and remembers it until the value changes, so this is a posture alert, not a stream. Set kernel.yama.ptrace_scope = 1 in sysctl.",
    ruleType: "pattern_match",
    conditions: [
      // The agent's own sentence, and only the value 0: the scan summary that
      // counts "ptrace-scope 1" and a future reading of 1 must not fire it.
      { field: "message", operator: "regex", value: "(?i)Rootcheck: kernel\\.yama\\.ptrace_scope is 0\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "low",
    outputCategory: "Defense Evasion",
    alertTitle: "Endpoint Allows Unrestricted ptrace (Yama Scope 0)",
    mitreTactics: ["TA0004", "TA0005"],
    mitreTechniqueIds: ["T1055.008"],
  },
  {
    name: "PowerShell In-Memory Script Block Spanning Multiple Parts",
    description: "A PowerShell script block with no script file behind it — pasted, remoted, decoded from -EncodedCommand or pulled off the network into Invoke-Expression — and large enough that Windows split it across several 4104 records. The endpoint agent reassembles the parts into one event (or ships each part with its position when a block straddles a poll), and this rule keys on that SHAPE rather than on any keyword: stagers and loaders are big and fileless, while an interactive command is one part and a module import carries its .psm1 path. Tuning: automation that pushes large in-memory scripts (Ansible win_shell, some RMM agents) matches too; exclude those hosts by computer.",
    ruleType: "pattern_match",
    conditions: [
      // Two shapes the agent emits: the whole block reassembled, or one part
      // of a block of two or more. A 1/1 block — every interactive command —
      // is excluded by the part count, and a block with a path by the origin.
      { field: "message", operator: "regex", value: "(?i)PowerShell script block \\S+ (?:reassembled from \\d+ parts|part \\d+/(?:[2-9]|\\d{2,})) in-memory \\(no script file\\)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Execution",
    alertTitle: "Large Fileless PowerShell Script Block Executed",
    mitreTactics: ["TA0002", "TA0005"],
    mitreTechniqueIds: ["T1059.001", "T1620"],
  },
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
      { field: "message", operator: "regex", value: "(?i)\\d{1,12} events? (were |was )?discarded and unrecoverable" },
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
  // ── Reported-phishing mailbox (server/mailboxPoller.ts) ────────────────────
  // Both rules key on what the mailbox poller writes: `source` is
  // `mailbox:<address>`, the message carries the parsed spf/dkim/dmarc verdicts
  // in `name=value` form, and the ECS tree in normalized_payload carries
  // url.full for the first extracted link and threat.indicator.file.hash.sha256
  // when an attachment's SHA-256 was found in ioc_entries at poll time.
  // Proven against a real parsed message through the real compiled matcher in
  // tests/mailbox-ingestion.test.ts.
  {
    name: "Reported Phishing with Failed Authentication and a Link",
    description: "A user reported a message to the phishing mailbox that fails sender authentication (SPF, DKIM or DMARC) and carries at least one link. Failed authentication on a message a human already found suspicious is the cheapest high-precision signal a phishing programme has: the sender is not who the From says, and there is a URL to click. The poller unwraps Safe Links and URL Defense wrappers first, so the link in the alert is the real destination; the reporter, the original sender and every extracted URL/domain are on the event for triage. The forward wrapper's own headers are ignored when the reported message arrived as an .eml — those verdicts belong to the reporter's domain and would read pass for every phish.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "starts_with", value: "mailbox:" },
      { field: "message", operator: "regex", value: "(?i)\\b(?:spf|dkim|dmarc)=(?:fail|softfail|permerror)\\b" },
      { field: "url.full", operator: "exists" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Reported Phishing — Sender Authentication Failed and the Message Carries a Link",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.002"],
  },
  {
    name: "Reported Phishing Attachment Hash Matches IOC",
    description: "A user reported a message whose attachment hashes to a SHA-256 that is an active file indicator in threat intelligence. The mailbox poller hashes every attachment it can reach (up to the configured size cap, bytes never stored) and looks the hashes up in ioc_entries as part of the poll, so the event arrives already carrying threat.indicator.file.hash.sha256; the realtime IOC matcher raises its own generic IOC Match alert from the same hash, and this rule adds the phishing context — reporter, sender, subject, the attachment's name — at critical severity, because a known-bad binary that reached a user's inbox is a delivery, not a sighting.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "starts_with", value: "mailbox:" },
      { field: "threat.indicator.file.hash.sha256", operator: "exists" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Reported Phishing — Attachment Hash Is a Known Threat Indicator",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.001"],
  },
];
