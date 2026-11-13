/**
 * ExSIEM Out-of-Box Rules — pack 13 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK13: SeedRule[] = [
  // ── Kubernetes/Container Advanced ─────────────────────────────────────────────
  {
    name: "Kubernetes Secrets Enumeration",
    description: "Detects bulk enumeration of Kubernetes secrets which may contain credentials and API keys.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(kubectl.*get.*secrets.*all.*namespace|k8s.*secret.*bulk.*list|kubernetes.*secret.*enumerate.*all|kubectl.*describe.*secret.*bulk|k8s.*API.*secrets.*list.*all|kubernetes.*secret.*dump)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Kubernetes Secrets Bulk Enumeration Detected",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1552"],
  },

  // ── Identity Governance & Administration ──────────────────────────────────────
  {
    name: "Service Principal / App Registration Abuse",
    description: "Detects abuse of Azure AD service principals or app registrations for persistence or privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      // Six prose branches, three of which required the log to contain
      // "unauthorised" or "anomaly" — a conclusion, not something Entra writes —
      // and all six chained unbounded `.*`. The operations this rule is named
      // for have exact names in the audit log, so it reads those instead.
      //
      // `Add app role assignment to service principal` carrying an APP-ONLY
      // Graph permission is the sharp one: that is how a tenant is backdoored
      // without a user ever consenting to anything, and it matched nothing
      // anywhere in the library — replayed a real record granting
      // `Mail.ReadWrite` and it MISSED. The permission list is deliberately the
      // small set that grants tenant-wide reach; an app role assignment for an
      // ordinary scoped permission is app administration, not this.
      //
      // The gap to the permission is 300, not 80, because the two renderings put
      // it at very different distances: the parsed message flattens to
      // `… target=evil-app AppRole.Value="Mail.ReadWrite"` with the permission a
      // few characters away, while the raw record carries resultType, caller
      // address and the whole targetResources array in between. At 80 the rule
      // fired on the parsed path and missed on the pushed one — coverage that
      // depends on how a customer ships their Azure logs is not coverage.
      //
      // Credential addition is the other half (T1098.001): an attacker who can
      // write to an existing app adds a second secret and keeps a login that
      // survives every password reset in the tenant.
      //
      // A bare `(KeyCredential|PasswordCredential)` branch was tried here and
      // removed: `KeyCredential` is an Entra app certificate, but
      // `msDS-KeyCredentialLink` is the Active Directory attribute Windows Hello
      // writes on every enrolment — a different product using the same word. It
      // fired on the Windows Hello decoy at 100/100, and that token already
      // belongs to `Shadow Credentials Added to Account
      // (msDS-KeyCredentialLink)`, which is the rule that means it. Entra's own
      // audit spells this as the named operations above, so nothing is lost.
      { field: "message", operator: "regex", value: "(?i)(Add service principal credential|Add owner to (application|service principal)|Update application[^\\n]{0,44}(Certificates and secrets|credential)|Add app role assignment[^\\n]{0,300}(Mail\\.|Directory\\.ReadWrite|Application\\.ReadWrite|RoleManagement\\.|Sites\\.FullControl|User\\.ReadWrite\\.All|full_access_as_app))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Azure AD Service Principal/App Registration Abuse",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.001"],
  },
  {
    name: "Privileged Account Created Outside ITSM Process",
    description: "Detects privileged accounts created without corresponding ITSM/ITSM change requests.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(privileged[^\\n]{0,100}account[^\\n]{0,100}created[^\\n]{0,100}no[^\\n]{0,100}ticket|admin[^\\n]{0,100}account[^\\n]{0,100}created[^\\n]{0,100}without[^\\n]{0,100}ITSM|privileged[^\\n]{0,100}user[^\\n]{0,100}create[^\\n]{0,100}no[^\\n]{0,100}change[^\\n]{0,100}request|admin[^\\n]{0,100}account[^\\n]{0,100}ITSM[^\\n]{0,100}bypass[^\\n]{0,100}create|privileged[^\\n]{0,100}account[^\\n]{0,100}outside[^\\n]{0,100}process)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Governance",
    alertTitle: "Privileged Account Created Outside ITSM Process",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136"],
  },

  // ── Extended Reconnaissance Techniques ───────────────────────────────────────
  {
    name: "Wayback Machine / Web Archive Reconnaissance",
    description: "Detects systematic use of web archives to gather intelligence on target infrastructure history.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wayback.*machine.*recon|web\\.archive\\.org.*OSINT|internet.*archive.*domain.*recon|wayback.*corporate.*recon|archive\\.org.*tech.*stack.*discover|web.*archive.*historical.*recon)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "Web Archive Reconnaissance Activity Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1596"],
  },
  // WITHDRAWN: "Password Spray Against Cloud Identity Provider" — the third
  // rule for one technique, and the second prose one. Its branches needed a
  // cloud identity provider to write `password.*spray.*cloud.*IdP` or
  // `IdP.*multiple.*user.*same.*password.*fail`; none does. Probed against real
  // Entra and Okta failures it fired on nothing, while
  // `Password Spray - Failed Logins to Multiple Accounts` (Entra, SSH, Windows
  // 4625, LDAP err=49) and `Okta Authentication Failure` (the Okta system log's
  // own VERIFICATION_ERROR) covered every record between them.

  // ── Specific Protocol Exploitation ────────────────────────────────────────────
  {
    name: "SMBGhost (CVE-2020-0796) Exploitation",
    description: "Detects exploitation of SMBGhost vulnerability in SMBv3 compression for remote code execution.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: six wildcard chains, five of which needed the product to
      // print the researcher's NICKNAME for the bug — `SMBGhost.*exploit`,
      // `SMBGhost.*RCE`, `SMBGhost.*worm` — and the sixth needed `SMB` to appear
      // AFTER the CVE id. Probed against the two records a small business would
      // actually have:
      //
      //   suricata  [1:2029593:2] ET EXPLOIT SMBv3 Compression Transform Header RCE
      //             Attempt (CVE-2020-0796) … 203.0.113.9:51222 -> 10.0.0.20:445
      //     → read by `CVE Exploit Attempt`, and NOT by this rule.
      //   Defender  ThreatName="Exploit:Win32/CVE-2020-0796.A" Action=Quarantine
      //     → fired this rule ONLY because the sample on disk happened to be called
      //       `smbghost.exe`. Re-probed with the same detection on a file named
      //       `invoice.exe`, which is what a real one is called, the rule went silent.
      //       It was matching the attacker's choice of filename.
      //
      // The CVE identifier is the evidence. It is vendor-neutral, every IDS rule and
      // every endpoint signature for this bug carries it, and nothing else in a log
      // looks like it — so the rule reads the id, plus Microsoft's signature family
      // and the protocol description an IDS writes when it has no id to hand.
      { field: "message", operator: "regex", value: "(?i)(CVE-2020-0796|\\bSMBGhost\\b|(?:Exploit|Backdoor|Trojan)[:\\/][A-Za-z0-9]{0,12}[\\/.]?SMBGhost|SMBv3[^\\n]{0,40}compress\\w{0,4}[^\\n]{0,40}(RCE|overflow|exploit|transform[\\s_-]?header)|SMB[\\s_-]?compression[^\\n]{0,30}(overflow|underflow|integer))" },
      // A SCANNER SAYING A HOST IS VULNERABLE IS NOT AN EXPLOITATION, and the CVE id
      // appears in both. Measured, the OpenVAS finding
      // (`nvt="… (CVE-2020-0796)" severity=10.0 result=vulnerable`) is read by
      // `Critical Vulnerability Detected`, which is the right rule for it — a patching
      // decision, not an incident. Without this clause, reading the id would have
      // turned every vulnerability report into a critical exploitation alert, and a
      // scan runs across the whole estate at once.
      { field: "message", operator: "not_regex", value: "(?i)(\\bnvt=|\\bplugin[\\s_-]?(id|name)=|\\bqid=|result=vulnerable|\\bvuln(erabilit\\w{0,3})?[\\s_-]?(scan|report|found|detected|assessment)|\\bcvss|\\bopenvas\\b|\\bnessus\\b|\\bqualys\\b|\\btenable\\b|patch[\\s_-]?(available|missing|required)|\\bKB\\d{6,7}\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "SMBGhost CVE-2020-0796 Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1210"],
  },
  {
    name: "PetitPotam NTLM Relay Attack",
    description: "Detects PetitPotam attacks forcing domain controllers to authenticate via NTLM for relay attacks.",
    ruleType: "pattern_match",
    conditions: [
      // Every alternative needed a word no vendor writes — "exploit", "coerce",
      // "attack". What is actually in the telemetry is the RPC method name or the
      // named pipe: Sysmon logs `PipeName: \\efsrpc`, and the EfsRpc* methods are
      // the coercion primitives themselves. Measured SILENT on a real pipe-connect
      // event. The sibling coercion tools are folded in here too, since they are
      // the same detection with a different transport.
      { field: "message", operator: "regex", value: "(?i)(\\bPetitPotam|EfsRpcOpenFileRaw|EfsRpcEncryptFileSrv|EfsRpcAddUsersToFile|pipe[^\\n]{0,24}\\\\?efsrpc\\b|Coercer\\.py|\\bDFSCoerce|ShadowCoerce|SpoolSample|\\bPrinterBug)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "PetitPotam NTLM Coercion/Relay Attack",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557.001"],
  },
  {
    name: "EternalBlue MS17-010 Exploitation",
    description: "Detects EternalBlue SMB exploitation (used by WannaCry, NotPetya) against unpatched systems.",
    ruleType: "pattern_match",
    conditions: [
      // Kept the name and CVE and added the rest of the family (EternalRomance,
      // EternalChampion, EternalSynergy), the DoublePulsar implant that follows a
      // successful run, and the Trans2 SESSION_SETUP artefact the exploit leaves
      // on the wire. SMB1 being DISABLED by policy stays quiet.
      // The family names now need an event word within 60 characters. A posture
      // report saying "a worm such as EternalBlue could spread laterally" is
      // ADVICE about a weakness, not a sighting, and the bare name read it as one.
      { field: "message", operator: "regex", value: "(?i)((EternalBlue|Eternal[\\s_-]?(Romance|Champion|Synergy)|DoublePulsar|MS17-010)[^\\n]{0,60}(exploit|attempt|blocked|detect|traffic|implant|scan|payload|signature)|(exploit|attempt|blocked|detect|traffic|implant|scan)[^\\n]{0,40}(EternalBlue|DoublePulsar|MS17-010)|CVE-2017-014[3-8]|\\bSMBv?1\\b[^\\n]{0,60}(Trans2|exploit|buffer[\\s_-]?overflow|overflow)|Trans2[^\\n]{0,40}(SESSION_SETUP|exploit))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "EternalBlue MS17-010 SMB Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1210"],
  },
  {
    name: "BlueKeep CVE-2019-0708 RDP Exploitation",
    description: "Detects exploitation of BlueKeep wormable RDP vulnerability against Windows systems.",
    ruleType: "pattern_match",
    conditions: [
      // Was `BlueKeep.*exploit` / `BlueKeep.*worm`. The CVE id and the name are
      // worth keeping — an IDS really does print them — but the artefact this
      // rule exists for is MS_T120 bound to a non-default channel index, which
      // is what the exploit does and what nothing legitimate does. A normal RDP
      // session on 3389 stays quiet.
      { field: "message", operator: "regex", value: "(?i)(CVE-2019-0708|\\bBlueKeep\\b|MS_T120[^\\n]{0,40}(bind|channel|non-?default)|(\\brdp\\b|termdd|3389)[^\\n]{0,60}(pre-?auth[^\\n]{0,20}(rce|exploit|crash)|heap[\\s_-]?spray))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "BlueKeep CVE-2019-0708 RDP Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1210"],
  },

  // ── Organizational Risk Monitoring ────────────────────────────────────────────
  {
    name: "Third-Party Software Vulnerability in Production",
    description: "Detects critical vulnerabilities in third-party software components running in production environments.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(third.*party.*critical.*CVE.*production|vulnerable.*dependency.*production.*critical|open.*source.*component.*CVE.*production|SCA.*critical.*vulnerability.*deployed|SBOM.*critical.*vulnerability.*production|dependency.*check.*critical.*production)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Vulnerability",
    alertTitle: "Critical Third-Party Vulnerability in Production",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.001"],
  },
  {
    name: "Exposed Internal Service on Internet",
    description:
      "An internal service was given a public front door. In a Kubernetes estate that is one API call — a Service changed from ClusterIP to LoadBalancer or NodePort — and the port says whether it matters: 443 is a website, 6379 is the cache with the session tokens in it. `kubectl proxy --address=0.0.0.0` does the same thing to the whole API, unauthenticated, in one command.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: six prose chains — `internal.*service.*exposed.*internet`,
      // `admin.*interface.*public.*internet` — waiting for a cluster to editorialise
      // about its own exposure. Kubernetes writes an audit record, not an opinion.
      //
      // MEASURED against the whole library, and the parser had to be fixed first:
      // `requestObject.spec` was discarded, so a Service becoming a LoadBalancer
      // composed as `K8s Audit update services/redis ns=prod user=jdoe code=200` —
      // identical, to the character, to the update that changes it back, and with no
      // port either. Nothing in the library could tell the exposure from the
      // remediation because the only difference never reached a rule.
      //
      // THE PORT IS THE DISCRIMINATOR, and it has to be: `type=LoadBalancer` on 443
      // is how every website on Kubernetes is served, and alerting on it would make
      // this rule noise. On 6379, 5432, 3306, 27017, 9200, 2379 or a kubelet port it
      // is a data store answering the internet. A NodePort is the same exposure by a
      // different mechanism.
      { field: "message", operator: "regex", value: "(?i)(type=(?:LoadBalancer|NodePort)[^\\n]{0,60}ports=[^\\n]{0,40}\\b(?:6379|5432|3306|1433|27017|9200|9300|11211|2379|5601|10250|10255|23|445|3389|5984|8086|9042)\\b|ports=[^\\n]{0,40}\\b(?:6379|5432|3306|1433|27017|9200|11211|2379|10250|10255)\\b[^\\n]{0,60}type=(?:LoadBalancer|NodePort)|kubectl[\\s_-]?proxy[^\\n]{0,60}--address[=\\s]{1,3}0\\.0\\.0\\.0|--accept-hosts[=\\s]{1,3}[^\\n]{0,10}\\.\\*|anonymous-auth[=\\s]{1,3}true|insecure-port[=\\s]{1,3}(?!0\\b)\\d)" },
      // THERE IS NO `type=ClusterIP` NEGATION, though the remediation is the same
      // audit verb on the same object. One was written and removing it again left
      // the whole suite green: the positive requires `type=LoadBalancer` or
      // `type=NodePort`, and the parser emits the request object's type once, so a
      // record that says ClusterIP cannot reach it. A condition that cannot be shown
      // to change an outcome is decoration. The remediation decoy stays in the gate.
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Misconfiguration",
    alertTitle: "Internal Service Exposed to Internet Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "SSL/TLS Certificate Expired in Production",
    description: "Detects expired SSL/TLS certificates in production environments creating security risks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SSL.*certificate.*expired.*production|TLS.*cert.*expired.*service|certificate.*validity.*expired.*prod|SSL.*cert.*expiry.*production.*alert|X509.*certificate.*expired.*service|certificate.*not.*after.*expired)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Misconfiguration",
    alertTitle: "SSL/TLS Certificate Expired in Production",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1600"],
  },
  {
    name: "Geofence Violation - Access from Prohibited Country",
    description: "Detects access from countries that are geofence-blocked due to regulatory or risk requirements.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(geofence.*violation.*access|prohibited.*country.*access|geo.*block.*bypass.*VPN|country.*restricted.*access.*detect|geofence.*policy.*violation|geo.*IP.*restricted.*access.*anomaly)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Geofence Violation - Access from Prohibited Country",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Penetration Testing / Red Team Detection ──────────────────────────────────
  {
    name: "Nmap Aggressive Scan Detected",
    description: "Detects aggressive Nmap scans against internal infrastructure, potentially unauthori[sz]ed.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(nmap.*aggressive.*scan|nmap.*-A.*detect|nmap.*OS.*detect.*internal|nmap.*version.*scan.*internal|nmap.*script.*scan.*detect|syn.*scan.*nmap.*internal)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Unauthorized Nmap Aggressive Scan Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.001"],
  },
  {
    name: "Exploitation or Post-Exploitation Framework Executed",
    description: "Detects exploitation framework activity (Metasploit, SQLmap, etc.) on systems without authorized pentest change window.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed only -- the pattern is good and stays as it is. It was named for a
      // check it does not perform: nothing here consults a change calendar, so
      // "Without Authorized Change" asserted to the analyst that the run had already
      // been confirmed unscheduled. It had not. The tooling list is the finding; a
      // sanctioned engagement is ruled out by a human, not by this rule.
      { field: "message", operator: "regex", value: "(?i)(\\bsqlmap[\\s/]{0,2}\\d|\\bnikto[\\s/]{0,2}\\d|meterpreter|\\bmetasploit|\\bmsfconsole|\\bmsfvenom|\\bmsfdb\\b|\\bmsfcli\\b|cobaltstrike|beacon\\.dll|artifact\\.exe|\\bteamserver|\\bempire\\b[^\\n]{0,20}(\\bagent|\\bstager)|\\bsliver\\b[^\\n]{0,20}(\\bimplant|\\bbeacon)|\\bhavoc\\b[^\\n]{0,20}(\\bdemon|\\bteamserver)|brute\\s?ratel|badger\\.exe|\\bmimikatz\\b|\\bimpacket\\b|\\bcrackmapexec\\b|\\bnetexec\\b|\\bresponder\\.py\\b)" },
      // A change record APPROVING an engagement names every tool in it. Before
      // this, "metasploit permitted in scope" on a ServiceNow ticket raised a
      // high — the rule reads a tooling list, and a tooling list is exactly what
      // an approval writes down. This does not rule out a sanctioned run in
      // general; a human still does that. It rules out the paperwork.
      { field: "message", operator: "not_regex", value: "(?i)((authori[sz]|approved|scheduled|sanctioned|permitted)[^\\n]{0,40}(pen[\\s_-]?test|red[\\s_-]?team|engagement|assessment|exercise)|(pen[\\s_-]?test|red[\\s_-]?team|engagement)[^\\n]{0,40}(approved|authori[sz]|in[\\s_-]scope|permitted)|(feed|indicator|\\bIOC\\b|signature|ruleset)[^\\n]{0,40}(updat|load|import|sync)|training[^\\n]{0,30}(lab|course|module|range))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Unauthorized Activity",
    alertTitle: "Exploitation Framework Without Authorized Pentest Window",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Specialized Malware Families (Extended) ───────────────────────────────────
  {
    name: "Turla Snake/Uroburos Rootkit",
    description: "Detects Turla group's Snake/Uroburos rootkit activity used for long-term espionage.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "Turla Snake Rootkit Network Indicator"
      // -- two prose chains for one actor, each carrying the same three malware names.
      //
      // Worth recording: the evidence-overlap audit scored this pair ZERO. Both were
      // prose chains, and a prose chain's tokens are English description words
      // ("detect", "network", "group") rather than evidence, so their token sets
      // barely intersect. That tool pairs BOUNDED rules well and prose chains badly;
      // the name audit is the one that finds these, and the two are complementary in
      // exactly that way.
      //
      // The malware names are matched bare because nothing else is called Uroburos
      // or ComRAT. Snake and Carbon are ordinary words and are qualified.
      { field: "message", operator: "regex", value: "(?i)(\\buroburos\\b|\\bcomrat\\b|\\bkazuar\\b|\\bepic[\\s_-]?turla\\b|(VENOMOUS|Venomous)[\\s_-]BEAR|comadmin\\.dat|(Turla|Snake[\\s_-]?rootkit)[^\\n]{0,50}(implant|rootkit|kernel|driver|\\bc2\\b|p2p|backdoor)|(snake|turla|carbon)[^\\n]{0,40}(queue[\\s_-]?file|WerFault[^\\n]{0,20}persist))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "Turla Snake/Uroburos Rootkit Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1014"],
  },
  {
    name: "FIN8 Badhatch/Sardonic Malware",
    description: "Detects FIN8 financially-motivated threat actor malware including Badhatch and Sardonic.",
    ruleType: "pattern_match",
    conditions: [
      // Was `FIN8.*badhatch` and four more orderings of the same two words. The
      // family names alone are the evidence — BADHATCH, PUNCHTRACK, PUNCHBUGGY,
      // ShellTea. Sardonic is qualified because it is an ordinary English word.
      { field: "message", operator: "regex", value: "(?i)(\\bFIN8\\b|BADHATCH|\\bSardonic\\b[^\\n]{0,30}(backdoor|malware|implant|shell|\\bC2\\b)|PUNCHTRACK|PUNCHBUGGY|\\bShellTea\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "FIN8 Badhatch/Sardonic Malware Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "DarkSide/BlackMatter Ransomware",
    description: "Detects DarkSide or BlackMatter ransomware indicators including the Colonial Pipeline attack pattern.",
    ruleType: "pattern_match",
    conditions: [
      // Dropped `Colonial.*Pipeline.*attack.*pattern`: that phrase exists in news
      // coverage, not in any log. What DarkSide actually leaves is a ransom note
      // named README.<8-char-id>.TXT, and the group names appear in TI feeds next
      // to a ransom word. A wiki page about "the darkside of DevOps" stays quiet
      // because a ransom, encrypt or affiliate word has to be within 40 chars.
      { field: "message", operator: "regex", value: "(?i)((\\bDarkSide\\b|\\bBlackMatter\\b)[^\\n]{0,40}(ransom|encrypt|affiliate|leak|payload|note)|\\.darkside\\b|README\\.[A-Za-z0-9]{6,10}\\.TXT|(darkside|blackmatter)[^\\n]{0,30}(extension|binary|encryptor))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "DarkSide/BlackMatter Ransomware Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },

  // ── Advanced Email Security ───────────────────────────────────────────────────
  {
    name: "Email Thread Hijacking Attack",
    description: "Detects email thread hijacking where attackers inject themselves into legitimate email conversations.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: six chains, every one of which required the mail gateway
      // to call the message a thread hijack. None does. This rule and
      // `Reply-Chain Phishing Attack` were also the same finding written twice, so
      // that one is withdrawn and this is the survivor.
      //
      // What a gateway DOES state is the subject line and the authentication result,
      // and a reply-chain attack is visible in exactly those two together: the
      // subject carries `RE:` or `FW:`, so the message claims to continue a
      // conversation the recipient is already in, and the sender cannot prove it is
      // who the From says. Measured on two real records:
      //
      //   proofpoint  threat_type=phish subject="RE: Invoice 4471 payment"
      //     sender=supplier@vendor-example.net spf=fail dkim=fail dmarc=fail
      //   mimecast    subject="RE: Q3 contract review" sender=jdoe@corp.example
      //     senderIp=203.0.113.9 spf=fail dmarc=fail route=inbound
      //
      // — the second is the nastier one, because the From is a REAL internal address
      // arriving from outside. Both reached only generic spoofing and phishing rules;
      // neither reached the rule named for this.
      { field: "message", operator: "regex", value: "(?i)(subject[\"'=:\\s]{1,4}\"?\\s*(?:re|fw|fwd|aw|tr)\\s*[:\\]]|\\bin-reply-to\\b|thread[\\s_-]?(?:hijack|inject)|reply[\\s_-]?chain)" },
      // The sender cannot prove it is who it claims, OR the gateway has already said
      // phish. One of the two is required: `RE:` on its own is most of the mail a
      // business receives.
      { field: "message", operator: "regex", value: "(?i)((?:spf|dkim|dmarc)=(?:fail|softfail|permerror|none)|threat_?type[\"'=:\\s]{1,4}\"?phish|disposition[\"'=:\\s]{1,4}\"?(?:phish|malicious)|\\bphish(?:ing)?\\b[^\\n]{0,30}(?:detect|verdict|confirm))" },
      // An internal message that passed authentication is the ordinary case, and the
      // overwhelming majority of `RE:` traffic. Excluded explicitly so the two
      // conditions above cannot be satisfied by a legitimate reply that happens to
      // carry one `none` among three passes.
      { field: "message", operator: "not_regex", value: "(?i)(route=internal|spf=pass[^\\n]{0,40}dkim=pass[^\\n]{0,40}dmarc=pass|dmarc=pass[^\\n]{0,40}spf=pass|threat_?type[\"'=:\\s]{1,4}\"?(?:spam|bulk|newsletter))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Email Thread Hijacking Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1534"],
  },
  {
    name: "Malicious SVG File in Email",
    description: "Detects malicious SVG files delivered via email containing JavaScript or redirect payloads.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: six chains needing the gateway to call the SVG malicious,
      // suspicious or a payload. A mail gateway names the attachment; it does not
      // editorialise. Measured on a real Mimecast record carrying
      // `attachment="scan.svg" spf=fail dmarc=fail`, this rule read nothing — and the
      // parser was composing the attachment name away as well, which is fixed in this
      // release.
      //
      // The attachment TYPE is the finding. An SVG is an XML document that may carry
      // script and may redirect, which is why it became a mainstream phishing vector
      // and why Microsoft now blocks it in Outlook; the same is true of a bare
      // `.html`/`.htm`/`.shtml` attachment, which is a credential page delivered as a
      // file. They are named here together because they are one technique.
      { field: "message", operator: "regex", value: "(?i)(attach\\w{0,5}[\"'=:\\s][^\\n]{0,80}\\.(?:svg|svgz|html?|shtml|xhtml)\\b|filename[\"'=:\\s]{1,4}\"?[^\\n\"]{0,60}\\.(?:svg|svgz|html?|shtml)\\b|\\.svg\\b[^\\n]{0,40}(?:attach|mime|content-type)|image/svg\\+xml)" },
      // AND THE MESSAGE HAS TO BE SUSPECT, which is what keeps a design agency out of
      // the alert queue. Measured: `attachment="logo.svg" sender=design@agency.example
      // spf=pass dkim=pass dmarc=pass route=inbound` — a real and entirely ordinary
      // record — satisfies the clause above on its own, and an SVG rule that fires on
      // it is a rule a marketing department will have switched off by Thursday.
      { field: "message", operator: "regex", value: "(?i)((?:spf|dkim|dmarc)=(?:fail|softfail|permerror)|threat_?type[\"'=:\\s]{1,4}\"?(?:phish|malware|impersonation)|\\bquarantine|\\bheld\\b|action[\"'=:\\s]{1,4}\"?(?:block|reject|strip)|\\bjavascript:|<script|onload\\s*=)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Malicious SVG File Delivered via Email",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.001"],
  },
  {
    name: "ZIP Bomb / Decompression Bomb Detected",
    description: "Detects ZIP bomb or decompression bomb files that could crash security scanners.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(zip.*bomb.*detect|decompression.*bomb.*detect|nested.*zip.*bomb|42\\.zip.*detect|zip.*archive.*decompress.*ratio.*extreme|decompression.*ratio.*anomaly.*zip)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "ZIP/Decompression Bomb File Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027"],
  },

  // ── Extended Privacy & Surveillance ──────────────────────────────────────────
  {
    name: "Spyware/Stalkerware Detected on Endpoint",
    description: "Detects commercial spyware or stalkerware applications on endpoints that monitor without consent.",
    ruleType: "pattern_match",
    conditions: [
      // Nearly every branch waited for a product to state a conclusion, so the
      // rule's real coverage was a sliver of what its name promised. What the
      // system actually records is added; the verdict branches stay, because a
      // product that genuinely does say it is real evidence.
      { field: "message", operator: "regex", value: "(?i)(\\bPegasus\\b[^\\n]{0,20}(spyware|NSO|implant)|\\bNSO[\\s_-]?Group\\b|\\bPredator\\b[^\\n]{0,20}(spyware|Cytrox|Intellexa)|\\bCytrox\\b|\\bIntellexa\\b|FinFisher|FinSpy|\\bHermit\\b[^\\n]{0,20}(spyware|RCS)|RCS[\\s_-]?Lab|\\bmSpy\\b|FlexiSpy|\\bHoverwatch\\b|\\bCocospy\\b|\\bTheTruthSpy\\b|BLASTPASS|FORCEDENTRY|\\bTriangulation\\b[^\\n]{0,20}(implant|spyware)|stalkerware)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "Spyware/Stalkerware Detected on Endpoint",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1417"],
  },
  {
    name: "Covert Camera/Microphone Access",
    description: "Detects unauthori[sz]ed applications accessing cameras or microphones without user interaction.",
    ruleType: "pattern_match",
    conditions: [
      // Was `camera.*access.*unauthori[sz]ed.*process`. The TCC service names are
      // the real macOS evidence — but NOT on their own: every legitimate grant to
      // Zoom logs kTCCServiceCamera too, so the branch requires the requesting
      // binary to live somewhere a real app does not. The Windows side reads
      // CapabilityAccessManager, and the generic branch requires the process to
      // be described as background, hidden, unsigned or unauthorised.
      { field: "message", operator: "regex", value: "(?i)(kTCCService(Camera|Microphone)[^\\n]{0,80}(\\/tmp\\/|\\/var\\/folders\\/|\\/Users\\/Shared\\/|unsigned|unnotarized)|CapabilityAccessManager[^\\n]{0,60}(webcam|microphone)[^\\n]{0,60}(unsigned|unknown|background)|(camera|webcam|microphone)[^\\n]{0,60}(accessed|activated|enabled|recording)[^\\n]{0,60}(background|hidden|unexpected|unauthori[sz]|unsigned)|(background|hidden|unsigned|unauthori[sz]ed)[^\\n]{0,40}process[^\\n]{0,40}(camera|webcam|microphone))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Collection",
    alertTitle: "Covert Camera/Microphone Access Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1125"],
  },

  // ── Batch 60: AI/LLM Security ─────────────────────────────────────────────
  {
    name: "AI Model Weight or Artifact Exfiltration",
    description: "Detects attempts to extract training data, model weights, or system prompts from AI services.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed from "AI Model Data Exfiltration Attempt" and rewritten. The
      // old name and its pattern were a grab bag -- "model weight exfil",
      // "system prompt extract", "llm data leak" -- three unrelated techniques
      // in one alternation, and every branch a prose chain that only matched a
      // sentence already announcing the verdict. Two of the three are now
      // covered by rules built for them (Training Data Exfiltration via LLM,
      // System Prompt Leakage in Captured Completion Text). The third had no
      // home, and it is the one with real telemetry behind it: model weights
      // are files, and .safetensors is not a string that turns up by accident.
      // What the first draft got wrong is that a download is not an
      // exfiltration. Matching any fetch of a weights file would have alerted
      // on every data scientist pulling a model from a registry, which is most
      // of what an ML team does all day. Only the direction that takes weights
      // OUT is matched here -- an upload verb, an object-store PUT, or a
      // transfer a control already called unapproved. A pull is somebody doing
      // their job.
      // THE MODEL HUB'S OWN CLIENT, added when the withdrawal of
      // `User Accessing Unusual Number of Distinct Resources` showed that rule
      // had been the only thing matching a real HuggingFace pull — through a
      // branch that matched the word `download` anywhere, in a rule that could
      // never fire. Losing a pattern-level "hit" that could not become an alert
      // is not a loss; leaving the technique uncovered would be.
      //
      // Two facts, not one: the pull AND a destination the caller chose.
      // `huggingface-cli download <model>` into the default cache is a data
      // scientist working; the same command with `--local-dir /mnt/…` is weights
      // being staged somewhere, which is the shape of the exfiltration this rule
      // is named for.
      //
      // A `git clone https://huggingface.co/<model>` branch was written and then
      // removed: with it the pattern came to 521 characters against the 500-char
      // shape cap, and a rejected pattern does not degrade — it DISABLES the
      // whole rule at runtime. Recorded here as the next thing to add if this
      // pattern is ever split in two.
      { field: "message", operator: "regex", value: "(?i)((POST|PUT|PutObject|upload|scp|rsync|curl[\\s_-]{1,3}-T)[^\\n]{0,60}(\\.(safetensors|gguf|onnx|ckpt|pth)\\b|pytorch_model[^\\n]{0,18}\\.bin)|(model[\\s_-]?(registry|artifact|weight)s?|mlflow[\\s_-]?artifact|sagemaker[\\s_-]?model|\\.safetensors|checkpoint[\\s_-]?file)[^\\n]{0,44}(exfil|unauthori[sz]ed|unapprov|bulk[\\s_-]?download|mass[\\s_-]?download|egress)|(exfil|unauthori[sz]ed|unapprov|egress|external)[^\\n]{0,44}(model[\\s_-]?weight|\\.safetensors|\\.gguf)|huggingface[^\\n]{0,60}--local-dir)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "AI Security",
    alertTitle: "AI Model Data Exfiltration Attempt",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
  },
  {
    name: "AI API Key Abuse or Theft",
    description: "Detects excessive or anomalous usage of AI API keys suggesting key theft or unauthori[sz]ed use.",
    ruleType: "threshold",
    conditions: [
      // Rewritten, and absorbs "LLM API Key Abuse - Excessive Token Usage". The
      // old pattern chained "openai .* api .* rate .* limit" and four more of
      // the same shape -- a description of the finding rather than the log
      // line. A stolen model-provider key looks like exactly one thing in
      // telemetry: repeated authentication failures against a provider endpoint
      // from one source, because the thief is probing which key still works.
      // The threshold of 5 grouped by source address is what separates that
      // from a developer who fat-fingered an environment variable once. The
      // bare key shapes are matched too: sk-ant-api.. and sk-proj- are
      // unmistakable, and a key literal appearing in a log at all is already a
      // leak. Excessive token usage itself stays with AI Denial-of-Wallet,
      // which counts tokens rather than reading a sentence about them.
      { field: "message", operator: "regex", value: "(?i)((api\\.openai\\.com|api\\.anthropic\\.com|generativelanguage\\.googleapis\\.com|bedrock-runtime|api\\.mistral\\.ai|api\\.cohere\\.(ai|com)|api\\.groq\\.com)[^\\n]{0,80}\\b(401|403|429)\\b|invalid_api_key|incorrect_api_key|authentication_error|AuthenticationError|\\bsk-ant-api\\d{2}-|\\bsk-proj-[A-Za-z0-9_-]{12,}|(openai|anthropic|gemini|bedrock|\\bLLM\\b)[\\s_-]?api[\\s_-]?key[^\\n]{0,30}(leak|stolen|steal|compromis|revok|rotat|misus))" },
    ],
    ruleLogic: { threshold: 5, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "AI Security",
    alertTitle: "AI API Key Abuse Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },

  // ── Batch 61: Supply Chain Attacks ────────────────────────────────────────
  {
    name: "Software Build Pipeline Tampering",
    description: "Detects modifications to CI/CD build pipelines that could indicate supply chain compromise.",
    ruleType: "pattern_match",
    conditions: [
      // The curl-pipe-shell branch was unscoped, so ANY `curl ... | sh`
      // anywhere in the estate raised a CRITICAL titled Software Build Pipeline
      // Tampering. It was caught firing on a macOS launchctl persistence
      // command, where the title actively misled triage. Piping a fetch into a
      // shell IS a supply-chain smell, so the branch stays -- it now requires a
      // build context on the same record, and reads BOTH directions because the
      // false-positive bench evaluates a message condition against a haystack
      // that appends `application` and `hostname` AFTER the message, so a
      // parsed Jenkins log puts its own name to the RIGHT of the command. Both
      // directions fit only because the signature check folded into the
      // provenance branch instead of being spelled twice; the shape gate caps a
      // condition at 500 characters.
      // A BARE `signature` DOES NOT BELONG IN A SUPPLY-CHAIN RULE. The last
      // branch read `(cosign|in-toto|SLSA|provenance|signature)…(fail|invalid|
      // missing|mismatch)`, and the four named tools are unambiguous while the
      // fifth token is not: "signature" appears in a signature-verification
      // failure from every domain there is. Probed through the live pipeline, a
      // SAML line — `SAML response signature validation failed for issuer …` —
      // raised this CRITICAL supply-chain alert, and DKIM, TLS, IPS feed updates
      // and driver signing all read the same way. A critical alert whose title
      // says "build pipeline tampering" on an identity-provider event sends the
      // responder to the wrong system.
      //
      // Nothing is lost by removing it. Package, GPG, npm and Authenticode
      // signature failures belong to 'Package Signature or Integrity
      // Verification Failed', which reads the specific vocabulary of each
      // (NO_PUBKEY, EINTEGRITY, Authenticode) instead of the bare word;
      // sigstore joins the named-tool list in its place.
      { field: "message", operator: "regex", value: "(?i)((gitlab-ci|Jenkinsfile|workflows|azure-pipelin|buildspec|circleci)[^\\n]{0,60}(modif|chang|updat|commit|push)|(build|pipeline|artifact)[^\\n]{0,30}(tamper|unsigned)|curl[^\\n]{0,50}\\|\\s{0,4}(ba)?sh\\b[^\\n]{0,160}(jenkins|gitlab|circleci|\\brunner|\\bpipeline\\b)|(jenkins|gitlab|circleci|\\brunner|\\bpipeline\\b)[^\\n]{0,60}curl[^\\n]{0,50}\\|\\s{0,4}(ba)?sh\\b|self-?hosted[\\s_-]?runner[^\\n]{0,30}(unregist|unknown|new)|(cosign|in-toto|SLSA|sigstore|provenance)[^\\n]{0,30}(fail|invalid|missing|mismatch))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Supply Chain",
    alertTitle: "Software Build Pipeline Tampering Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.002"],
  },
  {
    name: "Compromised Code Signing Certificate",
    description: "Detects use of revoked, expired, or stolen code signing certificates.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(code.*sign.*cert.*revok|stolen.*signing.*cert|cert.*invalid.*code.*sign|signing.*key.*compromise.*detect|authenticode.*revoke|code.*sign.*fail.*revok|certificate.*chain.*invalid.*sign|timestamping.*service.*fail.*sign)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Supply Chain",
    alertTitle: "Compromised Code Signing Certificate Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1553.002"],
  },

  // ── Batch 62: Hardware / Firmware Attacks ────────────────────────────────
  {
    name: "Bootkit Installation Detected",
    description: "Detects bootkit installation that modifies the master boot record or boot sector.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of THREE rules — "Boot or Pre-OS Malware (Bootkit)" and
      // "Boot/Pre-OS Bootloader Persistence" said the same thing in the same
      // verdict vocabulary (`bootkit.*detect`, `bootkit.*install.*detect`). The
      // union reads the named families (BlackLotus, CosmicStrand, ESPecter,
      // MoonBounce, LoJax, TrickBoot, Bootkitty), a raw write to PhysicalDrive0,
      // an MBR/VBR overwrite, bootmgfw.efi being replaced, and the two settings a
      // bootkit needs turned off — Secure Boot and integrity checking.
      { field: "message", operator: "regex", value: "(?i)(\\bBlackLotus\\b|\\bCosmicStrand\\b|\\bESPecter\\b|\\bBootkitty\\b|\\bMoonBounce\\b|\\bLoJax\\b|\\bTrickBoot\\b|PhysicalDrive\\d[^\\n]{0,60}(write|sector\\s{0,2}0\\b)|writ\\w{0,3}[^\\n]{0,40}PhysicalDrive\\d|(\\bMBR\\b|\\bVBR\\b|boot[\\s_-]?(sector|record))[^\\n]{0,40}(overwrit|modif|infect|tamper|rewritten)|bootmgfw\\.efi[^\\n]{0,40}(replac|modif|overwrit)|bcdedit[^\\n]{0,40}(nointegritychecks|testsigning)|secure[\\s_-]?boot[^\\n]{0,20}disabl)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Bootkit Installation Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1542.003"],
  },
  {
    name: "Hardware Implant or Evil Maid Attack",
    description: "Detects indicators of physical hardware tampering or evil maid attacks.",
    ruleType: "pattern_match",
    conditions: [
      // Nearly every branch waited for a product to state a conclusion, so the
      // rule's real coverage was a sliver of what its name promised. What the
      // system actually records is added; the verdict branches stay, because a
      // product that genuinely does say it is real evidence.
      { field: "message", operator: "regex", value: "(?i)(chassis[\\s_-]?intrusion[^\\n]{0,20}(detect|open|alarm|trigger|assert)|case[\\s_-]?open[^\\n]{0,20}(detect|alarm)|(thunderbolt|\\bDMA\\b|\\bPCIe\\b)[^\\n]{0,40}(unauthori[sz]|unknown[\\s_-]?device|IOMMU[^\\n]{0,20}(off|disabl)|pre-?boot)|\\bBadUSB\\b|(HID|keyboard)[^\\n]{0,30}(enumerat|descriptor)[^\\n]{0,30}(mass[\\s_-]?storage|unexpected|mismatch)|(hardware|firmware)[\\s_-]?implant|\\bevil[\\s_-]?maid\\b|(SPI|BIOS|UEFI)[^\\n]{0,30}(flash|write)[^\\n]{0,30}(unauthori[sz]|outside|unexpected))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Hardware Implant or Evil Maid Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1200"],
  },

  // ── Batch 63: Kubernetes Advanced ────────────────────────────────────────
  {
    name: "Kubernetes Network Policy Bypass",
    description: "Detects attempts to bypass Kubernetes network policies for unauthori[sz]ed lateral movement.",
    ruleType: "pattern_match",
    conditions: [
      // A DENIED flow means the policy worked, which is why neither of the two
      // rules here read one. A bypass leaves two kinds of trace and both are
      // audit events: the policy object removed or loosened, or a pod created
      // that sidesteps the CNI entirely -- hostNetwork puts the container on
      // the node's stack where no NetworkPolicy applies, and a hostPort punches
      // through the same way. Calico and Cilium keep their own policy CRDs, so
      // those names are here beside the built-in one.
      { field: "message", operator: "regex", value: "(?i)(verb[\"'\\s:=]{1,4}\"?(?:delete|patch)[^\\n]{0,90}(?:network|globalnetwork|ciliumnetwork|ciliumclusterwidenetwork)policies|(?:network|ciliumnetwork)policies[^\\n]{0,70}(?:verb|operation)[\"'\\s:=]{1,4}\"?(?:delete|patch)|\"hostNetwork\"[\\s:=]{1,3}true|hostNetwork[\\s:=]{1,3}true[^\\n]{0,60}(?:\\bpod\\b|container|create)|\"hostPort\"[\\s:=]{1,3}[1-9][0-9]{0,4}[^\\n]{0,60}(?:create|\\bpod\\b)|(?:calico|cilium)[^\\n]{0,60}policy[^\\n]{0,40}(?:disabled|removed|bypass))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "Kubernetes Network Policy Bypass Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1599"],
  },

  // ── Batch 64: Cloud IAM Advanced ─────────────────────────────────────────
  {
    name: "AWS IAM Role Chaining for Privilege Escalation",
    description: "Detects chained AssumeRole calls that could indicate privilege escalation.",
    ruleType: "threshold",
    conditions: [
      // Rewritten on real evidence. CloudTrail does not narrate a chain; it records
      // one AssumeRole at a time, and what makes it CHAINING is the caller already
      // being an assumed role -- userIdentity.type=AssumedRole, or a principal arn
      // of arn:aws:sts::<acct>:assumed-role/... issuing sts:AssumeRole. That is a
      // fact present in a single event, which is why it can be matched at all.
      //
      // `AssumeRole` WITHOUT A TRAILING BOUNDARY IS ALSO A PARAMETER NAME.
      // CreateRole carries `assumeRolePolicyDocument`, so any CI runner — which
      // is itself an assumed role, satisfying the other half — counted every
      // role it created toward this window. Terraform creating three roles in
      // ten minutes raised a CRITICAL "IAM Role Chaining Privilege Escalation".
      // Found because a benign decoy written for the root-ARN fix turned up in
      // the threshold-rules-counting-benign-traffic list.
      //
      // `\b` after the token is the whole fix: `assumeRolePolicyDocument` has a
      // word character after "assumeRole" so the boundary fails, while
      // `"eventName":"AssumeRole"` and `sts:AssumeRole` are both followed by
      // punctuation.
      { field: "message", operator: "regex", value: "(?i)(AssumeRole\\b[^\\n]{0,300}\\\"?type\\\"?[\\s:=\\\"]{1,4}AssumedRole|\\\"?type\\\"?[\\s:=\\\"]{1,4}AssumedRole[^\\n]{0,300}(sts:)?AssumeRole\\b|arn:aws:sts::[0-9]{12}:assumed-role[^\\n]{0,240}(sts:)?AssumeRole\\b|role[\\s_-]?chain(ing)?[^\\n]{0,40}(detect|escalat|privilege|abuse))" },
    ],
    ruleLogic: { threshold: 3, groupBy: "sourceIp" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "AWS IAM Role Chaining Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
  },
  {
    name: "AWS IAM PassRole Abuse",
    description: "Detects iam:PassRole being used to escalate privileges by assigning roles to services.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. iam:PassRole is the single most common privilege-escalation
      // path in AWS and it never appears as the words "PassRole escalation" --
      // CloudTrail records the service call that carried it, with the role ARN
      // in the request parameters. So the rule reads the pairing: a role being
      // handed to a compute or job service that will then execute code as that
      // role. RunInstances with an instance profile, CreateFunction with a
      // Lambda execution role, RegisterTaskDefinition, CreateCluster on Glue or
      // SageMaker, PassRole to a CloudFormation service role. Each is
      // legitimate a hundred times a day, which is why the denied and
      // unauthorized forms are matched separately: an AccessDenied on PassRole
      // is somebody finding out which roles they can borrow.
      { field: "message", operator: "regex", value: "(?i)(iam:PassRole|\\bPassRole\\b[^\\n]{0,80}(arn:aws:iam|role[\\s_-]?arn|denied|unauthori[sz])|(RunInstances|CreateFunction20|UpdateFunctionConfiguration|RegisterTaskDefinition|CreateTrainingJob|CreateNotebookInstance|CreateDevEndpoint|CreateStack|CreateDataBrewJob)[^\\n]{0,90}(iamInstanceProfile|roleArn|role_arn|ExecutionRoleArn|ServiceRole)|(AccessDenied|UnauthorizedOperation)[^\\n]{0,60}PassRole)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "AWS IAM PassRole Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
  },
  {
    name: "Azure Managed Identity Token Theft",
    description: "Detects theft or abuse of Azure Managed Identity tokens from IMDS endpoint.",
    ruleType: "pattern_match",
    conditions: [
      // Scoped so it does NOT restate 'Cloud Instance Metadata Service (IMDS) Abuse', which is PROVEN and already owns 169.254.169.254 next to a fetch tool. What that rule does not read is Azure's IDENTITY endpoints: the /metadata/identity/oauth2/token path with a resource, and the App Service and Functions environment pair -- IDENTITY_ENDPOINT with IDENTITY_HEADER, MSI_ENDPOINT with MSI_SECRET -- which is how a compromised function app mints a token without touching the link-local address at all. The header pair matters because reading one without the other is normal SDK behaviour; a process reading BOTH is assembling the request by hand.
      { field: "message", operator: "regex", value: "(?i)(metadata/identity/oauth2/token|\\bIDENTITY_ENDPOINT\\b[^\\n]{0,80}\\bIDENTITY_HEADER\\b|\\bIDENTITY_HEADER\\b[^\\n]{0,80}\\bIDENTITY_ENDPOINT\\b|\\bMSI_ENDPOINT\\b[^\\n]{0,80}\\bMSI_SECRET\\b|\\bMSI_SECRET\\b[^\\n]{0,80}\\bMSI_ENDPOINT\\b|\\bhimds\\b[^\\n]{0,60}(?:token|challenge)|/var/opt/azcmagent/tokens/)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Azure Managed Identity Token Theft Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.005"],
  },
  {
    name: "GCP Service Account Key Exfiltration",
    description: "Detects creation or export of GCP service account keys for exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A GCP audit record names the method, and creating a
      // user-managed service-account key is the one that hands out a credential which
      // never expires and leaves the platform entirely. That method name is the
      // detection; "service account key exfil" is not a phrase GCP writes.
      { field: "message", operator: "regex", value: "(?i)(google\\.iam\\.admin\\.v1\\.CreateServiceAccountKey|iam\\.serviceAccountKeys\\.create|CreateServiceAccountKey[^\\n]{0,200}(serviceAccounts\\/|iam\\.gserviceaccount\\.com)|gcloud[^\\n]{0,40}iam[^\\n]{0,30}service-accounts[^\\n]{0,30}keys[^\\n]{0,20}create|service[\\s_-]?account[\\s_-]?key[^\\n]{0,50}(creat|download|export)[^\\n]{0,60}(external|unusual|off-?hours|first[\\s_-]?time))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "GCP Service Account Key Exfiltration",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },

  // ── Batch 65: Database Advanced ───────────────────────────────────────────
  {
    name: "MongoDB Ransomware Wipe Attack",
    description: "Detects ransomware attacks targeting MongoDB databases with drop and ransom note creation.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The campaign against exposed databases does not
      // encrypt -- it DROPS the data and leaves a collection behind demanding
      // payment for a copy the attacker may never have taken. So the observables are
      // dropDatabase, the ransom collection's own name, and the misconfiguration
      // that made it reachable: authorization off and bindIp on every interface.
      { field: "message", operator: "regex", value: "(?i)((dropDatabase|dropAllUsersFromDatabase)[^\\n]{0,80}(admin|config|local|prod)|READ__?ME[_\\s]?(TO[_\\s]?RECOVER|DB)?\\b[^\\n]{0,60}(recover|restore|bitcoin|\\.onion)|(mongo\\w{0,4}|elasticsearch)[^\\n]{0,60}(ransom|restore[\\s_-]?your[\\s_-]?data|bitcoin|\\.onion)|collection[^\\n]{0,30}(READ_ME|RECOVER|pay_)|(mongodb|mongod)[^\\n]{0,60}(no[\\s_-]?auth|authorization[\\s:=]{1,3}disabled|bindIp[\\s:=]{1,3}0\\.0\\.0\\.0))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "MongoDB Ransomware Wipe Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
  },
  {
    name: "Database Schema Enumeration",
    description: "Detects systematic enumeration of database schemas, tables, and columns.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(information_schema.*tables.*select|select.*table_name.*information_schema|SHOW.*DATABASES|SHOW.*TABLES|sys\\.objects.*select|select.*name.*sysobjects|pg_tables.*select.*all|sqlite_master.*select)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Database Schema Enumeration Detected",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1082"],
  },
  {
    name: "Elasticsearch Unauthorized Index Access",
    description: "Detects unauthori[sz]ed access to sensitive Elasticsearch indices exposing data.",
    ruleType: "pattern_match",
    conditions: [
      // Elasticsearch does not log the word "unauthorised" — an unauthenticated
      // cluster logs a plain 200. The evidence is the shape of the request: a
      // _all/_search with a four-digit size, or an auditor naming the port and
      // the missing authentication.
      { field: "message", operator: "regex", value: "(?i)((elasticsearch|\\bkibana|\\bopensearch)[^\\n]{0,80}(no auth|without auth|\\bunauth|\\banonymous|no authentication)|(:9200|:5601|:9300)[^\\n]{0,60}(\\bpublic|\\binternet|0\\.0\\.0\\.0)|GET\\s+/(_all|_cat/indices|_search)[^\\n]{0,80}\\bsize=\\d{4,}|_all/_search[^\\n]{0,60}\\b\\d{4,}\\b[^\\n]{0,20}document|elasticsearch[^\\n]{0,40}index[^\\n]{0,40}(\\bdump|\\bexfil))" },
      // THE DENIAL IS THE CONTROL WORKING. Measured: `"event.action":
      // "anonymous_access_denied"` on `GET /customers/_search` raised this rule AND
      // its sibling in pack13, two CRITICALs at threshold 1, for a cluster that had
      // just refused an anonymous request correctly — while the record where the
      // cluster GRANTED access to `_anonymous` raised nothing anywhere. An analyst
      // learns to ignore this rule on the properly configured cluster and is then
      // not listening when the open one answers.
      //
      // `Data Store Answered an Unauthenticated Request` takes the grant. The audit
      // actions that name a refusal are excluded here. A BURST of denials is an
      // attacker probing and is worth its own threshold rule; that is not covered
      // today, and is written down rather than approximated by alerting on one.
      { field: "message", operator: "not_regex", value: "(?i)(anonymous_access_denied|authentication_failed|access_denied|run_as_denied)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Elasticsearch Unauthorized Data Exposure",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Redis Unauthenticated Remote Code Execution",
    description: "Detects exploitation of unauthenticated Redis instances for remote code execution.",
    ruleType: "pattern_match",
    conditions: [
      // The commands that turn an open Redis into code execution, not the words an analyst would use to describe one. Redis MONITOR and slowlog quote every argument ("CONFIG" "SET" "dir" "/var/spool/cron"), so each verb tolerates surrounding quotes. MODULE LOAD is bounded to world-writable paths because RedisJSON and RediSearch load legitimately from /usr/lib.
      { field: "message", operator: "regex", value: "(?i)(\"?CONFIG\"?[^\\n]{0,10}\"?SET\"?[^\\n]{0,10}\"?(?:dir|dbfilename)\"?[^\\n]{0,50}(?:/var/spool/cron|/etc/cron|cron\\.d|\\.ssh|authorized_keys|/var/www|htdocs|wwwroot|\\.so\\b|\\.php\\b|\\.jsp\\b)|\"?MODULE\"?[^\\n]{0,8}\"?LOAD\"?[^\\n]{0,60}(?:/tmp/|/dev/shm/|/var/tmp/|exp\\.so|module\\.so|system\\.so)|\"?(?:SLAVEOF|REPLICAOF)\"?[^\\n]{0,80}\"?MODULE\"?[^\\n]{0,8}\"?LOAD\"?|\"?EVAL\"?[^\\n]{0,140}(?:package\\.loadlib|io\\.popen|os\\.execute|ffi\\.load))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Redis Unauthenticated RCE Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Batch 66: Network Protocol Attacks ───────────────────────────────────
  {
    name: "OSPF/EIGRP Route Injection",
    description: "Detects injection of malicious routes into interior routing protocols.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A router does not log "route injection"; it logs an
      // adjacency forming with a neighbour nobody configured, or an authentication
      // mismatch as the attacker's packets fail the key check. The raw facility
      // strings (%OSPF-4-..., %DUAL-5-...) are deliberately NOT matched bare: they
      // cover every ordinary adjacency change on the network, and a routed estate
      // produces those all day.
      { field: "message", operator: "regex", value: "(?i)((OSPF|EIGRP|\\bBGP\\b|\\bRIP\\b|\\bHSRP\\b|\\bVRRP\\b)[^\\n]{0,60}(auth\\w{0,12}[\\s_-]?(fail|mismatch|error|invalid)|neighbou?r[^\\n]{0,30}(unexpected|unauthori[sz]ed|unknown|rogue|unconfigured))|(OSPF|EIGRP)[^\\n]{0,40}(adjacency|neighbou?r)[^\\n]{0,30}(up|form)[^\\n]{0,60}(unexpected|not[\\s_-]?configured|rogue)|route[^\\n]{0,20}(inject|hijack|poison)[^\\n]{0,40}(OSPF|EIGRP|BGP|routing|table)|(\\bLSA\\b|\\bLSU\\b)[^\\n]{0,30}(spoof|forged|inject))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Interior Routing Protocol Route Injection",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1557"],
  },
  {
    name: "IPv6 Rogue Router Advertisement",
    description: "Detects rogue IPv6 router advertisements used for MITM attacks.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch of this rule needed the log to state a CONCLUSION —
      // `.*unauthori[sz]ed`, `.*anomaly`, `.*detect`, `.*exploit`. No device on
      // this protocol describes its own traffic that way, so the rule could
      // not fire on a real estate however the attack went. The reachability
      // audit passed it because a record built from the rule's own conditions
      // contains the verdict word — that is the gap a per-BRANCH sweep closes
      // and a whole-rule one does not.
      //
      // The verdict branches STAY: a product that genuinely does say this is
      // real evidence. What is added is what the protocol actually puts on the
      // wire, so the rule no longer depends on somebody else's conclusion.
      { field: "message", operator: "regex", value: "(?i)(RA[\\s_-]?guard[^\\n]{0,24}(violation|drop|block|bypass)|(icmpv6|icmp6)[^\\n]{0,24}type[\\s\"':=]{0,3}134\\b|router[\\s_-]?advertisement[^\\n]{0,30}(rogue|unexpected|drop|guard|flood)|rogue[^\\n]{0,20}(RA\\b|router[\\s_-]?advertisement)|IPv6[^\\n]{0,20}(SLAAC[^\\n]{0,20}(attack|rogue)|default[\\s_-]?router[^\\n]{0,20}chang)|\\bTHC[\\s_-]?IPv6|\\bfake_router6\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "Rogue IPv6 Router Advertisement Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1557"],
  },

  // ── Batch 67: Endpoint Detection Advanced ────────────────────────────────
  {
    name: "Heaven's Gate 32-to-64 Bit Transition",
    description: "Detects Heaven's Gate technique used to bypass 32-bit security monitoring from 64-bit code.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The technique is a far jump into code segment 0x33,
      // which switches a 32-bit process into 64-bit mode so its syscalls miss the
      // 32-bit hooks an EDR installed. That selector value is the signature, and it
      // appears in EDR telemetry; "heaven.*gate.*detect" appears in write-ups.
      { field: "message", operator: "regex", value: "(?i)(heaven'?s[\\s_-]?gate|(far[\\s_-]?(jmp|call|ret)|\\bretf\\b)[^\\n]{0,40}0x33\\b|\\bcs[\\s:=]{1,3}0x33\\b|Wow64Transition|wow64cpu\\.dll[^\\n]{0,60}(patch|hook|bypass|unhook)|32-?bit[^\\n]{0,30}process[^\\n]{0,40}64-?bit[^\\n]{0,30}(syscall|transition|shellcode))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Heaven's Gate 32-to-64 Bit Transition Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055"],
  },

  // ── Batch 68: Email / Phishing Advanced ──────────────────────────────────
  {
    name: "Phishing Kit Deployment Detected",
    description: "Detects deployment of phishing kits mimicking legitimate services.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(phishing.*kit.*deploy|credential.*harvest.*page.*detect|fake.*login.*page.*microsoft|office365.*phish.*page.*deploy|evilginx.*detect|Modlishka.*detect|GoPhish.*campaign.*detect|phish.*page.*upload.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Phishing Kit Deployment Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.002"],
  },
  {
    name: "Adversary-in-the-Middle Phishing (AiTM)",
    description: "Detects AiTM phishing proxy attacks that steal session cookies bypassing MFA.",
    ruleType: "pattern_match",
    conditions: [
      // Was six `AiTM.*detect` phrasings. Now reads the proxy toolkits by name
      // (evilginx, Modlishka, Muraena, EvilnoVNC) and the identity-side evidence:
      // a session cookie replayed, or a token replay flagged from a different IP.
      // A cookie issued after a successful MFA prompt stays quiet.
      { field: "message", operator: "regex", value: "(?i)(\\bevilginx2?\\b|\\bmodlishka\\b|\\bmuraena\\b|EvilnoVNC|\\bAiTM\\b[^\\n]{0,40}(phish|proxy|session|token)|adversary[\\s_-]?in[\\s_-]?the[\\s_-]?middle|session[\\s_-]?cookie[^\\n]{0,40}(replay|steal|hijack)|token[\\s_-]?replay[^\\n]{0,30}(detect|anomal|different[\\s_-]?IP))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "AiTM Phishing Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557"],
  },
  {
    name: "Someone Reached a Sign-In Page on a Punycode Domain",
    description: "A browser reached a credential-collection page — /login, /owa, /account, a password reset — on a punycode (xn--) host. Punycode is how a domain built from non-ASCII characters is written on the wire, and it is what makes a lookalike domain possible: rnicrosoft, cοrp with a Greek omicron. Browsing an internationalised site is NOT this; the sign-in path is the discriminator, and a business that legitimately uses an internationalised domain will want to tune it.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED: seven chains needing the log to name the technique —
      // `homograph.*domain.*detect`, `punycode.*phishing`, `xn--.*lookalike.*domain`,
      // `homoglyph.*attack.*detect`. A proxy writes the URL. It does not know the
      // domain is a lookalike, and "lookalike" is a comparison against the domains
      // the business actually uses, which this product does not hold.
      //
      // Measured: a real proxy line for `GET https://xn--corp-exampl-8za.com/login`
      // reached nothing in the library, and neither did the DNS query that preceded it.
      //
      // `xn--` IS in the record, which is why the rule is renamed to what it can see.
      // On its own it is not a finding — plenty of the world's web is legitimately
      // internationalised — so the CREDENTIAL PATH carries the weight: somebody was
      // asked for a password by a host whose name is written in punycode. Measured
      // against the benign side too: an IDN homepage, an IDN article page and a static
      // asset on an IDN site all stay quiet, because none of them asks for a password.
      // TWO CONDITIONS RATHER THAN ONE, and the reason is worth recording because it
      // is invisible when it goes wrong. The first draft put the host and the path in
      // a single pattern with a `[^\s"]{0,120}` gap between them. It matched the real
      // proxy line perfectly in a scratch test — and `isSafeRegexShape` REJECTED it,
      // which does not raise an error: the condition is skipped and the rule ships
      // silently dead. The re-probe is what caught it, still MISSing the record it was
      // written for. The nested quantifier `(?:\.[a-z0-9-]{1,40}){1,3}` and the
      // overlapping wander were the rejected parts; flattening the host to one class
      // and splitting the path into its own condition is accepted.
      { field: "message", operator: "regex", value: "(?i)(?:https?://|host[=:\\s]|\\bCONNECT\\s)xn--[a-z0-9.-]{4,80}\\.[a-z]{2,24}\\b" },
      { field: "message", operator: "regex", value: "(?i)/(?:login|signin|sign-in|account|verify|secure|auth|password|reset|owa|sso|portal|wallet|billing|invoice|payment)\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Someone Reached a Sign-In Page on a Punycode Domain",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1583.001"],
  },

  // ── Batch 69: Zero-Day / Exploit Patterns ────────────────────────────────
  {
    name: "ProxyLogon/ProxyShell Exchange Exploitation",
    description: "Detects exploitation of Microsoft Exchange ProxyLogon/ProxyShell vulnerabilities.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. "exchange.*autodiscover.*exploit" needed IIS to
      // diagnose the request it was serving. What IIS actually writes is the URI, and
      // both chains have a distinctive one: ProxyShell smuggles its target through
      // `autodiscover.json?@` and ProxyLogon carries the SSRF in an X-BEResource
      // cookie. The OAB virtual-directory rewrite is how the web shell gets planted.
      { field: "message", operator: "regex", value: "(?i)(CVE-2021-(26855|26857|26858|27065|34473|34523|31207)|\\bProxyLogon\\b|\\bProxyShell\\b|\\bProxyNotShell\\b|autodiscover\\.json\\?@|X-BEResource|X-Rps-CAT|Set-OabVirtualDirectory[^\\n]{0,80}(ExternalUrl|script|eval)|\\/ecp\\/(y|x|t|xx|shell|one)\\.js\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Exchange ProxyLogon/ProxyShell Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Zerologon Exploitation Attempt",
    description: "Detects exploitation of Zerologon (CVE-2020-1472) against domain controllers.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "MS-NRPC Zerologon Exploitation" and
      // "ZeroLogon (CVE-2020-1472) Exploitation" -- three rules for one CVE across
      // two packs. The prose chain here needed a DC log to contain "Zerologon" next
      // to "detect"; no domain controller writes either. What a DC actually emits is
      // 4742 (computer account changed) from an ANONYMOUS LOGON, or the Netlogon RPC
      // calls the exploit makes -- NetrServerAuthenticate3 with an all-zero client
      // challenge, then NetrServerPasswordSet2 to blank the machine password. The
      // not_regex is the reason this rule stayed quiet on a WSUS record reporting
      // that KB4565351 had been APPLIED: the two retired rules both alerted on it,
      // because naming a CVE is what patch reporting does all day.
      { field: "message", operator: "regex", value: "(?i)(CVE-2020-1472|\\bzerologon\\b|NetrServerPasswordSet2?|NetrServerAuthenticate3[^\\n]{0,80}(client[\\s_-]?challenge[\\s:=]{1,3}0{8,}|(null|all[\\s_-]?zero)[\\s_-]?challenge)|netlogon[^\\n]{0,40}zero(ed)?[^\\n]{0,20}(\\biv\\b|bytes|challenge)|(^|\\D)4742\\D[^\\n]{0,240}anonymous[\\s_]?logon|netlogon[^\\n]{0,60}secure[\\s_-]?channel[^\\n]{0,60}(reset|password)[^\\n]{0,60}anonymous)" },
      { field: "message", operator: "not_regex", value: "(?i)((feed|indicator|\\bIOC\\b|signature|ruleset|advisory|bulletin)[^\\n]{0,40}(updat|load|import|sync|refresh|publish)|(patch|hotfix|update)[^\\n]{0,30}(applied|installed|deployed|remediat)|\\bKB[0-9]{6,7}\\b|remediates|vulnerability[\\s_-]?scan)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Zerologon (CVE-2020-1472) Exploitation Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1210"],
  },
  {
    name: "PrintNightmare Exploitation",
    description: "Detects exploitation of PrintNightmare (CVE-2021-1675/34527) Windows Print Spooler vulnerability.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "PrintNightmare Exploit Detection", the same CVE from the same pack.
      // That one was a prose chain and could not fire; this one was already the
      // better rule, so the merge runs this way and only the two branches it lacked
      // are added -- the spooler's own event 808 failure text, and the driver DLL
      // landing in the spool driver store. A merge is a union of CONDITIONS.
      { field: "message", operator: "regex", value: "(?i)(PrintNightmare|CVE-2021-(34527|1675|36958)|cube0x0|spoolsv\\.exe[^\\n]{0,110}(ParentImage|spawn|child)[^\\n]{0,50}(cmd\\.exe|powershell|rundll32|wscript)|(cmd\\.exe|powershell|rundll32)[^\\n]{0,110}(ParentImage|parent)[^\\n]{0,40}spoolsv\\.exe|(Rpc)?(Add|Async)PrinterDriverEx?|spool(er|sv)?[^\\n]{0,40}driver[^\\n]{0,40}(\\\\\\\\|UNC|remote)|(^|\\D)808\\D[^\\n]{0,130}spooler[^\\n]{0,30}failed to load|Point and Print[^\\n]{0,25}(restriction|NoWarning))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "PrintNightmare Exploitation Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1068"],
  },
  {
    name: "Citrix Bleed Session Token Theft",
    description: "Detects exploitation of CVE-2023-4966 Citrix Bleed vulnerability to steal session tokens.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The exploit is an oversized Host header sent to one
      // endpoint, and a web log records the endpoint even when it cannot show the
      // header length -- so the appliance plus that path is the observable. It is
      // paired with the appliance name on purpose: the OpenID discovery path exists
      // on plenty of products, and on its own it is ordinary traffic.
      { field: "message", operator: "regex", value: "(?i)(CVE-2023-4966|\\bCitrix\\s?Bleed\\b|(NetScaler|Citrix[\\s_-]?(ADC|Gateway))[^\\n]{0,80}(\\/oauth\\/idp\\/\\.well-known\\/openid-configuration|session[\\s_-]?(token[\\s_-]?(theft|steal|reuse)|hijack)|memory[\\s_-]?(leak|disclosure))|NSC_AAAC[^\\n]{0,40}(replay|reuse|hijack|from a different))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Citrix Bleed (CVE-2023-4966) Exploitation Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Ivanti Connect Secure Zero-Day",
    description: "Detects exploitation of Ivanti Connect Secure vulnerabilities (CVE-2024-21887/22024).",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The exploit is a request, and a request is what the
      // web tier logs: the auth-bypass path traversal and the command-injection
      // endpoint appear verbatim in access logs. "Ivanti.*command.*inject.*detect"
      // required the appliance to diagnose its own compromise.
      { field: "message", operator: "regex", value: "(?i)(CVE-2023-46805|CVE-2024-21887|CVE-2024-21893|CVE-2024-22024|CVE-2025-0282|\\/api\\/v1\\/totp\\/user-backup-code|\\/api\\/v1\\/license\\/keys-status|\\/api\\/v1\\/configuration\\/users\\/user-roles\\/user-role\\/[^\\n]{0,60};|\\/dana-na\\/[^\\n]{0,70}(\\.\\.[\\/\\\\]|%2e%2e)|(Ivanti|Pulse)[\\s_-]?(Connect|Policy)?[\\s_-]?Secure[^\\n]{0,40}(exploit|compromis|zero[\\s_-]?day|web[\\s_-]?shell))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Ivanti Connect Secure Zero-Day Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Batch 70: Threat Actor TTPs ───────────────────────────────────────────
  {
    name: "APT29 Cozy Bear TTPs Detected",
    description: "Detects tactics, techniques, and procedures associated with APT29 (Cozy Bear/SVR).",
    ruleType: "pattern_match",
    conditions: [
      // The trailing alternatives came in from "Midnight Blizzard Russia-Nexus
      // Credential Attack" (pack12), retired into this rule in 2.1062.0: it was
      // a second enabled threshold-one critical for the same actor, so one
      // SUNBURST detection raised two identical criticals (B52-DET-001). Every
      // indicator it carried that this pattern did not already reach is folded
      // in here, so the merge costs no coverage — only the duplicate alert.
      // ONE BRANCH CAME OUT, and it was the only generic one.
      // `add…service…principal…credential` matched Azure's own operation name
      // `Add service principal credentials` — which is what an administrator
      // does every time they rotate a client secret. At CRITICAL, naming a
      // nation-state actor, on routine tenant administration. Measured in a
      // probe run against a real Entra audit record, not reasoned about.
      //
      // Everything left is an unambiguous named artefact: the SolarWinds
      // implants, avsvmcloud.com, the campaign names. Those are evidence
      // because only this actor's tooling produces them. A behaviour any
      // tenant admin performs weekly is not, however well it fits the
      // narrative — and `Service Principal / App Registration Abuse` already
      // reads that operation at its own severity.
      { field: "message", operator: "regex", value: "(?i)(\\bsunburst\\b|\\bteardrop\\b|\\bsunspot\\b|\\braindrop\\b|\\benvyscout\\b|\\bbeatdrop\\b|\\bboombox\\b|\\bgoldfish\\b|avsvmcloud\\.com|solarwinds[^\\n]{0,40}orion|\\bapt\\s?29\\b|cozy[^\\n]{0,20}bear|midnight[^\\n]{0,20}blizzard|\\bnobelium\\b|\\.iso\\b[^\\n]{0,120}\\.lnk\\b|\\bunc2452\\b|dark[\\s_-]?halo|\\bmagicweb\\b|\\bfoggyweb\\b|\\bgoldmax\\b|\\bgoldfinder\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Threat Intelligence",
    alertTitle: "APT29 (Cozy Bear) TTPs Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.002"],
  },
  {
    name: "APT41 Activity Detected",
    description: "Detects indicators associated with APT41 (Winnti Group/Barium) activities.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bshadowpad\\b|\\bplugx\\b|\\bmessagetap\\b|\\bpoisonplug\\b|\\bwinnti\\b|\\bcrosswalk\\b|\\bapt\\s?41\\b|double[^\\n]{0,20}dragon|\\bbarium\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Threat Intelligence",
    alertTitle: "APT41 (Winnti) Activity Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Lazarus Group Activity Detected",
    description: "Detects indicators associated with Lazarus Group (HIDDEN COBRA) North Korean APT.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of THREE Lazarus rules. "Lazarus Group Cryptocurrency Attack
      // Pattern" and "Lazarus Group DPRK Financial Attack Pattern" split one
      // actor across two verticals and neither could fire. The union is the name
      // set: the group aliases (HIDDEN COBRA, APT38, BlueNoroff, Andariel) and the
      // malware families (BLINDINGCAN, HOPLIGHT, ELECTRICFISH, Dacls, FASTCash,
      // AppleJeus, TraderTraitor, BeaverTail, InvisibleFerret). `\bLazarus\b`
      // needs a context word, because it is also a personal name.
      { field: "message", operator: "regex", value: "(?i)(\\bLazarus\\b[^\\n]{0,40}(group|malware|campaign|activity|infrastructure|attribut)|HIDDEN[\\s_-]?COBRA|\\bAPT38\\b|\\bBlueNoroff\\b|\\bAndariel\\b|BLINDINGCAN|HOPLIGHT|ELECTRICFISH|\\bDacls\\b|FASTCash|AppleJeus|TraderTraitor|BeaverTail|InvisibleFerret|Operation[\\s_-]?Dream[\\s_-]?Job)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Threat Intelligence",
    alertTitle: "Lazarus Group (HIDDEN COBRA) Activity Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "FIN7 Carbanak Activity Detected",
    description: "Detects FIN7/Carbanak financially motivated threat actor indicators.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of THREE rules — "FIN7 Carbanak Payment Card Attack" and "FIN7
      // POS Malware Activity" named the same actor and the same families. Union
      // of all three malware names. GRIFFON is the one that needs qualifying: it
      // is a plausible hostname, so it must sit next to script, implant or
      // backdoor.
      { field: "message", operator: "regex", value: "(?i)(\\bFIN7\\b|\\bCarbanak\\b|\\bAnunak\\b|BATELEUR|HALFBAKED|PILLOWMINT|BOOSTWRITE|POWERSOURCE|TEXTMATE|\\bGRIFFON\\b[^\\n]{0,30}(script|\\bjs\\b|implant|malware|backdoor))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Threat Intelligence",
    alertTitle: "FIN7/Carbanak Activity Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },
  {
    name: "Sandworm/BlackEnergy Activity Detected",
    description: "Detects Sandworm Team indicators associated with destructive attacks on critical infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch of this rule needed the log to state a CONCLUSION —
      // `.*unauthori[sz]ed`, `.*anomaly`, `.*detect`, `.*exploit`. No device on
      // this protocol describes its own traffic that way, so the rule could
      // not fire on a real estate however the attack went. The reachability
      // audit passed it because a record built from the rule's own conditions
      // contains the verdict word — that is the gap a per-BRANCH sweep closes
      // and a whole-rule one does not.
      //
      // The verdict branches STAY: a product that genuinely does say this is
      // real evidence. What is added is what the protocol actually puts on the
      // wire, so the rule no longer depends on somebody else's conclusion.
      // 2.1124.0 absorbed the two dead Sandworm rules that sat beside this one.
      // Neither contributed a working branch, but between them they named six
      // families this rule did not: the 2022 Ukraine wipers (WhisperGate,
      // HermeticWiper, CaddyWiper, Industroyer2) and AcidRain, the Viasat modem
      // wiper. Those are the group's most recent work and the reason to keep the
      // list growing rather than freeze it at the 2015-2018 material.
      { field: "message", operator: "regex", value: "(?i)(\\bSandworm\\b|BlackEnergy|Industroyer2?|CRASHOVERRIDE|\\bKillDisk\\b|Cyclops[\\s_-]?Blink|VPNFilter|\\bTelebots\\b|\\bGreyEnergy\\b|NotPetya|\\bExPetr\\b|\\bOlympic[\\s_-]?Destroyer|haslo\\.(dat|exe)|\\bTANDIS\\b|Prestige[\\s_-]?ransom|WhisperGate|HermeticWiper|HermeticWizard|CaddyWiper|AcidRain|\\bAcidPour\\b|Voodoo[\\s_-]?Bear|\\bIsaacWiper\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Threat Intelligence",
    alertTitle: "Sandworm/BlackEnergy Destructive Activity Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
  },

  // ── Batch 71: Data Protection / DLP ──────────────────────────────────────
  {
    name: "PII Mass Exfiltration Detected",
    description: "A bulk-export operation (INTO OUTFILE / COPY TO / mysqldump / pg_dump) run against columns holding personal data — the single query that takes the whole table out the door.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "GDPR Data Breach Indicator", a critical prose chain that asked
      // a log line to declare itself a reportable incident. No log line does
      // that -- a breach is a legal characterisation reached afterwards, by a
      // person, from evidence. The evidence is what this rule already reads: a
      // bulk-export MECHANISM in one condition and a regulated COLUMN NAME in
      // the other, both required. Two words came across, data subject and GDPR
      // itself, because a European system labels the record that way where an
      // American one says customer. Naming the regulation in the alert title
      // would be a reporting decision, not a detection one, and the library
      // keeps those apart.
      { field: "message", operator: "regex", value: "(?i)(into\\s+outfile|into\\s+dumpfile|\\bcopy\\b[^\\n]{0,80}\\bto\\b[^\\n]{0,40}(\\bstdout|'|\")|\\bmysqldump\\b|\\bpg_dump(all)?\\b|\\bbcp\\b[^\\n]{0,40}\\bout\\b|\\bsqlcmd\\b[^\\n]{0,40}\\s-o\\s)" },
      { field: "message", operator: "regex", value: "(?i)(\\bssn\\b|social_?security|\\bdate_?of_?birth\\b|\\bdob\\b|card_?number|\\bcardholder\\b|\\bpan\\b|\\bcvv\\b|passport_?(no|number)|\\bpatients?\\b|\\bcustomers?\\b|\\bsubscribers?\\b|\\bmembers?\\b|personal_?(data|info)|data_?subjects?|\\bgdpr\\b|\\bpii\\b|\\bphi\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "PII Mass Exfiltration Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },

  // ── Batch 72: OT/ICS Advanced ─────────────────────────────────────────────
  {
    name: "ICS Protocol Command Injection",
    description: "Detects malicious commands injected into ICS/SCADA protocols like Modbus and DNP3.",
    ruleType: "pattern_match",
    conditions: [
      // Narrowed to match its name. Its Modbus branch matched any write function code
      // and its IEC-104 branch any single command -- both ordinary control traffic,
      // so it alerted at critical on a normal in-baseline coil write. Injection is
      // the claim in the title, so injection vocabulary is now required: a forged,
      // injected, replayed or manipulated command. Anomalous-but-not-forged protocol
      // use is "OT Protocol Anomaly Detected", which now carries its own qualifier.
      // REWRITTEN ONTO WHAT THE RECORD SAYS. An IDS or OT monitor FLAGS the write; it does not use the word injection. A bare Zeek WRITE_SINGLE_COIL is ordinary control traffic and deliberately still does not fire.
      { field: "message", operator: "regex", value: "(?i)((Modbus|DNP3|S7comm|Profinet|IEC[\\s_-]?10[34])[^\\n]{0,60}(inject|forged|spoofed|replay|malicious|manipulat|tamper)|(inject|forged|spoofed|replay|manipulat)\\w{0,4}[^\\n]{0,60}(Modbus|DNP3|S7comm|\\bPLC\\b|\\bRTU\\b)[^\\n]{0,40}(command|write|register|coil)|Unauthori[sz]ed[\\s_-]\\w{0,12}[\\s_-]?Write\\b|(PROTOCOL-SCADA|ET[\\s_]SCADA)[^\\n]{0,70}Write[^\\n]{0,40}(Coil|Register|Request)|control[\\s_-]?code[\\s:=\\\"]{1,4}(LATCH_ON|LATCH_OFF|PULSE_ON))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "ICS Protocol Command Injection Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.002"],
  },
  {
    name: "Historian Database Tampering",
    description: "Detects unauthori[sz]ed modification of OT historian databases storing process data.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A process historian is an append-only record of what
      // the plant did, so the attack is an EDIT of archived values -- which is
      // exactly what these products log, by name, along with the audit trail being
      // switched off or retention cut so the edit cannot be seen afterwards.
      { field: "message", operator: "regex", value: "(?i)((OSIsoft|\\bPI\\s?(Data\\s?Archive|Server|System|Point)|Wonderware|\\bInSQL\\b|Proficy|Historian|Aspen\\s?InfoPlus|Canary\\s?Labs)[^\\n]{0,80}(archive[\\s_-]?edit|value[\\s_-]?(edit|overwrit|delet)|backfill|point[\\s_-]?delet|audit[\\s_-]?trail[\\s_-]?(disabl|clear|purg)|retention[\\s_-]?(chang|reduc))|\\bpiconfig\\b[^\\n]{0,60}(delete|edit)|(historian|archive)[^\\n]{0,50}(record|value|\\btag\\b)[^\\n]{0,40}(modif|overwrit|delet|falsif))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "OT Historian Database Tampering Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },
  {
    name: "PLC Programming Interface Abuse",
    description: "Detects unauthori[sz]ed access to PLC programming interfaces like OPC-UA or DCOM.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten, then narrowed after running it. The first rewrite built this
      // around OPC, on the belief that OPC was the library's gap. It was not:
      // OPC-UA Protocol Exploitation is critical, PROVEN, and already reads
      // SecurityPolicy None, anonymous sessions, port 4840, CreateSession and
      // ActivateSession, rejected certificates and opc.tcp:// URIs. The
      // name-collision audit could not see that -- the two names share no word
      // -- and neither could reading the pack, because the rules live in
      // different files. Running the draft through the pipeline showed both
      // firing on the same line, which is the only check that does not depend
      // on guessing what the neighbour is called. So OPC went to the rule that
      // owns it, and what stays here is the half nothing else holds: the
      // ENGINEERING CHANNEL itself. ISO-TSAP on TCP 102 is the port a Siemens
      // PLC is programmed over, and PG/OP is the connection type an engineering
      // tool asks for. PLC Configuration Change Detected reads what an
      // engineering tool SAYS once connected; this reads an unexpected host
      // opening the connection at all, which is the step before it.
      { field: "message", operator: "regex", value: "(?i)((ISO[\\s_-]?TSAP|\\bPG/OP\\b|\\bCOTP\\b|(dst|dest|destination)?[\\s_]?port[\\s_=:-]{1,3}102\\b)[^\\n]{0,50}(unauthori[sz]|unexpected|unapproved|rogue|scan|not[\\s_-]in[\\s_-](the[\\s_-])?(baseline|allow[\\s_-]?list))|(unauthori[sz]ed|unexpected|rogue)[^\\n]{0,40}(ISO[\\s_-]?TSAP|engineering[\\s_-]?(channel|session|connection))|(programming|engineering)[\\s_-]?(interface|port|channel|workstation)[^\\n]{0,50}(unauthori[sz]|abuse|unexpected|rogue|not[\\s_-]in))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "PLC Programming Interface Abuse Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.002"],
  },

  // ── Batch 73: Insider Threat Indicators ──────────────────────────────────
  // WITHDRAWN: "After-Hours Admin Activity", together with
  // "After-Hours Administrative Activity" in pack10 — two rules, two packs, one
  // claim, and neither could ever have made it. Between them thirteen branches
  // waited for a product to write `after.*hours.*admin.*login`,
  // `3am.*admin.*activity`, `weekend.*admin.*access.*detect`. No system
  // describes its own clock that way: it writes a timestamp, and whether that
  // timestamp is outside business hours is a question about the TENANT, not
  // about the record.
  //
  // The engine cannot answer it yet. `Off-Hours Access to Sensitive Systems`
  // expresses the mechanism honestly — `ruleLogic.timeCondition:
  // "outside_business_hours"` — and ships DISABLED, because that key has no
  // reader in the correlator and at threshold 1 it fired on every info-level
  // login at any hour. That rule is the placeholder for when a per-tenant
  // business-hours gate lands. Two prose rules pretending to the same ability
  // are not a second placeholder; they are a claim of coverage that does not
  // exist.
  {
    name: "Unusual Print Volume - Insider Threat",
    description: "A burst of distinct print jobs from one host in an hour — the paper channel an employee uses when the network egress controls are watching.",
    ruleType: "threshold",
    conditions: [
      // Print servers log individual jobs, never a "volume exceeded" summary:
      // CUPS emits `[Job 4821] Queued on "HP-LaserJet" by "jsmith"`, the Windows
      // print spooler emits event 307 "Document 1234, Report.pdf owned by
      // CORP\\jsmith was printed on …". Counting those jobs is the detection;
      // the old condition waited for a narration line that does not exist, and
      // was typed threshold-1 so even a match would have alerted on one page.
      // Alternatives are spelled out flat rather than factored as
      // `print(ed|ing)?\s+(job|document)`: an optional group nested inside a
      // multi-alternative group trips the ReDoS shape guard, and a guard-rejected
      // pattern compiles to undefined — the rule ships "enabled" and silently
      // never fires. Verified against the guard, not assumed.
      { field: "message", operator: "regex", value: "(?i)(\\[job\\s*\\d+\\]|\\bprint job\\b|\\bprint document\\b|\\bwas printed\\b|\\bprinted on\\b|\\bspooled\\b[^\\n]{0,40}\\bdocument\\b|\\bcupsd\\b[^\\n]{0,60}\\bqueued\\b)" },
    ],
    // 60 jobs an hour from ONE host is roughly a page a minute sustained — well
    // past reading-a-report and into emptying-a-filing-cabinet. Grouped by host
    // rather than counted site-wide so a busy office of ordinary printing cannot
    // add up into an alert.
    // Grouped by SOURCE, so every print job in the company shared the key
    // "cups" and 60 jobs ORG-WIDE filled the window — measured firing on
    // attack-free traffic by tools/bench-threshold-false-positives.ts. A rule
    // titled "Insider Threat" is a claim about ONE person, so it has to count
    // per person. The CUPS parser did not set `user` either (the line says
    // "for user alice", not "user=alice"), which is why the grouping was wrong
    // in a way that still appeared to work — fixed in parseLogLine alongside.
    ruleLogic: { threshold: 60, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Insider Threat",
    alertTitle: "Unusual Print Volume Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Contractor Account Accessing Sensitive Systems",
    description: "Detects contractor or third-party vendor accounts accessing highly sensitive systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(contractor.*access.*sensitive.*system|vendor.*account.*privileged.*access|third.*party.*access.*crown.*jewel|contractor.*admin.*access.*unusual|vendor.*account.*prod.*access|contractor.*PII.*access.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Insider Threat",
    alertTitle: "Contractor Account Sensitive System Access",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.003"],
  },

  // ── Batch 74: Mobile Security ─────────────────────────────────────────────
  {
    name: "MDM Bypass or Unenrollment Detected",
    description: "Detects attempts to bypass or unenroll from Mobile Device Management.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(MDM.*bypass.*detect|device.*unenroll.*unauth|MDM.*profile.*remove.*unauth|MDM.*jailbreak.*bypass|mobile.*policy.*bypass.*MDM|BYOD.*MDM.*remove.*detect|MDM.*compliance.*fail.*jailbreak)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "MDM Bypass or Unenrollment Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1631"],
  },
  {
    name: "Android Sideloading Malware Detected",
    description: "Detects installation of APKs from non-official sources suggesting malware sideloading.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(android.*sideload.*detect|APK.*non.*play.*store.*install|android.*unknown.*source.*install|malicious.*APK.*detect|android.*malware.*sideload|APK.*backdoor.*install.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Android Malware Sideloading Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1476"],
  },
  {
    name: "iOS Jailbreak Detected",
    description: "Detects jailbroken iOS devices accessing corporate resources.",
    ruleType: "pattern_match",
    conditions: [
      // Nearly every branch waited for a product to state a conclusion, so the
      // rule's real coverage was a sliver of what its name promised. What the
      // system actually records is added; the verdict branches stay, because a
      // product that genuinely does say it is real evidence.
      { field: "message", operator: "regex", value: "(?i)(\\bjailbroken\\b|jailbreak[\\s_-]?(detect|bypass|tool|tweak)|\\bCydia\\b|\\bSileo\\b|\\bZebra\\b[^\\n]{0,20}(repo|tweak)|checkra1n|palera1n|\\bunc0ver\\b|\\bTaurine\\b|\\bodyssey\\b[^\\n]{0,20}jail|/private/var/lib/(apt|cydia)|\\bfrida-?server\\b|\\bLiberty[\\s_-]?Lite\\b|\\bShadow\\b[^\\n]{0,20}(jailbreak|detect)|\\bMobileSubstrate\\b|\\bSubstrate\\b[^\\n]{0,16}tweak|\\blibhooker\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Jailbroken iOS Device Accessing Corporate Resources",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1631"],
  },

  // ── Batch 75: Windows Advanced Persistence ────────────────────────────────
  {
    name: "Windows Image File Execution Options Injection",
    description: "Detects IFEO registry modification for debugger-based persistence or execution.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair; both sides were `IFEO.*debugger.*<verdict>` phrasings.
      // IFEO persistence is a registry write and the key path says so: the Image
      // File Execution Options key with a Debugger, GlobalFlag, MonitorProcess or
      // ReportingMode value. Enumerating the key stays quiet.
      { field: "message", operator: "regex", value: "(?i)(Image[\\s_-]?File[\\s_-]?Execution[\\s_-]?Options[^\\n]{0,120}(Debugger|GlobalFlag|MonitorProcess|ReportingMode)|\\bIFEO\\b[^\\n]{0,60}(Debugger|GlobalFlag|MonitorProcess)|SilentProcessExit[^\\n]{0,60}MonitorProcess|Debugger[^\\n]{0,60}Image[\\s_-]?File[\\s_-]?Execution)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Image File Execution Options (IFEO) Injection Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1546.012"],
  },

  // ── Batch 76: Windows Lateral Movement ───────────────────────────────────
  {
    name: "Remote Registry Access for Lateral Movement",
    description: "Detects remote registry access used for reconnaissance or lateral movement.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(remote.*registry.*access.*lateral|\\breg\\b.*query.*remote.*host|regedit.*remote.*connect|WINREG.*remote.*open|\\\\\\\\.*\\\\registry|remote.*SAM.*hive.*access|remote.*SYSTEM.*hive.*access|\\[EventID 5145\\][^\\n]{0,200}share=\\S{0,40}IPC\\$ relativeTarget=winreg\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "Remote Registry Access for Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.002"],
  },

  // ── Batch 77: Linux/Unix Advanced ────────────────────────────────────────
  {
    name: "Linux eBPF Rootkit Activity",
    description: "Detects use of eBPF programs for rootkit-like hiding or keylogging capabilities.",
    ruleType: "pattern_match",
    conditions: [
      // Was `eBPF.*rootkit`. Now reads the loader path an eBPF rootkit has to
      // take: bpftool prog load, a raw bpf(BPF_PROG_LOAD) with a kprobe or socket
      // filter program type, a pin under /sys/fs/bpf — plus BPFDoor and Symbiote
      // by name. Cilium loading programs for pod networking stays quiet, which is
      // why the generic eBPF branch still needs a rootkit verb.
      { field: "message", operator: "regex", value: "(?i)(\\bBPFDoor\\b|\\bSymbiote\\b[^\\n]{0,30}(rootkit|malware|linux)|bpftool[^\\n]{0,40}prog[^\\n]{0,20}load|BPF_PROG_TYPE_(KPROBE|TRACEPOINT|SOCKET_FILTER)|bpf\\([^\\n]{0,20}BPF_PROG_LOAD|\\/sys\\/fs\\/bpf[^\\n]{0,40}(pin|obj)|eBPF[^\\n]{0,40}(rootkit|\\bhid|keylog|backdoor|\\btap\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Linux eBPF Rootkit Activity Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1014"],
  },
  {
    name: "Linux Kernel Module Rootkit",
    description: "Detects suspicious kernel module loading that may indicate rootkit installation.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair with "Linux Kernel Module Rootkit Insertion". Reads
      // what a rootkit module actually needs: an unsigned or forced insmod, a
      // module loaded out of /tmp or /dev/shm, a sys_call_table or ftrace hook,
      // and the public LKM rootkits by name. A signed vendor module stays quiet.
      // `module verification failed` and `tainting kernel` are the kernel's OWN
      // wording for an unsigned module, and reading them directly is what the
      // retired rules were reaching for with `modprobe.*unsigned.*module`. Stated
      // cost: a DKMS-built vendor module (nvidia, virtualbox) on a host without
      // the vendor's signing key prints the same line. That is a real alert in a
      // hardened estate and noise in a workstation fleet — tune per tenant, not
      // by weakening the rule, because the kernel says nothing else about it.
      { field: "message", operator: "regex", value: "(?i)((insmod|modprobe)[^\\n]{0,60}(unsigned|unknown|force|\\/tmp\\/|\\/dev\\/shm\\/)|(kernel[\\s_-]?module|\\bLKM\\b)[^\\n]{0,40}(rootkit|hide|hook|unsigned)|(rootkit|hide)[^\\n]{0,40}(kernel[\\s_-]?module|\\bLKM\\b)|(sys_call_table|kallsyms_lookup_name|ftrace_hook)[^\\n]{0,40}(hook|patch|modif)|\\bDiamorphine\\b|\\bReptile\\b[^\\n]{0,20}rootkit|\\bsuterusu\\b|module[\\s_-]?verification[\\s_-]?failed|tainting[\\s_-]?kernel)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Linux Kernel Module Rootkit Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.006"],
  },

  // ── Batch 78: Cryptocurrency / Cryptojacking ──────────────────────────────
  {
    name: "Cryptocurrency Wallet Key Theft",
    description: "Detects attempts to steal cryptocurrency wallet files or private keys.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. Infostealers take FILES, and the file names are
      // fixed: wallet.dat for Bitcoin Core, the UTC-- keystore for Ethereum, and the
      // MetaMask extension id, which is the same on every Chrome install on earth.
      // Each is qualified by a copy or exfiltration verb so that a wallet simply
      // being open raises nothing.
      { field: "message", operator: "regex", value: "(?i)((wallet\\.dat|keystore[\\/\\\\]UTC--|electrum[\\/\\\\]wallets|exodus\\.wallet|nkbihfbeogaeaoehlefnkodbefgpgknn|MetaMask[^\\n]{0,30}(vault|log\\.log))[^\\n]{0,90}(copy|copied|exfil|upload|archiv|staged|TargetFilename|read by)|(copy|xcopy|robocopy|Copy-Item|curl|scp)\\b[^\\n]{0,90}(wallet\\.dat|keystore[\\/\\\\]UTC--|electrum)|(seed[\\s_-]?phrase|mnemonic|private[\\s_-]?key)[^\\n]{0,60}(exfil|upload|posted|sent to|clipboard))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Collection",
    alertTitle: "Cryptocurrency Wallet Key Theft Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1552.001"],
  },

  // ── Batch 79: Threat Hunting Indicators ──────────────────────────────────
  {
    name: "Living-off-the-Land Binaries (LOLBins) Abuse",
    description: "Detects abuse of legitimate Windows binaries (LOLBins) for malicious purposes.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(certutil.*download|mshta.*execute|wscript.*malicious|cmstp.*execute|regsvr32.*remote|msiexec.*remote.*execute|odbcconf.*execute|pcalua.*execute.*cmd|syncappvpublishingserver.*execute|appsyncpublishingserver.*malicious|cmd=[^\\n]{0,60}\\bcertutil\\b[^\\n]{0,80}-urlcache\\b[^\\n]{0,80}https?://)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "LOLBin (Living-off-the-Land Binary) Abuse Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1218"],
  },
  {
    name: "ETW (Event Tracing for Windows) Tampering",
    description: "Detects tampering with ETW to blind security monitoring tools.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten, and given the one branch that survived the retirement of
      // "Security Tool Tampering Detected". That rule was a fourth critical
      // echo of three PROVEN ones -- Windows Defender Real-Time Protection
      // Disabled, Windows Defender Exclusion Added and Security Tool Disabled
      // already held every Defender registry value, every -Exclusion cmdlet and
      // every service stop it named. Running it showed all four firing on one
      // line. What none of them held, and what this rule was written for but
      // never matched, is the log channel being switched OFF rather than
      // cleared: wevtutil sl with /e:false, logman stopping an ETW session, the
      // Threat-Intelligence provider unregistered. Clearing a log leaves 1102
      // behind and the library has three rules for it; disabling one leaves
      // nothing at all, which is why an attacker prefers it. EtwEventWrite and
      // NtTraceEvent are the in-process version -- patch those two and the
      // agent keeps running while writing nothing.
      { field: "message", operator: "regex", value: "(?i)(wevtutil[^\\n]{0,60}(sl|set-log)[^\\n]{0,60}/e:\\s?false|logman[^\\n]{0,40}(stop|delete|update)[^\\n]{0,40}-ets\\b|(Set|Remove|Disable)-EtwTraceProvider|(EtwEventWrite|NtTraceEvent|EtwNotificationRegister)[^\\n]{0,30}(patch|hook|bypass|nop|stub)|Microsoft-Windows-Threat-Intelligence[^\\n]{0,30}(disabl|remov|unregist)|(ETW|event[\\s_-]?tracing)[^\\n]{0,40}(tamper|disabl|bypass|patch|unhook)|(net|sc)[^\\n]{0,8}stop[^\\n]{0,20}\\bEventLog\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "ETW Event Tracing Tampering Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.006"],
  },

  // ── Batch 80: Detection Engineering Quality ───────────────────────────────

  // ── Batch 81: Active Directory Advanced Attacks ──────────────────────────────
  {
    name: "Golden Ticket Attack Detected",
    description: "Detects Golden Ticket creation using forged Kerberos TGTs",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the golden-ticket pair. The absorbed rule matched bare
      // `rubeus` and `ticket.{0,16}encryption.{0,16}0x17` — the second fires on
      // every RC4 service ticket in the estate, so it labelled kerberoasting as a
      // golden ticket. This one is scoped to the TGT: event 4768, krbtgt itself,
      // or the lifetime tell — a ticket good for years rather than hours.
      // Survivor of a pair with "Cached Kerberos Ticket Golden Ticket Indicators",
      // which was rewritten on real evidence in this same release — and firing is
      // what made the duplication visible. Folded in what the retired rule had
      // that this one did not: Rubeus and ticketer.py, a krbtgt password reset,
      // and a lifetime quoted in years rather than a five-digit second count.
      // A normal 10-hour TGT stays quiet.
      { field: "message", operator: "regex", value: "(?i)(golden.?ticket|kerberos::golden(?![^\\n]{0,60}/service[:=])|kerberos::ptt|\\bticketer\\.py|Rubeus[^\\n]{0,30}(golden|ptt|tgtdeleg)|forge[^\\n]{0,12}TGT|krbtgt[^\\n]{0,60}(\\bhash|\\babuse|\\bforg|\\bimpersonat|password[^\\n]{0,20}reset)|\\b4768\\b[^\\n]{0,60}Kerberos[^\\n]{0,200}0x(17|1f)|ticket[^\\n]{0,20}lifetime[^\\n]{0,20}[1-9]\\d{4,}|(\\bTGT\\b|ticket)[^\\n]{0,40}lifetime[^\\n]{0,30}[0-9]{2,}\\s{0,2}(year|month)|4768[^\\n]{0,40}from[^\\n]{0,20}non.DC)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Golden Ticket Attack - Kerberos TGT Forgery",
    mitreTactics: ["TA0004", "TA0008"],
    mitreTechniqueIds: ["T1558.001"],
  },

  // ── Batch 82: Container/Docker Security ──────────────────────────────────────
  {
    name: "Container Runtime Escape Detected",
    description: "Detects container escape attempts via runtime vulnerabilities",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair with "Container Breakout via CVE Exploit", which was
      // rewritten on real evidence earlier in this same release — and firing is
      // what exposed the duplication, as it has all session. This rule was
      // already the broader of the two; folded in the two things it lacked,
      // CVE-2022-0492 and the Leaky Vessels name.
      // Folded in what "Container Escape Attempt Detected" had that this did not:
      // /proc/1/root, --pid host, and a bind mount of /proc. The containerd-shim
      // branch was dropped to make room under the 500-char cap — it is already
      // covered by the generic container-escape alternative.
      // THE RUNTIME lane. Its twin, 'Namespace Escape on Linux', holds the
      // kernel-primitive lane (cgroup release_agent, unshare, /proc/1/root) and
      // excludes this lane's tokens, so a line carrying both raises ONE alert —
      // the more specific one. The split is not cosmetic: the two lanes together
      // exceed the 500-character shape limit, and a rejected pattern ships
      // enabled and never runs.
      //
      // THREE BRANCHES WERE REMOVED, and each was firing on ordinary operation
      // at CRITICAL. Confirmed through the live pipeline, not read off:
      //
      //   `/proc/self/exe` matched `runc init /proc/self/exe` — which is how
      //   EVERY container starts. runc re-executes itself through that path by
      //   design. CVE-2019-5736 is about OVERWRITING it, so the write verb is
      //   now required and `/proc/1/root` (reaching into PID 1's filesystem,
      //   which has no benign reading) is kept unconditional.
      //
      //   `cap_sys_admin` and `--pid host` are pod CONFIGURATION properties, not
      //   events. Every privileged pod spec carries them, and node-exporter
      //   legitimately asks for CAP_SYS_ADMIN. They already have a home in
      //   'Kubernetes Privileged Container Deployment', which reads
      //   `host(PID|Network|IPC).*true` and `capabilities.*add.*SYS_ADMIN` and is
      //   mapped to T1610 (deploy a container) rather than T1611 (escape one).
      //   Removing them here costs no coverage; it stops a configuration choice
      //   being reported as a breakout in progress.
      { field: "message", operator: "regex", value: "(?i)(CVE-(?:2019-5736|2020-15257|2022-0185|2022-0492|2024-21626)|leaky[\\s_-]?vessels|runc[^\\n]{0,50}(exploit|overwrit|escape|leaked?[\\s_-]?fd)|(container|docker)[^\\n]{0,24}(escape|breakout)|nsenter[^\\n]{0,40}(--?t(arget)?\\s{0,2}1|--mount|\\bmount\\b)|(overwrit|replac|symlink)[^\\n]{0,30}/proc/self/exe|/proc/self/exe[^\\n]{0,30}(overwrit|replac|symlink)|mount[^\\n]{0,20}--bind[^\\n]{0,20}/proc)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Container Runtime Escape Attempt",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },
  {
    name: "Malicious Container Image Deployed",
    description: "Detects deployment of known malicious or cryptomining container images",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(xmrig.*container|monero.*docker|crypto.*mining.*image|teamtnt.*docker|docker.*pull.*unknown.*registry|container.*malicious.*image|image.*scan.*critical.*vuln.*deploy|unauthori[sz]ed.*registry.*pull|^create [^\\n]{0,400}image=[^\\n ]{0,200}(?:xmrig|kinsing|teamtnt|monero-miner|cpuminer))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Malicious Container Image Deployed",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1610"],
  },

  // ── Batch 83: AWS Advanced Threats ───────────────────────────────────────────
  {
    name: "AWS Lambda Backdoor Created",
    description: "Detects Lambda functions created or modified for persistence or backdoor access",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CreateFunction.*lambda.*backdoor|lambda.*reverse.*shell|AddPermission.*lambda.*AllowAll|lambda.*function.*malicious|UpdateFunctionCode.*obfuscat|lambda.*execution.*role.*admin|lambda.*env.*secret.*inject|UpdateFunctionCode\\w* by arn:aws:iam::\\d{12}:user/[^\\n]{1,120}service=lambda\\.amazonaws\\.com)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "AWS Lambda Backdoor Function Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1546"],
  },

  // ── Batch 84: Azure/Microsoft 365 Advanced Threats ───────────────────────────
  {
    name: "Azure AD Consent Phishing",
    description: "Detects OAuth consent phishing attacks granting malicious app access",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(consent.*phish|oauth.*consent.*malicious|AAD.*consent.*suspicious|\\bAdd\\b.*OAuth.*application.*admin|MicrosoftGraphAPI.*consent.*grant|application.*consent.*all.*users|oauth2PermissionGrant.*AllPrincipals|Consent to application[^\\n]{0,300}Scope:[^\\n\\]]{0,200}(?:Mail\\.(?:Read|Send|ReadWrite)|Files\\.(?:ReadWrite|Read)\\.All|MailboxSettings\\.ReadWrite|Contacts\\.Read))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Azure AD OAuth Consent Phishing Attack",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },
  {
    name: "Microsoft 365 MFA Bypass Detected",
    description: "Detects legacy auth protocols used to bypass MFA in Microsoft 365",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(legacy.*auth.*success|basic.*auth.*m365|IMAP.*auth.*success.*office365|POP3.*auth.*success.*exchange|SMTP.*auth.*bypass.*mfa|legacy.*protocol.*auth.*success|ClientAppUsed.*OtherClients|mfa.*bypass.*legacy|^OK sign-in: [^\\n]{1,200}clientApp=(?:IMAP4|POP3|SMTP|Authenticated SMTP|Exchange ActiveSync|Other clients|MAPI Over HTTP|Exchange Web Services))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Microsoft 365 MFA Bypass via Legacy Auth",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Batch 85: GCP Advanced Threats ───────────────────────────────────────────
  {
    name: "GCP Cloud Functions Backdoor",
    description: "Detects GCP Cloud Functions created or modified for malicious purposes",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cloudfunctions.*create.*admin|gcp.*function.*reverse.*shell|cloudfunctions.*setIamPolicy.*allUsers|gcp.*function.*exfil|google.*cloud.*function.*malicious|cloudfunctions.*invoke.*unauthenticated|function.*deploy.*suspicious|CloudFunctionsService\\.(?:UpdateFunction|CreateFunction)\\b|functions\\.v2\\.FunctionService\\.(?:UpdateFunction|CreateFunction)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "GCP Cloud Function Backdoor Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1546"],
  },
  {
    name: "GCP Logging Sink Deleted",
    description: "Detects deletion of GCP log sinks to evade detection",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DeleteSink.*logging|logging.*sink.*delet|gcp.*logging.*disable|UpdateSink.*exclusion.*all|logging\\.sinks\\.delete|gcp.*audit.*log.*disable|gcp.*log.*export.*delete|ConfigServiceV2\\.DeleteSink\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "GCP Logging Sink Deleted - Detection Evasion",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.008"],
  },

  // ── Batch 86: Ransomware Advanced Patterns ────────────────────────────────────
  {
    name: "Ransomware File Extension Mass Change",
    description: "Detects mass file renaming characteristic of ransomware encryption",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs the one branch of "Cuba Ransomware Indicators" that was an
      // artifact rather than a verdict: the .cuba extension itself, plus
      // COLDDRAW, which is the name of the encryptor that writes it. The rest
      // of that rule was "cuba .* ransomware .* detect", which is a sentence a
      // product writes about a finding, and Known Malware Hash Executed and
      // Named Malware Family Reported by Endpoint Security already read those.
      // Cuba is deliberately NOT in the bare family list on that rule -- it is
      // a country, and a bare match on it would fire on every travel-approval
      // and sanctions-screening log in the estate. Here it is safe because it
      // is anchored to a file extension.
      // THE NAMED-FAMILY LANE. Two generic branches were removed — `mass file
      // rename/encrypt`, and `files renamed ... .locked|.encrypted` — because
      // they are the job of 'Ransomware File Extension Mass Rename', which counts
      // twenty of them before firing. That is the right shape for a generic
      // extension, since `.enc` and `.locked` have innocent uses one at a time;
      // it is the wrong shape for `.lockbit`, where seeing it ONCE is the alert.
      // Carrying both shapes in both rules meant one incident raised two
      // criticals: probed on `412 files renamed to .locked extension`, both
      // matched. Each rule now owns one shape.
      { field: "message", operator: "regex", value: "(?i)(\\bCOLDDRAW\\b|\\.(ryuk|conti|lockbit|revil|darkside|hive|locky|wncry|cerber|phobos|makop|akira|basta|royal|rhysida|cactus|cuba)\\b[^\\n]{0,40}(extension|encrypt|renam)|(extension|encrypt|renam)\\w{0,4}[^\\n]{0,40}\\.(ryuk|conti|lockbit|revil|darkside|hive|akira|basta|cuba)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Ransomware File Encryption Activity Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "Ransomware Network Propagation",
    description: "One machine WROTE to the administrative share of four or more different servers inside ten minutes. That is how ransomware and worms spread across a Windows network: drop the payload on \\\\host\\ADMIN$, start it as a service, repeat. Reaching one admin share is administration and another rule reads it; reaching four in ten minutes is not something an administrator does by hand.",
    ruleType: "threshold",
    conditions: [
      // WHAT THIS REPLACED. Eight branches that each required the log to name
      // the campaign or the conclusion — `ransomware.*smb.*spread`,
      // `wannacry.*spread`, `notpetya.*propagat`, `smb.*mass.*encrypt`. Windows
      // writes none of those words, ever, and the rule stood UNTESTED at
      // CRITICAL with threshold 1.
      //
      // Measured first, which is why this is a FAN-OUT rule and not another
      // pattern: an SMB write to `ADMIN$` already raised `SMB Lateral Movement
      // / Admin Share Access` and a 7045 service install already raised
      // `Windows Service Installed`, both on real lines. The single events are
      // covered. What nothing read was the SPREAD — the same source reaching
      // many different hosts — so that is the whole claim here.
      //
      // Condition 2 requires a WRITE, and that is what keeps this distinct from
      // the rule next door: that one reads admin-share ACCESS at three events
      // from one source, at high. This one reads the payload being PUT there,
      // counted across distinct targets, at critical.
      { field: "message", operator: "regex", value: "(?i)(ADMIN\\$|\\bC\\$|IPC\\$|PSEXESVC)" },
      { field: "message", operator: "regex", value: "(?i)(WriteData|AddFile|WriteAttributes|FileCreate|\\bcopy\\b|\\bcopied\\b|\\bxcopy\\b|PSEXESVC|\\bwrote\\b)" },
    ],
    // THE FAN-OUT, and the two pivots were checked against a real record rather
    // than assumed. A Windows 5145 line names the CLIENT in `Source Address`
    // and is written BY the target server, so on a parsed 5145 event
    // sourceIp = 10.0.0.55 (the spreading machine) and hostname = FS03 (the
    // server being written to) — verified on a real line before this was
    // written, because `hostname` is NOT in SECURITY_LOG_COLUMN_MAP and only
    // resolves through PAYLOAD_FIELD_PATHS' `host.name`. A uniqueField that
    // resolves to "" counts zero forever, which is the failure this repo has
    // already shipped once.
    ruleLogic: { threshold: 4, groupBy: "sourceIp", uniqueField: "hostname" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Ransomware Network Propagation via SMB",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.002"],
  },

  // ── Batch 87: DNS Advanced Threats ───────────────────────────────────────────
  {
    name: "DNS Rebinding Attack",
    description: "Detects DNS rebinding attacks targeting internal resources",
    ruleType: "pattern_match",
    conditions: [
      // Resolvers announce this themselves. dnsmasq logs 'possible DNS-rebind
      // attack detected' word for word, and unbound answers 'reply from
      // upstream is private address' -- both are the protection firing, which
      // is the event worth keeping. nip.io and sslip.io were considered as
      // rebinding vectors and left OUT on purpose: developers use them daily
      // for local TLS and ingress testing, and a rule that pages on those would
      // be retired within a week.
      { field: "message", operator: "regex", value: "(?i)(possible DNS-rebind attack detected|rebind(?:ing)?[\\s_-]?protection[^\\n]{0,40}(?:trigger|block|reject|hit)|reply from upstream is private address|\\b(?:rebind\\.it|1u\\.ms|whonow)\\b|DNS[^\\n]{0,30}rebind\\w{0,4}[^\\n]{0,40}(?:detect|block|attack)|\\bIN\\s{1,3}A\\s{1,3}(?:127\\.0\\.0\\.1|10\\.|192\\.168\\.|169\\.254\\.169\\.254)[^\\n]{0,60}TTL[\\s:=]{1,3}[0-5]\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "DNS Rebinding Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1557"],
  },
  {
    name: "DNS Zone Transfer Unauthorized",
    description: "Detects unauthori[sz]ed DNS zone transfer (AXFR) requests",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AXFR.*request|zone.*transfer.*denied|dns.*axfr.*unauthori[sz]ed|IXFR.*refused|zone.*dump.*attempt|dig.*axfr|nslookup.*ls.*zone|dns.*zone.*transfer.*external)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Unauthorized DNS Zone Transfer Attempt",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1590.002"],
  },
];
