/**
 * ExSIEM Out-of-Box Rules — pack 07 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK07: SeedRule[] = [
  // ── Mobile Security Advanced ──────────────────────────────────────────────
  {
    name: "Android Root Detection Bypass",
    description: "Detects attempts to bypass root detection in corporate Android apps.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Magisk.*root.*hide.*bypass|RootBeer.*bypass.*android|android.*root.*detection.*bypass|Magisk.*DenyList.*bypass|android.*rooted.*corp.*app)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Android Root Detection Bypass on Corporate Device",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1553"],
  },
  {
    name: "iOS Jailbreak Detection Bypass",
    description: "Detects jailbroken iOS devices bypassing corporate MDM jailbreak checks.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(iOS.*jailbreak.*detect.*bypass|Cydia.*bypass.*MDM|jailbroken.*iOS.*corp.*app|shadowsocks.*jailbreak.*bypass|iOS.*jailbreak.*MDM.*enrolled))|(?:(jailbreak.*detection.*bypass|cydia.*substrate.*hook.*detect|iOS.*jailbreak.*bypass.*app|frida.*iOS.*jailbreak.*bypass|liberty.*lite.*bypass|shadow.*jailbreak.*detect.*bypass))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Jailbroken iOS Device Bypassing Corporate Security",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1553","T1629.001"],
  },
  {
    name: "Mobile Device SIM Swap Attack",
    description: "Detects SIM swap attacks targeting corporate user phone numbers for MFA bypass.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SIM.*swap.*attack|SIM.*swap.*MFA.*bypass|carrier.*SIM.*transfer.*fraud|phone.*number.*port.*fraud|SIM.*hijack.*corp.*user)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "SIM Swap Attack - MFA Bypass Risk",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1556.006"],
  },

  // ── Machine Learning & AI Security ────────────────────────────────────────
  {
    name: "Shadow AI Model Deployment",
    description: "Detects unauthorized deployment of AI/ML models without security review.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(shadow.*AI.*model.*deploy|unauthorized.*ML.*model.*prod|unsanctioned.*LLM.*deploy|AI.*model.*deploy.*without.*review|rogue.*AI.*endpoint.*detected)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Shadow AI Model Unauthorized Deployment",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "LLM API Key Abuse - Excessive Token Usage",
    description: "Detects excessive LLM API usage that may indicate API key compromise or automated abuse.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(OpenAI.*API.*token.*excessive|LLM.*token.*usage.*spike|GPT.*API.*abuse.*detect|Anthropic.*API.*key.*misuse|LLM.*quota.*exceed.*unusual)" },
    ],
    ruleLogic: { threshold: 1000, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "LLM API Key Excessive Usage - Possible Compromise",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1496"],
  },
  {
    name: "Training Data Exfiltration via LLM",
    description: "Detects attempts to extract training data or system prompts from LLM-powered applications.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(training.*data.*extract.*LLM|system.*prompt.*leak.*AI|LLM.*training.*data.*theft|repeat.*word.*forever.*extract|ignore.*previous.*instructions.*reveal)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "LLM Training Data Extraction Attempt",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Log Source Health & Coverage ──────────────────────────────────────────
  {
    name: "Log Source Silence - Critical Asset",
    description: "Detects when a critical asset stops sending logs indicating tampering or system failure.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(log.*source.*silent.*critical|critical.*asset.*no.*heartbeat|domain.*controller.*logs.*stopped|firewall.*log.*gap.*detected|log.*collection.*gap.*critical)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Critical Asset Log Source Silence Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.006"],
  },
  {
    name: "Log Forwarding Configuration Changed",
    description: "Detects changes to syslog forwarder or SIEM agent configuration redirecting logs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(syslog.*destination.*changed|rsyslog.*config.*modified|syslog-ng.*forward.*changed|SIEM.*agent.*config.*modified|log.*forward.*destination.*new)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Log Forwarding Configuration Modified",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.006"],
  },
  {
    name: "NTP Time Manipulation Detected",
    description: "Detects unauthorized NTP configuration changes that could affect log timestamp integrity.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(NTP.*server.*changed.*unauth|time.*sync.*disable.*host|timedatectl.*NTP.*disable|w32tm.*config.*change.*suspicious|NTP.*pool.*changed.*unauthorized)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "NTP Configuration Tampered - Log Timestamp Integrity Risk",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Credential Phishing & Harvesting ─────────────────────────────────────
  {
    name: "Evilginx2 Reverse Proxy Phishing",
    description: "Detects Evilginx2-style reverse proxy phishing that steals session cookies bypassing MFA.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(evilginx.*proxy.*phish|session.*cookie.*steal.*proxy|MFA.*bypass.*reverse.*proxy.*phish|AiTM.*session.*cookie.*harvest|session.*token.*phish.*steal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "AiTM Reverse Proxy Phishing - Session Cookie Theft",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557"],
  },
  {
    name: "Kerberoastable Service Account Targeted",
    description: "Detects Kerberoasting attacks requesting TGS tickets for service accounts.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Kerberoast.*TGS.*request|GetSPN.*service.*ticket|(?:^|Event\\s?ID\\D{0,4})4769\\b.*RC4.*encryption|TGS.*request.*service.*account.*multiple|kerberoasting.*attempt)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Kerberoasting Attack - TGS Ticket Harvesting",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1558.003"],
  },

  // ── Office 365 & Microsoft 365 Threats ───────────────────────────────────
  {
    name: "O365 eDiscovery Search by Non-Legal User",
    description: "Detects eDiscovery searches or content searches performed outside of legal/compliance team.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(eDiscovery.*search.*non-legal|content.*search.*unauthorized.*O365|compliance.*portal.*search.*unusual.*user|O365.*SearchQuery.*unauth|Microsoft.*Purview.*eDiscovery.*unusual)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "O365 eDiscovery Search by Unauthorized User",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1114.002"],
  },
  {
    name: "Microsoft Teams External User Data Exfiltration",
    description: "Detects bulk file sharing or data export via Microsoft Teams to external guest users.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Teams.*file.*share.*external.*guest|MS.*Teams.*bulk.*share.*outside|Teams.*channel.*external.*data.*share|Teams.*guest.*file.*mass.*transfer|O365.*Teams.*data.*exfil)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Microsoft Teams Bulk Data Sharing with External Users",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "O365 ATP Safe Links Bypassed",
    description: "Detects attempts to bypass Microsoft Defender for O365 Safe Links protection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Safe.*Links.*bypass.*O365|ATP.*Safe.*Links.*evade|Defender.*O365.*URL.*bypass|safelinks.*microsoft.*bypass|O365.*ATP.*link.*detonation.*bypass)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "O365 ATP Safe Links Protection Bypass Attempt",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Azure AD Connect Sync Service Tampering",
    description: "Detects modifications to Azure AD Connect sync service used for on-premise to cloud bridge.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AADConnect.*sync.*tamper|Azure.*AD.*Connect.*modify|ADSync.*service.*change|AADC.*password.*hash.*sync.*change|Azure.*AD.*Connect.*backdoor)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Azure AD Connect Sync Service Tampering",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1556"],
  },

  // ── Google Workspace Security ──────────────────────────────────────────────
  {
    name: "Google Workspace Super Admin Activity",
    description: "Detects super admin actions in Google Workspace that could affect all users.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Google.*Workspace.*super.*admin.*action|GSuite.*super.*admin.*login|Google.*Admin.*Console.*super.*admin|GWS.*super.*admin.*critical.*change|google.*workspace.*admin.*bulk.*change)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Google Workspace Super Admin Unusual Activity",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098"],
  },
  {
    name: "Google Drive Permissions Shared Externally",
    description: "Detects bulk Google Drive files made shareable with external or public users.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Google.*Drive.*share.*anyone.*link|GDrive.*external.*permission.*bulk|Drive.*public.*link.*mass.*create|Google.*Drive.*exfil.*share|GSuite.*Drive.*external.*share)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user", uniqueField: "file_id" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Google Drive Bulk Files Shared Externally",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.002"],
  },
  {
    name: "Google Workspace OAuth App Installed by User",
    description: "Detects installation of third-party OAuth apps by users that may exfiltrate data.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Google.*Workspace.*OAuth.*app.*install|GSuite.*third.*party.*app.*authorize|GWS.*OAuth.*consent.*suspicious|Google.*app.*script.*install.*unauth|workspace.*marketplace.*install.*flag)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Google Workspace Third-Party OAuth App Installed",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.003"],
  },

  // ── Salesforce & CRM Security ─────────────────────────────────────────────
  {
    name: "Salesforce Bulk API Data Export",
    description: "Detects bulk data exports from Salesforce CRM via Bulk API.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Salesforce.*Bulk.*API.*export|SFDC.*data.*loader.*export|Salesforce.*bulk.*query.*large|CRM.*data.*mass.*export.*salesforce|salesforce.*report.*bulk.*download)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Salesforce CRM Bulk Data Export via API",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
  },
  {
    name: "Salesforce Profile Permission Escalation",
    description: "Detects granting of elevated Salesforce profile permissions to standard users.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Salesforce.*profile.*admin.*grant|SFDC.*permission.*set.*escalate|salesforce.*system.*admin.*profile.*assign|CRM.*profile.*change.*system.*admin|salesforce.*user.*privesc)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Salesforce Profile Permission Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── ERP & Business Application Security ──────────────────────────────────
  {
    name: "SAP Unauthorized RFC Function Call",
    description: "Detects unauthorized Remote Function Call (RFC) executions in SAP systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SAP.*RFC.*unauthorized|SAP.*SM49.*OS.*command|SAP.*STRUST.*certificate.*unauth|SAP.*RFC.*critical.*function.*unauth|SAP.*backdoor.*RFC.*call)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "SAP Unauthorized RFC Function Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "SAP User Master Record Manipulation",
    description: "Detects unauthorized changes to SAP user master records for privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SAP.*SU01.*user.*modify.*unauth|SAP.*profile.*SAP_ALL.*assign|SAP.*user.*master.*change.*critical|SAP.*privilege.*escalation.*user|SAP.*SU10.*mass.*user.*change)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "SAP User Master Record Unauthorized Modification",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Oracle EBS Concurrent Manager Abuse",
    description: "Detects abuse of Oracle E-Business Suite concurrent manager for OS command execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Oracle.*EBS.*concurrent.*manager.*abuse|FNDCPESR.*OS.*command.*exec|Oracle.*FND.*OS.*exec.*unauth|EBS.*concurrent.*request.*exploit|Oracle.*Apps.*OS.*command)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Oracle EBS Concurrent Manager OS Command Abuse",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },

  // ── Security Baseline Drift ───────────────────────────────────────────────
  {
    name: "CIS Benchmark Compliance Drift",
    description: "Detects when systems drift from CIS benchmark security baselines.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CIS.*benchmark.*drift.*detected|security.*baseline.*deviation.*CIS|hardening.*check.*fail.*CIS.*L1|compliance.*scan.*CIS.*fail.*new|baseline.*config.*drift.*security)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "host" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "CIS Security Benchmark Compliance Drift Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "Firewall Rule Change Increases Attack Surface",
    description: "Detects firewall rule changes that open new inbound ports from any source.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(firewall.*rule.*add.*any.*inbound|FW.*rule.*0\\.0\\.0\\.0.*allow.*inbound|firewall.*permit.*any.*new.*rule|ACL.*change.*source.*any.*allow|firewall.*policy.*broadening)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Firewall Rule Added Opening Broad Inbound Access",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1562.004"],
  },
  {
    name: "SSL/TLS Certificate About to Expire on Critical Service",
    description: "Detects SSL/TLS certificates expiring within 14 days on critical services.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SSL.*certificate.*expire.*14.*days|TLS.*cert.*expiry.*critical.*soon|certificate.*expiration.*warning.*14|PKI.*cert.*renewal.*overdue|SSL.*cert.*expire.*production)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Critical Service SSL Certificate Expiring Within 14 Days",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1553.004"],
  },
  {
    name: "Patch Management Overdue Critical Vulnerability",
    description: "Detects systems with critical CVEs unpatched beyond acceptable patch window.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(patch.*overdue.*critical.*CVE|critical.*vulnerability.*unpatched.*30.*days|vuln.*scan.*critical.*SLA.*breach|CVSS.*9.*unpatched.*host|patch.*SLA.*exceeded.*critical)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Critical CVE Patch SLA Exceeded",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Advanced Persistence Mechanisms ──────────────────────────────────────
  {
    name: "WMI Event Subscription for Persistence",
    description: "Detects creation of WMI event subscriptions used for fileless persistence.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(WMI.*event.*subscription.*create|__EventFilter.*__EventConsumer.*bind|CommandLineEventConsumer.*WMI.*new|WMI.*fileless.*persistence|WMIC.*subscription.*suspicious))|(?:(WMI.*EventFilter.*created|__EventFilter.*Name|WMI.*event.*subscription.*persist|persistence.*WMI.*subscription|WMI.*EventConsumer|WMI.*EventFilter.*BotPersist))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "WMI Event Subscription Persistence Mechanism",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1546.003"],
  },
  {
    name: "Port Knocking Sequence Detected",
    description: "Detects port knocking sequences used to covertly activate backdoor services.",
    ruleType: "sequence",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(port.*knock.*sequence|sequential.*closed.*port.*hit|port.*scan.*sequential.*specific|knock.*daemon.*activate|covert.*channel.*port.*knock))|(?:(port.*knock.*sequence|sequential.*port.*probe.*pattern|port.*knock.*open.*rule|firewall.*opened.*knock.*sequence|knockd.*rule.*triggered|single.*packet.*auth.*port))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Port Knocking Covert Channel Sequence Detected",
    mitreTactics: ["TA0011","TA0005"],
    mitreTechniqueIds: ["T1205","T1205.001"],
  },

  // ── Cloud Security Posture ─────────────────────────────────────────────────
  {
    name: "Cloud Resource Deployed in Unauthorized Region",
    description: "Detects cloud resources deployed in regions that violate data residency policies.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cloud.*resource.*deploy.*unauthorized.*region|AWS.*resource.*forbidden.*region|Azure.*deployment.*non-compliant.*region|GCP.*region.*violation.*policy|data.*residency.*violation.*cloud)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Cloud Resource Deployed in Policy-Violating Region",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
  },
  {
    name: "GCP Audit Log Sink Deleted",
    description: "Detects deletion of GCP audit log sinks preventing security team from receiving logs.",
    ruleType: "pattern_match",
    conditions: [
      // GCP writes a methodName, not a sentence: the audit record for this says
      // `google.logging.v2.ConfigServiceV2.DeleteSink` and nothing else. Every
      // branch here wanted the words "GCP" and "sink" and "deleted" in one line,
      // which no Google audit log has ever contained.
      //
      // A log EXCLUSION being created is the quieter half of the same technique
      // and had no coverage at all: the sink survives, so nothing looks deleted,
      // and it simply stops carrying whatever the attacker excluded.
      { field: "message", operator: "regex", value: "(?i)(ConfigServiceV2\\.(\\bDeleteSink|\\bUpdateSink|CreateExclusion|UpdateExclusion|DeleteBucket)|logging\\.googleapis\\.com[^\\n]{0,200}(\\bDeleteSink|CreateExclusion|DeleteBucket)|(\\blogging|\\baudit)[^\\n]{0,20}sink[^\\n]{0,20}(\\bdelete|\\bremove|\\bdisable)|log[^\\n]{0,10}(\\bexport|\\bsink)[^\\n]{0,20}(\\bdeleted|\\bremoved|\\bdisabled)|logging[^\\n]{0,20}exclusion[^\\n]{0,20}(\\bcreated|\\badded))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "GCP Audit Log Export Sink Deleted",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.008"],
  },
  {
    name: "Azure Diagnostic Settings Removed",
    description: "Detects removal of Azure Diagnostic Settings preventing log collection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Azure.*Diagnostic.*Settings.*delete|azure.*monitor.*diagnostic.*remove|Azure.*log.*diagnostic.*disable|Microsoft\\.Insights.*DiagnosticSettings.*delete|azure.*activity.*log.*export.*remove)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Azure Diagnostic Settings Removed - Log Collection Disrupted",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.008"],
  },

  // ── Supply Chain Intelligence ─────────────────────────────────────────────
  {
    name: "Open Source Package Dependency Confusion",
    description: "Detects dependency confusion attacks where internal package names are squatted on public registries.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(dependency.*confusion.*attack|internal.*package.*public.*registry|npm.*internal.*package.*squatted|pypi.*internal.*name.*conflict|package.*confusion.*supply.*chain)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Dependency Confusion Supply Chain Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.001"],
  },
  {
    name: "Malicious Browser Extension Installed",
    description: "Detects installation of browser extensions from unofficial stores on corporate devices.",
    ruleType: "pattern_match",
    conditions: [
      // A side-loaded extension does not announce itself as malicious. It shows
      // up as a Chrome/Edge Extensions registry key whose `update_url` points at
      // an IP or a throwaway TLD instead of the web store, as a force-install
      // list entry doing the same, or as `--load-extension` on a command line.
      // The web-store update_url every normal extension carries stays quiet.
      { field: "message", operator: "regex", value: "(?i)((\\bChrome|\\bEdge|\\bChromium)[^\\n]{0,60}Extensions\\\\[a-p]{32}[^\\n]{0,40}update_url[^\\n]{0,40}(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|\\.(\\btop|\\bxyz|\\bru|\\btk|\\bcc|\\bsu|\\bpw|\\bgq)\\b)|ExtensionInstallForcelist[^\\n]{0,120}(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|\\.(\\btop|\\bxyz|\\bru|\\btk|\\bcc|\\bsu)\\b)|--load-extension=|(\\bbrowser|\\bChrome|\\bFirefox|\\bEdge)[^\\n]{0,20}(\\bextension|\\baddon|add-on)[^\\n]{0,30}(\\bsideload|side-load|\\bunpacked|developer\\s?mode))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Malicious Browser Extension Installation Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1176"],
  },
  {
    name: "Software Update Mechanism Hijacked",
    description: "Detects tampering with software update mechanisms to deliver malicious updates.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(update.*mechanism.*hijack|software.*update.*server.*spoof|WSUS.*server.*tamper|auto.*update.*binary.*replace|patch.*distribution.*intercept)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Software Update Mechanism Hijacking Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1195.002"],
  },

  // ── Network Traffic Analysis ──────────────────────────────────────────────
  {
    name: "HTTP Header Injection Attack",
    description: "Detects HTTP header injection attacks attempting to manipulate server responses.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HTTP.*header.*inject|CRLF.*injection.*attack|\\\\r\\\\n.*header.*inject|response.*splitting.*CRLF|HTTP.*response.*header.*inject)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Intrusion",
    alertTitle: "HTTP Header Injection (CRLF) Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Protocol Anomaly - Non-Standard Port Usage",
    description: "Detects well-known protocols communicating over non-standard ports for covert channels.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HTTP.*non-standard.*port|SSH.*port.*non.*22.*detect|HTTPS.*port.*unusual|protocol.*mismatch.*port|covert.*channel.*protocol.*port)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Command and Control",
    alertTitle: "Protocol Using Non-Standard Port - Possible Covert Channel",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1571"],
  },
  {
    name: "Low-Volume Periodic Beaconing",
    description: "Detects low-volume periodic outbound connections at regular intervals (C2 beaconing).",
    ruleType: "aggregation",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(beacon.*interval.*detect|periodic.*connection.*external|C2.*beacon.*regular.*interval|outbound.*connection.*periodic.*low|beaconing.*pattern.*detect)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "dst_ip", uniqueField: "src_ip" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Low-Volume Periodic Beaconing Pattern Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "TOR Exit Node Connection Detected",
    description: "Detects connections to or from known TOR exit nodes from corporate networks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(TOR.*exit.*node.*connection|onion.*router.*detect|Tor.*network.*traffic|TOR.*IP.*blocklist.*hit|dark.*web.*TOR.*access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "TOR Network Connection Detected from Corporate Network",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1090.003"],
  },
  {
    name: "Large ICMP Payload Covert Channel",
    description: "Detects large ICMP packets used as covert data exfiltration channels.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ICMP.*large.*payload.*tunnel|ping.*covert.*channel|ICMP.*data.*exfil.*large|ICMP.*payload.*>1500|icmp.*tunnel.*data.*transfer)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "ICMP Covert Channel Data Exfiltration",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048.003"],
  },

  // ── Vulnerability Exploitation - CVE-Specific ─────────────────────────────
  {
    name: "ProxyShell Exchange Server Exploitation (CVE-2021-34473)",
    description: "Detects ProxyShell exploitation chain targeting Microsoft Exchange servers.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ProxyShell.*exploit|CVE-2021-34473.*Exchange|autodiscover.*json.*powershell|Exchange.*EWS.*autodiscover.*mapi.*exploit|Exchange.*webshell.*ProxyShell)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "ProxyShell Exchange Server Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Spring4Shell Exploitation Attempt (CVE-2022-22965)",
    description: "Detects Spring4Shell data binding RCE exploitation in Spring Framework applications.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Spring4Shell.*exploit|CVE-2022-22965.*spring|class\\.module\\.classLoader.*exploit|Spring.*framework.*RCE.*attempt|spring.*data.*binding.*classLoader)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Spring4Shell (CVE-2022-22965) Exploitation Attempt",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Fortinet VPN Authentication Bypass (CVE-2022-40684)",
    description: "Detects exploitation of Fortinet authentication bypass vulnerability.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CVE-2022-40684.*Fortinet|FortiOS.*auth.*bypass.*exploit|Fortinet.*api.*login.*bypass|FortiGate.*REST.*API.*bypass.*auth|FortiOS.*management.*auth.*exploit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Fortinet Authentication Bypass Exploitation (CVE-2022-40684)",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Citrix Bleed Session Hijacking (CVE-2023-4966)",
    description: "Detects Citrix Bleed vulnerability exploitation for session token extraction.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CitrixBleed.*exploit|CVE-2023-4966.*Citrix|Citrix.*NetScaler.*session.*token.*steal|Citrix.*ADC.*memory.*leak.*exploit|Netscaler.*session.*hijack.*bleed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Citrix Bleed Session Token Theft (CVE-2023-4966)",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Ivanti Connect Secure Command Injection (CVE-2023-46805)",
    description: "Detects exploitation of Ivanti Connect Secure authentication bypass and command injection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CVE-2023-46805.*Ivanti|Ivanti.*ConnectSecure.*auth.*bypass|Ivanti.*VPN.*command.*inject|CVE-2024-21887.*Ivanti|Ivanti.*zero.*day.*exploit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Ivanti Connect Secure Zero-Day Exploitation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "ConnectWise ScreenConnect Exploit (CVE-2024-1708/1709)",
    description: "Detects exploitation of ConnectWise ScreenConnect authentication bypass vulnerabilities.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CVE-2024-1709.*ScreenConnect|ConnectWise.*auth.*bypass.*exploit|ScreenConnect.*setup.*endpoint.*exploit|ConnectWise.*RCE.*CVE-2024|ScreenConnect.*path.*traversal.*exploit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "ConnectWise ScreenConnect Authentication Bypass Exploitation",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Advanced Network Attacks ──────────────────────────────────────────────
  {
    name: "ARP Spoofing / Cache Poisoning",
    description: "Detects ARP cache poisoning attacks used for man-in-the-middle interception.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ARP.*spoof.*detect|ARP.*cache.*poison|gratuitous.*ARP.*suspicious|ARP.*flood.*detect|duplicate.*IP.*ARP.*different.*MAC)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_mac" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "ARP Spoofing/Cache Poisoning Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557.002"],
  },
  {
    name: "SSL Stripping Attack Detected",
    description: "Detects SSL stripping attacks downgrading HTTPS connections to HTTP for interception.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SSL.*strip.*attack|HTTPS.*downgrade.*HTTP|HSTS.*bypass.*sslstrip|sslstrip.*tool.*detect|SSL.*stripping.*MitM)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "SSL Stripping Attack - HTTPS Downgrade",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557"],
  },
  {
    name: "Network Packet Injection Attack",
    description: "Detects TCP/IP packet injection attacks used for session hijacking or data manipulation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(TCP.*packet.*inject|session.*hijack.*packet|RST.*inject.*session.*terminate|packet.*forge.*inject|network.*session.*inject.*attack)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Network Packet Injection Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557"],
  },

  // ── Application Security Advanced ────────────────────────────────────────
  {
    name: "Cross-Site Request Forgery (CSRF) Attack",
    description: "Detects CSRF token bypass or missing CSRF protection exploitation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CSRF.*token.*invalid.*request|cross.*site.*request.*forgery|CSRF.*bypass.*detect|Anti-CSRF.*token.*missing.*exploit|XSRF.*token.*manipulation)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Intrusion",
    alertTitle: "CSRF Attack Against Web Application",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1185"],
  },
  {
    name: "DOM-Based XSS Attack",
    description: "Detects DOM-based cross-site scripting attacks that execute in the browser.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DOM.*XSS.*payload|document\\.write.*script.*inject|innerHTML.*XSS.*DOM|location\\.hash.*script.*inject|DOM.*based.*XSS.*detect)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Intrusion",
    alertTitle: "DOM-Based XSS Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1059.007"],
  },
  {
    name: "Mass Assignment Vulnerability Exploited",
    description: "Detects mass assignment / parameter pollution exploitation in REST APIs.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(mass.*assignment.*exploit|parameter.*binding.*attack|isAdmin.*true.*user.*submit|role.*privilege.*mass.*assign|REST.*API.*param.*pollution)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Mass Assignment Vulnerability Exploitation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Endpoint Security Hygiene ─────────────────────────────────────────────
  {
    name: "USB Storage Device Connected to Classified System",
    description: "Detects unauthorized USB storage device connections on classified or restricted systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(USB.*storage.*restricted.*system|removable.*media.*classified|USB.*drive.*insert.*high.*security|DLP.*USB.*block.*classified|endpoint.*USB.*policy.*violation)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "USB Storage Connected to Restricted/Classified System",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1052.001"],
  },
  {
    name: "Bluetooth Device Pairing on Corporate Asset",
    description: "Detects new Bluetooth device pairing on corporate endpoints, potential exfil vector.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(bluetooth.*pair.*corp.*device|BT.*device.*new.*pair.*endpoint|bluetooth.*file.*transfer.*corp|OBEX.*bluetooth.*data.*transfer|corp.*laptop.*bluetooth.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "New Bluetooth Device Paired on Corporate Endpoint",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1011"],
  },
  {
    name: "Screen Capture Tool Execution",
    description: "Detects execution of screen capture or recording tools on corporate endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(screen.*capture.*tool.*exec|OBS.*recording.*corp.*device|screenshot.*bulk.*capture|screen.*record.*sensitive.*app|keylogger.*screen.*capture.*detect)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "Screen Capture Tool Executed on Corporate Device",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1113"],
  },

  // ── Threat Intelligence - APT Campaigns ──────────────────────────────────
  {
    name: "Volt Typhoon Living-Off-the-Land Activity",
    description: "Detects Volt Typhoon (Chinese APT) LOL techniques targeting US critical infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(netsh\\s+interface\\s+portproxy\\s+add|netsh\\s+.*portproxy.*v4tov4|\\bfrpc?\\.exe\\b|ntdsutil.*ifm|wmic\\s+process\\s+call\\s+create|reg\\s+save\\s+hklm\\\\sam|volt.*typhoon|VANGUARD.*PANDA|netsh.*portproxy.*lolbas|wmic.*process.*call.*create.*volt|living.*off.*land.*critical.*infra|ntdsutil.*snapshot.*dc|manage-bde.*unusual|volt.*typhoon.*TTP|ntdsutil.*\\bifm\\b|reg\\s+save\\s+hklm|bronze.*silhouette.*detect|china.*nexus.*LOL.*critical.*infra|volt.*typhoon.*SOHO.*router|volt.*typhoon.*wmic.*recon)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Volt Typhoon (Chinese APT) TTP Activity Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218"],
  },
  {
    name: "BlackCat/ALPHV Ransomware Precursor",
    description: "Detects BlackCat/ALPHV ransomware precursor activities before encryption phase.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(BlackCat.*ransomware.*detect|ALPHV.*precursor|BlackCat.*Rust.*binary|alphv.*data.*exfil.*pre-encrypt|BlackCat.*AD.*recon.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "BlackCat/ALPHV Ransomware Precursor Activity",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },
  {
    name: "Royal Ransomware Network Discovery",
    description: "Detects Royal ransomware group reconnaissance and network discovery activities.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Royal.*ransomware.*detect|Royal.*Qakbot.*delivery|Royal.*Cobalt.*Strike.*discover|royal.*net.*view.*enum|Royal.*RDP.*lateral.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Reconnaissance",
    alertTitle: "Royal Ransomware Network Discovery Activity",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1046"],
  },

  // ── DevSecOps Pipeline Security ───────────────────────────────────────────
  {
    name: "Secrets in Container Image Layer",
    description: "Detects secrets or credentials embedded in Docker container image layers.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(container.*image.*secret.*detect|Docker.*layer.*credential.*scan|image.*build.*hardcoded.*secret|container.*scan.*password.*found|trivy.*secret.*image.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Secrets Embedded in Container Image Layer",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "SAST Finding - Critical Code Vulnerability",
    description: "Detects critical SAST findings for SQL injection, command injection, or path traversal in code.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SAST.*critical.*SQLi.*finding|SAST.*command.*injection.*detect|static.*analysis.*critical.*vuln|code.*scan.*critical.*injection|SAST.*path.*traversal.*critical)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "SAST Critical Code Vulnerability Found in Build",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Container SBOM Vulnerability Exceeds Threshold",
    description: "A container image scan reporting many DISTINCT critical/high CVEs — the image is shipping a known-vulnerable dependency set, not a single accepted finding.",
    ruleType: "threshold",
    conditions: [
      // Scanners report one line per finding — trivy: `acme/api:1.4.2 CRITICAL:
      // CVE-2024-21626 runc`, grype and clair the same shape. None of them emits
      // a "threshold exceeded" summary, which is what the old condition looked
      // for, so the rule matched nothing. Counting DISTINCT CVE ids is the whole
      // point of the word "Threshold" in the rule's own name.
      { field: "message", operator: "regex", value: "(?i)\\bcve-\\d{4}-\\d{4,7}\\b" },
      { field: "message", operator: "regex", value: "(?i)(\\b(critical|high)\\b|severity\\s*[=:]\\s*(\\bcritical|\\bhigh))" },
    ],
    // Distinct CVE ids, so a scanner that re-reports the same finding on every
    // build cannot inflate the count into an alert on its own.
    ruleLogic: { threshold: 10, groupBy: "source", uniqueField: "cve" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Container Image Critical CVE Threshold Exceeded",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.002"],
  },

  // ── Identity Governance ────────────────────────────────────────────────────
  {
    name: "Orphaned Account - No Owner for 90 Days",
    description: "Detects service or user accounts with no identified owner active for 90+ days.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(orphaned.*account.*90.*days|no.*owner.*account.*active|unowned.*service.*account.*active|IGA.*orphan.*account.*detect|account.*no.*manager.*active)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Orphaned Account Detected - No Owner for 90+ Days",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Excessive Failed Role Certification",
    description: "Detects access certification campaigns with high failure/exception rates indicating rubber-stamping.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(access.*certification.*exception.*high|role.*recert.*rubber.*stamp|IGA.*certification.*bulk.*approve|access.*review.*mass.*approve.*unreviewed|certification.*campaign.*all.*approved)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Access Certification Rubber Stamping Pattern Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Hybrid Cloud Attacks ───────────────────────────────────────────────────
  {
    name: "On-Premise to Cloud Pivot via Hybrid Identity",
    description: "Detects attackers pivoting from on-prem AD to cloud via synchronized hybrid identity.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(on-prem.*to.*cloud.*pivot|hybrid.*identity.*lateral.*move|AD.*to.*AAD.*pivot.*attack|on-premise.*cloud.*sync.*abuse|hybrid.*join.*exploit.*lateral)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Hybrid Identity On-Prem to Cloud Pivot",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1550.001"],
  },
  {
    name: "Cloud Workload Federation Token Abuse",
    description: "Detects abuse of workload identity federation to obtain cloud tokens from non-cloud workloads.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(workload.*identity.*federation.*abuse|OIDC.*federation.*token.*steal|WIF.*token.*misuse|workload.*federation.*external.*abuse|SPIFFE.*SVID.*token.*abuse)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Workload Identity Federation Token Abuse",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.007"],
  },

  // ── Healthcare Specific ───────────────────────────────────────────────────
  {
    name: "EHR System Unauthorized Access - PHI Records",
    description: "Flags a user who opens an anomalous number of distinct patient records in an hour — the volume signature of record snooping.",
    ruleType: "threshold",
    conditions: [
      // These conditions used to demand that the log say `unauthorized`,
      // `snooping` or `non-treating`. No EHR audit trail describes its own
      // records that way: Epic and Cerner log that a chart was opened, not that
      // opening it was wrong. So the rule sat waiting for a verdict its source
      // never emits — and the THRESHOLD, which is the part that actually decides
      // whether access was legitimate, never got a candidate to count.
      //
      // Inverted: match ordinary chart access, and let 30 DISTINCT patient
      // records touched by one user in an hour be the detection. That is the
      // real control — a clinician works a caseload, a snoop works a list.
      //
      // 30/hour is a starting point, not a truth. A triage nurse or a records
      // clerk legitimately clears more; a single-provider clinic clears far
      // fewer. Sites should tune it against their own busiest role before
      // trusting the alert, and `break the glass` is included because an
      // explicit emergency override is worth counting even on its own.
      { field: "message", operator: "regex", value: "(?i)((\\bEHR\\b|\\bEMR\\b|\\bEpic\\b|\\bCerner|PowerChart|Hyperspace|Meditech|Allscripts|athenahealth)[^\\n]{0,40}(\\bpatient|\\bchart|\\brecord|\\bPHI\\b|\\bMRN\\b)[^\\n]{0,24}(\\baccess|\\bview|\\bopen|\\bread|\\bretriev)|(\\bpatient|\\bmedical|\\bhealth)[\\s_-]?record[\\s_-]{0,3}(access|view|open|read)|\\bchart[\\s_-]?(access|view|open)|\\bMRN[\\s_=:-]{1,3}\\d|break[\\s_-]?the[\\s_-]?glass)" },
    ],
    ruleLogic: { threshold: 30, groupBy: "user", uniqueField: "patient_id" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "EHR Bulk Patient Record Access - Possible HIPAA Violation",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Financial Services Specific ───────────────────────────────────────────
  {
    name: "SWIFT Network Unauthorized Transaction",
    description: "Detects unauthorized SWIFT payment messages or modifications to SWIFT Alliance system.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SWIFT.*unauthorized.*message|SWIFT.*MT103.*suspicious|SWIFT.*Alliance.*modify.*unauth|SWIFT.*payment.*unusual.*amount|SWIFT.*network.*attack)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Unauthorized SWIFT Payment Message Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },
  {
    name: "Trading System Price Manipulation",
    description: "Detects potential price manipulation attempts in trading systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(trading.*price.*manipulat|order.*book.*spoof.*detect|wash.*trading.*detect|front.*running.*trading.*alert|market.*manipulation.*pattern)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Trading System Price Manipulation Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },

  // ── Threat Hunting - Behavioral Anomalies ─────────────────────────────────
  {
    name: "User First-Time Access to Sensitive Share",
    description: "Detects a user accessing a sensitive network share for the first time, unusual for their role.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(first.*time.*access.*sensitive.*share|user.*new.*share.*access.*flag|unusual.*share.*access.*first.*time|SMB.*share.*first.*access.*user|network.*share.*new.*user.*access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "User First-Time Access to Sensitive Network Share",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1039"],
  },
  {
    name: "Abnormal Login Time for User",
    description: "Detects login at unusual times (2AM-5AM) for user accounts without overnight job justification.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(login.*unusual.*hour.*2am|auth.*3am.*workstation|logon.*04:.*unusual.*time|user.*login.*nighttime.*anomaly|authentication.*0[23]:.*unusual)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "Abnormal Login Time - Nighttime Authentication",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "User Accessing Unusual Number of Distinct Resources",
    description: "Detects a user accessing far more distinct resources than their historical baseline.",
    ruleType: "aggregation",
    conditions: [
      // Was `event_type equals resource_access` — event_type isn't a field the
      // engine populates, so this never fired. Match resource-access markers in
      // the message instead. (The compiled engine doesn't implement `uniqueField`,
      // so this is a per-user VOLUME threshold — 50 access events/60m — rather than
      // a distinct-resource count; still a meaningful bulk-collection signal.)
      // Same path-vs-action confusion as "High Volume File Download Before
      // Resignation": a bare `download` matched `\Downloads\` in any endpoint
      // file path, inflating this per-user access count with events that are not
      // resource accesses at all.
      { field: "message", operator: "regex", value: "(?i)(resource[_ ]?access|object[_ ]?access|file[_ ]?access|data[_ ]?access|\\bgetobject|\\breadfile|(?<![\\\\/])\\bdownload(?:ed|ing|s)?\\b(?![\\\\/])|\\bretrieve|\\bfile (\\bread|\\bopened|\\baccessed)\\b)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "user", uniqueField: "resource" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "User Accessing Anomalously High Number of Distinct Resources",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Peer Group Outlier - Unusual Application Access",
    description: "Detects a user accessing applications never or rarely used by peers in same department.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(peer.*group.*outlier.*app.*access|UEBA.*peer.*anomaly.*application|user.*access.*rare.*for.*department|behavioral.*outlier.*app.*usage|dept.*peer.*unusual.*resource)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "Peer Group Outlier - Unusual Application Access Pattern",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Anomalous Data Transfer Volume for User",
    description: "Detects data transfer volumes significantly above a user's historical average.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(data.*transfer.*anomaly.*volume|upload.*exceed.*baseline.*user|bandwidth.*anomaly.*user.*spike|user.*data.*egress.*above.*norm|UEBA.*transfer.*volume.*anomaly)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Anomalous Data Transfer Volume Above User Baseline",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },

  // ── Ransomware as a Service (RaaS) ────────────────────────────────────────
  {
    name: "LockBit Ransomware Lateral Spread",
    description: "Detects LockBit ransomware lateral movement using SMB and RDP for propagation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(LockBit.*lateral.*spread|lockbit.*SMB.*propagate|LockBit.*RDP.*spread|lockbit.*worm.*module|LockBit.*ransom.*spread.*internal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "LockBit Ransomware Lateral Propagation Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.002"],
  },
  {
    name: "Cl0p Ransomware Data Theft Before Encryption",
    description: "Detects Cl0p ransomware characteristic data staging and exfiltration before encryption.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Cl0p.*data.*stage.*exfil|clop.*ransomware.*detect|Cl0p.*large.*archive.*exfil|clop.*double.*extortion.*stage|TA505.*Cl0p.*activity)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "Cl0p Ransomware Data Exfiltration Before Encryption",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "Hive Ransomware Veeam Backup Targeting",
    description: "Detects Hive/Play ransomware targeting Veeam backup infrastructure before encryption.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Veeam.*backup.*delete.*ransom|backup.*server.*access.*ransomware|Veeam.*service.*stop.*suspicious|backup.*catalog.*destroy.*ransomware|ransomware.*backup.*target.*Veeam)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Ransomware Targeting Veeam Backup Infrastructure",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490"],
  },

  // ── Threat Detection - Command Line Analysis ──────────────────────────────
  {
    name: "Obfuscated PowerShell with String Concatenation",
    description: "Detects highly obfuscated PowerShell commands using string concatenation to evade detection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(powershell.*['\"]\\+['\"].*['\"]\\+['\"].*exec|ps1.*concat.*obfusc|powershell.*char.*join.*exec|iex.*'.*'\\s*\\+\\s*'.*'|invoke.*expression.*concat.*obfusc)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Highly Obfuscated PowerShell Command Execution",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027.010"],
  },
  {
    name: "Suspicious Child Process of Document Application",
    description: "Detects suspicious child processes spawned from Office applications (macro execution).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(winword.*child.*cmd|excel.*spawn.*powershell|office.*macro.*wscript|msword.*child.*process.*suspicious|excel.*spawn.*cmd\\.exe)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Suspicious Child Process from Office Application",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1566.001"],
  },
  {
    name: "Unsigned Binary Executed from Temp Directory",
    description: "Detects unsigned executables running from temp directories indicating dropped malware.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(unsigned.*binary.*\\\\Temp\\\\|exe.*run.*%TEMP%.*unsigned|unsigned.*\\\\AppData.*Temp.*exec|no.*signature.*temp.*directory.*run|unsigned.*executable.*temp.*drop)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Unsigned Binary Executed from Temp Directory",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204.002"],
  },

  // ── Cloud Application Security ────────────────────────────────────────────
  {
    name: "Zendesk/ServiceNow Admin Privilege Abuse",
    description: "Detects unusual admin actions in helpdesk platforms to access customer data.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Zendesk.*admin.*bulk.*ticket.*view|ServiceNow.*admin.*data.*export.*unusual|helpdesk.*admin.*customer.*PII.*access|support.*platform.*bulk.*access.*admin|ITSM.*admin.*unusual.*data.*access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Helpdesk Platform Admin Unusual Data Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Okta Admin Console Mass User Deactivation",
    description: "Detects bulk user deactivation in Okta which could indicate destructive attack.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Okta.*user.*deactivate.*bulk|Okta.*mass.*disable.*account|Okta.*suspend.*users.*mass|Okta.*admin.*destroy.*users|Okta.*bulk.*deactivation)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "admin_user" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Okta Bulk User Deactivation - Possible Destructive Attack",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1531"],
  },
  {
    name: "Slack/Teams Message Data Exfiltration",
    description: "Detects bulk message export or API access to Slack/Teams message history.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Slack.*history.*bulk.*export|Slack.*API.*message.*harvest|Teams.*message.*archive.*export.*bulk|Slack.*token.*conversation.*read.*mass|messaging.*platform.*data.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Bulk Message History Exfiltration from Collaboration Platform",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "GitHub Organization Settings Weakened",
    description: "Detects GitHub organization security settings weakened allowing lower security posture.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(GitHub.*org.*2FA.*disabled|GitHub.*org.*IP.*allowlist.*remove|GitHub.*org.*public.*repo.*enable|GitHub.*advanced.*security.*disable|GitHub.*org.*security.*setting.*weaken)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "GitHub Organization Security Settings Weakened",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Geopolitical & Nation-State TTPs ─────────────────────────────────────
  {
    name: "Turla Snake Rootkit Network Indicator",
    description: "Detects Turla Snake rootkit peer-to-peer network infrastructure indicators.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Turla.*Snake.*rootkit|Turla.*Uroburos.*detect|Snake.*P2P.*network.*detect|VENOMOUS.*BEAR.*TTP|Turla.*Carbon.*backdoor|\\buroburos|\\bcomrat\\b|\\bkazuar\\b|\\bepic.?turla\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Command and Control",
    alertTitle: "Turla Snake Rootkit Network Activity Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1071"],
  },
  {
    name: "MuddyWater Spear Phishing Campaign",
    description: "Detects MuddyWater (Iranian APT) spear phishing using macro-laden Office documents.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(MuddyWater.*spear.*phish|TEMP.*ZAGROS.*TTP|STATIC.*KITTEN.*detect|MuddyWater.*POWERSTATS.*backdoor|Iranian.*APT.*MuddyWater|\\bpowerstats|\\bmori\\s?agent\\b|screenconnect\\.clientservice|\\bsyncro\\b.*install)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "MuddyWater Iranian APT Spear Phishing Activity",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.001"],
  },

  // ── Deception Technology Integration ──────────────────────────────────────
  {
    name: "Honeypot Service Accessed",
    description: "Detects any access to internal honeypot services indicating attacker presence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(honeypot.*accessed|canary.*token.*triggered|deception.*service.*hit|honeynet.*connection.*detect|canary.*alert.*internal.*access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Internal Honeypot Service Accessed - Attacker Detected",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1046"],
  },
  {
    name: "Honey Credential Used in Authentication",
    description: "Detects use of honey credentials (fake passwords seeded in decoy files) for authentication.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(honey.*credential.*auth.*attempt|canary.*password.*used|decoy.*credential.*login|honey.*token.*auth.*trigger|deception.*credential.*authentication)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Honey Credential Used - Active Credential Theft Confirmed",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Canary File Accessed - Data Exfiltration Alert",
    description: "Detects access to canary/honey files placed in sensitive directories to detect exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(canary.*file.*accessed|honey.*file.*open.*detect|decoy.*document.*access|canary.*doc.*read.*trigger|deception.*file.*open.*alert)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Canary/Honey File Accessed - Possible Data Theft",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1005"],
  },

  // ── Advanced Endpoint Threats ─────────────────────────────────────────────
  {
    name: "Hardware Keylogger Detected",
    description: "Detects indicators of hardware keylogger devices attached to endpoints.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(hardware.*keylogger.*detect|USB.*keylogger.*insert|PS2.*keylogger.*detect|HID.*device.*unusual.*keystroke|keyboard.*intercept.*hardware)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Hardware Keylogger Device Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1056.001"],
  },
  {
    name: "Evil Maid Attack - Physical Disk Access",
    description: "Detects indicators of evil maid attacks involving unauthorized physical disk access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(evil.*maid.*attack|physical.*disk.*boot.*unauth|cold.*boot.*attack.*detect|disk.*accessed.*unauth.*physical|boot.*media.*unauthorized.*disk)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Evil Maid Physical Attack Indicators Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1542"],
  },
  {
    name: "Peripheral Firmware Attack",
    description: "Detects potential attacks targeting peripheral firmware (keyboard, mouse, NIC).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(peripheral.*firmware.*attack|HID.*firmware.*flash.*unauth|NIC.*firmware.*modified|USB.*device.*firmware.*replace|keyboard.*firmware.*tamper)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Peripheral Device Firmware Attack Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1542"],
  },

  // ── Security Operations Center (SOC) Metrics ──────────────────────────────
  {
    name: "Mean Time to Detect Threshold Exceeded",
    description: "Triggers when a high-severity alert has been open without acknowledgment beyond SLA.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(MTTD.*SLA.*exceeded|alert.*unacknowledged.*hours.*high|critical.*alert.*unresponded.*SLA|SOC.*SLA.*breach.*critical|detection.*response.*SLA.*fail)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "Critical Alert SLA Response Time Exceeded",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498"],
  },
  {
    name: "False Positive Tuning Alert Storm",
    description: "Detects alert storms indicating a rule generating excessive false positives needing tuning.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(alert.*storm.*rule.*false.*positive|rule.*alert.*storm.*high.*volume|SIEM.*rule.*excessive.*alert|alert.*volume.*spike.*same.*rule|SOC.*alert.*fatigue.*detect)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "source" },
    timeWindowMinutes: 60,
    outputSeverity: "low",
    outputCategory: "Policy Violation",
    alertTitle: "Alert Storm Detected - Rule Tuning Required",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498"],
  },

  // ── Kubernetes Security - Advanced ────────────────────────────────────────
  {
    name: "K8s Node Service Account Token Misuse",
    description: "Detects misuse of Kubernetes node-level service account tokens for API access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(node.*service.*account.*API.*misuse|k8s.*node.*token.*unusual.*call|system:node.*access.*secrets|node.*SA.*privilege.*escalate|kubelet.*node.*token.*abuse)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Kubernetes Node Service Account Token Misuse",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1552.007"],
  },
  {
    name: "Kubernetes API Server Anonymous Access",
    description: "Detects anonymous access to the Kubernetes API server indicating misconfiguration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(k8s.*api.*anonymous.*access|kubernetes.*--anonymous-auth.*true|system:anonymous.*API.*call|k8s.*unauthenticated.*API.*request|kubernetes.*anonymous.*endpoint.*hit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Kubernetes API Server Anonymous Access Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Pod Created with Host IPC Namespace",
    description: "Detects pods requesting host IPC namespace access for container escape.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(pod.*hostIPC.*true|k8s.*pod.*host.*ipc.*access|kubernetes.*hostIPC.*security.*risk|container.*IPC.*host.*namespace|pod.*spec.*hostIPC.*enable)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Kubernetes Pod Requesting Host IPC Namespace",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },

  // ── Data Exfiltration Techniques ──────────────────────────────────────────
  {
    name: "Exfiltration via Slack Webhook",
    description: "Detects data exfiltration using Slack incoming webhooks as outbound channel.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(slack.*webhook.*data.*send|Slack.*incoming.*webhook.*exfil|hooks\\.slack\\.com.*data.*post|Slack.*webhook.*file.*upload.*suspicious|slack.*webhook.*C2.*use)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Data Exfiltration via Slack Webhook",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567"],
  },
  {
    name: "Data Exfiltration via Paste Site",
    description: "Detects corporate data posted to public paste sites (Pastebin, GitHub Gists).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(pastebin.*upload.*corporate|paste.*site.*data.*exfil|github.*gist.*sensitive.*post|hastebin.*corp.*data.*upload|paste.*site.*credential.*post)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Corporate Data Posted to Public Paste Site",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567"],
  },
  {
    name: "Exfiltration via FTP to External Server",
    description: "Detects FTP uploads to external servers indicating data exfiltration.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(FTP.*upload.*external|ftp.*PUT.*external.*server|FTP.*STOR.*large.*external|FTP.*data.*transfer.*exfil|ftp.*upload.*corp.*data)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "FTP Data Exfiltration to External Server",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048.003"],
  },
  {
    name: "Exfiltration via Email Attachment Chain",
    description: "Detects pattern of sensitive file access followed by email attachment of same file.",
    ruleType: "sequence",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sensitive.*file.*access.*read|confidential.*document.*open)" },
      { field: "message", operator: "regex", value: "(?i)(email.*attachment.*send.*external|file.*attach.*email.*outbound)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Sensitive File Access Followed by Email Exfiltration",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },

  // ── Cloud IAM Advanced ────────────────────────────────────────────────────
  {
    name: "AWS IAM AccessKey Created for Root Account",
    description: "Detects creation of access keys for the AWS root account, violating security best practices.",
    ruleType: "pattern_match",
    conditions: [
      // Every alternative was PROSE — "root account AccessKey create", "AWS root
      // API key created" — phrasings a human writes in a report, not text any
      // AWS log emits. The actual CloudTrail record renders as
      //   CreateAccessKey by arn:aws:iam::111122223333:root
      // which matches none of them: `CreateAccessKey.*root.*account` needs the
      // word "account" AFTER "root", and the account number precedes it. So the
      // one AWS event this critical rule exists for did not fire it. The first
      // alternative below is the real shape — a root ARN (`::<digits>:root`,
      // which `user/root-admin` does not satisfy) on a CreateAccessKey — and the
      // prose forms are kept for upstream products that pre-label the finding.
      { field: "message", operator: "regex", value: "(?i)(createaccesskey[^\\n]{0,160}:root\\b|:root\\b[^\\n]{0,160}createaccesskey|root.*account.*AccessKey.*create|AWS.*root.*API.*key.*created|CreateAccessKey.*root.*account|root.*access.*key.*AWS.*new|AWS.*root.*programmatic.*key)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "AWS Root Account Access Key Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.001"],
  },
  {
    name: "Azure Managed Identity Used from External Network",
    description: "Detects Azure Managed Identity tokens being used from external/unexpected IP ranges.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Managed.*Identity.*external.*IP|Azure.*MSI.*token.*external.*use|VM.*Managed.*Identity.*outside.*Azure|MSI.*credential.*non-Azure.*IP|managed.*identity.*suspicious.*location)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Azure Managed Identity Used from External Network",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.005"],
  },
  {
    name: "GCP Service Account Key Exported",
    description: "Detects export of GCP service account private keys which can enable persistent access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(GCP.*service.*account.*key.*export|CreateServiceAccountKey.*GCP|serviceAccounts.*keys.*create.*external|GCP.*SA.*private.*key.*download|google.*cloud.*sa.*key.*export)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "GCP Service Account Private Key Exported",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.004"],
  },

  // ── Reconnaissance Advanced ────────────────────────────────────────────────
  {
    name: "Shodan/Censys Search for Organization Assets",
    description: "Detects references to Shodan or Censys reconnaissance of organization's external assets.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(shodan.*org.*search|censys.*company.*recon|shodan.*IP.*org.*scan|attack.*surface.*shodan.*detect|external.*recon.*shodan.*censys)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Internet Reconnaissance of Organization Assets via Shodan/Censys",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1596"],
  },
  {
    name: "LinkedIn OSINT Employee Enumeration",
    description: "Detects suspicious LinkedIn scraping that may indicate social engineering target research.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(LinkedIn.*employee.*scrape|OSINT.*LinkedIn.*enumerate|social.*media.*employee.*recon|LinkedIn.*company.*employee.*harvest|target.*research.*LinkedIn.*bulk)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "low",
    outputCategory: "Reconnaissance",
    alertTitle: "LinkedIn OSINT Employee Enumeration Activity",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1591.004"],
  },
  {
    name: "Web Application Directory Enumeration",
    description: "Detects automated directory enumeration tools like gobuster or dirbuster against web apps.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(gobuster.*dir.*scan|dirbuster.*enumerate|ffuf.*directory.*fuzz|wfuzz.*path.*enumerate|web.*path.*enumerate.*404.*rapid)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Web Application Directory Enumeration Attack",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.003"],
  },
  {
    name: "SSL Certificate Transparency Log Monitoring",
    description: "Detects new SSL certificates issued for company domains via CT log monitoring (subdomain takeover prep).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CT.*log.*new.*cert.*company.*domain|certificate.*transparency.*new.*subdomain|SSL.*cert.*issued.*company.*domain.*new|CT.*log.*monitor.*unexpected.*cert|new.*certificate.*company.*brand.*CT)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "New SSL Certificate Issued for Company Domain via CT Logs",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1596.001"],
  },

  // ── Endpoint Telemetry - Process Behavior ─────────────────────────────────
  {
    name: "Process Spawned from Unusual Parent",
    description: "Detects processes spawned from unexpected parent processes indicating malware execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(explorer\\.exe.*spawn.*powershell.*unusual|svchost.*spawn.*cmd.*suspicious|services\\.exe.*spawn.*unusual.*child|system.*spawn.*unknown.*process|unusual.*parent.*child.*process.*chain)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Process Spawned from Unusual Parent Process",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "High CPU Usage by Unknown Process",
    description: "Detects unknown processes consuming high CPU, possible crypto miner or exploit activity.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(unknown.*process.*high.*CPU|random.*process.*name.*CPU.*spike|process.*cpu.*95.*unknown|suspicious.*binary.*cpu.*high|new.*process.*cpu.*consume.*high)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "host" },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Impact",
    alertTitle: "Unknown Process High CPU Usage - Possible Miner/Exploit",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1496"],
  },
  {
    name: "Registry Key Deleted for Defense Evasion",
    description: "Detects deletion of security-related registry keys to weaken endpoint defenses.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(registry.*security.*key.*delete|HKLM.*security.*setting.*removed|reg.*delete.*security.*provider|registry.*AV.*key.*remove|security.*software.*reg.*delete)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Security Registry Key Deleted for Defense Evasion",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1112"],
  },
  {
    name: "Memory Resident Malware - No File on Disk",
    description: "Detects fileless malware indicators running entirely in memory without disk presence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(fileless.*malware.*detect|memory.*resident.*no.*disk|in-memory.*payload.*execute|fileless.*attack.*no.*file|process.*exec.*no.*file.*disk)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Fileless In-Memory Malware Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055"],
  },

  // ── Threat Intelligence Enrichment ────────────────────────────────────────
  {
    name: "Connection to Newly Registered Domain",
    description: "Detects connections to domains registered within the last 30 days, common for phishing/C2.",
    ruleType: "pattern_match",
    conditions: [
      // `domain.*age.*<30.*days` is a literal "<30" — it wanted the characters
      // "<30" in the log line. Umbrella and Zscaler write a CATEGORY ("Newly
      // Registered Domains"), and DNS enrichment writes an age in days; the rule
      // now reads the vendor's own field, with the age bounded to under 30 by the
      // number itself rather than by hoping for a "<" character.
      { field: "message", operator: "regex", value: "(?i)(Newly[\\s_-]?Registered[\\s_-]?Domains?|\\bNRD\\b[^\\n]{0,30}(\\bcategor|\\bblock|\\bmatch)|domain[\\s_-]?age[^\\n]{0,12}\\b([0-9]|[1-2][0-9])\\s*(d\\b|\\bday)|registrar[\\s_-]?created[^\\n]{0,40}levenshtein|levenshtein\\s*=\\s*[1-3]\\b|\\btyposquat|\\bhomoglyph|homograph[^\\n]{0,20}domain|lookalike[^\\n]{0,20}domain)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Command and Control",
    alertTitle: "Connection to Newly Registered Domain",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1583.001"],
  },
  {
    // Nothing in the library saw MFA being switched OFF for a user. The two rules
    // carrying T1556.006 cover conditional-access policy edits and SIM swaps —
    // neither reads the single most direct version of the technique, which Entra
    // logs as "Disable Strong Authentication" and Okta as
    // user.mfa.factor.deactivate. There is no legitimate reason for MFA to come
    // off an account quietly, so this is threshold 1.
    name: "MFA Requirement Removed from a User Account",
    description: "Detects multi-factor authentication being disabled, deactivated or reset to none for a user — Entra 'Disable Strong Authentication', Okta factor deactivation, or perUserMfaState set to disabled.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((\\bDisable|\\bRemove|\\bDelete)\\s+Strong\\s?Authentication|StrongAuthenticationRequirement[^\\n]{0,60}(\\bDisabled|\\[\\]|\\bnull)|user\\.mfa\\.factor\\.(\\bdeactivate|reset_all)|(\\bdisable|\\bremove|\\brevoke)[^\\n]{0,20}(\\bMFA|two.factor|\\b2FA|multi.factor)[^\\n]{0,30}(\\bfor|\\buser|\\baccount|\\brequire)|perUserMfaState[^\\n]{0,20}disabled|MFA[^\\n]{0,20}(requirement|enforcement)[^\\n]{0,20}(\\bremoved|\\bdisabled|turned off))" },
    ],
    ruleLogic: { threshold: 1, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "MFA Disabled for a User Account",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1556.006"],
  },
  {
    name: "Connection to Bulletproof Hosting Provider",
    description: "Detects connections to ASNs known for bulletproof hosting used by cybercriminals.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(bulletproof.*hosting.*connect|AS.*bulletproof.*TI.*hit|cybercrime.*friendly.*hosting|AS.*known.*criminal.*hosting|bulletproof.*ASN.*connection)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Connection to Bulletproof Hosting Provider",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1583.003"],
  },
  {
    name: "Domain Generation Algorithm Traffic Detected",
    description: "Detects DNS queries to DGA-generated domains used by botnets for C2 resilience.",
    ruleType: "pattern_match",
    conditions: [
      // The consonant bar stays at seven. It was briefly raised to eight
      // because the substring-collision audit reported this rule firing on
      // `srvSSLv3node7.example.com` — but that carrier SPLICES a token into
      // `srv…node7`, manufacturing a consonant run no real hostname has, and
      // any four-consonant token clears eight just as easily. Raising the
      // bar was chasing the audit's artifact, and it costs real coverage:
      // Conficker-style labels sit at exactly seven. The audit now
      // distinguishes a token collision from a shape match instead.
      //
      // This remains a heuristic and is worth saying so: no consonant bar
      // separates generated labels from abbreviation-heavy ones cleanly,
      // which is why the internal-zone negation below carries real weight.
      // Same defect as above — it hunted for the words "domain generation
      // algorithm"/"consonant cluster", i.e. the analysis, not the traffic.
      // Now it tests the actual shape: a run of consonants no human-chosen
      // name has, inside a DNS lookup.
      { field: "message", operator: "regex", value: "(?i)(\\bdns\\b|\\bnamed|\\bquery\\b|\\bresolver|\\bnxdomain)" },
      { field: "message", operator: "regex", value: "(?i)[bcdfghjklmnpqrstvwxz]{7,}" },
      // The 7-consecutive-consonant test is a reasonable entropy proxy and it
      // cannot tell a generated label from an abbreviation-heavy INTERNAL
      // hostname — wkstnprdsql01 has eleven. A DGA callback resolves a public
      // domain by definition, so the private zones are excluded outright.
      { field: "message", operator: "not_regex", value: "(?i)\\.(internal|local|lan|corp|intranet|home\\.arpa|localdomain)\\b" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Domain Generation Algorithm (DGA) Traffic Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1568.002"],
  },
  {
    name: "Passive DNS Similarity to Known Bad Domain",
    description: "Detects homograph or typosquat domain access closely matching known malicious domains.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(homograph.*domain.*access|typosquat.*domain.*hit|lookalike.*domain.*connect|Unicode.*domain.*homoglyph|IDN.*homograph.*phish.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "Homograph/Typosquat Domain Access Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1583.001"],
  },
];
