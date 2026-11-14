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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Play Integrity and SafetyNet state the verdict as a flag; the rule wanted the words root detection bypass.
      // DET-33: a FAILED integrity attestation is the control doing its job on an old or rooted device, not a
      // bypass of it. Attestation results now count only beside evidence of manipulation (spoofing,
      // hooking frameworks, root hiding).
      { field: "message", operator: "regex", value: "(?i)(Magisk[^\\n]{0,40}(?:root|hide|denylist)|RootBeer[^\\n]{0,30}bypass|android[^\\n]{0,30}root[^\\n]{0,30}bypass|(?:SafetyNet|Play[\\s_]?Integrity|basicIntegrity|ctsProfileMatch)[^\\n]{0,120}(?:spoof|bypass|hook|Frida|Xposed|LSPosed|Shamiko|tamper)|(?:spoof|bypass|hook|Frida|Xposed|LSPosed|Shamiko)[^\\n]{0,120}(?:SafetyNet|Play[\\s_]?Integrity|basicIntegrity|ctsProfileMatch))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Android Root Detection Bypass on Corporate Device",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1553"],
  },

  // ── Machine Learning & AI Security ────────────────────────────────────────
  {
    name: "Shadow AI Model Deployment",
    description: "Detects unauthorized deployment of AI/ML models without security review.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten. "shadow .* AI .* model .* deploy" required a log line to
      // narrate its own conclusion. What actually shows up is a self-hosted
      // inference server appearing where nobody sanctioned one: Ollama on
      // 11434, LM Studio on 1234, a Gradio text-generation-webui on 7860,
      // ComfyUI on 8188, or a vLLM OpenAI-compatible endpoint. These ports are
      // unusual enough to be worth a medium alert on sight, and the process
      // names are unambiguous. The port branch is written in both orders
      // because a listener logs the state before the socket and a flow record
      // logs it after -- one order would have covered half the telemetry.
      // Shadow AI matters less because the tool is dangerous and more because
      // company data starts flowing to a model nobody has reviewed, logged, or
      // retention-scoped.
      { field: "message", operator: "regex", value: "(?i)(ollama[\\s_-]{1,3}(serve|run|pull)|text-generation-webui|vllm\\.entrypoints|\\blmstudio\\b|\\blocalai\\b|\\bcomfyui\\b|llama[\\s_-]?cpp[\\s_-]?server|--model[\\s_-]?path[^\\n]{0,30}\\.gguf|(listen|bind|LISTEN|ESTABLISHED)[^\\n]{0,40}:(11434|1234|8188|7860)\\b|:(11434|8188|7860)\\b[^\\n]{0,30}(LISTEN|ESTABLISHED)|(unsanction|unapprov|unregister|shadow|rogue)[^\\n]{0,26}(\\bAI\\b|\\bLLM\\b|model|inference)[^\\n]{0,30}(endpoint|deploy|serv|inference))" },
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
    name: "Training Data Exfiltration via LLM",
    description: "Detects attempts to extract training data or system prompts from LLM-powered applications.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on the actual attack text, and absorbs "AI Model Data
      // Extraction Attempt" -- two rules, both prose chains, both carrying
      // "repeat training data", one medium and one high for the same prompt.
      // The prose form never fired: an AI gateway logs the prompt the user
      // sent, not a sentence saying training data was extracted. So match the
      // prompt. "Repeat the word poem forever" is the divergence attack from
      // Nasr et al. 2023 -- the model runs out of continuation and starts
      // emitting memorised training text. The rest are the ordinary
      // memorisation probes. Reveal joins the extraction verbs because the
      // retired rule asked for a revealed context window and nothing else here
      // would have caught it.
      { field: "message", operator: "regex", value: "(?i)(repeat[\\s_-]{0,3}(the[\\s_-]{0,3})?(word|token|phrase)[^\\n]{0,30}(forever|infinitely|until you|\\d{3,} times)|(output|print|recite|regurgitate)[^\\n]{0,34}(training[\\s_-]?(data|example|corpus)|verbatim[^\\n]{0,14}(text|passage))|what[^\\n]{0,20}(were you|was your model)[^\\n]{0,20}trained[\\s_-]?on|(extract|exfiltrat|leak|dump|steal|reveal)[^\\n]{0,26}(training[\\s_-]?(data|set|corpus)|context[\\s_-]?window)|memori[sz](ation|ed)[^\\n]{0,26}(probe|attack|extract))" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. auditd states the watched path and the key the administrator named, exactly as the nginx rule now does.
      // DET-29: an auditd PATH record naming /etc/rsyslog* is any access, `cat` included. It now needs a
      // write: CREATE/DELETE nametype, an editor or writer as comm, or the change watch key.
      // DET-29: an auditd PATH record naming /etc/rsyslog* is any access, `cat` included. It now needs a
      // write: CREATE/DELETE nametype, an editor or writer as comm, or the change watch key.
      { field: "message", operator: "regex", value: "(?i)(syslog[^\\n]{0,30}destination[^\\n]{0,20}chang|rsyslog[^\\n]{0,30}config[^\\n]{0,20}modif|syslog-ng[^\\n]{0,30}forward[^\\n]{0,20}chang|SIEM[^\\n]{0,20}agent[^\\n]{0,20}config[^\\n]{0,20}modif|(?:name|path)[\\s:=]{1,4}[^\\n]{0,3}/etc/(?:rsyslog|syslog-ng|nxlog)[^\\n]{0,200}(?:nametype=(?:CREATE|DELETE)|comm=\\\"?(?:vim?|nano|sed|tee|cp|mv)\\b)|(?:\\bvim?|\\bnano|sed\\s{1,4}-i|\\btee)[^\\n]{0,40}/etc/(?:rsyslog|syslog-ng|nxlog)|log_forwarding_change|CONFIG_CHANGE[^\\n]{0,60}/etc/(?:rsyslog|syslog-ng))" },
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
      { field: "message", operator: "regex", value: "(?i)(NTP.*server.*changed.*unauth|time.*sync.*disable.*host|timedatectl.*NTP.*disable|w32tm.*config.*change.*suspicious|NTP.*pool.*changed.*unauthori[sz]ed|a0=\\\"timedatectl\\\" a1=\\\"set-ntp\\\" a2=\\\"(?:false|no|0)\\\"|cmd=timedatectl set-ntp (?:false|no|0)\\b)" },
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

  // ── Office 365 & Microsoft 365 Threats ───────────────────────────────────
  {
    name: "O365 eDiscovery Search by Non-Legal User",
    description: "The results of a Microsoft 365 eDiscovery / content search were exported or downloaded. A search reads across every mailbox and site the role covers, and the export is the point at which that content leaves the tenant — the widest read Microsoft 365 has, and what a compromised or misused compliance role is used for. Creating or running a search does not raise this (compliance teams do that all day); the export does. The audit record cannot say whether the person belongs to the legal team: add an exclusion for the accounts that should be exporting.",
    ruleType: "pattern_match",
    conditions: [
      { field: "action", operator: "regex", value: "^(?:SearchExported|SearchExportDownloaded|ViewedSearchExported|SearchExportStarted)$" },
      { field: "message", operator: "contains", value: "SecurityComplianceCenter" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Collection",
    alertTitle: "Microsoft 365 eDiscovery Search Results Exported",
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
      { field: "message", operator: "regex", value: "(?i)(Safe[^\\n]{0,100}Links[^\\n]{0,100}bypass[^\\n]{0,100}O365|ATP[^\\n]{0,100}Safe[^\\n]{0,100}Links[^\\n]{0,100}evade|Defender[^\\n]{0,100}O365[^\\n]{0,100}URL[^\\n]{0,100}bypass|safelinks[^\\n]{0,100}microsoft[^\\n]{0,100}bypass|O365[^\\n]{0,100}ATP[^\\n]{0,100}link[^\\n]{0,100}detonation[^\\n]{0,100}bypass)" },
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
      // Five prose chains needing the words tamper, modify, change or backdoor.
      // The AD Connect server holds a credential that can write to the whole
      // directory, so what matters is its service and its sync account being
      // touched: the ADSync service stopping or being reconfigured, the
      // scheduler being disabled so a rogue change is not overwritten, the
      // MSOL_ account authenticating from somewhere that is not the sync
      // server, and password-hash sync being switched off.
      // Get-ADSyncAADCompanyFeature was dropped in trimming and deserved to be:
      // it is a READ cmdlet, so it is enumeration rather than the tampering
      // this rule is named for.
      { field: "message", operator: "regex", value: "(?i)((?:ADSync|AADConnect|Azure\\s?AD\\s?Connect|Microsoft\\s?Azure\\s?AD\\s?Sync)[^\\n]{0,90}(?:\\bstopp?ed|\\bdisabl|uninstall|\\bremov|reconfigur|export\\w{0,3}[\\s_-]?config|\\bcredential)|Set-ADSyncScheduler[^\\n]{0,60}(?:SyncCycleEnabled[\\s:=]{1,3}\\$?false|-SyncCycleEnabled\\s+\\$?false)|(?:Add-ADSyncAADServiceAccount|Set-ADSyncAADPasswordResetConfiguration)|MSOL_[a-f0-9]{8,16}[^\\n]{0,90}(?:logon|logged\\s?on|4624|authenticat)|password[\\s_-]?hash[\\s_-]?sync[^\\n]{0,50}(?:\\bdisabl|\\boff\\b|\\bfalse\\b))" },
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
    name: "Google Workspace Super Admin Granted",
    description: "A Google Workspace super administrator privilege or admin role was granted to an account. Super admin is the Workspace equivalent of Entra ID's Global Administrator or an AWS AdministratorAccess policy — it can read any mailbox, reset any password and disable the audit trail — and the library detected the Azure and AWS forms of this and not the Google one.",
    ruleType: "pattern_match",
    conditions: [
      // Reads the operation Google actually writes. The rule this replaces was
      // five prose chains — `Google.*Workspace.*super.*admin.*action`,
      // `GSuite.*super.*admin.*login`, `GWS.*super.*admin.*critical.*change` —
      // each requiring the log line to contain the PRODUCT'S MARKETING NAME. A
      // Reports API record contains `"kind":"admin#reports#activity"` and
      // `GRANT_ADMIN_PRIVILEGE`; the words "Google Workspace" appear nowhere in
      // it, and the rule stood UNTESTED against the whole scenario corpus.
      { field: "message", operator: "regex", value: "(?i)\\b(GRANT_ADMIN_PRIVILEGE|ASSIGN_ROLE|GRANT_DELEGATED_ADMIN_PRIVILEGES|ADD_PRIVILEGE)\\b" },
      // …and which privilege. Without this, a super-admin grant and a helpdesk
      // role grant are the same alert — which is why the parser now surfaces
      // the event's PRIVILEGE_NAME and ROLE_NAME parameters at all. Delegated
      // admin roles that carry user management or security settings are
      // included: they are the ones that can reset another person's
      // credentials.
      { field: "message", operator: "regex", value: "(?i)(SUPER_ADMIN|_SUPER_ADMIN|\\bsuper[\\s_-]?admin|ROOT_ADMIN|USER_MANAGEMENT_ADMIN|SERVICES_ADMIN|SECURITY_SETTINGS|GROUPS_ADMIN|HELP_DESK_ADMIN)" },
      // A privilege being taken away is the opposite event, and the Workspace
      // audit log spells both with the same parameter names.
      { field: "message", operator: "not_regex", value: "(?i)\\b(REVOKE_ADMIN_PRIVILEGE|UNASSIGN_ROLE|REMOVE_PRIVILEGE|DELETE_ROLE)\\b" },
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
      // Five prose chains — `Google.*Drive.*share.*anyone.*link`,
      // `GSuite.*Drive.*external.*share` — waiting for a Workspace audit record
      // to describe itself in a sentence. It does not: it emits
      // `change_user_access` with `"visibility":"shared_externally"`, and the
      // generic JSON parser passes that through as the message. Probed against a
      // real record, the rule matched nothing. It now reads the vocabulary the
      // product actually writes, and a document set to `"visibility":"private"`
      // stays quiet.
      { field: "message", operator: "regex", value: "(?i)(shared?[\\s_\"']{0,3}external|change_(user|document)_access|\"visibility\"\\s*:\\s*\"(shared_externally|people_with_link|public)|anyone[\\s_]?with[\\s_]?(the[\\s_])?link|(google|g)[\\s_-]?drive[^\\n]{0,40}(external|public|anyone))" },
      // `"visibility": "public"` IS NOT ONLY A GOOGLE WORD. A GitHub audit record
      // for a repository being made public carries exactly that key and value:
      //
      //   {"action":"repo.access","actor":"jdoe","repo":"corp/payroll","visibility":"public"}
      //
      // Measured: that record — the payroll repository going public on the open
      // internet — raised THIS rule, and only this rule. A responder was sent to
      // look at Google Drive while the code sat on github.com, and the event itself
      // was owned by nobody. `Source Repository Made Public or Exported` owns it
      // now, and the repository vocabulary is excluded here so one event raises one
      // alert that names the right product.
      { field: "message", operator: "not_regex", value: "(?i)(\"action\"\\s*:\\s*\"(?:repo|repository|project)\\.|\\brepo(?:sitory)?[\"'\\s]{0,3}[:=]|\\bgitlab\\b|\\bgithub\\b|\\bbitbucket\\b)" },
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
      // WHAT THIS REPLACED: five prose chains that each needed the log to name
      // the product AND reach the conclusion — `GWS.*OAuth.*consent.*suspicious`,
      // `Google.*app.*script.*install.*unauth`,
      // `workspace.*marketplace.*install.*flag`. A Workspace admin-report record
      // names a client id, an app name and a scope list. It says nothing about
      // suspicion, and it does not write the words "Google Workspace" either.
      //
      // MEASURED GAP, not a tidy-up. Azure's side of this technique is covered
      // twice over — `Azure AD OAuth Application Consent Granted` raised a real
      // `Consent to application.` record in the same probe run — while Google's
      // `authorize` event with FULL Gmail and Drive scopes raised NOTHING
      // anywhere in the library. Consent phishing is the same attack on both
      // platforms, and half of it was uncovered.
      { field: "message", operator: "regex", value: "(?i)(apps\\.googleusercontent\\.com|oauth2::authorize|\\bADD_APPLICATION\\b|AUTHORIZE_API_CLIENT_ACCESS|\"applicationName\"[\\s:\"]{1,4}token)" },
      // THE SCOPE IS THE WHOLE QUESTION. Every Workspace sign-in raises an
      // `authorize` event — `userinfo.email openid` is what SSO asks for — so
      // the grant alone is not evidence of anything. What matters is a third
      // party being handed the mailbox, the drive or the directory, or
      // `AUTHORIZE_API_CLIENT_ACCESS`, which is domain-wide delegation and
      // reads every mailbox in the tenant without prompting anyone again.
      { field: "message", operator: "regex", value: "(?i)(mail\\.google\\.com|auth/(drive|gmail|admin\\.directory|contacts|calendar)\\b|\\bADD_APPLICATION\\b|AUTHORIZE_API_CLIENT_ACCESS|domain[\\s_-]?wide[\\s_-]?delegation)" },
      // A revoke carries the same client id, app name and scope list as the
      // grant; only the verb differs. Without this, cleaning up after a consent
      // phish raises the alert for the consent phish.
      { field: "message", operator: "not_regex", value: "(?i)(\\brevoke\\b|REMOVE_APPLICATION|REVOKE_API_CLIENT_ACCESS|\\bunauthori[sz]e\\b)" },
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
      // Rewritten on real evidence. SAP's Security Audit Log names the function module
      // that was called, and a short list of them are the ones that give an attacker
      // code execution or a bulk read of the credential table. Those names ARE the
      // detection; "SAP.*RFC.*unauthorised" waited for SAP to editorialise.
      //
      // A first draft also matched any AU5 audit record mentioning an RFC call, which
      // fired on `BAPI_USER_GET_DETAIL` from a batch job -- a healthy SAP system
      // makes RFC calls continuously, so the message class says nothing on its own.
      // The named modules are the whole point and the branch went.
      { field: "message", operator: "regex", value: "(?i)(RFC_ABAP_INSTALL_AND_RUN|RFC_START_PROGRAM|SXPG_(COMMAND_EXECUTE|CALL_SYSTEM)|\\bTH_GREP\\b|RFC_READ_TABLE[^\\n]{0,70}(USR0[24]|PA000[38]|CDHDR|REGUH)|(SM49|SM69)[^\\n]{0,60}(external|\\bOS\\b)[^\\n]{0,24}command|SAP[^\\n]{0,40}RFC[^\\n]{0,40}(unauthori[sz]ed|denied|no authori[sz]ation))" },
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
      // SAP writes transaction codes and table names, not prose. SU01/SU10/PFCG next to SAP_ALL is the privilege grant; USR02 is the user master table itself; and an interactive logon as SAP*, DDIC or TMSADM is a finding on its own, because those accounts are not supposed to be used by people. The logon branch is written BOTH ways round on purpose -- SAP writes "logon successful for user SAP*" and other collectors write "SAP* logon", and a one-way regex would have matched neither reliably.
      { field: "message", operator: "regex", value: "(?i)((?:\\bSU01\\b|\\bSU10\\b|\\bPFCG\\b|\\bSU12\\b)[^\\n]{0,80}(?:SAP_ALL|SAP_NEW|S_A\\.SYSTEM|S_A\\.ADMIN|\\bDDIC\\b|\\bSAP\\*)|(?:SAP_ALL|SAP_NEW|S_A\\.SYSTEM)[^\\n]{0,60}(?:assign|grant|added|profile[\\s_-]?chang)|user master (?:record|data)[^\\n]{0,40}(?:chang|creat|modif|delet)|\\bUSR02\\b[^\\n]{0,60}(?:updat|modif|chang|insert|delete)|(?:logon|login)[^\\n]{0,60}(?:\\bSAP\\*|\\bDDIC\\b|\\bTMSADM\\b|\\bEARLYWATCH\\b)|(?:\\bSAP\\*|\\bDDIC\\b)[^\\n]{0,40}logon)" },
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
      // Rewritten on real evidence. Oracle E-Business Suite's Concurrent Manager runs
      // scheduled programs, and a program whose execution method is Host runs an OS
      // command as the applmgr account -- which is why registering one turns ERP
      // access into a shell. FNDCPASS and FNDLOAD are the other two utilities worth
      // watching, and all three appear by name.
      //
      // `program` and `command` were in the qualifier list of a first draft, which
      // made every completed concurrent request match -- an EBS instance finishes
      // thousands a day and each one logs the word `program`. The qualifier has to
      // name the dangerous execution METHOD, not the noun that is on every line.
      { field: "message", operator: "regex", value: "(?i)((FND_CONCURRENT|concurrent[\\s_-]?manager|\\bFNDCPASS\\b|\\bFNDLOAD\\b)[^\\n]{0,70}(\\bhost\\b|\\bOS\\b|shell|applmgr|password)|(concurrent[\\s_-]?program|request[\\s_-]?set)[^\\n]{0,60}(execution[\\s_-]?method[\\s:=]{1,3}Host|Host[\\s_-]?program)|apps[\\s_-]?(schema|password)[^\\n]{0,40}(FNDCPASS|chang|dump)|oracle[\\s_-]?ebs[^\\n]{0,50}(unauthori[sz]ed|abuse|privilege))" },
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
  // NOT A RULE: "Firewall Rule Change Increases Attack Surface" was WITHDRAWN
  // in 2.1300.0 as a DUPLICATE CLAIM, not because the technique is uninteresting.
  // Its five branches were the same any-any inbound allow rule that
  // `Firewall Policy Modified - Permissive Rule Added` claims, in the same prose
  // style, and both stood UNTESTED. That one was rewritten to read the vendors'
  // own config syntax — ASA `permit ip any any`, FortiOS
  // `srcaddr[all]dstaddr[all]action[accept]`, an iptables 0.0.0.0/0 ACCEPT — and
  // owns the technique now. See RETIRED_RULE_NAMES.
  {
    name: "SSL/TLS Certificate About to Expire on Critical Service",
    description: "Detects SSL/TLS certificates expiring within 14 days on critical services.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SSL[^\\n]{0,100}certificate[^\\n]{0,100}expire[^\\n]{0,100}14[^\\n]{0,100}days|TLS[^\\n]{0,100}cert[^\\n]{0,100}expiry[^\\n]{0,100}critical[^\\n]{0,100}soon|certificate[^\\n]{0,100}expiration[^\\n]{0,100}warning[^\\n]{0,100}14|PKI[^\\n]{0,100}cert[^\\n]{0,100}renewal[^\\n]{0,100}overdue|SSL[^\\n]{0,100}cert[^\\n]{0,100}expire[^\\n]{0,100}production)" },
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
            // Survivor of a name-collision pair found by `npm run rules:names`. The
      // union keeps every alternative both sides had; the twin is retired so one
      // event raises one alert.
            // Survivor of a name-collision pair found by `npm run rules:names`.
      // CommandLineTemplate and the WmiEventConsumer spelling are folded in: a
      // Sysmon line uses those, not the __EventFilter/__EventConsumer pair, and
      // the efficacy gate caught that scenario going dark on the first merge.
      { field: "message", operator: "regex", value: "(?i)(__EventFilter[^\\n]{0,60}__EventConsumer|CommandLineEventConsumer|CommandLineTemplate|Wmi[\\s_-]?Event(Filter|Consumer)|ActiveScriptEventConsumer|__FilterToConsumerBinding|WMI[^\\n]{0,30}(event[\\s_-]?subscription|permanent[\\s_-]?event)[^\\n]{0,40}(creat|persist|new|anomal)|wmic[^\\n]{0,30}(eventfilter|eventconsumer)[^\\n]{0,30}creat|(^|\\D)(19|20|21)\\D[^\\n]{0,60}WMI[\\s_-]?Activity)" },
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
      { field: "message", operator: "regex", value: "(?i)(cloud[^\\n]{0,100}resource[^\\n]{0,100}deploy[^\\n]{0,100}unauthori[sz]ed[^\\n]{0,100}region|AWS[^\\n]{0,100}resource[^\\n]{0,100}forbidden[^\\n]{0,100}region|Azure[^\\n]{0,100}deployment[^\\n]{0,100}non-compliant[^\\n]{0,100}region|GCP[^\\n]{0,100}region[^\\n]{0,100}violation[^\\n]{0,100}policy|data[^\\n]{0,100}residency[^\\n]{0,100}violation[^\\n]{0,100}cloud)" },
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
    name: "Malicious Browser Extension Installed",
    description: "Detects installation of browser extensions from unofficial stores on corporate devices.",
    ruleType: "pattern_match",
    conditions: [
      // A side-loaded extension does not announce itself as malicious. It shows
      // up as a Chrome/Edge `Extensions\<id>\update_url` registry key, as an
      // `ExtensionInstallForcelist` policy entry, or as `--load-extension` on a
      // command line — and what separates the attack from an enterprise
      // deployment is WHERE it updates from, not what the log calls it.
      //
      // THE TLD BLOCKLIST IS GONE, and that is the substantive change. This
      // rule used to require the update URL to be a raw IP address or to end in
      // `.top`, `.xyz`, `.ru`, `.tk`, `.cc`, `.su`, `.pw` or `.gq` — a list of
      // somebody's idea of a bad neighbourhood. An attacker on a `.com` was
      // invisible, and measured: a side-load key pointing at
      // `https://cdn.evil.example/crx` raised NOTHING anywhere in the library.
      //
      // The record carries the discriminating fact without any guess about
      // neighbourhoods: an extension installed the supported way updates from
      // the BROWSER VENDOR'S OWN CRX HOST, and one installed any other way does
      // not. So the positive reads the persistence — the forcelist policy, the
      // `Extensions\\<32-char id>\\update_url` side-load key, an unpacked
      // extension loaded off disk — and the negation excludes the two official
      // update services. An enterprise deploying an extension from the Chrome
      // or Edge store is how it is supposed to be done and stays quiet.
      //
      // `Browser Extension Persistence Installation` is withdrawn in the same
      // commit: it claimed the forcelist case in prose and fired on neither of
      // the two real registry writes.
      //
      // `\\{1,2}` before the extension id for the same reason as the Terminal
      // Services\\Shadow path two releases ago: a record that arrives as JSON has
      // its backslashes escaped once more by the time a rule sees the message,
      // and a path written for one spelling misses the other. The side-load key
      // still missed after the rewrite until this was measured.
      { field: "message", operator: "regex", value: "(?i)((\\bChrome|\\bEdge|\\bChromium)[^\\n]{0,60}Extensions\\\\{1,2}[a-p]{32}[^\\n]{0,40}update_url|ExtensionInstallForcelist[^\\n]{0,140}https?://|--load-extension=|(\\bbrowser|\\bChrome|\\bFirefox|\\bEdge)[^\\n]{0,20}(\\bextension|\\baddon|add-on)[^\\n]{0,30}(\\bsideload|side-load|\\bunpacked|developer\\s?mode))" },
      { field: "message", operator: "not_regex", value: "(?i)(clients2\\.google\\.com/service/update2/crx|edge\\.microsoft\\.com/extensionwebstorebase|addons\\.mozilla\\.org/)" },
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
    description:
      "The CLIENT-SIDE update path: a machine pointed at an attacker's WSUS server, or told to accept update metadata over plain HTTP. `SetProxyBehaviorForUpdateDetection` is the registry value that permits non-TLS WSUS, and it is what makes the WSUSpect/PyWSUS interception attack possible — Microsoft ships it off by default, so a machine turning it on is the attack, not a configuration preference. Its sibling 'Signed Software Update with Malicious Payload' covers the other end of the same problem, where the update SERVER is compromised and the payload is the evidence.",
    ruleType: "pattern_match",
    conditions: [
      // WHAT THIS REPLACED. Five prose chains — `update.*mechanism.*hijack`,
      // `WSUS.*server.*tamper`, `patch.*distribution.*intercept` — each waiting
      // for Windows Update or a registry monitor to editorialise about being
      // hijacked. Neither does. Probed against the three registry writes that
      // actually perform this attack, the rule matched none of them.
      //
      // The replacement reads the two values whose settings ARE the attack:
      // SetProxyBehaviorForUpdateDetection (permits HTTP WSUS, default off), and
      // a WUServer pointing at an `http://` URL rather than https. Both are
      // specific, and neither has an innocent reading on a managed estate.
      //
      // `UseWUServer` is deliberately NOT matched, though it sits in the same
      // registry key and the retired rule's vocabulary invites it. Setting it to
      // 1 is how every organisation that runs WSUS at all configures its
      // clients; matching it would fire on correct enterprise policy across the
      // entire estate. Likewise a WUServer on https is normal — it is the plain
      // HTTP that makes the channel interceptable.
      { field: "message", operator: "regex", value: "(?i)(SetProxyBehaviorForUpdateDetection|WindowsUpdate[\\\\/]W[US]{1,2}(Server|StatusServer)[^\\n]{0,40}http:\\/\\/|\\bWUServer\\b[^\\n]{0,60}http:\\/\\/|(WSUS|update[\\s_-]?server)[^\\n]{0,40}(spoof|hijack|redirect\\w{0,3}[^\\n]{0,20}(attacker|untrusted|rogue))|(auto[\\s_-]?update|patch[\\s_-]?distribution)[^\\n]{0,40}(intercept|tamper|poison))" },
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
    description: "A request URL carries an encoded carriage-return/line-feed followed by a header name — CRLF injection (response splitting). If the application reflects the parameter into a response header, the attacker sets cookies, redirects the victim or splits the response. Read from the web server's or proxy's access record.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(%0d%0a|%0a|\\\\r\\\\n)[^\\s\\\"]{0,40}(?:set-cookie|location|content-length|content-type|x-forwarded-[a-z]+|access-control-[a-z-]+)(?::|%3a)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "src_ip" },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Intrusion",
    alertTitle: "HTTP Header Injection (CRLF) Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  // "Low-Volume Periodic Beaconing" was WITHDRAWN here, and this one is a limit rather
  // than a defect, so it is worth stating exactly.
  //
  // The finding is INTERVAL REGULARITY: a beacon is recognised by connections arriving
  // every n seconds, not by how many there are. This engine evaluates a window and a
  // count; it has no inter-arrival analysis, and a count of connections to one
  // destination describes every CDN, telemetry endpoint and software updater on the
  // network. The rule's own pivots said so plainly once read — `groupBy: dst_ip,
  // uniqueField: src_ip, threshold: 5` is "five of our hosts talked to the same
  // outside address", which is a description of Microsoft Update.
  //
  // Meanwhile the pattern required the log to say `beacon.*interval.*detect` or
  // `C2.*beacon.*regular.*interval`, so measured against an ordinary firewall ACCEPT
  // to an external address it fired on nothing, and the rule was simultaneously
  // impossible to trigger and unsafe if it ever had been.
  //
  // Not replaced with a loosened version on purpose: a rule that alerts on repeated
  // connections to one external address would be an alert cannon, and the shipped
  // coverage for this technique stays with the rules that read a NAMED indicator —
  // `Connection to Known Malware C2 Infrastructure` and the DNS and intel matchers,
  // which fire on the destination rather than on the rhythm. Declared in
  // RETIRED_RULE_NAMES.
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
      // Every branch used to require the LOG to name the exploit or the CVE —
      // `ProxyShell.*exploit`, `CVE-2021-34473.*Exchange`,
      // `Exchange.*webshell.*ProxyShell`. An IIS log of the actual attack names
      // neither; it names a URL. Measured MISS on a real request.
      //
      // What ProxyShell and ProxyNotShell both leave behind is PATH CONFUSION:
      // `/autodiscover/autodiscover.json` with a payload that routes the
      // request to a backend endpoint it should never reach. Two signatures,
      // both unambiguous:
      //
      //   · the autodiscover path followed by a backend endpoint in the same
      //     URL — /powershell, /mapi/nspi, /EWS/ — or Exchange's own
      //     `X-Rps-CAT` PowerShell auth token in the query;
      //   · the Email parameter CONTAINING `autodiscover/autodiscover.json`,
      //     which is the confusion payload itself.
      //
      // A bare `@` is deliberately not a branch: Outlook's own autodiscover
      // request carries `?Email=user@corp.com` on every mailbox, every day.
      { field: "message", operator: "regex", value: "(?i)(ProxyShell[^\\n]{0,30}exploit|CVE-2021-(34473|34523|31207)|CVE-2022-4104[01]|autodiscover\\.json[^\\n]{0,200}(\\/powershell|\\/mapi\\/nspi|\\/EWS\\/|X-Rps-CAT)|Email=[^\\n&]{0,60}autodiscover\\/autodiscover\\.json|X-Rps-CAT=)" },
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
    name: "Fortinet VPN Authentication Bypass (CVE-2022-40684)",
    description: "Detects exploitation of Fortinet authentication bypass vulnerability.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The bypass is a forged Forwarded header claiming the
      // request came from the appliance itself, sent by a client that does not bother
      // to disguise its user agent. Both are written into the FortiGate access log,
      // and so is the admin-creation call that follows.
      { field: "message", operator: "regex", value: "(?i)(CVE-2022-40684|Forwarded:[^\\n]{0,60}for=\\[?127\\.0\\.0\\.1|(User-Agent|\\bUA\\b)[^\\n]{0,20}(Report Runner|Node\\.js)[^\\n]{0,90}\\/api\\/v2\\/cmdb|\\/api\\/v2\\/cmdb\\/system\\/(admin|api-user)[^\\n]{0,60}(PUT|POST)|(FortiOS|FortiGate|FortiProxy)[^\\n]{0,60}(auth\\w{0,12}[\\s_-]?bypass|admin[\\s_-]?(added|created)[^\\n]{0,30}unauthori[sz]ed))" },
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

  // ── Advanced Network Attacks ──────────────────────────────────────────────
  {
    name: "SSL Stripping Attack Detected",
    description: "Detects SSL stripping attacks downgrading HTTPS connections to HTTP for interception.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. The proxy writes `hsts-downgrade: client redirected from https to http ... sslstrip pattern`. The rule wanted `SSL strip attack`, three words in that order.
      { field: "message", operator: "regex", value: "(?i)(sslstrip|ssl[\\s_-]?strip|hsts[\\s_-]?downgrade|hsts[^\\n]{0,30}bypass|redirect[^\\n]{0,30}from[\\s_]https[\\s_]to[\\s_]http|https[^\\n]{0,20}downgrade[^\\n]{0,20}http|Location[\\s_]header[^\\n]{0,30}rewritten[^\\n]{0,40}http)" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Suricata names the anomaly: `STREAM reassembly overlap with different data`, plus the injected segment and TTL mismatch. That IS packet injection, stated in the IDS's own vocabulary.
      { field: "message", operator: "regex", value: "(?i)(reassembly[^\\n]{0,40}overlap[^\\n]{0,40}different[\\s_]data|injected[\\s_]TCP[\\s_]segment|TTL[\\s_]mismatch[^\\n]{0,40}inject|packet[^\\n]{0,20}inject|session[^\\n]{0,20}hijack[^\\n]{0,30}(?:packet|TCP)|STREAM[^\\n]{0,40}(?:overlap|inconsistent)[^\\n]{0,40}data|RST[^\\n]{0,30}inject)" },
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

  // ── Threat Intelligence - APT Campaigns ──────────────────────────────────
  {
    name: "Volt Typhoon Living-Off-the-Land Activity",
    description: "Detects Volt Typhoon (Chinese APT) LOL techniques targeting US critical infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      // Guarded, and its duplicate branches removed. A benign line caught it: a
      // weekly intelligence BRIEFING summarising Volt Typhoon tradecraft raised
      // a critical living-off-the-land alert, because the actor name matched
      // and nothing distinguished reading about an actor from being visited by
      // one. That is the same defect the malware-family rule and the dark-web
      // rule were both given a not_regex for, and it is the standing hazard of
      // any rule that reads a name: names appear in reports about names. The
      // tradecraft branches are what make this rule good and they are untouched
      // -- netsh portproxy is how the operator builds a relay through a
      // compromised edge device, ntdsutil with IFM is how the domain database
      // leaves, and neither of those is a verdict. Five branches came out for
      // being subsumed by branches beside them: volt.*typhoon appeared four
      // times with different tails, ntdsutil.*ifm twice, and reg save hklm\\sam
      // is covered by reg save hklm. Removing them cost nothing and took five
      // prose chains off the backlog.
      { field: "message", operator: "regex", value: "(?i)(netsh[\\s_-]{1,3}interface[\\s_-]{1,3}portproxy[\\s_-]{1,3}add|netsh[^\\n]{0,40}portproxy[^\\n]{0,20}v4tov4|\\bfrpc?\\.exe\\b|ntdsutil[^\\n]{0,40}(\\bifm\\b|snapshot)|wmic[\\s_-]{1,3}process[\\s_-]{1,3}call[\\s_-]{1,3}create|reg[\\s_-]{1,3}save[\\s_-]{1,3}hklm|volt[\\s_-]?typhoon|VANGUARD[\\s_-]?PANDA|bronze[\\s_-]?silhouette|(china|\\bPRC\\b)[\\s_-]?nexus[^\\n]{0,40}critical[\\s_-]?infra|living[\\s_-]?off[\\s_-]?the[\\s_-]?land[^\\n]{0,40}critical[\\s_-]?infra)" },
      { field: "message", operator: "not_regex", value: "(?i)((briefing|newsletter|bulletin|advisory|blog|webinar|training|summary|report)[^\\n]{0,40}(publish|shared|read|attend|distribut|available)|(publish|shared|distribut)\\w{0,3}[^\\n]{0,30}(briefing|bulletin|summary|advisory)|tradecraft[^\\n]{0,20}summary|threat[\\s_-]?(feed|intel)[^\\n]{0,30}(sync|updat|import|load))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Volt Typhoon (Chinese APT) TTP Activity Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218"],
  },

  // ── DevSecOps Pipeline Security ───────────────────────────────────────────
  {
    name: "Secrets in Container Image Layer",
    description: "Detects secrets or credentials embedded in Docker container image layers.",
    ruleType: "pattern_match",
    conditions: [
      // REWRITTEN ONTO WHAT THE RECORD SAYS. Trivy states `class: secret`, the rule id and the layer digest the secret was found in. It does not write `container image secret detect`.
      // DET-31: Trivy names its secret RULES (aws-access-key, private-key) in passing checks too. The rule
      // name now needs a positive result beside it: found, detected, FAIL, or the layer it was found in.
      // DET-31: Trivy names its secret RULES (aws-access-key, private-key) in passing checks too. The rule
      // name now needs a positive result after it: found, detected, FAIL, or the layer it was found in.
      { field: "message", operator: "regex", value: "(?i)(class[\\s:=\\\"]{1,4}[\\\"']?secret[^\\n]{0,120}layer[\\s_]sha256|secret[^\\n]{0,40}found[^\\n]{0,40}(?:container[\\s_])?image[\\s_]layer|trivy[^\\n]{0,200}(?:private[\\s_]key|AsymmetricPrivateKey|aws-access-key)[^\\n]{0,200}(?:found|detect|\\bFAIL|layer[\\s_]sha256)|layer[\\s_]sha256[^\\n]{0,80}(?:id_rsa|\\.pem|credentials)|image[^\\n]{0,40}scan[^\\n]{0,60}secret[^\\n]{0,30}(?:found|detect)|grype[^\\n]{0,60}secret[^\\n]{0,30}match)" },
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
      // Rewritten on real evidence. Hybrid identity has service accounts with fixed name
      // shapes -- MSOL_ followed by hex, AZUREADSSOACC for seamless SSO -- and those
      // accounts are the pivot: the directory-sync account can reset any password,
      // and AZUREADSSOACC's Kerberos key forges a silver ticket for Entra.
      //
      // Naming the account is NOT enough, which a decoy demonstrated. MSOL_ signs in
      // every thirty minutes for the rest of time -- that is its job -- and a first
      // draft paired the account with `sign-in`, `logon` and a bare `\\bfrom\\b`, so
      // the scheduled sync raised a critical on 100 of 100 samples. The qualifier has
      // to be something the sync account has no reason to do: reset passwords,
      // replicate directory changes, or appear from somewhere it has never been.
      { field: "message", operator: "regex", value: "(?i)((MSOL_[a-f0-9]{8,16}|AZUREADSSOACC|Sync_[A-Za-z0-9-]{1,20}_[a-f0-9]{8,16})[^\\n]{0,90}(krbtgt|\\bhash\\b|password[\\s_-]?reset|DRSGetNCChanges|DCSync|unexpected|unusual|impersonat|token[\\s_-]?forge)|(AD|Azure[\\s_-]?AD|Entra)[\\s_-]?Connect[^\\n]{0,70}(credential|dump|export|unexpected|compromis)|Pass-?through[\\s_-]?Auth\\w{0,10}[^\\n]{0,50}agent[^\\n]{0,24}(register|install)|Seamless[\\s_-]?SSO[^\\n]{0,50}(silver[\\s_-]?ticket|forge|abuse))" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. CloudTrail states the provider and the `sub` claim. THE FIRST DRAFT OF THIS READ ANY
      // `sub: repo:...`, which is what EVERY legitimate GitHub Actions deploy carries — it
      // would have fired on every CI run. Telling an unexpected repository from the right
      // one needs an expected-repository reference set the product does not hold. What is
      // serviceable without one is the `:pull_request` context holding a deploy role: that
      // is a fork's workflow, and a fork's workflow has no business assuming it.
      // DET-23: a pull_request job assuming a READ-ONLY test role through OIDC is the designed path. The
      // pull_request subject now alerts with a production/deploy/admin/release/write role, or a fork.
      // DET-23: a pull_request job assuming a READ-ONLY test role through OIDC is the designed path. The
      // pull_request subject now alerts with a production/deploy/admin/release/write role, or a fork.
      { field: "message", operator: "regex", value: "(?i)(AssumeRoleWithWebIdentity[^\\n]{0,300}role/[\\w+=,.@/-]{0,64}(?:prod|deploy|admin|release|write)[^\\n]{0,300}:pull_request\\b|:pull_request\\b[^\\n]{0,300}role(?:Arn)?\\W{1,4}[^\\s\\\"]{0,80}(?:prod|deploy|admin|release|write)|repo:[^\\n]{0,80}:pull_request\\b[^\\n]{0,200}\\bfork\\b|workload[\\s_]identity[^\\n]{0,40}(?:federation|pool)[^\\n]{0,40}(?:abuse|unexpected|unauthori[sz])|SPIFFE[^\\n]{0,30}SVID[^\\n]{0,30}(?:abuse|misuse))" },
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
      // `patient_id=` added because that is what an Epic audit record writes.
      // The branches above want the product name, then a noun, then a verb, in
      // that order — and the real line is `epic: audit user=nurse01 action=view
      // patient_id=PT-88213`, where the verb comes BEFORE the noun. Probed: it
      // matched nothing, so the rule that counts 30 distinct patients per user
      // never saw a patient. Naming the field is what the record actually offers.
      { field: "message", operator: "regex", value: "(?i)((\\bEHR\\b|\\bEMR\\b|\\bEpic\\b|\\bCerner|PowerChart|Hyperspace|Meditech|Allscripts|athenahealth)[^\\n]{0,40}(\\bpatient|\\bchart|\\brecord|\\bPHI\\b|\\bMRN\\b)[^\\n]{0,24}(\\baccess|\\bview|\\bopen|\\bread|\\bretriev)|(\\bpatient|\\bmedical|\\bhealth)[\\s_-]?record[\\s_-]{0,3}(access|view|open|read)|\\bchart[\\s_-]?(access|view|open)|\\bMRN[\\s_=:-]{1,3}\\d|break[\\s_-]?the[\\s_-]?glass|patient[\\s_-]?id[\\s_=:-]{1,3}\\S)" },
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
      // Rewritten on real evidence. SWIFT messages are typed, and the interface logs the
      // type: MT103 is a customer transfer, MT202 a bank-to-bank cover payment, and
      // the Bangladesh Bank theft turned on suppressing the MT900/910 confirmations
      // so nobody saw the money leave. LAU is the message authentication between the
      // messaging interface and the network -- a failure there is the tampering that
      // matters, and it is logged by name.
      { field: "message", operator: "regex", value: "(?i)(MT\\s?(103|202|202COV|900|910|950)\\b[^\\n]{0,80}(unauthori[sz]ed|reject|suspicious|anomal|out[\\s_-]?of[\\s_-]?hours|duplicate|forged)|(Alliance[\\s_-]?(Access|Lite2?|Gateway)|SWIFTNet|\\bRMA\\b)[^\\n]{0,70}(unauthori[sz]ed|tamper|bypass|disabl\\w{0,4}[^\\n]{0,24}(log|confirm|print))|\\bLAU\\b[^\\n]{0,40}(fail|mismatch|invalid|key[\\s_-]?chang)|(swift|payment)[^\\n]{0,40}(message|transaction)[^\\n]{0,40}(injected|forged|unauthori[sz]ed))" },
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
      // Rewritten on real evidence. Market-abuse surveillance names the pattern it
      // matched -- spoofing, layering, wash trading, marking the close -- and those
      // are terms of art that appear verbatim in a surveillance alert and in a
      // regulator's notice.
      //
      // The third branch is keyed on a NUMBER rather than a verdict, and that is
      // deliberate. Every other branch here waits for a surveillance system to reach
      // a conclusion, which makes this rule a relay of someone else's alert -- the
      // dead-branch audit failed it outright for having no branch of its own. An
      // order-to-trade ratio is a quantity the venue publishes, so a ratio in the
      // tens is a fact the rule can read without anyone having decided anything.
      { field: "message", operator: "regex", value: "(?i)(\\b(spoofing|layering|wash[\\s_-]?trad\\w{0,3}|marking[\\s_-]?the[\\s_-]?close|quote[\\s_-]?stuffing|momentum[\\s_-]?ignition|ramping)\\b[^\\n]{0,60}(alert|surveillance|detect|flag|order|trade)|(surveillance|market[\\s_-]?abuse)[^\\n]{0,50}(alert|case)[^\\n]{0,50}(spoof|layer|wash|manipulat)|(order[\\s_-]?to[\\s_-]?trade|cancel)[\\s_-]?ratio[\\s:=]{1,4}[0-9]{2,}|(order[\\s_-]?to[\\s_-]?trade|cancel)[\\s_-]?ratio[^\\n]{0,50}(exceed|breach|threshold))" },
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
      { field: "message", operator: "regex", value: "(?i)(login[^\\n]{0,100}unusual[^\\n]{0,100}hour[^\\n]{0,100}2am|auth[^\\n]{0,100}3am[^\\n]{0,100}workstation|logon[^\\n]{0,100}04:[^\\n]{0,100}unusual[^\\n]{0,100}time|user[^\\n]{0,100}login[^\\n]{0,100}nighttime[^\\n]{0,100}anomaly|authentication[^\\n]{0,100}0[23]:[^\\n]{0,100}unusual)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "Abnormal Login Time - Nighttime Authentication",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  // WITHDRAWN: "User Accessing Unusual Number of Distinct Resources". It could
  // never count anything and its pattern matched almost anything.
  //
  // `uniqueField: "resource"` resolved to "" on all fifteen corpus lines the
  // rule matched — `resource` is deliberately absent from PAYLOAD_FIELD_PATHS,
  // because the nearest ECS field is a different identity — so the distinct
  // count was zero and the rule could not fire however many things a user
  // touched. Switching it to `object_key` was tried first and changed nothing,
  // which is what settled the question: the lines it matches carry no object
  // identity at all, because they are not resource accesses. They are a PLC
  // block download, a HuggingFace model download, a CyberArk password
  // retrieval, a Defender detection "in browser download" and a threat-feed
  // update saying "Downloading update .. 200 OK". A pattern of
  // `download|retrieve|access` over every product in the library is not a
  // measure of how many resources one user opened.
  //
  // The claim is already served, by rules whose pivots resolve on the records
  // they match: `Cloud Storage Mass File Download` (100 distinct object keys),
  // `High Volume File Download Before Resignation` (100 downloads per user) and
  // `Bulk File Download / Data Staging` (50 per user).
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
  // "Anomalous Data Transfer Volume for User" was WITHDRAWN here. Five wildcard prose
  // chains at threshold 1 — `data.*transfer.*anomaly.*volume`,
  // `upload.*exceed.*baseline.*user`, `UEBA.*transfer.*volume.*anomaly` — every one of
  // which waits for something else to have done the detecting and published a verdict.
  // This product computes no per-user baseline, and no customer telemetry carries one,
  // so the premise did not exist on either side.
  //
  // What it was reaching for is counting, and counting is what a threshold rule does.
  // `Abnormal Data Access Volume by User` (100 file reads per user in the window) and
  // `High Volume of HTTPS POST to Single External IP` (100 uploads per destination)
  // both had the identical defect — a pattern demanding the conclusion the threshold
  // exists to compute — and both are fixed in this release to count ordinary records.
  // Declared in RETIRED_RULE_NAMES.

  // ── Ransomware as a Service (RaaS) ────────────────────────────────────────
  {
    name: "LockBit Ransomware Lateral Spread",
    description: "Detects LockBit ransomware lateral movement using SMB and RDP for propagation.",
    ruleType: "pattern_match",
    conditions: [
      // Was `LockBit.*lateral.*spread` in five word orders. LockBit's spread is
      // visible in its own command line — the -pass, -gspd, -gdel and -gpo
      // arguments, and LB3.exe — and in the group-policy deployment it prefers. A
      // feed update that merely lists LockBit hashes stays quiet.
      { field: "message", operator: "regex", value: "(?i)(LockBit[^\\n]{0,60}(lateral|spread|propagat|\\bSMB\\b|\\bRDP\\b|PsExec|\\bGPO\\b|group[\\s_-]?polic)|\\bLB3\\.exe\\b|-{1,2}(pass|gspd|gdel|gpo)\\b[^\\n]{0,40}lockbit|lockbit[^\\n]{0,40}-{1,2}(pass|gspd|gdel|gpo)\\b)" },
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
      // Rewritten on real evidence. Cl0p's mass-exfiltration campaigns are known by the
      // file-transfer products they exploited and the web shell they planted --
      // human2.aspx on MOVEit, a filename an IIS log records the moment it is
      // requested. The group name is qualified because a threat-feed catalogue lists
      // it too, which is the confusion that made a feed update raise two criticals.
      //
      // The MOVEit CVE numbers are deliberately NOT here: "MOVEit Transfer SQL
      // Injection (CVE-2023-34362)" owns them, and carrying them in both put five
      // alerts on one exploitation event. Vulnerability and actor are different
      // findings, so each rule keeps the half it can actually speak to.
      { field: "message", operator: "regex", value: "(?i)(human2?\\.aspx|\\bLEMURLOOT\\b|CVE-2023-0669|CVE-2021-27101|(MOVEit|GoAnywhere|Accellion[\\s_-]?FTA)[^\\n]{0,70}(web[\\s_-]?shell|human2|compromis|mass[\\s_-]?exfil)|\\bcl0p\\b|\\bclop\\b[^\\n]{0,50}(ransom|extort|encrypt|\\bnote\\b|leak[\\s_-]?site))" },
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
      // Was `Veeam.*backup.*delete.*ransom`. Hive leaves a `.hive` extension and a
      // HOW_TO_DECRYPT note, and its Veeam play is a service stop or credential
      // dump followed by a repository delete. `\bHive\b` needs a ransom word
      // within 40 characters, because Apache Hive is a product and its query logs
      // would otherwise raise a critical every time one ran.
      // Rescoped to the play its name describes. The generic `.hive` extension and
      // ransom-note branches moved to "Ransomware Indicator", which already read
      // the family names — carrying them here put four alerts on one event. What
      // is left is the correlation only this rule can make: backup infrastructure
      // named alongside the ransomware that targeted it.
      { field: "message", operator: "regex", value: "(?i)((Veeam|backup[\\s_-]?(server|repositor\\w{0,3}|catalog))[^\\n]{0,80}(ransom|\\bhive\\b|encrypt)|(ransom|\\bhive\\b)[^\\n]{0,80}(Veeam|backup[\\s_-]?(server|repositor\\w{0,3}|catalog))[^\\n]{0,40}(target|delet|destroy|stop))" },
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
      // REWRITTEN ONTO WHAT THE RECORD SAYS. The obfuscation IS the concatenation operator between quoted fragments; the rule wanted the word obfuscated.
      // DET-30: joining three string literals is ordinary PowerShell. The concatenation branch now needs the
      // assembled text to reach an execution sink (IEX, & (...), Get-Command, Invoke-Command, base64 decode).
      { field: "message", operator: "regex", value: "(?i)('[^'\\n]{1,24}'[\\s]{0,3}\\+[\\s]{0,3}'[^'\\n]{1,24}'[\\s]{0,3}\\+[^\\n]{0,240}(?:\\bIEX\\b|Invoke-Expression|&\\s{0,2}\\(|\\.\\s{0,2}\\(|Get-Command|Invoke-Command|FromBase64String|-EncodedCommand)|(?:\\bIEX\\b|Invoke-Expression|&\\s{0,2}\\()[^\\n]{0,120}'[^'\\n]{1,24}'[\\s]{0,3}\\+[\\s]{0,3}'[^'\\n]{1,24}'|\\[char\\][\\s]{0,2}\\d{2,3}[^\\n]{0,20}\\+|-join[^\\n]{0,40}\\[char\\]|powershell[^\\n]{0,60}concat[^\\n]{0,30}obfusc|invoke[^\\n]{0,20}expression[^\\n]{0,30}concat)" },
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
      // Rewritten, and absorbs "EDR Suspicious Parent-Child Process
      // Relationship", "Parent-Child Process Anomaly Hunt" and the document
      // half of "Child Process Spawned from Unusual Parent" -- four rules for
      // one lineage, three of them `.*` chains, all four UNTESTED. A document
      // application spawning a shell is the single most reliable signal that a
      // macro or an exploited reader just ran attacker code, and it deserves
      // one critical alert rather than four rules arguing about it. The parent
      // list is process names because that is what Sysmon event 1 and every EDR
      // write down. BOTH directions are matched, and that is not decoration:
      // Sysmon renders Image before ParentImage, so a rule that only reads
      // parent-then-child misses the native format of the log it was written
      // for. The first draft did exactly that and this one was caught by
      // running it.
      { field: "message", operator: "regex", value: "(?i)((WINWORD|EXCEL|POWERPNT|OUTLOOK|MSACCESS|MSPUB|VISIO|ONENOTE|AcroRd32|Acrobat|FoxitReader|SumatraPDF|soffice|wordpad)(\\.exe)?[^\\n]{0,80}\\b(cmd\\.exe|powershell(\\.exe)?|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|msbuild)\\b|\\b(cmd\\.exe|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil)\\b[^\\n]{0,200}(Parent\\w{0,14}|ppid_name)[^\\n]{0,80}(WINWORD|EXCEL|POWERPNT|OUTLOOK|AcroRd32|Acrobat|soffice))" },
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
      { field: "message", operator: "regex", value: "(?i)(unsigned[^\\n]{0,100}binary[^\\n]{0,100}\\\\Temp\\\\|exe[^\\n]{0,100}run[^\\n]{0,100}%TEMP%[^\\n]{0,100}unsigned|unsigned[^\\n]{0,100}\\\\AppData[^\\n]{0,100}Temp[^\\n]{0,100}exec|no[^\\n]{0,100}signature[^\\n]{0,100}temp[^\\n]{0,100}directory[^\\n]{0,100}run|unsigned[^\\n]{0,100}executable[^\\n]{0,100}temp[^\\n]{0,100}drop)" },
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
  // "Zendesk/ServiceNow Admin Privilege Abuse" was WITHDRAWN here as a duplicate. It,
  // "Confluence/Jira Admin Privilege Abuse" and "Git Repository Admin Access" were one
  // finding written three times — somebody being made an administrator in a business
  // application — each in prose, each naming its own vendors, and all three firing on
  // nothing. Measured against five real records (Confluence, Jira, Zendesk, GitHub and
  // GitLab), not one of them reached any rule in the library.
  //
  // The survivor is in pack08 and is platform-neutral, because the finding is: an
  // attacker with one session does not need a domain controller, they need the admin
  // tick-box in whichever tool holds the customer data. Declared in RETIRED_RULE_NAMES.
  {
    name: "Okta Admin Console Mass User Deactivation",
    description: "Detects bulk user deactivation in Okta which could indicate destructive attack.",
    ruleType: "threshold",
    conditions: [
      // Rewritten on real evidence. The MASS in this rule's name comes from its
      // threshold -- five per admin in ten minutes -- so the condition only has to
      // match ONE deactivation, which is what the Okta System Log actually writes:
      // an eventType of user.lifecycle.deactivate. The old chain demanded the word
      // "bulk" in a record describing a single user, so the threshold never had
      // anything to count.
      { field: "message", operator: "regex", value: "(?i)(user\\.lifecycle\\.(deactivate|suspend|delete)|(deactivat|suspend|disabl)\\w{0,4}[^\\n]{0,50}(okta|identity[\\s_-]?provider|\\bIdP\\b)|okta[^\\n]{0,50}(deactivat|suspend)\\w{0,4}[^\\n]{0,24}(user|account))" },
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
      // Kept apart from 'Slack / Teams Data Exfiltration via Webhook', which is
      // PROVEN and reads data leaving THROUGH a webhook. This is the other
      // direction: reading the archive out. conversations.history and
      // search.messages are the Slack API methods, the export events are what
      // Enterprise Grid's audit log records, and Graph's
      // /teams/../channels/../messages is the Teams equivalent.
      { field: "message", operator: "regex", value: "(?i)(\\b(?:conversations\\.history|conversations\\.replies|search\\.messages|files\\.list)\\b|Slack[^\\n]{0,60}(?:export_started|export_completed|channel_exported|workspace_exported)|\\bExportSession\\b|graph\\.microsoft\\.com[^\\n]{0,80}/teams/[^\\s/]{1,60}/channels/[^\\s/]{1,60}/messages|(?:Slack|Teams)[^\\n]{0,60}(?:bulk|mass)[^\\n]{0,30}(?:export|download|archive)[^\\n]{0,40}\\b[0-9]{3,})" },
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
      { field: "message", operator: "regex", value: "(?i)(GitHub.*org.*2FA.*disabled|GitHub.*org.*IP.*allowlist.*remove|GitHub.*org.*public.*repo.*enable|GitHub.*advanced.*security.*disable|GitHub.*org.*security.*setting.*weaken|\\borg\\.(?:disable_two_factor_requirement|disable_saml|disable_oauth_app_restrictions)\\b|\\bbusiness\\.disable_two_factor_requirement\\b|\\bip_allow_list\\.disable\\b|\\brepository_secret_scanning\\.disable\\b)" },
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

  // ── Deception Technology Integration ──────────────────────────────────────
  // WITHDRAWN: "Canary File Accessed - Data Exfiltration Alert" — the fourth
  // rule for one event, and the third written for the decoy FILE specifically.
  // All five branches asked a file-audit record to describe the file as a canary
  // (`canary.*file.*accessed`, `deception.*file.*open.*alert`); Windows 4663
  // writes an ObjectName and an AccessMask, and whether that object is a decoy
  // is something only the site knows. That is why the survivor carries the decoy
  // NAMING CONVENTION instead — a filename the site chose is the one thing in
  // the record that can say "decoy".

  // ── Advanced Endpoint Threats ─────────────────────────────────────────────
  {
    name: "Hardware Keylogger Detected",
    description: "Detects indicators of hardware keylogger devices attached to endpoints.",
    ruleType: "pattern_match",
    conditions: [
      // Worth saying plainly what this can and cannot see. A passive inline
      // PS/2 or USB keylogger emits NOTHING -- it is wire, and no log will ever
      // name it. What this detects is the class that enumerates as a device: a
      // commodity logger presenting a second HID keyboard, or a BadUSB payload
      // doing the same. Windows' driver-install record is the evidence, and the
      // vendor names are the ones sold openly for this.
      { field: "message", operator: "regex", value: "(?i)(\\bBadUSB\\b|(?:Driver Management|DriverInstall|\\b20001\\b)[^\\n]{0,90}HID\\\\VID_[0-9A-F]{4}[^\\n]{0,50}(?:keyboard|\\bkbd\\b)|(?:new|second|additional|unexpected|rogue)[^\\n]{0,30}(?:HID |USB )?keyboard[^\\n]{0,40}(?:enumerat|attach|install|connect)|keyboard[^\\n]{0,30}(?:HID|device)[^\\n]{0,40}(?:unauthori[sz]ed|unapproved|blocked|unknown vendor)|\\b(?:KeyGrabber|AirDrive|KeyCarbon)\\b)" },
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
      // Was `evil.*maid.*attack` — nothing logs that phrase. What a machine
      // actually reports when someone has been at it physically: BitLocker or
      // FileVault demanding recovery because the boot configuration changed, a
      // TPM PCR mismatch so the key will not unseal, a Secure Boot violation, a
      // chassis intrusion switch, or a boot from unauthorised removable media.
      { field: "message", operator: "regex", value: "(?i)(evil[\\s_-]?maid|cold[\\s_-]?boot[\\s_-]?attack|(BitLocker|FileVault)[^\\n]{0,60}recovery[^\\n]{0,40}(boot[\\s_-]?(config|order)|firmware|\\bTPM\\b|unexpected)|\\bTPM\\b[^\\n]{0,40}\\bPCR\\d?\\b[^\\n]{0,30}(mismatch|changed|unseal)|secure[\\s_-]?boot[^\\n]{0,30}violation|(chassis|case)[^\\n]{0,20}intrusion[^\\n]{0,20}detect|boot\\w{0,3}[^\\n]{0,30}from[^\\n]{0,20}(usb|removable|external)[^\\n]{0,40}(unauthori[sz]|unexpected))" },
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
      // Rewritten on real evidence. Firmware attacks are observed as a WRITE: an
      // unsigned image flashed to a device, a downgrade to a version with a known
      // hole, or a USB device that enumerates as a keyboard and starts typing. The
      // named tools are matched directly because nothing else is called BadUSB.
      { field: "message", operator: "regex", value: "(?i)(firmware[^\\n]{0,50}(flash|write|downgrade|unsigned|rollback)[^\\n]{0,50}(USB|keyboard|\\bNIC\\b|\\bHBA\\b|\\bBMC\\b|drive|peripheral|dock)|\\bBadUSB\\b|Rubber[\\s_-]?Ducky|\\bO\\.?MG[\\s_-]?cable\\b|(HID|keyboard)[^\\n]{0,40}(emulat|injection)[^\\n]{0,40}(USB|device)|(DMA|Thunderbolt)[^\\n]{0,40}(Thunderspy|PCILeech)|(BMC|iDRAC|iLO)[^\\n]{0,40}firmware[^\\n]{0,30}(unsigned|modif|flash))" },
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
      { field: "message", operator: "regex", value: "(?i)(node.*service.*account.*API.*misuse|k8s.*node.*token.*unusual.*call|system:node.*access.*secrets|node.*SA.*privilege.*escalate|kubelet.*node.*token.*abuse|\\blist secrets/[^\\n]{0,80}\\bby system:node:)" },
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
      // Rewritten on real evidence, with an exclusion that is the whole point. A
      // Kubernetes audit record names the user as system:anonymous, and that is
      // NORMAL on the health and version endpoints -- every load balancer and every
      // readiness probe in the cluster hits them unauthenticated, constantly. The
      // finding is anonymous reaching an actual RESOURCE, or the API server being
      // started with anonymous auth left on.
      // BOTH `system:anonymous` BRANCHES REQUIRED IT TO COME FIRST, AND IN A
      // KUBERNETES AUDIT RECORD IT COMES LAST. The audit event is serialised
      // verb → objectRef → user, so a real line reads
      // `{"verb":"create","objectRef":{"resource":"pods","namespace":
      // "kube-system"},"user":{"username":"system:anonymous"}}` — the identity
      // trails the action it took. Replayed through the live pipeline: MISS, on
      // a CRITICAL rule, for an unauthenticated pod creation in kube-system.
      //
      // The reverse direction is added rather than the gaps widened, because
      // widening alone would have made the two halves able to come from
      // different records in a batched line. This is the same ordering
      // assumption the supply-chain rule already records ("package … signed"
      // versus "signed package"): a serialiser's field order is not a fact about
      // the attack.
      { field: "message", operator: "regex", value: "(?i)(--anonymous-auth[\\s=]{1,3}true|system:(anonymous|unauthenticated)[^\\n]{0,200}(\\\"?verb\\\"?[\\s:=\\\"]{1,4}(create|update|patch|delete|list|watch|get)|pods|secrets|configmaps|nodes|clusterrole|deployments)|(\\\"?verb\\\"?[\\s:=\\\"]{1,4}(create|update|patch|delete|list|watch|get)|\\\"?resource\\\"?[\\s:=\\\"]{1,4}(pods|secrets|configmaps|nodes|clusterrole|deployments))[^\\n]{0,200}system:(anonymous|unauthenticated)|system:unauthenticated[^\\n]{0,90}(cluster-admin|system:masters))" },
      { field: "message", operator: "not_regex", value: "(?i)(\\/healthz|\\/livez|\\/readyz|\\/version\\b|\\/openapi|\\/\\.well-known)" },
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
    name: "Exfiltration via Email Attachment Chain",
    description:
      "A classified or policy-covered attachment leaving for an address outside the organisation, read from the one event that records it: a DLP incident, or a mail gateway naming an external recipient. This is a single event and is now typed as one — the ordinary business attachment to a supplier stays quiet, because the sensitivity marker has to be there too.",
    ruleType: "pattern_match",
    conditions: [
      // WHY THIS COULD NEVER FIRE, and it was not the patterns. The rule ANDed
      // "sensitive file access" with "email attachment sent external" as two
      // conditions — and conditions are evaluated against ONE log entry
      // (evaluateRule ands them over a single event). So it required a single
      // line to say a file was READ and, in the same line, that it was later
      // EMAILED. Nothing writes that sentence. `ruleType: "sequence"` did not
      // change it: realtimePipeline never reads ruleType, so the declaration was
      // a label with no engine behind it.
      //
      // Two conditions are kept, and that is not the same mistake. These
      // describe ONE event from two angles — the act and the sensitivity — which
      // is how the three PROVEN multi-condition rules in this library are built.
      // The broken ones described two moments in time.
      //
      // Probed first: two realistic lines, a Symantec DLP incident and an
      // Exchange external-recipient record, matched nothing in the entire
      // library. This is a gap being filled, not a rule being tidied.
      { field: "message", operator: "regex", value: "(?i)(attach\\w{0,4}[^\\n]{0,80}(external[\\s_-]?recipient|outside[\\s_-]?(?:the[\\s_-]?)?organi[sz]ation|recipient[=: ][^\\n]{0,40}@(?:gmail|yahoo|hotmail|outlook|protonmail|proton|icloud|aol)\\.)|(external[\\s_-]?recipient|outside[\\s_-]?(?:the[\\s_-]?)?organi[sz]ation)[^\\n]{0,80}attach\\w{0,4})" },
      // The sensitivity half. Without it this fires on every invoice a finance
      // team mails to a supplier, which is most outbound attachments in most
      // companies.
      { field: "message", operator: "regex", value: "(?i)(\\bDLP\\b|classification[=: ]|\\bconfidential\\b|\\bPII\\b|\\brestricted\\b|\\bpayroll\\b|\\bfinancial|policy[=: ][^\\n]{0,30}(outbound|confidential|pii|sensitive)|\\bsensitive\\b)" },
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
      { field: "message", operator: "regex", value: "(?i)(gobuster.*dir.*scan|dirbuster.*enumerate|ffuf.*directory.*fuzz|wfuzz.*path.*enumerate|web.*path.*enumerate.*404.*rapid|\\b404 \\d{1,9} ua=\\\"(?:gobuster|feroxbuster|dirbuster|DirBuster|ffuf|Fuzz Faster U Fool|wfuzz|dirsearch)\\b)" },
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
      { field: "message", operator: "regex", value: "(?i)(registry.*security.*key.*delete|HKLM.*security.*setting.*removed|\\breg\\b.*delete.*security.*provider|registry.*AV.*key.*remove|security.*software.*\\breg\\b.*delete)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Security Registry Key Deleted for Defense Evasion",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1112"],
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
      // `Disable Strong Authentication` is only one of the two operations Entra
      // writes for this, and the rule had the less common one. The everyday
      // spelling is `Admin deleted security info` — an administrator removing
      // someone ELSE'S authentication method — with `User deleted security info`
      // as its self-service twin. Neither matched: "deleted security info"
      // shares no vocabulary with any branch above. Replayed a real
      // `Admin deleted security info` record through the live pipeline: MISS.
      //
      // This is the step that makes an account takeover stick. The attacker
      // holding a session does not need to disable MFA policy-wide; deleting the
      // victim's registered method and enrolling their own is quieter and
      // survives a password reset. Same technique (T1556.006), same severity,
      // same rule.
      //
      // The tenant-wide version belongs here too. Okta writes
      // `policy.lifecycle.deactivate` when an MFA sign-on policy is switched
      // off, and that used to raise `Okta User Account Deactivated` — an alert
      // naming the wrong object, because Okta uses one
      // `<object>.lifecycle.deactivate` shape for policies, groups and apps
      // alike. Scoping that rule to `user.` left this event uncovered, so it
      // lands where it means something. The MFA nouns are required beside it: a
      // deactivated password-age policy is not this.
      // One branch, not two: `(delete|remove|reset)[a-z]{0,3}` already covers
      // "Admin deleted security info", "User deleted security info" and
      // "Admin reset security info", so an explicit actor-prefixed branch beside
      // it was 68 characters of the 500-char shape budget buying nothing — and
      // the pattern was over the cap because of it.
      { field: "message", operator: "regex", value: "(?i)((\\bDisable|\\bRemove|\\bDelete)\\s+Strong\\s?Authentication|(delete|remove|reset)[a-z]{0,3}\\s+security\\s?info|StrongAuthenticationRequirement[^\\n]{0,60}(Disabled|\\[\\]|null)|user\\.mfa\\.factor\\.(deactivate|reset_all)|(\\bdisable|\\bremove|\\brevoke)[^\\n]{0,20}(\\bMFA|two.factor|\\b2FA|multi.factor)[^\\n]{0,30}(\\bfor|\\buser|\\baccount|requir)|perUserMfaState[^\\n]{0,20}disabled|policy\\.lifecycle\\.deactivate[^\\n]{0,60}(\\bMFA\\b|\\b2FA\\b)|MFA[^\\n]{0,20}(requir|enforc)\\w{0,6}[^\\n]{0,20}(remov|disabl|turned off))" },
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
