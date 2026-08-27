/**
 * ExSIEM Out-of-Box Rules — pack 02 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK02: SeedRule[] = [
  // ── Cloud Security Rules ───────────────────────────────────────────────────
  {
    name: "AWS IAM Policy Privilege Escalation",
    description: "Detects IAM policy modifications that could grant excessive permissions, including attaching admin policies or creating new admin users.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "amazonaws.com" },
      { field: "message", operator: "regex", value: "(?i)((AttachUserPolicy|AttachRolePolicy|AttachGroupPolicy|PutUserPolicy|PutRolePolicy|PutGroupPolicy|CreatePolicyVersion|SetDefaultPolicyVersion|AddUserToGroup|CreateAccessKey)[^\\n]{0,200}(AdministratorAccess|PowerUserAccess|IAMFullAccess|\\w{0,20}FullAccess|\"Action\"\\s*:\\s*\"\\*\"|Effect[^\\n]{0,30}Allow[^\\n]{0,60}\\*))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "AWS IAM Admin Policy Attached",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098.003"],
  },
  {
    name: "AWS S3 Bucket Made Public",
    description: "Detects when an S3 bucket's ACL or policy is changed to allow public access, which could expose sensitive data.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "amazonaws.com" },
      // Survivor of four out-of-box rules on one PutBucketPolicy. It keeps the
      // source scoping to AWS, which the generic ones lacked, and gains the
      // PublicAccessBlock case — removing the block is how a bucket is opened up
      // now, and no rule read it. Enabling the block stays quiet.
      { field: "message", operator: "regex", value: "(?i)((PutBucketAcl|PutBucketPolicy|PutPublicAccessBlock|DeletePublicAccessBlock)[^\\n]{0,400}(\\bAllUsers|AuthenticatedUsers|\"Principal\"\\s*:\\s*\"\\*\"|Principal[^\\n]{0,20}\\*|public-read|public-read-write|\"BlockPublicAcls\"\\s*:\\s*false|RestrictPublicBuckets[^\\n]{0,10}false)|s3[^\\n]{0,40}(\\bbucket|\\bacl)[^\\n]{0,40}public[^\\n]{0,20}(\\bread|\\baccess|\\bexpose)|bucket[^\\n]{0,20}policy[^\\n]{0,20}(\\bAllowAll|\\bpublic))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exfiltration",
    alertTitle: "AWS S3 Bucket Made Public",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
  },
  {
    name: "Azure Global Administrator Role Assigned",
    description: "Detects assignment of the Global Administrator role in Azure AD, the highest privilege role in Microsoft 365 / Entra ID.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Microsoft 365 Admin Role Added via Graph API", which was rewritten on
      // real evidence one release earlier and then turned out to co-fire with this
      // rule on 100% of their joint events. This is the better of the two -- it
      // carries the role's directory GUID, which survives a display-name change --
      // so the rewrite is retired into it rather than the other way round, and only
      // the Graph route it lacked is added.
      { field: "message", operator: "regex", value: "(?i)((Add member to role|RoleAssignment)[^\\n]{0,200}(Global Administrator|Company Administrator|Privileged Role Administrator|62e90394-69f5-4237-9190-012177145e10)|(Global|Company) Administrator[^\\n]{0,200}(Add member to role|RoleAssignment|role[^\\n]{0,10}assign)|(Global|Company|Privileged Role) Administrator[^\\n]{0,20}(\\badded|\\bgranted|\\bassigned)|Role\\.DisplayName[^\\n]{0,40}Global Admin|\\/(directoryRoles|roleManagement\\/directory)[^\\n]{0,70}(members\\/\\$ref|roleAssignments))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Azure Global Admin Role Assigned",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098.003"],
  },
  {
    name: "Azure AD Conditional Access Policy Disabled",
    description: "Detects modification or disabling of Azure AD Conditional Access policies, which could weaken MFA and access controls.",
    ruleType: "pattern_match",
    conditions: [
      // Gate on `category contains "AuditLogs"`, NOT `source` — see the OAuth-consent
      // rule above. parseAzureLog sets source = resourceId for Monitor-diagnostic AAD
      // audit logs (`/tenants/.../Microsoft.aadiam`), which contains no "azure", so the
      // prior `source contains "azure"` missed the canonical AAD audit stream.
      // Conditional-access audit events carry category "AuditLogs" in both export
      // shapes (verified), and the operation-text regex is the real discriminator.
      { field: "category", operator: "contains", value: "AuditLogs" },
      // THREE definitions shipped under this one name. The seeder could not merge
      // them (the unioned regex failed the shape gate), so it renamed two apart
      // into "(variant 2)" and "(variant 3)" — and disabling one conditional
      // access policy raised three alerts plus a fourth from the "Modified" rule.
      // This is the survivor, carrying a hand-merged union of all three that does
      // pass the gate; the other two definitions are removed and declared retired.
      { field: "message", operator: "regex", value: "(?i)((\\bUpdate|\\bDelete)[^\\n]{0,20}conditional[^\\n]{0,10}access[^\\n]{0,10}policy[^\\n]{0,200}(\\bdisabled|\\bdeleted|\"?off\"?)|conditional[^\\n]{0,10}access[^\\n]{0,10}(\\bpolicy|\\bstate)[^\\n]{0,40}(\\bdisabled|\\bdeleted|\\bremoved)|\\bCAP?\\b[^\\n]{0,20}policy[^\\n]{0,20}(\\bdisabled|\\bdeleted|\\bbypass)|azure[^\\n]{0,20}(\\bMFA|\\bCA)[^\\n]{0,20}policy[^\\n]{0,20}(\\bremoved|\\bdeleted|\\bdisabled|\\bbypass))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Azure Conditional Access Policy Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1556.006"],
  },
  {
    name: "GCP IAM Binding with Primitive Role",
    description: "Detects assignment of primitive IAM roles (roles/owner, roles/editor) in GCP, which grant broad access and violate least-privilege.",
    ruleType: "pattern_match",
    conditions: [
      // `contains "googleapis.com"` looked right and was not. A GCP audit record
      // that omits `serviceName` — which plenty do — parses with source "gcp",
      // not the API hostname, so this condition silently switched the rule off
      // for exactly those lines. Found by folding two firewall rules together:
      // the one being retired had no source condition, and it was the only
      // reason a real 0.0.0.0/0 ingress rule was being caught at all.
      { field: "source", operator: "regex", value: "(?i)(googleapis\\.com|^gcp$|google.?cloud)" },
      // Survivor of the GCP primitive-role pair. The conjunction audit called this
      // rule SPLIT — every condition matched real traffic but no ONE corpus line
      // matched them all — and a real setIamPolicy record settled it: the rule
      // works, the corpus was short. Its twin was prose ("GCP primitive owner role
      // bind") and is folded in.
      { field: "message", operator: "regex", value: "(?i)((SetIamPolicy|setIamPolicy)[^\\n]{0,400}(roles/owner|roles/editor)|(roles/owner|roles/editor)[^\\n]{0,200}(SetIamPolicy|bindingDeltas|\"action\"\\s*:\\s*\"ADD\")|GCP[^\\n]{0,20}(primitive[^\\n]{0,10})?owner[^\\n]{0,20}role[^\\n]{0,20}(\\bbind|\\bassign|\\badd))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "GCP Primitive IAM Role Assigned",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098.003"],
  },

  // ── Email / Phishing Detection Rules ──────────────────────────────────────
  {
    name: "Email Forwarding Rule Created to External Domain",
    description: "Detects when an inbox forwarding rule is created that forwards emails to an external, non-corporate email address.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "regex", value: "(?i)(\\bExchange|\\bOffice365|\\bGmail|\\bO365)" },
      // Survivor of FIVE rules on one inbox rule. Two of them were pure analyst
      // vocabulary ("email rule exfil setup", "email data exfil"), and one was a
      // MISLABEL — "Microsoft 365 Mailbox Export Rule Created" fired on a
      // forwarding rule, which is not an export; the genuine export case is owned
      // by "Mailbox Exported to PST or eDiscovery Export" and is untouched.
      //
      // The old pattern also carried `@(?!corp\.|company\.)` — a hardcoded guess
      // at the customer's own domain, which is wrong for every customer not called
      // corp or company. Dropped: the forwarding verb plus a consumer mail host is
      // the evidence, and the rule is already scoped to mail sources above.
      { field: "message", operator: "regex", value: "(?i)((New-InboxRule|Set-InboxRule|\\bcreateRule|New-TransportRule)[^\\n]{0,300}(\\bForwardTo|\\bRedirectTo|ForwardAsAttachmentTo|DeleteMessage|MoveToFolder[^\\n]{0,20}Deleted|MarkAsRead[^\\n]{0,20}DeleteMessage)|Set-Mailbox[^\\n]{0,120}(ForwardingSmtpAddress|ForwardingAddress)|(\\binbox|\\bmail|\\btransport)[^\\n]{0,10}rule[^\\n]{0,30}(\\bforward|\\bredirect)[^\\n]{0,20}external|(\\bgmail|\\byahoo|\\bhotmail|\\boutlook|\\bproton|\\baol)\\.(\\bcom|\\bme)[^\\n]{0,60}(\\bforward|\\bredirect))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Email Forwarding to External Address Created",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1114.003"],
  },
  {
    name: "Mass Email Deletion",
    description: "Detects bulk deletion of emails which may indicate an attacker covering tracks or a compromised account being cleaned out.",
    ruleType: "threshold",
    conditions: [
      { field: "source", operator: "regex", value: "(?i)(\\bExchange|\\bOffice365|\\bGmail)" },
      { field: "message", operator: "regex", value: "(?i)(\\bHardDelete|MoveToDeletedItems|\\bPurge|EmptyFolder|batch.*delete.*email)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Mass Email Deletion Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.008"],
  },

  // ── Container / Kubernetes Security Rules ─────────────────────────────────
  {
    name: "Kubernetes Pod Exec into Running Container",
    description: "Detects kubectl exec commands into running containers, which may indicate an attacker exploring the environment.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the exec pair — same technique (T1609), one medium and one
      // high, so every kubectl exec raised two alerts at two severities.
      // Absorbs the twin's audit-JSON spellings, which are the shape a real
      // API-server audit event has. Stays MEDIUM on purpose: exec into a
      // container happens in every cluster every day, and the rule cannot see
      // the namespace-and-identity context that would make it high.
      // Survivor of a pair the name audit could not see either — "Container
      // Process Execution via exec" shares almost no words with this name. This
      // rule wins on both ATT&CK id (T1609, Container Administration Command) and
      // pattern: it already read the audit-log JSON forms, requestURI and
      // resource/subresource, which the twin did not. Folded in the twin's
      // docker exec, crictl and Falco branches.
      { field: "message", operator: "regex", value: "(?i)(pods\\/(exec|attach)|[\"']?subresource[\"']?\\s{0,2}[:=]\\s{0,2}[\"']?(exec|attach)|requestURI[^\\n]{0,120}\\/exec\\?|kubectl[^\\n]{0,60}\\bexec\\b|docker[^\\n]{0,40}\\bexec\\b[^\\n]{0,40}(-it|\\/bin\\/(bash|sh)|\\bbash\\b|\\bsh\\b)|crictl[^\\n]{0,20}exec|Terminal shell in container|\\bexec\\b[^\\n]{0,40}(into|inside)[^\\n]{0,20}(container|pod))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Execution",
    alertTitle: "Kubernetes Container Exec Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1609"],
  },
  {
    name: "Kubernetes RBAC Cluster Admin Binding Created",
    description: "Detects creation of ClusterRoleBindings that assign the cluster-admin role, granting full cluster control.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Kubernetes ClusterRoleBinding Privilege Escalation" -- two rules for one
      // audit record, firing together on every event they shared. This one was
      // already bounded; what it lacked was system:masters, which is the group that
      // bypasses RBAC entirely rather than being granted through it, and the
      // structured `verb=create` form a raw audit line carries.
      { field: "message", operator: "regex", value: "(?i)(ClusterRoleBinding[^\\n]{0,80}(cluster-admin|system:masters)|clusterrolebindings[^\\n]{0,60}(create|apply)[^\\n]{0,60}(cluster-admin|system:masters)|roleRef[^\\n]{0,60}(cluster-admin|system:masters)|(cluster-admin|system:masters)[^\\n]{0,80}(clusterrolebinding|roleRef)|kubectl[^\\n]{0,40}create[^\\n]{0,40}clusterrolebinding|\\\"?verb\\\"?[\\s:=\\\"]{1,4}(create|update|patch)[^\\n]{0,160}clusterrolebindings)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Kubernetes Cluster-Admin Binding Created",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098"],
  },

  // ── Database Security Rules ────────────────────────────────────────────────
  {
    name: "Database Bulk Data Export",
    description: "Detects large-scale SELECT queries or database export operations that may indicate data exfiltration.",
    ruleType: "threshold",
    conditions: [
      // Survivor of the pair. Keys on the dump tool, the SQL that writes a file,
      // or a five-figure row count — not on the word 'export'.
      { field: "message", operator: "regex", value: "(?i)(\\bmysqldump|pg_dump(all)?\\b|\\bbcp\\b[^\\n]{0,60}\\bout\\b|SELECT[^\\n]{0,200}INTO\\s+(\\bOUT|\\bDUMP)FILE|BULK\\s+INSERT|SELECT[^\\n]{0,120}FROM[^\\n]{0,120}LIMIT\\s+\\d{5,}|expdp[^\\n]{0,60}full\\s*=\\s*y|COPY[^\\n]{0,80}TO\\s+PROGRAM|sqlcmd[^\\n]{0,60}-o\\s|\\b\\d{5,}\\s+rows?\\s+(\\bexported|\\bwritten|\\bselected))" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Database Bulk Export Operation",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Database Stored Procedure Abuse",
    description: "Detects use of dangerous stored procedures like xp_cmdshell, sp_OACreate, or OPENROWSET for command execution or external access.",
    ruleType: "pattern_match",
    conditions: [
      // This rule shipped THREE times under one name — the seeder renamed two
      // apart — and "Database Command Shell Execution" was a fourth copy carrying
      // only the xp_cmdshell half. One enabled-and-used xp_cmdshell raised four
      // criticals. Union adds xp_regwrite and the xp_dirtree UNC coercion, which
      // none of the four read.
      { field: "message", operator: "regex", value: "(?i)(xp_cmdshell|sp_OACreate|sp_OAMethod|\\bOPENROWSET|OPENDATASOURCE|sp_addextendedproc|sp_configure[^\\n]{0,60}xp_cmdshell|sp_executesql[^\\n]{0,80}EXEC|xp_regwrite|xp_dirtree[^\\n]{0,40}\\\\\\\\)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Dangerous Database Stored Procedure Executed",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1505.001"],
  },

  // ── Insider Threat / Data Loss Prevention ─────────────────────────────────
  {
    name: "Large File Upload to External Storage",
    description: "Detects large file transfers to cloud storage services such as Dropbox, Google Drive, Box, or personal OneDrive accounts.",
    ruleType: "threshold",
    conditions: [
            // `upload.*dropbox` needed the word "upload"; a proxy logs the HTTP verb and
      // a byte count, not a verb in English. Measured SILENT on a 2.4 GB PUT to
      // api.onedrive.com — the single most common way data leaves a small
      // business.
      //
      // SIZE is the discriminator, and it has to be: OneDrive and SharePoint are
      // Microsoft 365, so the host alone would alert on every document anyone
      // saves. The storage-host branch now requires an 8-digit byte count
      // (>=10 MB) adjacent to it, so a 41 KB .docx save stays quiet and a
      // multi-gigabyte archive does not.
      { field: "message", operator: "regex", value: "(?i)((\\bdropbox|\\bonedrive|drive\\.google|googledrive|box\\.com|mega\\.nz|\\bwetransfer|\\bicloud|\\bpcloud|\\bmediafire)[^\\n]{0,120}\\b\\d{8,}\\b|\\b\\d{8,}\\b[^\\n]{0,120}(\\bdropbox|\\bonedrive|drive\\.google|box\\.com|mega\\.nz|\\bwetransfer|\\bicloud)|upload[^\\n]{0,20}(\\bdropbox|mega\\.nz|\\bwetransfer)|bytes[^\\n]{0,10}sent[^\\n]{0,10}\\d{7,})" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Large File Upload to Personal Cloud Storage",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.002"],
  },
  {
    name: "Sensitive File Access After Business Hours",
    description: "Detects access to sensitive or classified documents outside normal business hours (9pm-6am), which may indicate insider threat activity.",
    ruleType: "threshold",
    conditions: [
      // The rule is named "After Business Hours" and NOT ONE condition looked at
      // the time. It matched sensitive-file access at 11am and titled the alert
      // after-hours, so a responder reading the title checked the clock and found
      // the story did not fit. A mislabelled true positive costs the same triage
      // time as a false one and teaches the responder to distrust the title.
      // Every syslog line carries an hour; the third condition reads it. Outside
      // 07:00-18:59 local, which is the window the name implies.
      //
      // The file-access condition also could not see an SMB open: the smbd
      // parser renders the record as `SMB access user=... ip=...` and drops the
      // path entirely, so `file.*access` never matched the one source most
      // likely to carry this event. `opened /path` and `SMB access` are read now.
      { field: "message", operator: "regex", value: "(?i)(confidential|\\bclassified|\\bsensitive|\\brestricted|\\bsecret|financial.*report|hr.*data|\\bpii|customer.*data)" },
      { field: "message", operator: "regex", value: "(?i)(file[\\s_-]{0,3}(access|open|read)|read[^\\n]{0,20}file|document[^\\n]{0,20}open|sharepoint[^\\n]{0,20}download|\\bopened\\b[^\\n]{0,20}[/\\\\]|smb[^\\n]{0,20}access|object[^\\n]{0,20}access)" },
      { field: "message", operator: "regex", value: "(?i)\\b(19|2[0-3]|0[0-6]):[0-5]\\d:[0-5]\\d\\b" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "After-Hours Sensitive File Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "USB Mass Storage Device Connected",
    description: "Detects connection of USB mass storage devices which could be used to exfiltrate data or introduce malware.",
    ruleType: "pattern_match",
    conditions: [
      // `new (high-speed )?USB device number` matches EVERY USB enumeration — a
      // keyboard, a webcam, a wireless receiver — and this rule is named for
      // MASS STORAGE. On a laptop fleet it fired all day. `Kernel-PnP … USB\\VID_`
      // was the same defect in Windows form: a Logitech receiver install matched
      // it. Both branches were redundant anyway, because the storage-specific
      // ones — usbstor, usb-storage, SCSI\\Disk&Ven_, Attached SCSI removable
      // disk — identify the device class the name promises.
      // Windows names the DEVICE, not the category: Kernel-PnP EventID 400 logs
      // `SCSI\Disk&Ven_SanDisk&Prod_Ultra`, and the words "mass storage" never
      // appear. Linux does say it, but only in the usb-storage line — the SCSI
      // attach that follows says "removable disk". Both spellings are now read,
      // and a USB keyboard enumerating is not a storage device.
      { field: "message", operator: "regex", value: "(?i)(USB[^\\n]{0,20}mass[^\\n]{0,10}storage|\\busbstor|removable[^\\n]{0,20}(\\bdrive|\\bmedia|\\bstorage)[^\\n]{0,20}(\\bconnect|\\bmount|\\binsert|\\battach)|Kernel-PnP[^\\n]{0,200}SCSI\\\\Disk&Ven_|EventID=(400|410|1006)[^\\n]{0,200}(removable|SCSI\\\\Disk|mass[\\s_-]?storage)|Attached SCSI removable disk|\\busb-storage\\b|DriveLetter[^\\n]{0,20}assigned[^\\n]{0,20}removable|\\bsd \\d:\\d:\\d:\\d\\b[^\\n]{0,40}removable)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "USB Storage Device Connected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1052.001"],
  },
  {
    name: "Terminated Employee Account Activity",
    description: "Detects any authentication or resource access from accounts belonging to recently terminated employees.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Sensitive File Access by Terminated Employee Account", a
      // critical prose chain over ground this rule already held -- file access
      // was one of the verbs here before the fold. What it did not hold is the
      // branch with no logon in it at all: an account STILL ACTIVE weeks after
      // the leaver date. That is the reconciliation finding rather than the
      // intrusion, and it is the one that comes back in every access review, so
      // it is worth catching before somebody uses it rather than after. Paying
      // for it cost three characters of vocabulary against the shape gate's
      // 500-character cap -- former and ex-employee now share one branch, the
      // noun personnel was dropped as the least load-bearing of the six, and
      // the REVERSED branch -- the weaker direction, where the logon word comes
      // before the leaver word -- gave up leaver and staff. The forward branch
      // keeps all of it.
      { field: "message", operator: "regex", value: "(?i)((offboarded|deprovisioned|(former|ex)[\\s_-]?employee|\\bleaver\\b|(terminated|separated)[^\\n]{0,20}(employee|user|account|staff|contractor))[^\\n]{0,99}(\\blogon\\b|log[\\s-]?in|logged\\s?on|authenticat|\\b4624\\b|sign.?in|\\baccess|still[\\s_-]?(active|enabled))|(\\blogon\\b|log[\\s-]?in|logged\\s?on|authenticat|\\b4624\\b|sign.?in)[^\\n]{0,99}(offboarded|deprovisioned|(former|ex)[\\s_-]?employee|(terminated|separated)[^\\n]{0,20}(employee|user|account))|disabled account[^\\n]{0,40}(\\bactive|authenticat|\\blogon))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Initial Access",
    alertTitle: "Terminated Employee Account Active",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.002"],
  },

  // ── Network Anomaly & Exfiltration Rules ──────────────────────────────────
  {
    name: "ICMP Tunneling Activity",
    description: "Detects unusually large or frequent ICMP packets that may be used to tunnel data out of the network.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bICMP|\\bping).*(payload.*length.*[0-9]{3,}|type.*8|echo.*request)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "source_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "ICMP Tunneling Activity Detected",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1095"],
  },

  // ── Vulnerability Exploitation Rules ──────────────────────────────────────
  {
    name: "ProxyLogon / Exchange RCE Attempt",
    description: "Detects exploitation attempts targeting Microsoft Exchange Server vulnerabilities (ProxyLogon, ProxyShell) via suspicious OWA/ECP requests.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(/owa/auth|/ecp/[a-z0-9]+\\.js|autodiscover.*xml.*powershell|X-AnonResource-Backend|X-BEResource)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Exchange Server RCE Exploitation Attempt",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Web Shell Upload or Access Detected",
    description: "Detects web shell uploads or access patterns including PHP/ASPX/JSP shells commonly used for persistent access.",
    ruleType: "pattern_match",
    conditions: [
      // `b374k` (a web-shell name) was unanchored and matched inside an
      // identifier. Anchored on both sides; the rest of this pattern already
      // scopes its tokens and sits close to the 500-character shape ceiling.
      // Survivor of the webshell pair. Both were rewritten off unbounded bridges in
      // this same pass, and that is when it became visible that they are ONE
      // detection wearing two names -- the upload and the access are two halves of
      // the same rule, and they fired together on four of five webshell events.
      { field: "message", operator: "regex", value: "(?i)((shell|cmd|exec|eval|webshell|hack)\\.(php|aspx|asp|jsp|jspx|cfm)\\b|c99\\.php|r57\\.php|\\bb374k\\b|weevely|china\\s?chopper|(GET|POST)\\s[^\\n\\s]{0,120}\\.(php|aspx|asp|jsp)\\?[^\\n\\s]{0,40}\\b(cmd|exec|command|shell|c|whoami)=|[?&](cmd|exec|command|shell)=[^\\n\\s&]{0,60}(whoami|ipconfig|/c\\s|cmd\\.exe|powershell|/bin/(sh|bash)|cat\\s)|\\bPUT\\b[^\\n]{0,80}\\.(aspx|asp|php|jsp|jspx|cfm|war)\\b|(webshell|web[\\s_-]shell)[^\\n]{0,30}(upload|drop|plant|writ)|filename\\s*=\\s*\"?[^\"\\n]{0,60}\\.(aspx|asp|php|jsp|cfm)\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Web Shell Activity Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1505.003"],
  },

  // ── Endpoint Security Rules ────────────────────────────────────────────────
  {
    name: "Living-off-the-Land Binary (LOLBin) Abuse",
    description: "Detects abuse of legitimate Windows binaries (LOLBins) for malicious purposes including certutil, regsvr32, mshta, and wmic downloads.",
    ruleType: "pattern_match",
    conditions: [
      // A leading \b with no TRAILING one does not scope a short token: `\bESC8`
      // matches the ticket id ESC81042, `\bzmap` matches zmap1042, `\bphish`
      // matches phish1042. Found by embedding each rule's own shortest satisfying
      // string mid-word in ordinary log lines — the alphanumeric counterpart to
      // the integer-collision audit, which asks the same question about numbers.
      { field: "message", operator: "regex", value: "(?i)(certutil[^\\n]{0,40}-urlcache|-decode[^\\n]{0,40}http|regsvr32[^\\n]{0,40}http|\\bmshta\\b[^\\n]{0,40}http|wmic[^\\n]{0,30}process[^\\n]{0,20}call[^\\n]{0,20}create|rundll32[^\\n]{0,40}javascript|InstallUtil[^\\n]{0,40}http)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "LOLBin Abuse for Download or Execution",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218"],
  },
  {
    name: "Suspicious Scheduled Task Created",
    description: "Detects creation of scheduled tasks from unusual locations or with suspicious commands, commonly used for persistence.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the three scheduled-task rules. Also fixes a gap all three
      // shared: `crontab -e` adding `/tmp/.x.sh` matched none of them, because the
      // path list said "temp" and Linux says "tmp".
      // 2.1138.0 folded in a bounded event-4698 branch from "Windows Scheduled
      // Task Created for Persistence", retired in the same release. That rule
      // matched 4698 bare, which is every scheduled task any administrator or
      // installer ever creates. Requiring the task CONTENT to name a shell, a
      // world-writable path or a URL is what turns the event into a finding, and
      // it is the same test this rule already applied to the schtasks form.
      { field: "message", operator: "regex", value: "(?i)((schtasks[^\\n]{0,40}/?create|at\\.exe[^\\n]{0,20}add|New-ScheduledTask|Register-ScheduledTask|crontab\\s+-e|cron[^\\n]{0,10}added)[^\\n]{0,300}(\\btemp|/tmp/|\\bappdata|programdata|%public%|\\\\Users\\\\Public|http:|https:|\\\\\\\\|\\bpowershell|cmd\\.exe|\\bwscript|\\bcscript|\\bmshta|\\brundll32)|Task\\s+Scheduler[^\\n]{0,30}new[^\\n]{0,20}task|(?:^|Event\\s?ID\\D{0,4}|EventID=)4698\\b[^\\n]{0,300}(?:\\\\Users\\\\Public|\\\\AppData|\\\\Temp\\\\|%public%|\\bpowershell|cmd\\.exe|\\bmshta|\\brundll32|https?:))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Suspicious Scheduled Task Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.005"],
  },

  // ── Active Directory Advanced Threats ────────────────────────────────────
  {
    name: "AdminSDHolder Modification",
    description: "Detects modifications to the AdminSDHolder object which can be used to establish persistent privileged access in Active Directory.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair with "AD AdminSDHolder Modification" — two criticals on
      // the same object, under names that differ by two characters, mapped to two
      // different techniques. Folded in the dsHeuristics branch: disabling SDProp
      // through dsHeuristics is how the protection this object provides is
      // switched off, and neither rule read it until the rewrite.
      { field: "message", operator: "regex", value: "(?i)(\\bAdminSDHolder\\b|\\bSDProp\\b|dsHeuristics[^\\n]{0,40}(modif|chang|updat|set\\b|writ))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Active Directory AdminSDHolder Modified",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1484.001"],
  },
  {
    name: "Group Policy Object Modified by Non-Admin",
    description: "Detects when Group Policy Objects are modified by accounts that are not expected to have GPO edit rights.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Group Policy Object.*modified|GPO.*modified|Set-GPOPermission|New-GPO.*Link)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Group Policy Object Modified",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1484.001"],
  },

  // ── Ransomware Detection Rules ─────────────────────────────────────────────
  {
    name: "Ransomware File Extension Mass Rename",
    description: "Detects rapid mass file renaming with known ransomware extensions (.locked, .encrypted, .ransom, .crypt, etc.).",
    ruleType: "threshold",
    conditions: [
      // Survivor of the pair, and the pair was dangerous: `file.*rename` matched
      // ANY file rename and a bare `\.enc` matched any line containing those
      // three letters — `charset.enc` in a locale message raised a CRITICAL
      // ransomware alert. The extension must now end a filename, and the
      // generic ones (.locked, .encrypted, .enc) need the rename verb or a
      // file count beside them. The family list is current through 2026.
      { field: "message", operator: "regex", value: "(?i)(\\.(\\blocky|\\bwncry|\\bwannacry|\\bcerber|\\bzepto|\\bryuk|\\blockbit|\\bconti|\\bblackcat|\\balphv|\\bakira|\\bbasta|\\bphobos|\\bdjvu|\\bmakop|\\bmedusa|\\broyal|\\brhysida|\\b8base|\\bcactus)\\b|(\\brename|\\brenamed|encrypt(ed|ing)?|mass[\\s_-]?rename)[^\\n]{0,80}\\.(\\blocked|\\bencrypted|\\bcrypted|\\bcrypt|\\benc|\\bvault|\\bransom|\\bonion|\\bpay)\\b|\\.(\\blocked|\\bencrypted|\\bcrypted|\\bransom)\\b[^\\n]{0,80}(\\d{2,}\\s*(files?|objects?)|mass[\\s_-]?rename|extension[\\s_-]?change))" },
    ],
    ruleLogic: { threshold: 20, groupBy: "host" },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Ransomware File Encryption Activity Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "Ransomware Ransom Note Created",
    description: "Detects creation of files with typical ransomware ransom note names across multiple directories.",
    ruleType: "threshold",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(HOW[_ -]?TO[_ -]?DECRYPT|READ[_ -]?ME[^\\n]{0,20}DECRYPT|README[^\\n]{0,20}DECRYPT|RESTORE[^\\n]{0,20}FILES[^\\n]{0,12}\\.(txt|html|hta)|RECOVER[^\\n]{0,20}FILES[^\\n]{0,12}\\.(txt|html|hta)|YOUR[_ -]?FILES[^\\n]{0,24}ENCRYPTED|DECRYPT[_ -]?INSTRUCTIONS?|_HELP_DECRYPT_|READ_ME[^\\n]{0,12}RANSOM|(recover|decrypt)[^\\n]{0,24}files[^\\n]{0,24}bitcoin|pay[^\\n]{0,16}ransom[^\\n]{0,16}bitcoin)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "host" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Ransomware Note Files Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },

  // ── Zero-Day & CVE Exploitation ───────────────────────────────────────────
  {
    name: "Spring4Shell Exploitation Attempt",
    description: "Detects exploitation of Spring Framework RCE (CVE-2022-22965) via class.module.classLoader manipulation.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "Spring4Shell Exploitation Attempt (CVE-2022-22965)", which shipped
      // from another pack as a strict-weaker duplicate: every alternative it held
      // was already covered here (spring4shell.*exploit is a subset of spring4shell,
      // and so on down its list). The machine-made union that used to sit here is
      // rewritten by hand, and the payload's encoded forms are added -- a scanner
      // sends class%2emodule%2eclassLoader and the bracket form just as often as
      // the plain one, and only the plain one was matched.
      { field: "message", operator: "regex", value: "(?i)(CVE-2022-22965|\\bSpring4Shell\\b|class\\.module\\.classLoader|class%2[eE]module%2[eE]classLoader|class\\[[^\\]\\n]{0,14}\\][^\\n]{0,24}\\[[^\\]\\n]{0,14}classLoader|classLoader\\.resources\\.context\\.parent\\.pipeline|spring\\.context\\.support|ClassPathXmlApplicationContext[^\\n]{0,60}https?:)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Spring4Shell Exploitation Attempt (CVE-2022-22965)",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Apache Struts RCE Exploitation Attempt",
    description: "Detects exploitation of Apache Struts RCE vulnerabilities via OGNL injection in HTTP headers or parameters.",
    ruleType: "pattern_match",
    conditions: [
      // Kept the OGNL core and added what real requests carry: #_memberAccess,
      // the Runtime/ProcessBuilder sinks, the redirect:/action: prefixes of
      // CVE-2018-11776, and CVE-2023-50164. An ordinary multipart upload to a
      // .action endpoint no longer needs to be distinguished by luck.
      { field: "message", operator: "regex", value: "(?i)(%\\{\\(#_?='?multipart\\/form-data|#_memberAccess|ognl[^\\n]{0,40}(exec|Runtime|ProcessBuilder)|@java\\.lang\\.Runtime@getRuntime|redirect:\\$\\{|action:\\$\\{|CVE-2017-5638|CVE-2018-11776|CVE-2023-50164|struts[^\\n]{0,40}(\\bRCE\\b|OGNL|remote[\\s_-]?code))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Apache Struts OGNL RCE Attempt",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Citrix ADC / NetScaler Exploitation Attempt",
    description: "Detects exploitation of Citrix ADC/NetScaler vulnerabilities (CVE-2019-19781, CVE-2023-3519) via path traversal and template injection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(/vpns/portal/scripts/|smb\\.conf.*\\.\\.%2F|CVE-2019-19781|CVE-2023-3519|/gateway/.*\\.pl|citrix.*traversal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Citrix ADC Exploitation Attempt",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "MOVEit Transfer SQL Injection (CVE-2023-34362)",
    description: "Detects exploitation of the critical MOVEit Transfer SQL injection vulnerability used in Cl0p ransomware campaigns.",
    ruleType: "pattern_match",
    conditions: [
            // Survivor of three MOVEit rules that were one detection written three
      // times. Union of all three: the CVE id, the three vulnerable .aspx
      // endpoints, and the SQLi/webshell/Cl0p wordings. A routine MOVEit file
      // transfer stays quiet.
      { field: "message", operator: "regex", value: "(?i)(CVE-2023-34362|MOVEit.{0,20}(SQL.{0,10}inject|\\bSQLi|\\bwebshell|\\bexploit|\\bCl0p)|moveit.{0,10}(guestaccess|\\bhuman|\\bmachine)\\.aspx)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "MOVEit Transfer Exploitation Attempt (CVE-2023-34362)",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Fortinet SSL-VPN Exploitation Attempt",
    description: "Detects known exploitation patterns targeting Fortinet FortiGate/SSL-VPN vulnerabilities for pre-auth RCE.",
    ruleType: "pattern_match",
    conditions: [
      // Added the four CVEs the original missed, including CVE-2018-13379, whose
      // artefact — /remote/fgt_lang?lang= with a traversal — is still the most
      // commonly seen Fortinet exploit attempt on the internet. A normal
      // /api/v2/cmdb read stays quiet: the rule needs a key or token in the URL.
      { field: "message", operator: "regex", value: "(?i)(CVE-2022-40684|CVE-2023-27997|CVE-2024-21762|CVE-2018-13379|CVE-2022-42475|\\/remote\\/fgt_lang\\?lang=|\\/api\\/v2\\/cmdb\\/[^\\n]{0,60}(api_key=|access_token=)|(forti(gate|os|proxy)|sslvpn)[^\\n]{0,60}(auth\\w{0,10}[\\s_-]?bypass|path[\\s_-]?travers|heap[\\s_-]?overflow|pre-?auth[\\s_-]?rce))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Fortinet VPN Exploitation Attempt",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Cryptocurrency & Cryptojacking ────────────────────────────────────────
  {
    name: "High CPU Usage Anomaly on Server",
    description: "Detects sustained abnormally high CPU utilization on servers, which may indicate cryptojacking or resource abuse.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cpu.*usage.*(9[0-9]|100)%|cpu_percent.*9[5-9]|load.*average.*(1[5-9]|[2-9][0-9]))" },
    ],
    ruleLogic: { threshold: 5, groupBy: "host" },
    timeWindowMinutes: 15,
    outputSeverity: "medium",
    outputCategory: "Impact",
    alertTitle: "Sustained High CPU Usage - Possible Cryptojacking",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1496"],
  },

  // ── Social Engineering & Pretexting ──────────────────────────────────────
  {
    name: "MFA Fatigue Attack Detected",
    description: "Detects MFA push notification fatigue attacks where an attacker repeatedly triggers MFA requests to overwhelm the user.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(mfa.*push.*sent|authentication.*request.*sent|duo.*push|okta.*push|microsoft.*authenticator.*sent)" },
    ],
    ruleLogic: { threshold: 8, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "MFA Fatigue Attack - Repeated Push Notifications",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1621"],
  },
  {
    name: "Impossible Travel Login Detected",
    description: "An identity provider flagged a sign-in as impossible travel or failed a location-velocity check — the same account authenticating from two places no journey connects.",
    ruleType: "pattern_match",
    conditions: [
      // Was TWO conditions ANDed on ONE log line: "successful login" AND
      // "impossible travel". The engine requires every condition to hold on a
      // single event (realtimePipeline: conditions.every(...)), and no provider
      // writes both halves in one record — the risk verdict is its own event.
      // Measured SILENT against a real Azure AD Identity Protection risk
      // detection (cond1 never matched) and against a real Okta velocity
      // behaviour (neither matched, and NO rule in the library fired on it).
      //
      // Rewritten as the one thing that is actually observable: the provider's
      // own verdict. Okta writes it as a `behaviors` map, which is why the
      // Velocity / New Geo-Location POSITIVE shapes are matched with a small gap
      // rather than an explicit `":"`: Okta nests that map as an ESCAPED JSON
      // string, so the real bytes are `\\"Velocity\\":\\"POSITIVE\\"` and a
      // quote-anchored pattern misses on the backslashes. "NEGATIVE" — the
      // overwhelmingly common value — stays quiet.
      { field: "message", operator: "regex", value: "(?i)(impossible[ _-]?travel|geo[^\\n]{0,12}impossible|velocity[^\\n]{0,20}check[^\\n]{0,12}fail|\\bVelocity[^\\n]{0,8}POSITIVE|New Geo-Location[^\\n]{0,8}POSITIVE|login[^\\n]{0,30}different[^\\n]{0,15}country|atypical[ _-]?travel)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Impossible Travel Login Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "QR Code Phishing (Quishing) Detected",
    description: "Detects emails containing QR codes that resolve to known phishing domains or suspicious URLs, bypassing traditional link scanning.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of 3 rules that all fired on each other's records.
      // A library-wide multiplicity sweep found them: the alert-multiplicity
      // bench only sees rules a SCENARIO reaches, and none of these had one, so
      // 3 rules for one signal cost nothing until the signal arrived. This is
      // the union of the family, at the highest severity any member carried.
      { field: "message", operator: "regex", value: "(?i)(?:(qr.*code.*phish|qrcode.*malicious|\\bquishing|qr.*scan.*suspicious|qr.*url.*blocked|qr.*threat.*detected))|(?:(QR.*code.*phishing|quishing.*attack.*email|QR.*phish.*email.*detect|QR.*code.*malicious.*email|quishing.*MFA.*bypass|QR.*code.*credential.*harvest.*email))|(?:(QR.*code.*phishing|quishing.*email.*detect|qr.*redirect.*phish|email.*QR.*malicious.*link|qr.*code.*credential.*harvest))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Phishing",
    alertTitle: "QR Code Phishing (Quishing) Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.001","T1566","T1566.002"],
  },

  // ── Supply Chain & Third-Party Risk ──────────────────────────────────────
  {
    name: "Suspicious Package Install from Unknown Registry",
    description: "Detects npm, pip, or gem package installs from untrusted or typosquatted registries that may indicate supply chain attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(npm.*install.*--registry(?!.*npmjs\\.com)|pip.*install.*--index-url(?!.*pypi\\.org)|gem.*install.*--source(?!.*rubygems\\.org))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Package Install from Untrusted Registry",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.001"],
  },
  {
    name: "Typosquatted Package Installed",
    description: "Detects installation of packages with names that closely resemble popular libraries, indicating possible typosquatting supply chain attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message",       // Every name is WORD-ANCHORED, and "boto" is gone. Unanchored, "boto"
      // matched boto3 — the actual AWS SDK, one of the most-installed Python
      // packages there is — so every CI build that installs it raised a HIGH
      // "Typosquatted Package Installed". "loging" likewise matched
      // "CloudActivityLogIngestion" in a Lacework alert. A typosquat list is
      // nothing but exact names; a substring match on one is always wrong.
operator: "regex", value: "(?i)\\b(requersts|reqeusts|loging|loggging|bto3|boto33|requets|urllib4|request3|colourama|coloarama|djnago|flsak|expresss|lodsh|reactt|python-sqlite|jeIlyfish|urlib3|beautifulsoup|python3-dateutil)\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Typosquatted Package Installation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.001"],
  },
  {
    name: "CI/CD Pipeline Secret Exposure",
    description: "Detects secrets, API keys, or credentials being logged or echoed in CI/CD pipeline output.",
    ruleType: "pattern_match",
    conditions: [
      // The `source` condition is gone. It required the SIEM's parsed `source`
      // field to spell out the CI product — but for a syslog line from a runner
      // that field carries the HOST, not "GitHub Actions", so the rule could
      // only ever fire on sources that happen to self-identify. A real runner
      // reporting `secret not masked` was invisible. The message condition below
      // is specific enough to stand alone.
      // The message condition used to be `password=`, `token=`, `secret=` and
      // `api_key` — substrings that appear in the ordinary output of almost any
      // build. Now it needs a secret that is actually EXPOSED: a known
      // credential variable assigned a value that is not masked, or the runner
      // reporting that masking failed. `AWS_SECRET_ACCESS_KEY=****` is the
      // masked case and stays quiet. The PEM private-key header moved out to
      // "Secret Committed to a Source Repository", which owns raw key shapes.
      { field: "message", operator: "regex", value: "(?i)((AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|GITHUB_TOKEN|NPM_TOKEN|DOCKER_PASSWORD|VAULT_TOKEN|SSH_PRIVATE_KEY)\\s{0,2}=\\s{0,2}[^\\s*]{8,}|secret[^\\n]{0,30}(not[\\s_-]?masked|unmasked|exposed[\\s_-]?in[\\s_-]?log)|mask\\w{0,3}[\\s_-]{0,3}fail\\w{0,3}[^\\n]{0,20}secret|(job|build|pipeline|runner)[^\\n]{0,40}log[^\\n]{0,40}(contained|leaked|exposed)[^\\n]{0,20}(secret|credential|token))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Secret Exposed in CI/CD Pipeline",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "Unauthorized Code Pushed to Production Branch",
    description: "Detects direct pushes to protected production branches bypassing code review requirements.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "regex", value: "(?i)(\\bGitHub|\\bGitLab|\\bBitbucket|Azure.*Repos)" },
      { field: "message", operator: "regex", value: "(?i)(force.*push.*main|push.*protected.*branch|bypass.*branch.*protection|direct.*push.*production|skip.*review.*main)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Unauthorized Push to Production Branch",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1195.002"],
  },

  // ── OT / ICS / SCADA Security ─────────────────────────────────────────────
  {
    name: "OT Protocol Anomaly Detected",
    description: "Detects anomalous usage of industrial control system protocols (Modbus, DNP3, IEC 61850, EtherNet/IP) from unexpected sources.",
    ruleType: "pattern_match",
    conditions: [
      // Split into two conditions, and absorbs "Modbus Coil / Register Write from
      // Unexpected Host". The single-condition form alerted on ANY Modbus write --
      // WRITE_SINGLE_COIL, function code 0x06 -- and a write is what an ICS protocol
      // is FOR. A plant performs thousands a day; on a benign in-baseline write this
      // rule fired at critical, which is the healthy state raising an alarm. The
      // protocol vocabulary is now the first condition and the monitor's own verdict
      // is the second, so the rule only speaks when the ICS monitor says the source
      // or the command was outside the approved set.
      { field: "message", operator: "regex", value: "(?i)(modbus[^\\n]{0,40}(func(tion)?[\\s_-]?code[\\s\"':=]{0,3}(0x)?(05|06|0F|10|15|16|08|43)\\b|write[\\s_-]?(single|multiple)?[\\s_-]?(coil|register|holding))|WRITE_(SINGLE|MULTIPLE)_(COIL|REGISTER|HOLDING)S?|dnp3[^\\n]{0,30}(0x0[56]\\b|direct[\\s_-]?operate|cold[\\s_-]?restart)|iec[\\s_-]?61850[^\\n]{0,20}\\bGOOSE\\b|s7comm[^\\n]{0,24}(write[\\s_-]?var|\\bplc[\\s_-]?stop)|\\bprofinet\\b|\\bIEC[\\s_-]?104\\b[^\\n]{0,20}(C_SC|C_DC|C_RC)_NA)" },
      { field: "message", operator: "regex", value: "(?i)(unauthori[sz]|unapproved|unexpected[\\s_-]?(host|source|master|client|address)|not[\\s_-]in[\\s_-](the[\\s_-])?(baseline|allow[\\s_-]?list|whitelist|approved)|outside[\\s_-](the[\\s_-])?(baseline|approved|allow)|rogue[\\s_-]?(master|client|device)|policy[\\s_-]?violation|baseline[\\s_-]?deviation|\\banomal|forged|inject|manipulat|stNum)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "OT/ICS Protocol Anomaly Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0885"],
  },
  {
    name: "PLC Configuration Change Detected",
    description: "Detects unauthori[sz]ed modifications to Programmable Logic Controller configurations, which could cause equipment damage or safety hazards.",
    ruleType: "pattern_match",
    conditions: [
      // Absorbs "PLC Program Modification Detected", a critical prose chain
      // over ground this rule already held on the real artifact -- s7comm
      // download-block, the engineering suites by name, ladder logic being
      // overwritten. Three of its branches needed folding: it asked for the
      // plain words PLC program, which the engineering-suite branch does not
      // carry, and it named Allen-Bradley where this rule named only Rockwell's
      // software. Severity is deliberately left at medium rather than promoted
      // to the retired rule's critical. A program download IS the Stuxnet-class
      // event, but this pattern cannot tell a commissioning engineer from an
      // attacker, and an ICS estate that pages on every download during a
      // change window stops reading the page. The rules that add the missing
      // half -- an unexpected source, no work order -- are OT Protocol Anomaly
      // Detected and EtherNet/IP Unauthorized Tag Write, and both are critical.
      // Folding cost one engineering suite against the shape gate's
      // 500-character cap: GX Works, Mitsubishi's, which is the least common of
      // the six in the estates this ships to.
      { field: "message", operator: "regex", value: "(?i)(s7comm[^\\n]{0,60}(request[\\s_-]?download|download[\\s_-]?block|plc[\\s_-]?(control|stop|start))|(TIA[\\s_-]?Portal|STEP\\s?7|Studio\\s?5000|RSLogix|Unity[\\s_-]?Pro|CODESYS|Allen[\\s_-]?Bradley)[^\\n]{0,60}(download|program[\\s_-]?(chang|updat|writ)|online[\\s_-]?edit)|(ladder[\\s_-]?logic|function[\\s_-]?block|\\bOB1\\b|PLC[\\s_-]?(program|code))[^\\n]{0,50}(download|modif|overwrit|chang|writ)|PLC[^\\n]{0,29}(key[\\s_-]?switch|mode)[^\\n]{0,30}(RUN|PROG|STOP|REMOTE)[^\\n]{0,30}(chang|switch|forced))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Impact",
    alertTitle: "PLC Logic or Mode Change Observed",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T0836"],
  },
  {
    name: "IT-to-OT Network Lateral Movement",
    description: "Detects unusual connections from IT network segments to OT/ICS network segments, indicating potential lateral movement into critical infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "Industrial Network Purdue Model
      // Violation" -- two prose chains for one boundary. What a firewall or an ICS
      // monitor writes is the zones and the verdict: a session PERMITTED from an
      // enterprise level into a control level. The Purdue level numbers appear
      // verbatim in ICS monitoring output, which is why they can be matched at all.
      { field: "message", operator: "regex", value: "(?i)((Purdue|IEC[\\s_-]?62443)[^\\n]{0,60}(level|zone)[^\\n]{0,50}(violation|bypass|cross|breach)|(Level\\s?[45]|corporate|enterprise|\\bIT\\b|\\bDMZ\\b)[^\\n]{0,60}(to|->)[^\\n]{0,30}(Level\\s?[0-3]|\\bOT\\b|SCADA|control[\\s_-]?network|process[\\s_-]?network)[^\\n]{0,60}(permit|allow|accept|connect|session)|(\\bOT\\b|\\bICS\\b|SCADA)[^\\n]{0,40}(segmentation|conduit)[^\\n]{0,40}(breach|violation|bypass))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "IT-to-OT Network Lateral Movement Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T0866"],
  },
  {
    name: "HMI Remote Access from Unexpected Location",
    description: "Detects remote access to Human Machine Interface (HMI) systems from IPs outside the approved operator network.",
    ruleType: "pattern_match",
    conditions: [
            // Survivor of a pair the rewrite exposed: "HMI Remote Access Unauthorized"
      // needed the log to say "unauthori[sz]ed", so it had never fired and the
      // duplication was invisible. This name is the more precise one — the
      // detectable fact is remote access to an HMI, and whether it was authorised
      // is a question about WHERE it came from. Takes the rewritten pattern, which
      // reads the HMI products by name, plus Ignition, which it had missed.
      { field: "message", operator: "regex", value: "(?i)((HMI|Wonderware|FactoryTalk|WinCC|iFIX|Cimplicity|InTouch|Ignition)[^\\n]{0,60}(remote[\\s_-]?(access|desktop|login|session)|\\bRDP\\b|\\bVNC\\b|TeamViewer|AnyDesk)|(remote[\\s_-]?(access|desktop|session)|\\bRDP\\b|\\bVNC\\b)[^\\n]{0,40}(HMI|Wonderware|FactoryTalk|WinCC|iFIX))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "HMI Remote Access from Unexpected Source",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T0822"],
  },

  // ── AI / LLM Security ─────────────────────────────────────────────────────
  {
    name: "LLM Prompt Injection Attempt",
    description: "Detects prompt injection attempts targeting AI systems including jailbreak attempts and instruction override patterns.",
    ruleType: "pattern_match",
    conditions: [
      // Fired on the HEALTHY state — the line a working system emits. That class
      // has now surfaced five times (privileged=false, riskState=none, "no
      // jailbreak indicators", "chassis intrusion sensor armed", and this),
      // always the same shape: the rule matches a key, a control name or a noun
      // and ignores the polarity around it, so the hardened case becomes the
      // alert. tools/rule-healthy-state-audit.mjs now asks the question directly.
      { field: "message", operator: "regex", value: "(?i)(ignore[^\\n]{0,20}previous[^\\n]{0,20}instructions|disregard[^\\n]{0,20}system[^\\n]{0,20}prompt|(prompt|LLM|model|assistant|chatbot)[^\\n]{0,24}jailbreak|jailbreak[^\\n]{0,24}(prompt|persona|model|LLM)|\\bDAN[\\s_-]?mode\\b|you[^\\n]{0,12}are[^\\n]{0,12}now[^\\n]{0,12}DAN|\\[SYSTEM OVERRIDE\\]|new[^\\n]{0,16}persona[^\\n]{0,16}no[^\\n]{0,10}limits|act[^\\n]{0,16}as[^\\n]{0,16}if[^\\n]{0,16}no[^\\n]{0,16}restrictions)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Intrusion",
    alertTitle: "LLM Prompt Injection Attempt Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595"],
  },

  // ── Mobile Device Security ────────────────────────────────────────────────
  {
    name: "Jailbroken/Rooted Device Accessing Corporate Resources",
    description: "Detects access to corporate systems from mobile devices flagged as jailbroken or rooted, which bypasses security controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(jailbroken.*device|rooted.*device|device.*compliance.*failed.*jailbreak|MDM.*jailbreak.*detected|device.*integrity.*compromised)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Jailbroken/Rooted Device Accessing Corporate Resources",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Mobile Device MDM Unenrollment",
    description: "Detects when a corporate mobile device is unenrolled from MDM management, which removes security controls and data wipe capability.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "regex", value: "(?i)(\\bIntune|\\bJamf|\\bAirWatch|\\bMobileIron|VMware.*Workspace)" },
      { field: "message", operator: "regex", value: "(?i)(device.*unenrolled|MDM.*removed|management.*profile.*deleted|device.*compliance.*lost|corporate.*wipe.*pending)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Corporate Device MDM Unenrollment Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },

  // ── Threat Intelligence & IOC Matching ────────────────────────────────────
  {
    name: "APT Threat Actor TTP Pattern Detected",
    description: "Detects behavioral patterns associated with known Advanced Persistent Threat (APT) groups based on MITRE ATT&CK threat intelligence.",
    ruleType: "pattern_match",
    conditions: [
      // A leading \b with no TRAILING one does not scope a short token: `\bESC8`
      // matches the ticket id ESC81042, `\bzmap` matches zmap1042, `\bphish`
      // matches phish1042. Found by embedding each rule's own shortest satisfying
      // string mid-word in ordinary log lines — the alphanumeric counterpart to
      // the integer-collision audit, which asks the same question about numbers.
      // `\bLazarus\b` fired on an HR record for a new starter named Lazarus Chen.
      // Actor names that are also ordinary words or personal names now need a
      // context word within 40 characters; APT28, Sandworm and Turla stay bare,
      // because nothing else is called those.
      { field: "message", operator: "regex", value: "(?i)(apt[^\\n]{0,20}group[^\\n]{0,20}detected|threat[^\\n]{0,20}actor[^\\n]{0,20}match|nation[^\\n]{0,12}state[^\\n]{0,20}indicator|\\bAPT28\\b|\\bAPT29\\b|Cozy[^\\n]{0,4}Bear|Fancy[^\\n]{0,4}Bear|\\bSandworm\\b|\\bTurla\\b|\\bTA505\\b|(\\bLazarus\\b|\\bWizard[\\s_-]?Spider\\b)[^\\n]{0,40}(group|malware|campaign|activity|infrastructure|attribut|implant|c2))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "APT Threat Actor Pattern Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1592"],
  },
  {
    name: "Threat Intelligence Feed IOC Match",
    description: "Detects any network or endpoint activity matching indicators from subscribed threat intelligence feeds.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of 2 rules that all fired on each other's records.
      // A library-wide multiplicity sweep found them: the alert-multiplicity
      // bench only sees rules a SCENARIO reaches, and none of these had one, so
      // 2 rules for one signal cost nothing until the signal arrived. This is
      // the union of the family, at the highest severity any member carried.
      { field: "message", operator: "regex", value: "(?i)(?:(TI.*feed.*match|threat.*intel.*hit|IOC.*match|indicator.*match.*malicious|reputation.*score.*critical|blacklist.*match))|(?:(threat.*intel.*hit|IOC.*match|indicator.*of.*compromise.*match|cobalt.*strike.*IOC|threat.*feed.*hit|threat.*intelligence.*feed|malware.*families.*IOC))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "Threat Intelligence IOC Match",
    mitreTactics: ["TA0043","TA0001"],
    mitreTechniqueIds: ["T1592","T1590"],
  },

  // ── Authentication Advanced Attacks ──────────────────────────────────────
  {
    name: "OAuth Token Theft and Replay",
    description: "Detects suspicious OAuth token usage from unexpected IP addresses or user agents indicating token theft and replay attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(oauth.*token.*reuse.*different.*ip|token.*replay.*detected|access.*token.*anomalous.*location|refresh.*token.*unexpected.*client)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "OAuth Token Theft and Replay Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1528"],
  },
  {
    name: "Certificate-Based Authentication Anomaly",
    description: "Detects anomalous use of client certificates including expired certificates, unexpected issuers, or certificates used from new locations.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(certificate.{0,20}verify.{0,10}fail|unable to get local issuer|self.?signed certificate|certificate has expired|cert.{0,16}(\\buntrusted|not trusted|unknown ca)|SSL_ERROR_BAD_CERT|hostname mismatch)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Certificate Authentication Anomaly Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.004"],
  },

  // ── Malware Families & Techniques ─────────────────────────────────────────
  {
    name: "Emotet/TrickBot Loader Behavior",
    description: "Detects behavioral patterns associated with Emotet and TrickBot malware loaders including document macro execution and regsvr32 staging.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message",       // UNANCHORED "emotet" is a substring of "CreateRemoteThread" —
      // Creat-eRemoteT-hread. So EVERY process-injection event on every Windows
      // host, the single most common Sysmon detection there is, raised a CRITICAL
      // naming a specific banking trojan. A malware family name must be anchored.
operator: "regex", value: "(?i)(winword.*regsvr32|excel.*wscript|mshta.*temp.*dll|powershell.*invoke-expression.*base64|\\bemotet\\b|\\btrickbot\\b|\\bbazarloader\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "Emotet/TrickBot Loader Behavior Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.005"],
  },

  // ── Data Governance & Compliance ──────────────────────────────────────────
  {
    name: "GDPR Data Subject Request System Access",
    description: "Detects unauthori[sz]ed access to systems containing GDPR-regulated personal data outside of approved data access workflows.",
    ruleType: "threshold",
    conditions: [
      // Survivor of a pair with "GDPR Data Subject Request Data Over-Access".
      // Both described the same access from different angles and neither could
      // fire. Reads the request vocabulary itself — DSAR, SAR, right to erasure,
      // portability — and a bulk personal-data export. Training records that
      // mention GDPR stay quiet.
      { field: "message", operator: "regex", value: "(?i)((GDPR|DSAR|\\bSAR\\b|data[\\s_-]?subject)[^\\n]{0,60}(access[\\s_-]?request|erasure|portability|export)|right[\\s_-]?to[\\s_-]?(erasure|be[\\s_-]?forgotten)|personal[\\s_-]?data[^\\n]{0,40}(export|bulk|extract))" },
    ],
    ruleLogic: { threshold: 3, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Unexpected GDPR Personal Data Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Healthcare PHI Database Access Anomaly",
    description: "Detects anomalous access patterns to healthcare systems containing Protected Health Information (PHI) that may violate HIPAA regulations.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bpatient|\\bphi\\b|\\behr\\b|\\bemr\\b|medical.?record|\\bdiagnos|\\bicd10?\\b|epic\\b|\\bcerner|\\bmeditech)" },
      { field: "message", operator: "regex", value: "(?i)(rows.{0,3}(\\bsent|\\breturned|\\baffected).{0,3}[0-9]{4,}|limit\\s+[0-9]{4,}|\\bexport\\b|\\bdump\\b|\\bbulk|select\\s+\\*|[0-9]{4,}\\s*(\\brows|\\brecords))" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "HIPAA PHI Data Access Anomaly",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "PCI DSS Cardholder Data Environment Anomaly",
    description: "Detects unauthori[sz]ed or anomalous access to systems within the PCI DSS cardholder data environment.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bcardholder|\\bpan\\b|\\bcvv2?\\b|card.?number|credit.?card|payment.?card|\\bpci\\b|\\bcde\\b)" },
      { field: "message", operator: "regex", value: "(?i)(rows.{0,3}(\\bsent|\\breturned|\\baffected).{0,3}[0-9]{4,}|limit\\s+[0-9]{4,}|\\bexport\\b|\\bdump\\b|\\bbulk|select\\s+\\*|[0-9]{4,}\\s*(\\brows|\\brecords))" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Policy Violation",
    alertTitle: "PCI CDE Access Anomaly Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },

  // ── Network Infrastructure Attacks ────────────────────────────────────────
  {
    name: "ARP Spoofing / ARP Poisoning Detected",
    description: "Detects ARP spoofing attacks where an attacker broadcasts fake ARP replies to associate their MAC address with legitimate IP addresses.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\barp\\b|\\bneighbour|neighbor.{0,10}table|\\bmac\\b.{0,20}address)" },
      { field: "message", operator: "regex", value: "(?i)(\\bspoof|\\bpoison|\\bmoved from\\b|chang\\w*|\\bconflict|\\bduplicat|\\bmismatch|\\bflood|\\bstorm\\b)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "source_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "ARP Spoofing Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557.002"],
  },
  {
    name: "BGP Route Hijacking Detected",
    description: "Detects suspicious BGP route announcements that may indicate BGP hijacking, which can redirect internet traffic through adversary infrastructure.",
    ruleType: "pattern_match",
    conditions: [
      // Nearly every branch waited for a product to state a conclusion, so the
      // rule's real coverage was a sliver of what its name promised. What the
      // system actually records is added; the verdict branches stay, because a
      // product that genuinely does say it is real evidence.
      // Survivor of 2 rules that all fired on each other's records.
      // A library-wide multiplicity sweep found them: the alert-multiplicity
      // bench only sees rules a SCENARIO reaches, and none of these had one, so
      // 2 rules for one signal cost nothing until the signal arrived. This is
      // the union of the family, at the highest severity any member carried.
      { field: "message", operator: "regex", value: "(?i)(\\bMOAS\\b|(RPKI|ROA)[^\\n]{0,30}(invalid|not[\\s_-]?found|fail)|origin[\\s_-]?AS[^\\n]{0,30}(mismatch|unexpected|unauthori[sz]|chang)|(prefix|route)[^\\n]{0,20}hijack|route[\\s_-]?leak|more[\\s_-]?specific[^\\n]{0,40}(announce|advertis)|AS[\\s_-]?path[^\\n]{0,30}(prepend[^\\n]{0,20}anomal|unauthori[sz]|forged)|bgp[^\\n]{0,20}(anomal|unexpected[\\s_-]?announce))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Intrusion",
    alertTitle: "BGP Route Hijacking Detected",
    mitreTactics: ["TA0006","TA0040"],
    mitreTechniqueIds: ["T1557","T1498","T1565"],
  },
  {
    name: "DNS Cache Poisoning Attack",
    description: "Detects DNS cache poisoning attempts targeting recursive resolvers to redirect users to malicious sites.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cache.{0,10}poison|dns.{0,10}spoof|forged.{0,10}(\\bdns|\\bresponse)|response from unexpected|unexpected source|bad referral|lame server|resolver.{0,10}poison)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "DNS Cache Poisoning Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557.003"],
  },
  {
    name: "DHCP Starvation Attack",
    description: "Many DISTINCT client MAC addresses requesting a lease from one DHCP server in a short window — the spoofed-MAC flood that drains the address pool.",
    ruleType: "threshold",
    conditions: [
      // EVIDENCE, not verdict. No DHCP server on earth logs the word
      // "starvation": ISC dhcpd emits "DHCPDISCOVER from <mac> via eth0", and
      // that is all the attack ever looks like on the wire. The previous
      // condition hunted for a conclusion string and therefore never matched a
      // real log. What makes it an attack is the COUNT of distinct client MACs,
      // which is what the threshold below measures — one DISCOVER is a laptop
      // joining the wifi. The explicit exhaustion phrasings stay in the
      // alternation so a server that DOES report the outcome (ISC "no free
      // leases", Windows 1063 "scope is 100% full") counts too.
      // 2.1138.0: DHCP snooping's own rate-limit trap, from the same retired
      // rule. It fires exactly when a port is sending DISCOVERs faster than
      // policy allows, which is what this rule counts by hand.
      { field: "message", operator: "regex", value: "(?i)(dhcpdiscover|dhcprequest|dhcp.*(no free leases|pool.*exhaust|scope.*(100%|\\bfull))|\\byersinia\\b|dhcp.*starvation|%DHCP_SNOOPING-\\d-(?:DHCP_SNOOPING_RATE_LIMIT_EXCEEDED|ERRDISABLE_WARNING))" },
    ],
    // The client MAC is the entity: a starvation run is hundreds of spoofed MACs,
    // while normal churn in a small office is a handful of real devices. 60
    // distinct MACs at one server inside 5 minutes exceeds the entire lease pool
    // of a typical /24 site's active population.
    ruleLogic: { threshold: 60, groupBy: "source", uniqueField: "src_mac" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Denial of Service",
    alertTitle: "DHCP Starvation Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498"],
  },
  {
    name: "DHCP Pool Exhausted - Address Space Depleted",
    description: "The DHCP server itself reports it has no addresses left to hand out — the outcome of a starvation attack, or a genuine capacity failure. Either way clients stop getting on the network.",
    ruleType: "pattern_match",
    conditions: [
      // Split out from the starvation counter deliberately: this is a SINGLE
      // authoritative server verdict, so it must fire on one event rather than
      // wait for a threshold that a server-side summary line will never reach.
      // 2.1138.0: the Cisco facility codes arrived from "DHCP Starvation or
      // Rogue DHCP Server", retired in the same release. A server announcing
      // POOL_EXHAUSTED in its own message id is the same fact as the English
      // sentence beside it, and IOS writes the id and not the sentence.
      { field: "message", operator: "regex", value: "(?i)(no free leases|dhcp.*pool.*(\\bexhaust|\\bdeplet)|scope.*is\\s*100%\\s*full|no ip addresses (are )?available|address pool.*(\\bexhaust|\\bempty)|%DHCPD?[\\s_-]?\\d?-\\d-(?:POOL_EXHAUSTED|OUT_OF_ADDRESSES|NO_FREE_LEASES))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Denial of Service",
    alertTitle: "DHCP Address Pool Exhausted",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498"],
  },
  {
    name: "VLAN Hopping Attack",
    description: "Detects VLAN hopping attacks using switch spoofing or double tagging techniques to access restricted network segments.",
    ruleType: "pattern_match",
    conditions: [
      // Most branches waited for a product to state a conclusion, so the rule's
      // real coverage was a fraction of its name. Rewritten on what the system
      // records; the verdict branches stay, because a product that genuinely
      // does say it is real evidence.
      // Materialised: 3 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(vlan[\\s_-]?hop|double[\\s_-]?(tag|encapsulat)[^\\n]{0,30}(802\\.1q|vlan|frame)|802\\.1q[^\\n]{0,30}double[\\s_-]?(tag|encapsulat)|\\bDTP\\b[^\\n]{0,40}(negotiat|desirable|trunk)[^\\n]{0,30}(unexpected|denied|attempt|access[\\s_-]?port)|native[\\s_-]?vlan[^\\n]{0,30}(mismatch|tagged|inject)|switchport[^\\n]{0,20}mode[^\\n]{0,20}dynamic[^\\n]{0,30}(access[\\s_-]?port|unexpected)|trunk[^\\n]{0,30}(form|negotiat)[^\\n]{0,30}(access[\\s_-]?port|unauthori[sz]))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "VLAN Hopping Attack Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1599"],
  },

  // ── Wireless Security ─────────────────────────────────────────────────────
  // RESTORED in 2.1142.0. This was retired earlier in the same batch as a
  // strict subset of "Azure AD OAuth Application Consent Granted" — judged on
  // the message regex alone, which was the mistake. Its FIRST condition is a
  // field gate on category "AuditLogs", and that gate is the outcome of a real
  // fix (Rounds 341→356): parseAzureLog sets source to obj.resourceId, so AAD
  // audit logs exported through Azure Monitor carry a resourceId containing no
  // "azure" at all and a source-gated rule fired only on the rarer shape.
  // Invariant 579 pins that lesson by name and caught the retirement.

  {
    name: "Azure Suspicious OAuth Application Consent",
    description: "Detects when users consent to OAuth applications requesting high-risk permissions such as Mail.Read, Files.ReadWrite, or full_access.",
    ruleType: "pattern_match",
    conditions: [
      // Gate on `category contains "AuditLogs"`, NOT `source`. parseAzureLog sets
      // source = `obj.resourceId || "azure"`, and AAD audit logs routed through Azure
      // Monitor diagnostic settings ALWAYS carry a resourceId (e.g.
      // `/tenants/.../providers/Microsoft.aadiam`), so source is the resourceId — which
      // contains no "azure" substring. The prior `source contains "azure"` therefore
      // fired only for the (rarer) resourceId-less export shape and silently missed the
      // canonical Monitor-diagnostic AAD audit stream. The parser sets category from
      // obj.category, which is "AuditLogs" for both consent and conditional-access
      // events across both export shapes (verified), so this gate is reliable and still
      // Azure-audit-scoped; the specific message regex is the real discriminator.
      { field: "category", operator: "contains", value: "AuditLogs" },
      { field: "message", operator: "regex", value: "(?i)(Consent to application|Add OAuth2PermissionGrant).*(Mail\\.Read|Files\\.ReadWrite\\.All|full_access_as_user|Directory\\.ReadWrite\\.All)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Suspicious OAuth App Consent Granted",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1528"],
  },

  {
    name: "Rogue Wireless Access Point Detected",
    description: "Detects unauthori[sz]ed wireless access points connected to the wired network, which could be used for network intrusion.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of THREE rogue-AP rules that all fired on one controller event.
      // Reviving the third of them -- its every branch had waited for the
      // analyst's verdict, so it could never fire -- is what made the duplication
      // visible. A dead rule cannot co-fire, which is the quiet way a library
      // accumulates three rules for one signal without any bench noticing.
      // 2.1142.0 absorbed BOTH evil-twin rules -- "Evil Twin WiFi Access Point
      // Detected" and "Rogue Access Point - Evil Twin Attack" -- which were near
      // copies of each other and subsets of this. What they added is here: the
      // three toolkits that build one (hostapd-wpe, wifiphisher, mdk4) and the
      // observation that names the attack, a duplicated SSID on a new BSSID.
      { field: "message", operator: "regex", value: "(?i)((\\brogue|unauthori[sz]ed|\\bunknown|\\bfake|\\bhoneypot)[\\s_-]{0,3}(ap\\b|bssid|access[\\s_-]?point|ssid|wireless[\\s_-]?(ap|device))|(ap\\b|\\bssid|\\bbssid)[^\\n]{0,40}(flag|mark|classif)\\w{0,4}[^\\n]{0,20}rogue|evil[\\s_-]?twin|karma[\\s_-]?attack|airbase-ng|hostapd-wpe|wifiphisher|\\bmdk[34]\\b|(duplicate|cloned?)[\\s_-]?ssid[^\\n]{0,40}(different|new|unknown)[\\s_-]?bssid|(\\bwips|\\bwids|air(marshal|magnet|defense))[^\\n]{0,40}(\\brogue|contain)|wifi[^\\n]{0,10}deauth[^\\n]{0,10}(attack|flood))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Intrusion",
    alertTitle: "Rogue Wireless Access Point Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1200"],
  },
  {
    name: "WPA3 / WPA2 Deauthentication Attack",
    description: "Detects wireless deauthentication flood attacks used to force clients to reconnect, enabling credential capture.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(deauth.*flood|802\\.11.*deauthentication.*storm|wireless.*client.*disconnect.*flood|\\baircrack|aireplay.*deauth|wIDS.*deauth)" },
    ],
    ruleLogic: { threshold: 10, groupBy: "source" },
    timeWindowMinutes: 2,
    outputSeverity: "high",
    outputCategory: "Denial of Service",
    alertTitle: "Wireless Deauthentication Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498"],
  },

  // ── Privileged Access Management (PAM) ────────────────────────────────────
  {
    name: "Privileged Session Recording Disabled",
    description: "Detects when privileged session recording is disabled in PAM systems, which could hide malicious administrative activity.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the pair. One was scoped by vendor SOURCE and the other was
      // not, so the unscoped one called a Zoom meeting recording being stopped
      // a privileged-session tamper. The vendor is now in the message pattern.
      { field: "message", operator: "regex", value: "(?i)((\\bCyberArk|BeyondTrust|\\bThycotic|\\bDelinea|\\bPAM\\b|\\bPSM\\b|privileged[\\s_-]?session)[^\\n]{0,80}(session[\\s_-]?record|record\\w*|monitor\\w*|\\baudit)[^\\n]{0,40}(\\bdisabl|stopp?ed|turned off|\\bbypass|\\bterminat|\\bpaus|\\bsuppress)|(session[\\s_-]?record\\w*|keystroke[\\s_-]?logging)[^\\n]{0,40}(\\bdisabl|\\bbypass|stopp?ed)[^\\n]{0,80}(\\bCyberArk|BeyondTrust|\\bDelinea|\\bPAM\\b|\\bPSM\\b|\\bprivileged))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Privileged Session Recording Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Shared Account Password Retrieval - Multiple Users",
    description: "Detects when the same shared/service account credentials are retrieved by multiple different users in a short timeframe.",
    ruleType: "threshold",
    conditions: [
      // `password.*retrieved` bridged an unbounded gap, so on a reordered record the
      // word "password" in one field and "retrieved" in another read as one
      // phrase. Bound to adjacency, in both word orders, because vaults write it
      // both ways: "Retrieved password for account X" and "password retrieved".
      // The vendor SOURCE condition that scoped this rule is dropped -- the
      // phrasing above is specific enough on its own, and a source guard that
      // does not hold silently switches a rule off, which is the defect the
      // googleapis.com guards turned out to be.
      { field: "message", operator: "regex", value: "(?i)(password[\\s_-]{0,3}(retriev|checked?[\\s_-]{0,3}out|request)|(\\bretriev|checked?[\\s_-]{0,3}out|\\brequest)\\w{0,3}[\\s_-]{0,3}(the[\\s_-]{0,3})?(password|credential|secret)|credential[\\s_-]{0,3}(checked?[\\s_-]{0,3}out|retriev)|account[\\s_-]{0,3}password[\\s_-]{0,3}request)" },
    ],
    ruleLogic: { threshold: 3, groupBy: "account_name" },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Credential Access",
    alertTitle: "Shared Account Credentials Retrieved by Multiple Users",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078.002"],
  },
  {
    name: "Just-in-Time Privileged Access Abuse",
    description: "Detects suspicious activity during JIT privileged access windows, such as mass data access or configuration changes inconsistent with the stated reason.",
    ruleType: "threshold",
    conditions: [
      // Counts elevations, so it has to match one. Azure writes 'Add member to
      // role completed (PIM activation)' on every JIT activation, which is the
      // event -- fifty of them by one user in the window is the finding, and a
      // single one is the product working. The neighbouring PIM rule reads the
      // POLICY being weakened instead, so the two do not restate each other.
      { field: "message", operator: "regex", value: "(?i)(Add (?:eligible )?member to role[^\\n]{0,60}\\(PIM[^\\n]{0,25}activation\\)|just[\\s_-]?in[\\s_-]?time[^\\n]{0,40}(?:elevat|activat|grant|access)|\\bJIT\\b[^\\n]{0,40}(?:elevat|activat|access[\\s_-]?grant)|temporary[\\s_-]?(?:admin|privileg\\w{0,3})[^\\n]{0,30}(?:grant|assign|activat)|(?:eligible|time[\\s_-]?bound)[^\\n]{0,30}(?:role|assignment)[^\\n]{0,30}activat)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Suspicious Activity During JIT Privileged Access",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Serverless & API Security ─────────────────────────────────────────────
  {
    name: "API Rate Limit Violation - Automated Scanning",
    description: "Detects API clients repeatedly hitting rate limits, indicating automated scanning, credential stuffing, or data harvesting.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(429.*too.*many.*requests|rate.*limit.*exceeded|API.*rate.*limit|throttled.*client)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "source_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "API Rate Limit Abuse Detected",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.002"],
  },
  {
    name: "AWS Lambda Function Policy Backdoor",
    description: "Detects modifications to Lambda function resource policies or execution roles that grant external account access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "amazonaws.com" },
      { field: "message", operator: "regex", value: "(?i)(AddPermission.*lambda|UpdateFunctionConfiguration.*Role.*external|lambda.*policy.*Principal.*\\*|lambda.*trust.*policy.*changed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Lambda Function Backdoor Permission Added",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098"],
  },
  {
    name: "Kubernetes API Unauthenticated Sensitive Endpoint",
    description: "Detects access to sensitive Kubernetes API endpoints (secrets, configmaps, service accounts) without proper authentication.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((\\bget|\\blist|\\bwatch).*(\\bsecrets|serviceaccounts|\\bconfigmaps|\\bpods).*(\\banonymous|unauthenticated|system:unauthenticated))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Kubernetes Secrets Accessed Unauthenticated",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.007"],
  },

  // ── Forensic Evasion Techniques ────────────────────────────────────────────
  {
    name: "Timestomping Detected",
    description: "Detects file timestamp modification (timestomping) used to hide malware implantation time and confuse forensic timelines.",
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
      { field: "message", operator: "regex", value: "(?i)(timestomp|File creation time changed|Creation\\w{0,6}Time[^\\n]{0,30}(altered|backdated|chang|modif|set to)|(SetFileTime|NtSetInformationFile|utimes|touch)\\s{0,3}[^\\n]{0,40}(-[rtdam]\\b|--reference|FileTime)|(creation|modif\\w{0,6}|access)[\\s_-]{0,3}(time|timestamp)[^\\n]{0,40}(altered|backdated|forged|manipulat)|\\$STANDARD_INFORMATION[^\\n]{0,40}\\$FILE_NAME|Set-ItemProperty[^\\n]{0,40}(CreationTime|LastWriteTime|LastAccessTime))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "File Timestomping Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.006"],
  },
  {
    name: "Alternate Data Streams Abuse",
    description: "Detects creation of NTFS Alternate Data Streams (ADS) used to hide malicious content or executables from casual inspection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(alternate.*data.*stream|NTFS.*ADS|\\.(?:\\btxt|\\bpdf|\\bdoc|\\bjpg|\\bpng):\\w+\\.exe|file.*stream.*created.*:\\w+\\.exe|Get-Item.*-Stream|dir.*/r.*:.*\\.(\\bexe|\\bdll|\\bbat|\\bps1)|echo.*>.*:\\w|type.*con.*>.*:\\w)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "NTFS Alternate Data Stream Abuse",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1564.004"],
  },
  {
    name: "Prefetch and Shimcache Deletion",
    description: "Detects deletion of Windows prefetch files and shimcache entries used to erase evidence of program execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(prefetch.*deleted|shimcache.*cleared|AppCompatCache.*cleared|\\\\Windows\\\\Prefetch.*delete|amcache.*cleared)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Prefetch/Shimcache Evidence Wiped",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.004"],
  },

  // ── Virtualization & Hypervisor Security ─────────────────────────────────
  {
    name: "VM Escape Attempt Detected",
    description: "Detects attempts to break out of virtualized environments targeting hypervisor vulnerabilities.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(vm.*escape|hypervisor.*exploit|vmware.*escape|vbox.*escape|qemu.*exploit|CVE.*hypervisor|guest.*to.*host.*escape)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Virtual Machine Escape Attempt",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1611"],
  },
  {
    name: "Hypervisor Admin Console Access from Unexpected IP",
    description: "Detects access to vSphere, Hyper-V, or other hypervisor management consoles from IPs outside the approved admin range.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(vsphere.*login.*unexpected|vcenter.*access.*anomaly|esxi.*ssh.*unauthori[sz]ed|hyper-v.*manager.*unexpected.*ip|prox.*mox.*login.*new.*ip)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Hypervisor Console Access from Unexpected IP",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.003"],
  },

  // ── Backup & Recovery Tampering ───────────────────────────────────────────
  {
    name: "Backup System Credential Access",
    description: "Detects unauthori[sz]ed access or enumeration of backup system credentials and configurations.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "Backup Server Admin Credentials
      // Accessed" -- two prose chains for one technique, neither able to fire. A
      // backup product holds credentials for every system it protects, which makes
      // its credential store one of the highest-value targets in the estate. The
      // observable is the cmdlet or the table being read by name, not the sentence
      // "backup server admin cred access".
      { field: "message", operator: "regex", value: "(?i)((Get-VBR\\w{0,14}|Veeam[^\\n]{0,40}[Cc]redential|dbo\\.Credentials|Commvault[^\\n]{0,40}(credential|vault)|(BackupExec|Veritas|NetBackup|Rubrik|Cohesity)[^\\n]{0,40}credential)[^\\n]{0,60}(read|dump|export|decrypt|steal|extract|copy|access)|(credential|password)[^\\n]{0,30}(vault|store)[^\\n]{0,40}(veeam|commvault|netbackup|rubrik|cohesity)|backup[\\s_-]?(service[\\s_-]?)?account[^\\n]{0,40}(checkout|retriev)[^\\n]{0,40}(unusual|off-?hours|first[\\s_-]?time))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Backup System Credential Access Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "Backup Service or Job Disabled or Deleted",
    description: "Detects disabling or deletion of backup jobs which could prevent recovery after a ransomware attack.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence and renamed for the ground it now covers. It was a
      // prose chain ("backup.*job.*disabled") that had never fired, and the gap it
      // left was only found by removing backup vendors from "Security Tool Disabled"
      // to fit that rule under the shape-gate cap -- on the assumption that six
      // backup rules already owned this. The efficacy corpus said otherwise: all six
      // detect backup DESTRUCTION (a repository deleted, a snapshot purged, a job
      // removed), and none of them saw a backup SERVICE being stopped, which is what
      // ransomware does first. A pre-existing scenario went red, which is how the
      // assumption got caught before it shipped.
      //
      // The first branch is the service-control command naming a backup product; the
      // second is the vendor's own "agent stopped"; the third keeps the job/schedule
      // ground the old rule claimed but could not reach.
      { field: "message", operator: "regex", value: "(?i)(((net|sc)[^\\n]{0,6}(stop|delete|config)|Stop-Service|taskkill|Set-Service)[^\\n]{0,60}\\b(veeam|acronis|commvault|networker|netbackup|rubrik|cohesity|datto|backupexec|bacula|arcserve|shadowprotect)|(veeam|commvault|acronis|netbackup|rubrik|cohesity|datto)[^\\n]{0,50}(service|agent)[^\\n]{0,40}(stopp|disabl|halt)|backup[^\\n]{0,24}(job|schedule|polic|plan|service)[^\\n]{0,40}(disabl|delet|remov|suspend)|(Disable|Remove)-VBR\\w{0,12})" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Backup Job Disabled or Deleted",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490"],
  },

  // ── Insider Threat Advanced ────────────────────────────────────────────────
  {
    name: "Employee Accessing Competitor Intelligence",
    description: "Detects employees accessing documents or systems related to competitors, pricing intelligence, or M&A information outside their normal job function.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(competitor.*analysis|m&a.*document|acquisition.*target|pricing.*intelligence|deal.*room.*unauthori[sz]ed)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "medium",
    outputCategory: "Policy Violation",
    alertTitle: "Unauthorized Access to Competitor Intelligence",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "High Volume File Download Before Resignation",
    description: "Detects unusually high volume file downloads or copies by an employee who has recently submitted a resignation or is in a notice period.",
    ruleType: "threshold",
    conditions: [
      // `file.*download` matched the WINDOWS DOWNLOADS FOLDER. Every Sysmon
      // FileCreate and every Defender verdict for anything under
      // `C:\Users\<who>\Downloads\` counted toward this rule's 100-events-per-
      // user threshold — so an ordinary busy user accrued an alert titled "High
      // Volume File Download Before Resignation". That is a high-severity
      // accusation about a named employee, raised because they saved files in the
      // default folder. `download` now has to be an ACTION, not a path segment.
      { field: "message", operator: "regex", value: "(?i)(file[^\\n]{0,40}(?<![\\\\/])\\bdownload(?:ed|ing|s)?\\b(?![\\\\/])|file[^\\n]{0,40}\\bcopy\\b|sharepoint[^\\n]{0,40}download|onedrive[^\\n]{0,40}sync|google[^\\n]{0,20}drive[^\\n]{0,20}download)" },
    ],
    ruleLogic: { threshold: 100, groupBy: "user" },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "High Volume File Download - Potential Departing Employee",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Printing of Sensitive Documents in Bulk",
    description: "Detects bulk printing of sensitive or classified documents which may indicate pre-departure data theft.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(print.*job|document.*printed|PrintService|spooler.*print).*(confidential|\\brestricted|\\bsensitive|\\bclassified)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Bulk Printing of Sensitive Documents",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1052"],
  },

  // ── Linux / Unix Endpoint Threats ─────────────────────────────────────────
  {
    name: "Linux LD_PRELOAD Injection",
    description: "Detects use of LD_PRELOAD to inject a malicious shared library into a running process, a common privilege escalation and persistence technique on Linux.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      // Survivor of a pair the NAME audit could not see: "Linux LD_PRELOAD
      // Hijacking" shares only two of three meaningful words and sits under a
      // different technique id, so it scored below the reporting threshold. The
      // multiplicity bench found it the moment the twin was rewritten and started
      // firing — which is the older, more expensive instrument still earning its
      // place. This rule wins on ATT&CK id (T1574.006 is LD_PRELOAD) and takes
      // the twin's narrower pattern: a bare `LD_PRELOAD=` matches jemalloc,
      // faketime and audit shims that ordinary unit files set every boot.
      { field: "message", operator: "regex", value: "(?i)(LD_PRELOAD[^\\n]{0,60}(\\/tmp\\/|\\/dev\\/shm\\/|\\/var\\/tmp\\/|\\/home\\/)|ld_preload_hijack|key=[\"']?ld_preload|\\/etc\\/ld\\.so\\.preload|LD_AUDIT[^\\n]{0,40}(\\/tmp\\/|\\/dev\\/shm\\/)|LD_LIBRARY_PATH=[^\\n]{0,40}\\/tmp)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Linux LD_PRELOAD Injection Detected",
    mitreTactics: ["TA0004","TA0005"],
    mitreTechniqueIds: ["T1574.006"],
  },
  {
    name: "Cron Job Added by Non-Root User",
    description: "Detects creation or modification of cron jobs by non-privileged users, a common persistence technique.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(crontab.*-e|/var/spool/cron.*modified|/etc/cron\\.d/.*created|/etc/crontab.*modified)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Persistence",
    alertTitle: "Suspicious Cron Job Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.003"],
  },
  {
    name: "SUID Binary Created or Modified",
    description: "Detects creation or modification of SUID/SGID binaries which can allow privilege escalation to root.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(chmod.*[46][0-9]{3}|chmod.*[ug]\\+s|find.*-perm.*-4000.*-exec|new.*suid.*binary)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "SUID Binary Created or Modified",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.001"],
  },
  {
    name: "SSH Authorized Keys Modified",
    description: "Detects modifications to ~/.ssh/authorized_keys files which could allow unauthori[sz]ed persistent SSH access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(authori[sz]ed_keys.*modified|authori[sz]ed_keys.*written|\\.ssh/authori[sz]ed_keys.*changed|echo.*>>.*authori[sz]ed_keys)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "SSH Authorized Keys Modified",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.004"],
  },
  {
    name: "Sudo Rule Modified for Privilege Escalation",
    description: "Detects changes to /etc/sudoers or sudoers.d that could grant unauthori[sz]ed privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      // Every alternative needed an English word the logs never carry: "modified",
      // or "new" AND "file". auditd reports a sudoers write as
      //   type=SYSCALL … syscall=257 … name="/etc/sudoers.d/99-attacker" key="sudoers_change"
      // and never says "modified" — so this rule could not fire on the event it is
      // named for. Worse, the passwd/shadow rules DID match it (they list
      // /etc/sudoers in their own gate), so the alert an operator actually received
      // said /etc/passwd had been touched when it had not.
      //
      // Split into the FILE and the WRITE, which is what the record carries.
      { field: "message", operator: "regex", value: "(?i)(/etc/sudoers|\\bvisudo\\b)" },
      { field: "message", operator: "regex", value: "(?i)(syscall=(?:82|87|263|316|257)|\\btee\\b|\\bsed\\s|>>|\\btruncat|\\bchmod|\\bchown|\\bwrite\\b|\\bcreat|\\brename|\\bNOPASSWD|!authenticate|\\bmodif|key=\\S*sudoer)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Sudoers File Modified",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.003"],
  },
  {
    name: "Linux Kernel Module Loaded",
    description: "Detects loading of unsigned or unexpected kernel modules which could indicate rootkit installation.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair with "Kernel Module Loaded". Union of both, minus the
      // rootkit branches — those belong to "Linux Kernel Module Rootkit", and
      // carrying them here meant one malicious insmod raised two criticals.
      { field: "message", operator: "regex", value: "(?i)(\\binsmod\\b[^\\n]{0,60}\\.ko|syscall=175|key=[\"']?module_insert|\\bmodule_insert\\b|KERN_MODULE|(kernel[\\s_-]?module|\\bLKM\\b)[^\\n]{0,30}loaded|\\/dev\\/kmem[^\\n]{0,20}access)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Suspicious Kernel Module Loaded",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.006"],
  },
  {
    name: "/etc/passwd or /etc/shadow Modified",
    description: "Detects direct modifications to /etc/passwd or /etc/shadow which could indicate account backdooring or privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      // Two whole-record conditions: the path ANYWHERE and any of
      // `modif|chang|creat|chmod|>>|truncat` ANYWHERE. `cat /etc/shadow` in a
      // record that also happened to contain the word "created" -- or, as the
      // splice audit showed, a switch port that "changed state to up" logged
      // beside it -- was a CRITICAL modification alert. A modification is a write
      // syscall, a write-mode open, a shell redirect, or a tool whose entire job
      // is to change the file. Reading /etc/shadow as root is a password audit.
      // Survivor of a pair with "Linux /etc/passwd Modification" — same file,
      // same syscalls, same audit keys, two criticals per event. Folded in the
      // only branch the retired rule had that this one did not: a useradd/usermod
      // that asks for uid 0 or a root/sudo/wheel group. `uid=0` on its own is
      // deliberately NOT evidence — that is the uid of the admin RUNNING useradd,
      // so every legitimate account creation carries it.
      { field: "message", operator: "regex", value: "(?i)((usermod|useradd|userdel|groupadd|chpasswd|vipw|vigr|adduser)[^\\n]{0,120}/etc/(passwd|shadow|group|gshadow)|/etc/(passwd|shadow|group|gshadow)[^\\n]{0,120}(nametype=(CREATE|DELETE)|syscall=(rename|unlink|truncate)|O_(WRONLY|RDWR|TRUNC|APPEND))|/usr/bin/(vim?|nano|sed|tee|dd)[^\\n]{0,160}/etc/(passwd|shadow)|>\\s{0,2}/etc/(passwd|shadow|group)|(useradd|usermod)[^\\n]{0,60}(-u\\s{0,2}0\\b|-G\\s{0,2}(root|sudo|wheel))|/etc/(passwd|shadow)[^\\n]{0,60}(modified|overwritten|backdoor))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "/etc/passwd or /etc/shadow Modified",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098"],
  },
  {
    name: "Reverse Shell Detected on Linux",
    description: "Detects common reverse shell one-liners using bash, python, perl, nc, or socat to establish an outbound shell.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of THREE rules — "Reverse Shell Detection" and "Linux Reverse
      // Shell Execution" described the same one-liner in the same technique at
      // the same severity, so one bash reverse shell raised three criticals.
      // Union of all three: the bash, python, perl, nc, socat and mkfifo forms,
      // the raw /dev/tcp path, and the literal wording an EDR uses.
      { field: "message", operator: "regex", value: "(?i)(bash[^\\n]{0,40}-i[^\\n]{0,40}(>&|\\/dev\\/tcp)|\\/dev\\/tcp\\/[0-9]|python[0-9]?[^\\n]{0,60}socket[^\\n]{0,60}(exec|dup2|\\/bin\\/sh|\\/bin\\/bash)|perl[^\\n]{0,40}-e[^\\n]{0,60}socket[^\\n]{0,40}exec|\\bnc\\b[^\\n]{0,20}-[elp]{1,3}[^\\n]{0,20}\\/bin\\/(bash|sh)\\b|socat[^\\n]{0,40}exec[^\\n]{0,20}(bash|sh)\\b|mkfifo[^\\n]{0,60}(\\bnc\\b|bash)|reverse[\\s_-]?shell)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Execution",
    alertTitle: "Reverse Shell Execution Detected",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.004"],
  },
  {
    name: "Linux Auditd Stopped or Disabled",
    description: "Detects when the Linux audit daemon is stopped or disabled, eliminating security logging.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bauditd|\\bauditctl|Security Auditing Service)" },
      { field: "message", operator: "regex", value: "(?i)(\\bstop|\\bdisabl|\\bdeactivat|\\-D\\b|\\-e\\s*0\\b|mask\\b|\\bkill|\\bterminat|\\bhalt)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Linux Audit Daemon Stopped",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },

  // ── Windows Advanced Threats ──────────────────────────────────────────────
  {
    name: "COM Object Hijacking",
    description: "Detects modification of COM object registry keys by non-admin users to hijack legitimate application functionality.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a THREE-way: "COM Object Hijacking for Persistence" and
      // "Windows COM Object Hijacking" described the same registry write. The
      // technique is defined by the write landing in the USER hive and shadowing
      // the machine one, so both surviving branches require HKCU. A first draft
      // carried a hive-agnostic CLSID branch and fired on an ordinary HKLM
      // installer write — which is how COM registration normally works.
      { field: "message", operator: "regex", value: "(?i)(HKCU[^\\n]{0,80}Classes[^\\n]{0,60}CLSID[^\\n]{0,80}(InprocServer32|LocalServer32|TreatAs)|HKEY_CURRENT_USER[^\\n]{0,100}CLSID[^\\n]{0,80}(InprocServer32|LocalServer32)|COM[^\\n]{0,20}(object|server)[^\\n]{0,20}hijack)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "COM Object Hijacking Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1546.015"],
  },
  {
    name: "Windows Boot Configuration Modified",
    description: "Detects modification of Windows boot configuration (bcdedit) used to disable recovery options or load malicious boot components.",
    ruleType: "pattern_match",
    conditions: [
      // Widened to the proven superset of "Boot Configuration Data Modification",
      // which was folded into this rule: `bcdedit /set testsigning on`,
      // `nointegritychecks on`, and the bare "BCD modify"/"…Data tamper" phrasings
      // were each unique to it, and each was re-checked against this pattern
      // before the retirement was written. `bcdedit /enum` stays quiet — reading
      // the boot store is not modifying it.
      { field: "message", operator: "regex", value: "(?i)(bcdedit[^\\n]{0,60}(\\bset|\\bmodify|\\bdelete|deletevalue)|bcdedit[^\\n]{0,60}(\\bsafeboot|nointegritychecks|testsigning|recoveryenabled|bootstatuspolicy)|BCD[^\\n]{0,20}(\\bmodif|\\btamper|store[^\\n]{0,20}modif)|bootloader[^\\n]{0,20}chang|Boot[^\\n]{0,20}Configuration[^\\n]{0,20}Data[^\\n]{0,20}tamper)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Windows Boot Configuration Modified",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1542.003"],
  },
  {
    name: "DLL Search Order Hijacking",
    description: "Detects DLL placement in directories that precede legitimate DLL locations in the search order, enabling code execution hijacking.",
    ruleType: "pattern_match",
    conditions: [
      // A hijack is a DLL loaded from somewhere it should never live. Every branch
      // here waited for a product to have already worked that out and said
      // "hijack". Now it reads the load event itself — one of the DLL names
      // attackers actually plant, loaded from a user-writable directory. Program
      // Files is excluded on purpose: applications legitimately ship their own
      // copies of dbghelp and friends, and accusing them would drown the real one.
      { field: "message", operator: "regex", value: "(?i)(DLL[^\\n]{0,10}(\\bhijack|\\bsideload|side-load|\\bplanting|\\bpreload)|dll[^\\n]{0,20}search[^\\n]{0,10}order[^\\n]{0,10}(\\bhijack|\\babuse)|phantom[^\\n]{0,10}dll|(Image\\s?[Ll]oad|ImageLoaded)[^\\n]{0,200}\\\\{1,2}(Users|Temp|AppData|Public|Downloads)\\\\{1,2}[^\\n]{0,140}(\\bversion|\\bdbghelp|\\bwininet|\\bsecur32|\\bmsimg32|\\bdwmapi|\\bcryptsp|\\bprofapi|textshaping|\\bwinmm|\\buserenv|\\bdnsapi|\\bedputil|\\burlmon)\\.dll)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "DLL Search Order Hijacking Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1574.001"],
  },
  {
    name: "Windows Defender Real-Time Protection Disabled",
    description: "Detects disabling of Windows Defender real-time protection via PowerShell, registry, or Group Policy.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the antivirus pair. `Security Tool Disabled` owns the general
      // service-stop case; this rule owns the Defender/AV preference itself, and
      // absorbs the vendor-neutral phrasing (`real-time protection disabled`) that
      // only the retired twin covered -- which matters, because a Sophos or
      // Bitdefender estate never writes the word Defender.
      { field: "message", operator: "regex", value: "(?i)(Set-MpPreference[^\\n]{0,60}Disable\\w{0,24}[^\\n]{0,10}(\\btrue|\\$true)|Disable(Realtime\\w{0,10}|AntiSpyware|AntiVirus|Behavior\\w{0,10}|IOAVProtection)[^\\n]{0,10}[:= ]{0,3}(1|true)|(real[\\s_-]?time|on[\\s_-]?access)[\\s_-]?(protection|scanning)[^\\n]{0,30}(\\bdisabled|turned[\\s_-]?off|\\bstopped)|(\\bantivirus|anti[\\s_-]?malware|\\bdefender)[^\\n]{0,30}(\\bdisabled|turned[\\s_-]?off|deactivated)|tamper[\\s_-]?protection[^\\n]{0,20}(\\bdisabled|\\boff|\\b0\\b)|MpCmdRun[^\\n]{0,30}(RemoveDefinitions|-Remove))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Windows Defender Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Token Impersonation / Token Theft",
    description: "Detects Windows token impersonation attacks using tools like Incognito, Juicy Potato, or direct API calls to steal access tokens.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of THREE token rules; "Token Impersonation for Privilege
      // Escalation" and "Windows Token Impersonation/Theft" said the same thing at
      // lower severity. Folded in SeImpersonatePrivilege abuse and the rest of the
      // potato family. Named-pipe impersonation deliberately stays with its own
      // rule — the two are different techniques and the boundary is kept clean.
      // The bare `token.*theft` branch was firing on a CLOUD posture finding — a
      // hardening report that names IMDSv1 and then explains that an SSRF "could
      // steal" the role credentials. A rule reading the explanation accuses the
      // report. This is a Windows technique (T1134.001), so the generic branch now
      // needs a Windows word next to it: an access/primary/user token, or theft
      // named alongside a process, SYSTEM or lsass.
      { field: "message", operator: "regex", value: "(?i)(ImpersonateLoggedOnUser|DuplicateTokenEx|SeImpersonatePrivilege[^\\n]{0,40}(exploit|abuse|unexpected)|(access|primary|windows|user)[\\s_-]?token[^\\n]{0,20}(impersonat|theft|steal|stol)|token[\\s_-]?(impersonation|theft)[^\\n]{0,30}(windows|process|SYSTEM|lsass)|juicy[\\s_-]?potato|rotten[\\s_-]?potato|sweet[\\s_-]?potato|hot[\\s_-]?potato|printspoofer|incognito[^\\n]{0,20}token)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Windows Token Impersonation Attack",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1134.001"],
  },
  {
    name: "Named Pipe Impersonation",
    description: "Detects named pipe creation and impersonation techniques used to steal authentication tokens from connecting clients.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a pair with "Named Pipe Impersonation for Privilege
      // Escalation". Folded in the ConnectNamedPipe token-theft form. The potato
      // family stays with the token rule; a JuicyPotato line raises one alert,
      // not two.
      { field: "message", operator: "regex", value: "(?i)(CreateNamedPipe[^\\n]{0,60}Impersonate|ImpersonateNamedPipeClient|named[\\s_-]?pipe[^\\n]{0,30}impersonat|\\bpipePotato\\b|ConnectNamedPipe[^\\n]{0,40}token[^\\n]{0,20}(steal|theft)|pipe[^\\n]{0,20}token[^\\n]{0,20}steal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Named Pipe Impersonation Attack",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1134.001"],
  },
  {
    name: "AppInit DLLs Persistence",
    description: "Detects modification of AppInit_DLLs registry key to inject malicious DLLs into all user-mode processes.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(AppInit_DLLs.*modified|HKLM.*AppInit_DLLs|LoadAppInit_DLLs.*1|AppInit.*persistence))|(?:(AppInit_DLLs.*malicious.*add|HKLM.*AppInit_DLLs.*new.*entry|AppInit.*DLL.*persist.*registry|LoadAppInit_DLLs.*enable|AppInit_DLLs.*backdoor))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "AppInit DLLs Registry Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1546.010"],
  },
];
