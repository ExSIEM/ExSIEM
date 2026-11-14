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
    name: "Hypervisor Mass Forced VM Termination",
    description: "Several virtual machines were force-killed on one hypervisor inside a few minutes. This is the step before ESXi ransomware encrypts anything: a running VM holds its .vmdk open, so the crew SIGKILLs every VM first and then encrypts the flat files at rest. One forced kill is an administrator clearing a hung guest and this rule ignores it — five on one host in ten minutes is a script walking the inventory.",
    ruleType: "threshold",
    conditions: [
      // FORCED kills only, and the corpus is why. `vSphere/ESXi Ransomware
      // Targeting` already reads `esxcli vm process kill` and `vim-cmd
      // vmsvc/power.off` at threshold 1, qualified by "all", "every" or a
      // two-digit VM count on the same line; the gap this rule fills is the
      // case with no qualifier, where only the COUNT says anything.
      //
      // The count cannot say anything about an ordinary power-off. The benign
      // corpus carries `vim-cmd vmsvc/power.off … for maintenance window` and
      // `esxcli vm process kill --type=soft … for hung guest` as clean lines,
      // and they are right to be there: evacuating a host before patching it
      // powers off every VM on it, five in ten minutes included, and so does
      // `vim.VirtualMachine.powerOff` raised by the vSphere UI. A volumetric
      // rule over those forms is a maintenance-window alarm.
      //
      // `--type=force` is SIGKILL — the flag an administrator reaches for when
      // soft and hard have already failed on ONE guest, and the flag every
      // published ESXi ransomware script uses on all of them. That is an
      // exception action, so five of them in ten minutes is not a pattern
      // maintenance produces. `hard` is read alongside it: it is equally
      // ungraceful and equally an escalation.
      //
      // Proxmox is read through the same distinction the product itself draws:
      // `qm shutdown` asks the guest, `qm stop` pulls the plug, and pvedaemon
      // records the latter as a `qmstop` task. Nothing speculative sits in this
      // pattern — every branch is a command or task name that a real host
      // writes, so the dead-branch sweep can hold it honest.
      { field: "message", operator: "regex", value: "(?i)(esxcli[^\\n]{0,40}vm[\\s_-]?process[\\s_-]?kill[^\\n]{0,50}(-t|--?type)[\\s=]{1,3}\"?(force|hard)|\\bqmstop\\b|\\bqm\\s+stop\\b)" },
      { field: "message", operator: "not_regex", value: "(?i)(\\bfailed\\b|\\berror\\b|\\bdenied\\b|\\bunable\\b|not[\\s_-]?found)" },
    ],
    // Grouped by host and not by user: the crew runs as root, and so does the
    // administrator, so the actor tells you nothing. The host is what is being
    // emptied.
    ruleLogic: { threshold: 5, groupBy: "host" },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Hypervisor Mass Forced VM Termination",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1489"],
  },
  {
    name: "The Hypervisor's Log Destination Was Cleared",
    description: "An ESXi host's syslog destination was emptied. The host then keeps its log only in a ramdisk that does not survive a reboot, so everything that happens next — and much of what happened before — is gone the moment the host restarts. Pointing syslog AT a collector is the same command with a different value, and is not read here.",
    ruleType: "pattern_match",
    conditions: [
      // MEASURED AS A GAP. `esxcli system syslog config set --loghost=''` was probed
      // against the whole library and reached NOTHING. It does not belong in a rule
      // that already exists: `Cloud Logging Disabled or Deleted` is scoped to cloud
      // control-plane vocabulary — StopLogging, DeleteTrail, diagnosticSettings/delete —
      // and an ESXi shell command is not that; putting it there would title an ESXi
      // finding as a cloud one, the same mistake as the `systemctl` branch removed from
      // "Windows Service Installed (7045)" two releases ago.
      //
      // LOCKDOWN MODE IS DELIBERATELY NOT HERE, and finding that out is why this rule is
      // narrower than its first draft. `[esx.audit.lockdownmode.disabled]` also reached
      // nothing on the probe, so the draft covered it — and `Hypervisor Shell or SSH
      // Access Enabled` turned out to carry `lockdown[\s_-]?mode … disabl` already. It
      // missed only because `vobd`, the daemon that writes ESXi's own audit events, was
      // not in its list of hypervisor markers; fixing that one token made it fire. Two
      // rules on one event would have been a second alert saying the same thing, which
      // the multiplicity bench measures and `rules:healthy` would have reported.
      //
      // DIRECTION IS THE WHOLE CLAIM. `--loghost=''` and `--loghost=udp://10.0.0.20:514`
      // are the same command and only the value says which happened, so an empty value
      // is required, in the spellings a host and a config-management tool write it.
      { field: "message", operator: "regex", value: "(?i)syslog[^\\n]{0,40}(?:config[^\\n]{0,20})?(?:set[^\\n]{0,20})?--?loghost[\\s=]{1,3}(?:\"\"|''|<?none>?|\\s*$)" },
      { field: "message", operator: "regex", value: "(?i)(\\besx[\\w-]{0,14}|\\bvCenter\\b|\\bvSphere\\b|\\bhostd\\b|\\bvobd\\b|\\bvpxa\\b|\\bvpxd\\b|\\bvmkernel\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "A Hypervisor Host Stopped Shipping Its Logs",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Files on a Share Are Being Renamed to a Ransom Extension",
    description: "A file on a network share was renamed to an extension ransomware families append, or a ransom note appeared beside the data. On a NAS this is the attack in progress rather than a precursor: the share IS the business's documents, and the appliance's own file service records the rename with the account and the address that asked for it.",
    ruleType: "pattern_match",
    conditions: [
      // MEASURED AS A GAP. `WinFileService: Event: rename, Path:
      // /volume1/share/Q3-report.xlsx, New path: /volume1/share/Q3-report.xlsx.ciphered`
      // — a Synology recording its own share being encrypted — was probed against the
      // whole library and reached NOTHING. The ransomware rules read Windows hosts,
      // ESXi datastores and cloud buckets; the appliance that holds a small business's
      // documents was not among them, although QNAP and Synology shares have been the
      // target of named campaigns (DeadBolt, Qlocker, eCh0raix) that encrypt over SMB
      // with no code running on the NAS at all.
      //
      // THE EXTENSION LIST IS DELIBERATELY NAMED, not inferred. A generic "renamed to
      // something unusual" cannot be written without a baseline of what this business's
      // extensions are, and a list of real families' extensions needs none: nothing
      // legitimately renames a spreadsheet to `.deadbolt`.
      //
      // A RANSOM-NOTE BRANCH WAS DRAFTED HERE AND REMOVED, because the ground is already
      // owned and the draft was worse at it. `Ransomware Ransom Note Dropped on Multiple
      // Directories` requires HOW_TO / RESTORE / RECOVER plus an extension and
      // deliberately excludes the bare `README` stem, with a `readme-in-source-tree`
      // decoy holding that in place. This draft accepted `README.txt` and fired on that
      // decoy 100 times out of 100 — every source tree has one. The false-positive bench
      // is what said so, after the behavioural cases had all passed.
      { field: "message", operator: "regex", value: "(?i)(\\.(?:deadbolt|ciphered|crypted|encrypted|locky|wncry|wnry|qlocker|ech0raix|eCh0raix|ryk|conti|lockbit|basta|akira|phobos|0x0)\\b|\\brename[^\\n]{0,80}\\.(?:crypt|locked|enc)\\b)" },
      // A SCANNER QUARANTINING ONE OF THOSE FILES IS NOT THE ATTACK. Every antivirus
      // and every backup report names the extension it found, and a signature feed
      // names the families outright — those records describe the attack rather than
      // performing it, and the rules that read verdicts own them.
      { field: "message", operator: "not_regex", value: "(?i)(\\bquarantin|\\bsignature[\\s_-]?(?:update|feed|match)|\\bdefinition[\\s_-]?update|\\bscan[\\s_-]?(?:result|report|complete)|\\bcleaned\\b|\\bblocked\\b|\\bthreat[\\s_-]?name|\\bYARA\\b|\\bsample\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Files on a Share Are Being Renamed to a Ransom Extension",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "A Shared Folder or Storage Dataset Was Destroyed",
    description: "A shared folder, volume or ZFS dataset was deleted on a storage appliance, or its snapshots were destroyed by a person rather than expiring on a schedule. On a small business's NAS that is the file store and the backups of the file store in the same place. Snapshot expiry, retention policy and the appliance's own scheduler are not read here.",
    ruleType: "pattern_match",
    conditions: [
      // MEASURED AS A GAP, in three vendors' spellings. `Shared folder [backup] was
      // deleted by user [admin]` (Synology), `Snapshot […] of shared folder [data] was
      // deleted by user [admin]`, and `zfs destroy -r tank/backups@auto-…` (TrueNAS)
      // all reached NOTHING. The QNAP spelling of a snapshot deletion DID fire — and it
      // fired `Virtual Machine Mass Snapshot Deletion`, a rule whose description names
      // AWS, vSphere, Azure and Veeam. A storage-volume snapshot is none of those, so
      // that rule now excludes appliance vocabulary and this one owns it: the same lane
      // correction as the `systemctl` branch removed from "Windows Service Installed
      // (7045)", and for the same reason — an alert should name the object it is about.
      //
      // THE SCHEDULER IS WHAT THIS RULE HAS TO STAY OUT OF THE WAY OF. Every NAS deletes
      // snapshots on a timer, continuously, forever, and the retention vocabulary in the
      // second condition is the whole reason this can sit at threshold 1.
      //
      // A SNAPSHOT BRANCH AND A SYSTEM-ACTOR TERM WERE REMOVED AS DECORATION, both found
      // by the mutation pass rather than by reading. A Synology snapshot record names the
      // shared folder it belongs to — `Snapshot […] of shared folder [data] was deleted` —
      // so the first branch already matches it and a dedicated snapshot branch asserting
      // an actor changed nothing. And every scheduler record in the corpus names its
      // retention reason, so excluding `by [system]` on top of that could not be shown to
      // matter; a vendor that logs the actor without a reason is a future finding with a
      // real record attached, not a term kept on speculation.
      // `(?:was\s+)?` COST THIS RULE ITS LIFE in the first draft, and the only reason it
      // did not ship dead is that the gate asks `isSafeRegexShape` per condition before
      // the behavioural cases run. A group containing `+` followed by `?` is
      // `\([^)]*(\+|\*)[^)]*\)(\+|\*|\?)` — one of the ReDoS shapes the engine refuses —
      // and a refused pattern is SKIPPED rather than reported: the rule would have been
      // enabled, matched nothing, and looked healthy. `[^\n]{0,5}` says the same thing
      // and is accepted.
      { field: "message", operator: "regex", value: "(?i)((?:shared[\\s_-]?folder|\\bvolume\\b|\\bdataset\\b|\\bshare\\b)[^\\n]{0,60}[^\\n]{0,5}(?:deleted|destroyed|removed|wiped)|(?:delet|destroy|remov|wip)[a-z]{0,4}[^\\n]{0,24}(?:shared[\\s_-]?folder|storage[\\s_-]?pool|\\bdataset\\b)|zfs\\s+destroy[^\\n]{0,60}|btrfs\\s+subvolume\\s+delete)" },
      { field: "message", operator: "not_regex", value: "(?i)(\\bexpir\\w{0,4}|\\bretention\\b|\\baged[\\s_-]?out\\b|lifecycle[\\s_-]?polic|rotation[\\s_-]?polic|scheduled[\\s_-]?(?:job|task|cleanup|deletion)|\\bcron\\b|\\bfailed\\b|\\bdenied\\b|\\berror\\b|\\bno\\s+such\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "A Shared Folder or Storage Dataset Was Destroyed",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
  },
  {
    name: "An Appliance Was Reset to Factory Defaults",
    description: "A NAS, firewall, switch or router began a factory reset. Every account, every rule and every log the appliance held locally goes with it, which is both the end of an intrusion's evidence and, on a storage appliance, the end of the data. A firmware upgrade and a configuration restore are not read here.",
    ruleType: "pattern_match",
    conditions: [
      // MEASURED AS A GAP. `System started to reset to factory default settings`
      // (Synology) reached NOTHING. The library reads configuration being exported,
      // admin accounts being created and logging being switched off on these devices —
      // and not the one action that removes all three at once.
      //
      // A RESET IS NOT AN UPGRADE. Firmware upgrades and config restores mention
      // defaults constantly ("restoring default profiles", "firmware reset to factory
      // image"), and both are routine maintenance that a change window explains. The
      // negation names them; what is left is the appliance saying it is clearing itself.
      { field: "message", operator: "regex", value: "(?i)((?:reset|restor|revert|wip)[a-z]{0,4}[^\\n]{0,24}factory[\\s_-]?(?:default|setting|reset|state)|factory[\\s_-]?(?:default|reset)[^\\n]{0,24}(?:initiated|started|requested|in\\s+progress|complete)|\\berase[\\s_-]?(?:all|config)\\b|\\bwrite\\s+erase\\b|execute\\s+factoryreset)" },
      { field: "message", operator: "not_regex", value: "(?i)(\\bfirmware[\\s_-]?(?:upgrad|updat|imag)|\\bupgrad\\w{0,3}[^\\n]{0,20}\\bfirmware|configuration[\\s_-]?(?:restore|backup)[\\s_-]?(?:from|file)|\\bfailed\\b|\\bdenied\\b|\\bcancell?ed\\b|\\bscheduled\\s+for\\b|\\bwould\\b|\\bdry[\\s_-]?run\\b|\\bhelp\\b|\\busage:)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "An Appliance Was Reset to Factory Defaults",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1561.001"],
  },
  {
    name: "Administrator Was Granted Over the Whole Virtual Estate",
    description: "A vCenter permission was created with the Administrator role on a datacenter, folder or the root object, propagating down. That is every VM, every datastore and every host in one grant — the console equivalent of handing over the business. A read-only grant, a backup product's own role, and a permission being removed are not read here.",
    ruleType: "pattern_match",
    conditions: [
      // MEASURED AS A GAP. vCenter's `PermissionAddedEvent` — "Permission created for
      // CORP\\contractor on Datacenters with role Administrator, propagating" — was
      // probed against the whole library and reached NOTHING. The library reads this
      // technique in three other vocabularies (`Azure Global Administrator Role
      // Assigned`, `GCP Privileged IAM Role Granted`, AWS admin policy attachment) and
      // not in the one that governs the hypervisors a small business actually owns.
      //
      // THE ROLE IS THE FINDING, not the grant. vCenter permissions are created all the
      // time: a backup product installs its own role at setup, monitoring gets
      // Read-only, and an operator gets Virtual Machine Power User. Administrator on a
      // datacenter or the root folder is the one that is equivalent to owning the
      // estate, so the role name is required beside the event rather than inferred
      // from it. `propagate` is read where present because a non-propagating grant on
      // one VM is a smaller thing than the same grant on everything beneath a folder.
      { field: "message", operator: "regex", value: "(?i)(permission[^\\n]{0,24}(?:\\badded|\\bcreated|\\bupdated|\\bgranted)|PermissionAdded|PermissionUpdated|\\bgrant\\w{0,3}[^\\n]{0,24}permission)[^\\n]{0,120}\\brole[\\s:=]{1,3}\"?(?:Administrator|Admin)\\b" },
      { field: "message", operator: "not_regex", value: "(?i)(\\bremoved\\b|\\bdeleted\\b|\\brevoked\\b|PermissionRemoved|\\bfailed\\b|\\bdenied\\b|no[\\s_-]permission)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Administrator Was Granted Over the Whole Virtual Estate",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098"],
  },
  {
    name: "An Unsigned Package Was Installed on the Hypervisor",
    description: "A VIB was installed on an ESXi host with its signature check skipped or forced. A VIB runs as part of the hypervisor itself, below every guest and below every endpoint agent in the business, and `--no-sig-check` is how an unsigned one gets on. VMware's own patches are signed, so ordinary patching never needs the flag.",
    ruleType: "pattern_match",
    conditions: [
      // MEASURED AS A GAP. `esxcli software vib install -v /tmp/evil.vib
      // --no-sig-check --force` was probed against the whole library and reached
      // NOTHING — not the hypervisor rules, not the package-manager rules, not the
      // unsigned-binary rules, which read Windows Authenticode and Linux package
      // signatures and know nothing of VIBs.
      //
      // This is the most privileged persistence available on a virtualised estate:
      // code inside the hypervisor survives guest rebuilds, is invisible to every
      // in-guest agent, and reads the memory of every VM. The flag is the finding —
      // VMware signs its own patches, and VMware Lifecycle Manager never passes
      // `--no-sig-check`, so a normal patch run is quiet by construction. `--force`
      // is read beside it because it is the other half of the same bypass, and both
      // spellings (`-f`, `--force`) appear in the published write-ups.
      //
      // THE DRY-RUN EXCLUSION HAD TO BE NARROWED, and the mutation pass is what said
      // so: `dry[\s_-]?run` excused `--dry-run=false`, which states the opposite — it
      // is NOT a dry run — so appending that flag would have made an unsigned install
      // unreadable. It now excuses a dry run only where the value does not deny it.
      { field: "message", operator: "regex", value: "(?i)(vib[\\s_-]{0,2}install|software[\\s_-]{0,2}vib|localcli[^\\n]{0,30}vib)[^\\n]{0,120}(--no-sig-check|--?force\\b|--maintenance-mode\\s+false)" },
      { field: "message", operator: "not_regex", value: "(?i)(\\bfailed\\b|\\berror\\b|\\bdenied\\b|signature[\\s_-]verification[\\s_-]ok|dry[\\s_-]?run(?![\\s=:]{1,3}(?:false|0|no))\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "An Unsigned Package Was Installed on the Hypervisor",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1543"],
  },
  {
    name: "Network Device Administrator Account Created",
    description: "A new administrative account was created on a firewall, router or switch. The library reads admin login FAILURES on these devices, their config being exported, and default credentials being used — and not somebody granting themselves a permanent way back in. An account added at the highest privilege level is how an intruder survives the password reset that follows an incident.",
    ruleType: "pattern_match",
    conditions: [
      // The device's own vocabulary, across the four families a small business
      // actually runs. FortiOS writes `logdesc=\"Admin user added\"` with the
      // granted `profile=`; Cisco IOS writes a `username … privilege 15`
      // configuration line; PAN-OS and SonicWall spell out the administrator
      // role. Read as an ACCOUNT CREATION plus a PRIVILEGE LEVEL, so a device
      // nobody thought of is covered by the second condition alone.
      { field: "message", operator: "regex", value: "(?i)((admin\\w{0,10}|account|user)[^\\n]{0,40}(\\badded\\b|\\bcreated\\b|\\bnew\\b)|\\badd\\b[^\\n]{0,20}(admin|account)|username\\s+\\S{1,32}\\s+privilege|create[\\s_-]?admin|\\b(?:add|bind) system user\\b|\\bset system login user \\S{1,64} class\\b|\\busername \\S{1,64} password [^\\n]{0,80}\\brole\\b|\\bCONFIG set by [^\\n]{1,80}: ?mgt-config users \\S|\\bCreate Object administrator\\b)" },
      { field: "message", operator: "regex", value: "(?i)(super[\\s_-]?admin|prof_admin|privilege\\s+15|\\brole[\\s\"'=:]{1,3}(admin|superuser|security[\\s_-]?admin)|full[\\s_-]?(access|control|admin)|\\benable\\s+secret|level[\\s\"'=:]{1,3}15\\b|\\bclass super-user\\b|\\brole network-admin\\b|\\bsystem user \\S{1,64} superuser\\b|\\bCONFIG set by [^\\n]{1,80}: ?mgt-config users \\S|\\bCreate Object administrator\\b)" },
      // An account being REMOVED, a refused attempt, and a staged account not
      // yet switched on are all different events that share this vocabulary.
      //
      // `login`, `logon` and `authenticat` were here too and came OUT, because
      // the mutation pass showed what they actually did. Every login record is
      // already rejected by condition 1 — a login names no account creation —
      // so those branches suppressed nothing they were put there for. What they
      // DID suppress is a real detection: `New admin account svcacct created
      // with role superuser; first login from 203.0.113.7` is the attack, and
      // the word `login` in its own record silenced it.
      { field: "message", operator: "not_regex", value: "(?i)(\\bdelet\\w{0,3}|\\bremov\\w{0,3}|\\bfailed\\b|\\bdenied\\b|\\bdisabl\\w{0,3})" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Network Device Administrator Account Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136.001"],
  },
  {
    name: "Exchange Transport Rule Diverting Organisation Mail",
    description: "A mail-flow rule was created or repointed to copy, blind-copy or redirect messages somewhere else. An inbox rule diverts ONE mailbox; a transport rule diverts the whole organisation's mail, silently, with nothing appearing in any user's Outlook. The library read `New-TransportRule` and then tested it against INBOX-rule parameter names — ForwardTo, ForwardAsAttachmentTo, RedirectTo — none of which a transport rule takes, so the org-wide mechanism was claimed and never matched.",
    ruleType: "pattern_match",
    conditions: [
      // `Set-TransportRule` is here because repointing an EXISTING rule leaves
      // no new rule for anyone to notice, and it appeared nowhere in the
      // library. `Remove-` is not: deleting a diversion rule is the cleanup.
      { field: "message", operator: "regex", value: "(?i)\\b(New|Set)-TransportRule\\b" },
      // The words Exchange actually uses to divert mail. `RedirectTo` — which
      // the inbox rules read — is not a substring of `RedirectMessageTo`, so
      // the parameter that looked closest matched nothing either. `BlindCopyTo`
      // is the worst of them: a silent BCC of every message the rule matches,
      // invisible to sender and recipient alike.
      { field: "message", operator: "regex", value: "(?i)\\b(BlindCopyTo|RedirectMessageTo|AddToRecipients|CopyTo|AddBccRecipient)\\b" },
      // `$null` is the REMEDIATION, and it is the only form that reaches this
      // negation at all. `Remove-TransportRule` never does — the first
      // condition rejects it, which is why a mutation deleting this line left
      // the gate green until a case the positives accept was written. Clearing
      // the diversion is spelled `Set-TransportRule -BlindCopyTo $null`, which
      // satisfies both conditions and is somebody undoing the attack.
      { field: "message", operator: "not_regex", value: "(?i)(Remove-TransportRule|(BlindCopyTo|RedirectMessageTo|AddToRecipients|CopyTo)[^\\n]{0,4}[=:\\s][^\\n]{0,4}(\\$null|\\{\\}|\\s*$|,)|\\bfailed\\b|\\bdenied\\b|\\berror\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Collection",
    alertTitle: "Exchange Transport Rule Diverting Organisation Mail",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1114.003"],
  },
  {
    name: "SaaS CRM Bulk Record Export",
    description: "Tens of thousands of records pulled out of a SaaS business system in one operation — a Salesforce Bulk API query, a report export, a full data export. For most small businesses this is where the customer list actually lives, and the library had a rule for a database being dumped and none for the CRM being dumped. The volume is the signal: a five-figure export is not somebody looking something up.",
    ruleType: "pattern_match",
    conditions: [
      // The operation, by the names these platforms write. Salesforce's
      // EventLogFile uses BulkApi (Bulk API 1.0) and BulkApiRequest (2.0) —
      // both, because 1.0 is still supported and is what an org that has not
      // migrated emits.
      { field: "message", operator: "regex", value: "(?i)\\b(BulkApi|BulkApiRequest|ReportExport|DataExport|bulk[\\s_-]?export|mass[\\s_-]?export|full[\\s_-]?export)\\b" },
      // …and the volume, read off the row count the parser surfaces. Five
      // digits is ten thousand records, which is the same floor the Salesforce
      // parser uses to decide this is worth a `warn` — one number, one place to
      // change it. A regex cannot compare numbers, but it can count digits.
      { field: "message", operator: "regex", value: "(?i)(\\brows?[=:\\s]{1,3}\\d{5,}|\\b\\d{5,}\\s+rows?\\b|NUMBER_OF_ROWS[\"'\\s:=]{1,4}\\d{5,})" },
      { field: "message", operator: "not_regex", value: "(?i)(\\bfailed\\b|\\berror\\b|\\baborted\\b|\\bdenied\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Data Exfiltration",
    alertTitle: "SaaS CRM Bulk Record Export",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.002"],
  },
  {
    name: "File Shared by Public Link",
    description: "A file was given a link that needs no account to open. That is an exfiltration channel with no recipient to audit, no sign-in to correlate and no revocation trail — the file simply becomes readable by anyone holding a URL, and the platform records the sharing but nothing in this library read it. Sharing publicly is a legitimate thing teams do, so this is medium: the value is that every such link is attributable afterwards, which is what an investigation needs and could not previously get.",
    ruleType: "pattern_match",
    conditions: [
      // One concept, five vendor spellings. Slack writes
      // file_public_link_created; Google Drive ADD_LINK_SHARING with a
      // visibility of anyone_with_link; Dropbox shared_link_create;
      // Microsoft 365 AnonymousLinkCreated, and SharingSet when the audience
      // is "Anyone"; Box a SHARE with open access.
      //
      // Drive is read by its visibility VALUE rather than its event name,
      // because `change_document_visibility` is emitted for every direction —
      // including making a document private. `people_with_link` and
      // `public_on_the_web` are the two that need no account;
      // `people_within_domain_with_link` is internal and deliberately absent,
      // and it is not a substring of the first, so the alternation is safe.
      //
      // The leading boundary is NOT decoration. Drive records the previous
      // value as well, so a document being taken BACK to private renders
      // `oldVisibility=people_with_link visibility=private` — and without the
      // guard the token inside `oldVisibility` matched, making the rule fire on
      // its own remediation. Found by chasing a mutation that should have
      // failed and did not.
      { field: "message", operator: "regex", value: "(?i)(file_public_link_created|public[\\s_-]?link[\\s_-]?(created|generated|added)|ADD_LINK_SHARING|link_visibility_change[^\\n]{0,60}anyone|anyone[\\s_-]?with[\\s_-]?(the[\\s_-]?)?link|shared_link_create|AnonymousLinkCreated|SharingSet[^\\n]{0,60}\\bAnyone\\b|shared[\\s_-]?link[^\\n]{0,30}\\bpublic\\b|(?<![A-Za-z_])visibility[=:\\s]{1,3}(people_with_link|public_on_the_web)\\b)" },
      // The link being taken away is the remediation, and every vendor spells
      // it with the same nouns.
      { field: "message", operator: "not_regex", value: "(?i)(revoked|_removed|remove[\\s_-]?link|REMOVE_LINK_SHARING|AnonymousLinkRemoved|shared_link_disable|link[\\s_-]?(expired|deleted|disabled)|\\bfailed\\b|\\bdenied\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "medium",
    outputCategory: "Data Exfiltration",
    alertTitle: "File Shared by Public Link",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.002"],
  },
  {
    name: "Certificate Template Security Descriptor Modified (ESC4)",
    description: "The security descriptor on an Active Directory certificate template was changed. Write access to a template IS the ESC4 escalation: whoever holds it can set the template to supply its own subject, enrol as any user in the domain, and mint a certificate for a Domain Admin — turning a template nobody audits into a path to the whole directory. The library's ADCS rule is named ESC1-8 and reads ESC1, ESC6 and ESC8; the template ACL, which is ESC4, reached it through none of its branches.",
    ruleType: "pattern_match",
    conditions: [
      // 4899 is "a Certificate Services template was updated" and 4900 is
      // "…template security was updated"; which of the two a CA emits depends on
      // its version, so both are read, and the security-descriptor attribute is
      // required either way. A separate rule rather than another branch on the
      // ADCS pattern, which is already 462 of its 500 permitted characters —
      // pushing it over silently DISABLES the whole rule, which this repo has
      // shipped once before.
      { field: "message", operator: "regex", value: "(?i)(\\b(4899|4900)\\b|Certificate\\s?Services[^\\n]{0,40}template)[^\\n]{0,120}(nTSecurityDescriptor|securit\\w{0,3}\\s?descriptor|\\bDACL\\b|template\\s?securit)" },
      // Granting, not revoking. A template ACL being tightened carries the same
      // attribute name and is the remediation.
      { field: "message", operator: "not_regex", value: "(?i)(\\bremoved\\b|\\brevoked\\b|Value\\s*Deleted|\\bdenied\\b|\\bfailed\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Certificate Template Security Descriptor Modified (ESC4)",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1649"],
  },
  {
    name: "Active Directory Domain Object ACL Backdoored",
    description: "The security descriptor on the DOMAIN object itself was rewritten to grant a principal replication rights or full control. This is the grant that MAKES DCSync possible, and it is the single most common privilege-escalation path BloodHound finds: the attacker takes it once from a foothold, and uses it days or weeks later. The library detected DCSync being USED — 4662 on the replication GUIDs — and nothing at all read the ACL change that hands those rights out.",
    ruleType: "pattern_match",
    conditions: [
      // A directory-service ACL change, which is what 5136 on
      // nTSecurityDescriptor is. Requiring both keeps this off the object-create
      // and attribute-write events that share the 5136 id.
      // Order-independent, and BOTH halves are genuinely required. Written as a
      // single alternation the first time, the leading branch was
      // `nTSecurityDescriptor[^\\n]{0,400}` — which matches any line carrying the
      // attribute and makes the 5136 requirement decorative. Lessons from the
      // Cisco login rule: a real record may state the event id before the
      // attribute or after it, so both orders are spelled out.
      { field: "message", operator: "regex", value: "(?i)((\\b5136\\b|Directory Service Changes)[^\\n]{0,300}nTSecurityDescriptor|nTSecurityDescriptor[^\\n]{0,300}(\\b5136\\b|Directory Service Changes))" },
      // Scoped to the DOMAIN ROOT. A DN that begins with `DC=` IS the domain
      // object; an ACL change on an OU or a user is ordinary delegation and
      // firing on those would bury this. CN=AdminSDHolder is deliberately NOT
      // here — "AdminSDHolder Modification" already owns it, and adding it would
      // raise two alerts for one event.
      { field: "message", operator: "regex", value: "(?i)Object\\s*DN:\\s*DC=[^,\\n]{1,64},\\s*DC=" },
      // The right that was granted. Two forms, because two things write it:
      //   · the DS-Replication-Get-Changes extended-right GUIDs, which is a
      //     DCSync grant and nothing else — 1131f6aa / 1131f6ad, and
      //     89e95b76-… for the filtered set;
      //   · the full-control right set as Windows serialises it, where WRITE_DAC
      //     and WRITE_OWNER land adjacent as `WDWO`, plus the explicit `GA`
      //     (generic all). Matching `WD` alone would hit any rights string
      //     containing those two letters in sequence.
      // The English spellings are for the tools that render an ACE rather than
      // the raw SDDL.
      { field: "message", operator: "regex", value: "(?i)(1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c|DS-Replication-Get-Changes|WDWO|;GA;|\\bGenericAll\\b|\\bWriteDacl\\b|\\bAllExtendedRights\\b)" },
      // An ACE being REMOVED is remediation — somebody cleaning up exactly this
      // backdoor — and it carries all the same tokens.
      { field: "message", operator: "not_regex", value: "(?i)(Value\\s*Deleted|\\bremoved\\b|\\brevoked\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Active Directory Domain Object ACL Backdoored",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1222.001"],
  },
  {
    name: "Azure Storage Account Keys Regenerated",
    description: "A storage account's access keys were regenerated. The keys are a shared secret that grants full control of every blob in the account and bypasses Entra ID entirely — no RBAC evaluation, no sign-in record, no conditional access. Regenerating them is rare, it invalidates every existing client at once, and an attacker does it either to lock the owner out of their own data or to cut off a key somebody else already stole.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)Microsoft\\.Storage\\/storageAccounts\\/regenerateKey" },
      // A failed call regenerated nothing.
      { field: "message", operator: "not_regex", value: "(?i)(errorCode|AccessDenied|Unauthorized|\\bFailed\\b|\\bForbidden\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Azure Storage Account Keys Regenerated",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1531"],
  },
  // NOT A RULE: `Microsoft.Storage/storageAccounts/listKeys/action`.
  //
  // Reading a storage account key is the step that matters to an attacker — the
  // key then grants full blob access with no Entra sign-in and no RBAC check, so
  // everything after it is invisible to identity monitoring. It is also what
  // Terraform does on every apply, what a backup agent does on every run, what
  // Storage Explorer does when somebody opens it, and what an ARM template does
  // during deployment. The audit record is identical in all of those cases.
  //
  // A volumetric form was considered — one principal reading keys across several
  // accounts is enumeration rather than tooling — and rejected on the same
  // grounds a bulk NSG-deletion rule was rejected two releases ago: the
  // threshold false-positive bench models repeated benign traffic, and a rule
  // that needs "several in a window" fires on any estate whose deploy pipeline
  // touches several accounts. The discriminator that would work is the CALLER
  // being interactive rather than a service principal, and the Activity Log
  // record does not reliably say which.
  //
  // Left open and named, rather than filled with something that fires on a
  // deploy. `regenerateKey` above is the half that IS clean.
  {
    name: "AWS Role Trust Policy Opened to an External Principal",
    description: "A role's trust policy was rewritten to let a principal outside this account assume it — another AWS account, or `Principal: \"*\"`. This is the durable form of AWS persistence: it survives every credential rotation on this side, because the attacker never needed a credential here. The library detected policies being ATTACHED to identities and never the door being opened to an outside one.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "amazonaws.com" },
      // `trustsExternalAccount` and `trustsPrincipal=*` are computed by the
      // CloudTrail parser, which compares the trust document's principal
      // against the caller's own account id. Matching the raw policyDocument
      // instead is what an earlier attempt did, and it raised a critical on
      // every `assumeRolePolicyDocument` in a Terraform plan — the document
      // names an account on every call, including the routine ones. The
      // comparison is the detection, and it belongs where the account id is
      // known.
      { field: "message", operator: "regex", value: "(?i)(trustsExternalAccount=\\d{12}|trustsPrincipal=\\*)" },
      // A failed call did not open anything.
      { field: "message", operator: "not_regex", value: "(?i)(errorCode|AccessDenied|UnauthorizedOperation|\\bfailed\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "AWS Role Trust Policy Opened to an External Principal",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.001"],
  },
  {
    name: "AWS Federated Session Minted from Long-Lived Keys",
    description: "`sts:GetFederationToken` exchanges a long-lived IAM access key for a temporary federated session, and that session is also what an AWS console sign-in URL is built from — so a stolen API key becomes an interactive console login. The resulting principal is an `arn:aws:sts::…:federated-user/…`, a DIFFERENT identity from the key that minted it, so every later action is attributed to a name that appears nowhere in the account's IAM. Detected by nothing; only AssumeRoleWithWebIdentity and AssumeRoleWithSAML were read.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "amazonaws.com" },
      { field: "message", operator: "regex", value: "(?i)\\bGetFederationToken\\b" },
      // The call is legitimate in one shape: a service handing a scoped,
      // short-lived session to an application it fronts. What makes it worth an
      // alert is the CALLER — a long-lived IAM user key rather than a role. A
      // role-based caller already holds a temporary credential and gains
      // nothing by federating it, so an `assumed-role` or `AWSService` caller
      // is left alone.
      { field: "message", operator: "not_regex", value: "(?i)(:assumed-role\\/|AWSServiceRoleFor|\\.amazonaws\\.com\\b[^\\n]{0,20}invokedBy|errorCode|AccessDenied)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "AWS Federated Session Minted from Long-Lived Keys",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1550.001"],
  },
  {
    name: "AWS IAM Policy Privilege Escalation",
    description: "Detects IAM policy modifications that could grant excessive permissions, including attaching admin policies or creating new admin users.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "amazonaws.com" },
      { field: "message", operator: "regex", value: "(?i)((AttachUserPolicy|AttachRolePolicy|AttachGroupPolicy|PutUserPolicy|PutRolePolicy|PutGroupPolicy|CreatePolicyVersion|SetDefaultPolicyVersion|AddUserToGroup|CreateAccessKey)[^\\n]{0,200}(AdministratorAccess|PowerUserAccess|IAMFullAccess|FullAccess|\"Action\"\\s*:\\s*\"\\*\"|Effect[^\\n]{0,30}Allow[^\\n]{0,60}\\*))" },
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
      // `DeletePublicAccessBlock` COULD NEVER FIRE HERE. It sat in the API-name
      // list, which then demands a public-principal token — AllUsers,
      // `"Principal":"*"`, public-read — within 400 characters. Removing the
      // public-access block HAS no principal: the whole call is
      // `{"eventName":"DeletePublicAccessBlock","requestParameters":
      // {"bucketName":"…"}}`, and the exposure IS the removal. So the one event
      // that takes the guardrail off was listed and unreachable, and it replayed
      // as a MISS.
      //
      // Split out: removing the block, or writing one with its protections set
      // false, is the claim on its own. The ACL and policy calls keep the
      // principal requirement, because for those the principal is exactly what
      // separates a public grant from an ordinary one.
      { field: "message", operator: "regex", value: "(?i)(DeletePublicAccessBlock|PutPublicAccessBlock[^\\n]{0,200}(BlockPublic(Acls|Policy)|RestrictPublicBuckets|IgnorePublicAcls)[^\\n]{0,12}false|(PutBucketAcl|PutBucketPolicy|PutPublicAccessBlock)[^\\n]{0,400}(\\bAllUsers|AuthenticatedUsers|\"Principal\"\\s*:\\s*\"\\*\"|Principal[^\\n]{0,20}\\*|public-read|public-read-write)|s3[^\\n]{0,40}(\\bbucket|\\bacl)[^\\n]{0,40}public[^\\n]{0,20}(\\bread|\\baccess|\\bexpose)|bucket[^\\n]{0,20}policy[^\\n]{0,20}(\\bAllowAll|\\bpublic))" },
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
    name: "AWS S3 Bucket Protection Removed",
    description: "A protection being taken off an S3 bucket — encryption deleted, versioning suspended, replication removed, or an object legal hold switched off. Each is a control that was there and now is not.",
    ruleType: "pattern_match",
    conditions: [
      // These events had a home and it was the WRONG one. `AWS S3 Bucket
      // Deletion` matched `contains "DeleteBucket"`, so DeleteBucketEncryption
      // and DeleteBucketReplication were reported as the bucket being deleted.
      // Fixing that with a word boundary left them firing nothing at all, and
      // nothing else in the library reads them — so this exists to catch what
      // that fix would otherwise have made silent. A wrong alert is worse than
      // none, but none is not the goal.
      //
      // Versioning is the ransomware-relevant one: it cannot be deleted, only
      // suspended, and a bucket without versioning has no recovery from an
      // overwrite. Legal hold OFF is the same shape for Object Lock.
      //
      // `DeleteBucketPolicy` is deliberately NOT here. Removing a bucket policy
      // can tighten access as easily as loosen it — a policy is often what
      // GRANTS the access — so it is genuinely ambiguous from the event alone,
      // and guessing a direction would be inventing a verdict.
      { field: "message", operator: "regex", value: "(?i)(DeleteBucket(Encryption|Replication)\\b|PutBucketVersioning[^\\n]{0,200}\"?Status\"?[\\s:=\"]{1,4}Suspended|PutObjectLegalHold[^\\n]{0,160}\"?Status\"?[\\s:=\"]{1,4}OFF\\b|DeleteObjectLockConfiguration\\b)" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "AWS S3 Bucket Protection Removed",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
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
    name: "Azure Subscription Owner or Role-Granting Role Assigned",
    description:
      "An Azure RESOURCE MANAGER role that carries the power to grant further access was assigned — Owner, User Access Administrator, or Role Based Access Control Administrator. Every other Azure rule in this library reads Entra ID: directory roles, sign-ins, consent grants, conditional access. None of them read the subscription plane, where an attacker who has compromised one identity makes the access permanent. Assigning Owner over a subscription is the Azure equivalent of attaching an AdministratorAccess policy in AWS, and it was not detected at all.",
    ruleType: "pattern_match",
    conditions: [
      // Condition one is the operation, which is what makes the GUIDs below safe
      // to match on: a bare role GUID could appear in any ARM document, but a
      // roleAssignments WRITE naming one is the grant itself.
      { field: "message", operator: "regex", value: "(?i)Microsoft\\.Authorization\\/roleAssignments\\/write" },
      // The three built-in roles that can hand out access, by their stable
      // GUIDs — a display name is localised and renameable, the GUID is neither.
      // Contributor (b24988ac-…) is deliberately ABSENT. It is the most-assigned
      // role in any estate, given to every engineer who manages resources, and
      // including it would make this fire on routine onboarding — the same
      // failure as a container-registry rule that alerts on every internal
      // deploy. Contributor also cannot grant roles, which is the specific
      // power this rule is about.
      { field: "message", operator: "regex", value: "(?i)(8e3af657-a8ff-443c-a75c-2fe8c4bcb635|18d7d88d-d35e-4fb5-a5c3-7773c20a72d9|f58310d9-a9f6-439a-9e8d-f62e7b41a168|\\bUser Access Administrator\\b|\\bRole Based Access Control Administrator\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Azure Subscription Owner or Role-Granting Role Assigned",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098.003"],
  },
  // WITHDRAWN: "Azure Network Security Rules Deleted in Bulk" (T1562.007).
  //
  // The direction is real — the existing "Security Group Rule Allows All
  // Traffic" detects a permissive rule being ADDED and explicitly excludes
  // Delete, so taking the deny away achieves the same thing and is seen by
  // nothing. A rule for it was written, and the threshold false-positive bench
  // rejected it: `Microsoft.Network/.../securityRules/delete Succeeded` is
  // byte-identical whether it came from an attacker clearing a path or from a
  // `terraform destroy`, so any volumetric formulation is a slow false positive
  // waiting for an estate busy enough to trip it. Three-in-ten-minutes fired on
  // benign volume; raising the number only tunes the rule to the bench, and a
  // real destroy deletes dozens.
  //
  // Recorded rather than shipped, because the next reader will have the same
  // idea. The formulation that WOULD discriminate is a sequence, not a
  // threshold: a security rule deleted and then an inbound allow from Internet
  // or 0.0.0.0/0 written to the same NSG inside a short window. That is the
  // attack; either half alone is maintenance. It needs `ruleType: "sequence"`
  // and a corpus that can exercise the window, neither of which this batch
  // could verify honestly.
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
      { field: "message", operator: "regex", value: "(?i)((\\bUpdate|\\bDelete)[^\\n]{0,20}conditional[^\\n]{0,10}access[^\\n]{0,10}policy[^\\n]{0,200}(\\bdisabled|\\bdeleted|\"?off\"?)|conditional[^\\n]{0,10}access[^\\n]{0,10}(\\bpolicy|\\bstate)[^\\n]{0,40}(\\bdisabled|\\bdeleted|\\bremoved|report[\\s_-]?only)|\\bCAP?\\b[^\\n]{0,20}policy[^\\n]{0,20}(\\bdisabled|\\bdeleted|\\bbypass)|azure[^\\n]{0,20}(\\bMFA|\\bCA)[^\\n]{0,20}policy[^\\n]{0,20}(\\bremoved|\\bdeleted|\\bdisabled|\\bbypass))" },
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
    name: "Somebody Signed In With a Device Code",
    description: "A successful sign-in that used the OAuth device-code flow against the Windows authentication broker — the client that holds a device's Primary Refresh Token. Device-code phishing works by sending a victim a real Microsoft sign-in page and a short code, so the sign-in that results is genuine, from the attacker's machine, and carries no failed password. Device-code sign-ins by Azure CLI or PowerShell are deliberately NOT read here: `az login --use-device-code` on a headless server is an ordinary engineering workflow.",
    ruleType: "pattern_match",
    conditions: [
      // MEASURED AS A GAP. A successful Entra sign-in carrying
      // `"authenticationProtocol":"deviceCode"` and `appDisplayName: Microsoft
      // Authentication Broker` was probed against the whole library and reached
      // NOTHING. Device-code phishing is the commonest Entra account-takeover
      // technique in the field: the victim is sent a genuine Microsoft page and a
      // nine-character code, so there is no credential to guess, no lookalike domain
      // to block, and the resulting sign-in is a SUCCESS from an address the user has
      // never used. None of the sign-in rules read the protocol at all.
      //
      // The protocol is in the vendor's document rather than the composed message, and
      // a positive condition on `message` searches message AND the raw line, so this
      // reads it on both ingest paths. The third branch is for products that flatten
      // the flow into prose.
      { field: "message", operator: "regex", value: "(?i)(authenticationProtocol[\"':\\s]{1,4}\"?deviceCode|grant_?type[\"'=:\\s]{1,4}\"?(?:urn:ietf:params:oauth:grant-type:)?device_?code|\\bdevice[\\s_-]?code\\b[^\\n]{0,24}(?:\\bflow|\\bgrant|\\bauth|sign[\\s_-]?in))" },
      // THE CLIENT IS THE DISCRIMINATOR, and the reason this is not an alert cannon.
      // Device code is a legitimate flow for input-constrained devices, and the corpus
      // proves it: a warehouse scanner signing in through the Intune Company Portal is
      // the shape it was designed for, and it stays quiet here. What has no routine
      // explanation is the AUTHENTICATION BROKER — the client that acquires a device's
      // Primary Refresh Token — being driven through a flow whose whole purpose is to
      // authenticate on a machine other than the one the user is holding. That pairing
      // is what the published phishing kits use.
      //
      // Azure CLI, Azure PowerShell and Visual Studio Code were considered and left
      // out on purpose: engineers run `az login --use-device-code` on headless servers
      // every day, and reading those app ids would raise an alert on each one. The app
      // GUIDs are matched beside the display names because a tenant exporting raw
      // sign-in logs gets the id, not the name.
      { field: "message", operator: "regex", value: "(?i)(Microsoft[\\s_-]Authentication[\\s_-]Broker|29d9ed98-a469-4536-ade2-f981bc1d605e|Microsoft[\\s_-]Device[\\s_-]Registration[\\s_-]Client|01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9)" },
      // A PENDING DEVICE CODE IS NOT A SIGN-IN. The flow polls while it waits, and
      // every poll is logged as a failure with errorCode 50199 (CmsiInterrupt) or
      // 70016 (authorization_pending). Those are the records a victim produces while
      // reading the phishing mail, and alerting on them would fire on the attempt
      // rather than the takeover — and on every abandoned attempt forever. The same
      // three codes were simultaneously removed from `Password Spray`, which had been
      // counting them as guesses at a password.
      { field: "message", operator: "not_regex", value: "(?i)((errorCode=|resultType[\"':\\s]{1,4}\"?)(50199|70016|50059|65001|50125)\\b|authorization_pending|\\bFAILED\\b[\\s_-]sign[\\s_-]?in)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "A Device-Code Sign-In Reached the Authentication Broker",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.004"],
  },
  {
    name: "An Outside Partner Was Given Administrative Control of This Tenant",
    description: "A delegated administration relationship with an outside partner was created or approved, which hands that partner's staff administrative roles in this tenant. This is how a Microsoft reseller legitimately supports a customer, and also how an attacker who has compromised one partner reaches every tenant that partner serves. Terminating a relationship is not read here.",
    ruleType: "pattern_match",
    conditions: [
      // MEASURED AS A GAP. `Approve delegated admin relationship request` was probed
      // against the whole library and reached NOTHING — no rule in the library reads
      // partner delegated administration in any spelling, although it is the single
      // broadest grant a tenant can make: the partner's own staff get roles here, and
      // the audit trail for what they do lives in THEIR tenant, not this one. One
      // compromised reseller reaches every customer at once, which is what made the
      // 2020 and 2023 campaigns against Microsoft partners effective.
      //
      // Both sides of the handshake are read: the customer approving a request, and
      // the relationship being created. Legacy DAP (`Add partner`) is included because
      // tenants that never migrated still carry it, and it is strictly more powerful.
      { field: "message", operator: "regex", value: "(?i)((\\bapprov|\\baccept|\\bcreat|\\badd|\\bactivat)[a-z]{0,4}[^\\n]{0,32}(delegated[\\s_-]admin|partner[\\s_-]relationship|delegated[\\s_-]administrative)|delegated[\\s_-]admin(?:istrator)?[\\s_-]relationship[^\\n]{0,40}(\\bapproved|\\bcreated|\\bactive)|\\bGDAP\\b[^\\n]{0,40}(\\bapprov|\\bcreat|\\bgrant|\\bactiv))" },
      // THE OPPOSITE EVENT MUST NOT RAISE THIS ALERT. `Terminate delegated admin
      // relationship` and the expiry notices share every noun with the grant, and a
      // customer cutting a partner loose is the good news. The same mistake is already
      // recorded elsewhere in this library as a rule that fired on the state it exists
      // to protect — `rules:healthy` exists because of that class.
      { field: "message", operator: "not_regex", value: "(?i)(\\bterminat|\\bremov|\\brevok|\\bdelet|\\bexpir|\\bdeclin|\\breject|\\bend(?:ed|ing)?\\b)[a-z]{0,4}[^\\n]{0,32}(delegated[\\s_-]admin|partner[\\s_-]relationship)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "An Outside Partner Now Has Administrative Control",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1199"],
  },
  {
    name: "Tenant-Wide Authentication Policy Weakened",
    description: "Security Defaults switched off, or an authentication method disabled for the whole tenant. Both remove a control from every account at once, which is quieter than disabling MFA on one user and affects everyone. Enabling a method or turning Security Defaults on is not read here.",
    ruleType: "pattern_match",
    conditions: [
      // MEASURED AS A GAP, twice. `Disable Security Defaults` and
      // `Authentication Methods Policy Updated` (Microsoft Authenticator switched from
      // enabled to disabled) were both probed against the whole library and reached
      // NOTHING. Three rules looked like they should have read them and none does:
      // `Azure AD Conditional Access Policy Disabled` is scoped to conditional-access
      // policies, which Security Defaults is not; `MFA Requirement Removed from a User
      // Account` needs an MFA noun beside the verb and is about one account; and the
      // Okta tenant-wide case it does cover is written in Okta's vocabulary.
      //
      // Adding a branch to the conditional-access rule was the wrong fix for the same
      // reason a `systemctl` branch was removed from "Windows Service Installed (7045)"
      // last release: the alert title would then name a policy type the record is not.
      //
      // DIRECTION IS REQUIRED, not just the words. An authentication-methods policy
      // record carries both the old and the new state, so `policy … disabled` matches
      // a method being ENABLED just as well — the record reads
      // `"oldValue":"\"state\":\"disabled\"","newValue":"\"state\":\"enabled\""` — and a
      // tenant turning Authenticator ON would have raised this. The branch therefore
      // requires `newValue` between the policy and the word, which is the only part of
      // the record that says which way it went.
      { field: "message", operator: "regex", value: "(?i)((\\bdisabl|\\bdeactivat|turn\\w{0,3}[\\s_-]off)[a-z]{0,4}[^\\n]{0,24}security[\\s_-]?defaults|security[\\s_-]?defaults[^\\n]{0,60}(\\bdisabled\\b|\\bfalse\\b|\\boff\\b)|authentication[\\s_-]?methods?[\\s_-]?polic[a-z]{0,3}[^\\n]{0,160}newValue[^\\n]{0,48}disabl)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "An Authentication Control Was Switched Off for the Whole Tenant",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1556.006"],
  },

  // ── Email / Phishing Detection Rules ──────────────────────────────────────
  {
    name: "Email Forwarding Rule Created to External Domain",
    description: "Detects when an inbox forwarding rule is created that forwards emails to an external, non-corporate email address.",
    ruleType: "pattern_match",
    conditions: [
      // `gworkspace-…` was not in this list, so the one Google Workspace event
      // that states out-of-domain forwarding itself was rejected by the SOURCE
      // before the message was ever read — measured, after the branch for it had
      // already been written. A source gate that omits a provider is a rule that
      // is dark for that provider's customers, and this is the second time in
      // this repo a `source contains` clause has silently done that.
      { field: "source", operator: "regex", value: "(?i)(\\bExchange|\\bOffice365|\\bGmail|\\bO365|gworkspace|google[\\s_-]?workspace|\\bgsuite)" },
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
      // THE RULE IS NAMED "to External Domain" AND HAD NO TEST FOR EXTERNAL.
      // Measured: `New-InboxRule by jdoe@contoso.com Name=To my assistant
      // ForwardTo=assistant@contoso.com` — a forward to a COLLEAGUE — fired
      // this rule and `Business Email Compromise Setup` at CRITICAL beside it.
      // The hardcoded `@(?!corp\.|company\.)` had been removed as a guess at
      // the customer's own domain, correctly, and nothing replaced it.
      //
      // What replaces it needs no guess: the record names the actor and the
      // destination, so the domains can be compared to each other. The
      // backreference is the whole fix — `by …@(domain)` … `ForwardTo=…@(?!\2)`
      // — and the capture is pinned with `(?![A-Za-z0-9.-])` at both ends
      // because a greedy group will otherwise backtrack to `contoso.co`, leave
      // the `m` to the filler, and match its own domain as foreign. That
      // version passed every test but the one that mattered.
      //
      // Branch 2 is externality by construction: a consumer mail host is not
      // the company, whether or not the actor's address is in the line.
      // Branch 3 is Google Workspace stating out-of-domain forwarding itself,
      // folded in from `Suspicious Email Forwarding Rule`, withdrawn in this
      // release — that event was the one thing it caught which this rule did not.
      //
      // The hiding tricks (DeleteMessage, MarkAsRead, MoveToFolder) have moved
      // out to `Business Email Compromise Setup`, which is what that rule is
      // about. One event, one alert, and each rule's name is now its claim.
      //
      // Known and accepted: a forward to a SUBDOMAIN of the company reads as
      // external. A record cannot say which subdomains a tenant owns.
      { field: "message", operator: "regex", value: "(?i)(by [^\\s@]{1,64}@([A-Za-z0-9.-]{1,60})(?![A-Za-z0-9.-])[^\\n]{0,300}(ForwardTo|RedirectTo|ForwardAsAttachmentTo|ForwardingSmtpAddress|ForwardingAddress)[=:\\s\"']{1,4}(smtp:)?[^\\s@\"']{1,64}@(?!\\2(?![A-Za-z0-9.-]))|(\\bForwardTo|\\bRedirectTo|ForwardingSmtpAddress|\\bforward\\w{0,3}|\\bredirect\\w{0,3})[^\\n]{0,40}@(gmail|yahoo|hotmail|outlook|proton(mail)?|aol|gmx|mail)\\.(com|me|ru)\\b|email_forwarding_out_of_domain)" },
      // Google writes `EMAIL_FORWARDING_OUT_OF_DOMAIN` twice over: once as the
      // user_accounts event for a PERSON changing their own forwarding, which is
      // this rule's business, and once as the SETTING_NAME inside an admin
      // `CHANGE_EMAIL_SETTING` that opens out-of-domain forwarding for the whole
      // tenant. Measured: the admin record fired this rule, so an estate-wide
      // policy change was reported as one person's inbox rule. That event belongs
      // to `Tenant-Wide External Auto-Forwarding Enabled`, and it is excluded here
      // so the two do not both alert on it.
      { field: "message", operator: "not_regex", value: "(?i)CHANGE_EMAIL_SETTING" },
      // A LEAD, MEASURED AND DELIBERATELY NOT ACTED ON HERE. The source gate
      // above reads the PARSER's key, not the vendor's name. An Exchange audit
      // record shipped as O365 JSON parses to `o365-exchange` and fires; the
      // SAME cmdlet relayed as syslog — which is how an on-premises Exchange
      // reaches a SIEM — parses to `audit` and is rejected before the message is
      // read. Measured: `Set-Mailbox -Identity jdoe@contoso.com
      // -ForwardingSmtpAddress smtp:attacker@gmail.com by admin@contoso.com`
      // raises nothing anywhere in the library in that form.
      //
      // The gate is load-bearing for branch 2, whose `\bforward\w{0,3}` and
      // `\bredirect\w{0,3}` alternatives would match ordinary prose about
      // forwarding a message to a gmail address. Closing this properly means
      // tightening branch 2 to a parameter-shaped assignment first and then
      // dropping the source gate — a change to this rule's shape, not a patch,
      // and it is written down here rather than made in passing.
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
      //
      // `COPY … TO '<path>'` added. The pattern read `COPY … TO PROGRAM`, which is
      // the command-execution form, and missed the ordinary one — the single most
      // on-the-nose exfiltration record postgres writes. Measured on
      // `COPY (SELECT card_number, cvv_encrypted FROM payments) TO '/tmp/out.csv'
      // WITH CSV`: this rule did not read it, the PCI rule next door did not read it,
      // and the only thing that fired was a generic PII rule. STDOUT is deliberately
      // NOT matched: `\copy` in psql compiles to `COPY … TO STDOUT` and an
      // administrator running a report writes that all day, while a quoted path means
      // the server itself wrote a file somebody has to come back for.
      { field: "message", operator: "regex", value: "(?i)(\\bmysqldump|pg_dump(all)?\\b|\\bbcp\\b[^\\n]{0,60}\\bout\\b|SELECT[^\\n]{0,200}INTO\\s+(\\bOUT|\\bDUMP)FILE|BULK\\s+INSERT|SELECT[^\\n]{0,120}FROM[^\\n]{0,120}LIMIT\\s+\\d{5,}|expdp[^\\n]{0,60}full\\s*=\\s*y|COPY[^\\n]{0,120}\\bTO\\s+(PROGRAM|['\"/])|sqlcmd[^\\n]{0,60}-o\\s|\\b\\d{5,}\\s+rows?\\s+(\\bexported|\\bwritten|\\bselected))" },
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
      // PostgreSQL's equivalents were absent. `COPY … FROM PROGRAM` and
      // `COPY … TO PROGRAM` run a shell command as the postgres OS account —
      // the same primitive as xp_cmdshell, on the database a small business is
      // most likely to be running, and the library read only the SQL Server
      // side. `lo_import`/`lo_export` are the file-read/write pair that goes
      // with them. Measured MISS on
      // `COPY cmd_out FROM PROGRAM 'curl … | sh'` from a real postgres log.
      { field: "message", operator: "regex", value: "(?i)(xp_cmdshell|sp_OACreate|sp_OAMethod|\\bOPENROWSET|OPENDATASOURCE|sp_addextendedproc|sp_configure[^\\n]{0,60}xp_cmdshell|sp_executesql[^\\n]{0,80}EXEC|xp_regwrite|xp_dirtree[^\\n]{0,40}\\\\\\\\|\\bCOPY\\b[^\\n]{0,80}\\b(FROM|TO)\\s+PROGRAM\\b|\\blo_(import|export)\\s*\\()" },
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
      // THE RULE IS TITLED "to Personal Cloud Storage" AND HAD NO TEST FOR
      // PERSONAL. The size condition above was added because the host alone would
      // alert on every saved document — but size does not separate the company's
      // own store from somebody's private one, and a multi-gigabyte upload to the
      // corporate tenant is the most ordinary large transfer there is. Measured, on
      // a real Netskope record:
      //
      //   app="Microsoft OneDrive for Business" url=https://corp-my.sharepoint.com/upload numbytes=104857600
      //
      // fired this rule at HIGH — an exfiltration alert on a designer saving a
      // 100 MB deck to the company's own OneDrive, raised by `\bonedrive` in the
      // app name. That is a rule a customer switches off in week one.
      //
      // The vendors say which tenant it is, and that is what the negation reads:
      // Netskope and Zscaler name the app instance (`for Business`, `instance=`,
      // `instance_id=corporate`), and a `*-my.sharepoint.com` or `*.sharepoint.com`
      // host is a business tenant by construction — the consumer product is
      // `onedrive.live.com`. `instance_id=personal`, which Netskope writes for a
      // private tenant on the same app, is deliberately still matched: that is the
      // case this rule exists for.
      { field: "message", operator: "not_regex", value: "(?i)(for[\\s_-]Business\\b|sharepoint\\.com|\\bOneDrive[\\s_-]for|instance(?:_id|_name)?[=:\\s]{1,3}\"?(?:corp|corporate|business|company|tenant|enterprise)|\\bGoogle[\\s_-]Workspace\\b)" },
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
      // A 404 MEANS THERE WAS NO SHELL THERE, and this was found by a decoy written
      // for a different rule in the same batch: `GET /wp-content/plugins/revslider/
      // temp/update_extract/revslider/shell.php 404` — a scanner probing for the
      // RevSlider shell on a site that does not have it — raised this CRITICAL a
      // hundred times out of a hundred in the false-positive corpus. Scanners spray
      // those paths at every WordPress site on the internet continuously, so this is
      // not a corner case; it is the single commonest way the rule would fire in the
      // field, and every one of them is wrong.
      //
      // A shell being ACCESSED answers 200; an upload answers 200 or 201. A 404 or a
      // 403 is the web server saying the file is not there or not allowed, which is
      // the reconnaissance rules' subject and not this one's. Scoped to the status
      // appearing in the access-log position — after the request and before the byte
      // count — so a 404 inside a URL or a user agent cannot suppress a real hit.
      //
      // THE CLAUSE HAD TO MATCH THE COMPOSED MESSAGE, not the raw line. A negation is
      // evaluated against the TRUSTED field read — the message column — and never the
      // widened surface that includes the raw record, on purpose: vendor-controlled
      // payload content must not be able to satisfy an exclusion and suppress an
      // alert. So the first version of this clause, written against the access log's
      // own `HTTP/1.1" 404 162`, matched nothing, because the parser composes
      // `GET /path 404 162 ua="…"`. Re-probed, the 404 still fired; the clause reads
      // the parser's shape now.
      { field: "message", operator: "not_regex", value: "(?i)(\\s(?:404|403|410)\\s+\\d{1,9}\\b|\"\\s+(?:404|403|410|400)\\s+\\d{1,9}|\\bstatus[\"\\'=:\\s]{1,4}(?:404|403|410)\\b|\\bsc-status[\\s=]{1,3}(?:404|403|410)\\b|HTTP/1\\.[01]\"\\s+(?:404|403|410))" },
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
      // THE SHELL TEST WAS BEING SATISFIED BY THE PARENT PROCESS, NOT THE TASK. The
      // comment above states the rule's own standard — "Requiring the task CONTENT to
      // name a shell … is what turns the event into a finding" — and the implementation
      // did not hold it. Sysmon's Process Create record ends with `ParentImage:
      // C:\Windows\System32\cmd.exe`, which is on virtually every command anybody runs
      // from a console, and `cmd\.exe` is in the marker list. So ANY `schtasks /create`
      // run from a console satisfied the test through the parent field.
      //
      // Measured on the clean corpus: a nightly backup task being CREATED —
      // `schtasks /create /tn "NightlyBackup" /tr C:\scripts\backup.cmd /sc daily` —
      // fired this rule 100 times out of 100, and the only shell in the record was the
      // console that typed it. Same class as the CloudTrail chain fixed in 2.1377.0,
      // where `sourceIPAddress` supplied the "add" and `userIdentity` the "userId": a
      // pattern that looks like it reads one field and is satisfied by another.
      //
      // Split into two conditions because one would not survive the shape gate — a
      // tempered gap directly after an alternation group is rejected, and a rejected
      // pattern ships the rule dead rather than erroring. The second condition is
      // ANCHORED at the start of the record on purpose: unanchored, the engine simply
      // begins the gap after `ParentImage:` and finds the shell anyway, which is how
      // the first version of this fix still fired on the backup task.
      { field: "message", operator: "regex", value: "(?i)(schtasks[^\\n]{0,40}/?create|at\\.exe[^\\n]{0,20}add|New-ScheduledTask|Register-ScheduledTask|crontab\\s+-e|cron[^\\n]{0,10}added|(?:^|Event\\s?ID\\D{0,4}|EventID=)4698\\b)" },
      { field: "message", operator: "regex", value: "(?i)^(?:(?!pare)[^\\n]){0,400}(\\btemp|/tmp/|\\bappdata|programdata|%public%|\\\\Users\\\\Public|http:|https:|\\bpowershell|cmd\\.exe|\\bwscript|\\bcscript|\\bmshta|\\brundll32)" },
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
      // THE VOLUME LANE. The named-family extension list was removed from here
      // and left to 'Ransomware File Extension Mass Change', which matches those
      // names at threshold 1 — seeing `.lockbit` once is enough and does not need
      // twenty of them. Carrying the same list in both meant one incident raised
      // two criticals; probed on `412 files renamed to .locked extension`, both
      // matched. What is left here is the shape that genuinely needs counting: a
      // rename to a GENERIC encrypted extension, which is only evidence in bulk
      // because `.enc` and `.locked` have innocent uses one at a time.
      //
      // TWO SHAPES ADDED, and they are here because parking 'Recursive Directory
      // Encryption Pattern' showed they had no real detector. That rule matched
      // every file event and could never fire, so the efficacy suite counted two
      // ransomware scenarios as covered when nothing would have alerted on them.
      //
      // A document extension followed by a SECOND RANDOM one —
      // `invoice.xlsx.a7f3` — is the per-victim extension many families append.
      // The second extension must contain a DIGIT, which is what separates a
      // generated suffix from `report.pdf.bak`, `app.txt.gz` and, importantly,
      // from `report.xlsx.lockbit`: a NAMED family belongs to the single-event
      // lane, and a first draft without the digit put it in both again.
      //
      // A rename performed by a binary NAMED for what it does — locker.exe,
      // cryptor.exe — is the other. `explorer.exe` renaming a file is not.
      { field: "message", operator: "regex", value: "(?i)((\\brename|\\brenamed|encrypt(ed|ing)?|mass[\\s_-]?rename)[^\\n]{0,80}\\.(\\blocked|\\bencrypted|\\bcrypted|\\bcrypt|\\benc|\\bvault|\\bransom|\\bonion|\\bpay)\\b|\\.(\\blocked|\\bencrypted|\\bcrypted|\\bransom)\\b[^\\n]{0,80}(\\d{2,}\\s*(files?|objects?)|mass[\\s_-]?rename|extension[\\s_-]?change)|\\.(xlsx?|docx?|pptx?|pdf|jpe?g|png|csv|txt|zip)\\.[a-z]{0,6}\\d[a-z0-9]{1,8}\\b|(renam|encrypt)\\w{0,4}[^\\n]{0,40}\\b\\w{0,12}(lock|crypt|ransom)\\w{0,6}\\.exe\\b)" },
    ],
    // Per host, because twenty renames spread over twenty machines is a backup
    // job and twenty on ONE machine is an incident. An earlier release in this
    // session removed this grouping on a bad reading — security_logs indeed has
    // no hostname column, but ingest stores `host.name` in normalized_payload,
    // which IS a column and is carried into the threshold recount.
    ruleLogic: { threshold: 20, groupBy: "host" },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Ransomware File Encryption Activity Detected",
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
      { field: "message", operator: "regex", value: "(?i)(cpu[^\\n]{0,100}usage[^\\n]{0,100}(9[0-9]|100)%|cpu_percent[^\\n]{0,100}9[5-9]|load[^\\n]{0,100}average[^\\n]{0,100}(1[5-9]|[2-9][0-9]))" },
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
      // `duo.*push` MATCHED A PUSH THE USER APPROVED. Measured: `Duo success:
      // user_approved via duo_push` — an ordinary successful login — fired this
      // rule, which counts eight per user inside ten minutes and raises a HIGH
      // named "MFA Fatigue Attack". Eight normal logins in a working morning is
      // not an attack on anybody, and `okta.*push` had the same reach.
      //
      // WHAT THIS RULE IS FOR, now that it is distinguishable from its
      // neighbours: the pushes SENT. A fatigue attack is visible before anybody
      // approves anything — an attacker with a password hammering the prompt —
      // and that is a different observation from a push being DENIED, which
      // `MFA Bypass or OTP Fatigue Attack` and `Duo MFA Bypass or Fraud
      // Detected` already own at their own severities. All three fired on one
      // Duo denial before this change.
      //
      // Okta emits the send as its own event, which raised NOTHING anywhere in
      // the library; Entra issues a challenge as error codes 50074/50076/50079,
      // which is the same fact in Microsoft's spelling.
      { field: "message", operator: "regex", value: "(?i)(system\\.push\\.send_factor_verify_push|\\bsend[\\s_-]?push\\b|push[\\s_-]?notification[\\s_-]{0,3}(sent|issued|requested)|Send push notification for factor|(errorCode=|resultType[\"':\\s]{1,4}\"?)(50074|50076|50079)\\b)" },
      // THERE IS DELIBERATELY NO NEGATION HERE, and one was written before it
      // was removed. It excluded `denied`, `rejected`, `fraud`, `approved` — the
      // words naming what a user did with the prompt — on the reasoning that
      // those outcomes belong to `MFA Bypass or OTP Fatigue Attack` and
      // `Duo MFA Bypass or Fraud Detected`. Removing it left the suite GREEN,
      // because the condition above matches only the SEND and the challenge
      // codes, and a record that states an outcome is a different record: no
      // line was found that passes the positive and would need rejecting.
      //
      // The one line that DID interact with it was interacting wrongly. Okta's
      // send-push record says `"outcome": {"result": "SUCCESS"}` — the push was
      // successfully SENT, not approved by anybody — and negations are matched
      // against the raw document as well as the message, so a `result=success`
      // exclusion silenced the rule on the very event it was rewritten for.
      // Vendors do not share a vocabulary for "the thing worked".
      //
      // Same call as the KMS service condition earlier in this session: a
      // condition that cannot be exercised reads as protection and is not.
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
    // `New Geo-Location=POSITIVE` IS NOT IMPOSSIBLE TRAVEL, and it used to be read
    // here. Okta publishes two different behaviours: `Velocity=POSITIVE` is the
    // location-velocity check, which is this rule's subject, and
    // `New Geo-Location=POSITIVE` means a country the account has not used before —
    // one sign-in, not two places no journey connects. A salesperson's first trip
    // to Germany was reported as physically impossible travel.
    //
    // Measured: that record raised this rule and nothing else, so the finding was
    // not lost but misnamed. `First-Time Country Login for Organization` reads it
    // now — that rule exists for exactly this and had been waiting for English
    // instead — and the velocity branch stays here untouched.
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
      { field: "message", operator: "regex", value: "(?i)(impossible[ _-]?travel|geo[^\\n]{0,12}impossible|velocity[^\\n]{0,20}check[^\\n]{0,12}fail|\\bVelocity[^\\n]{0,8}POSITIVE|login[^\\n]{0,30}different[^\\n]{0,15}country|atypical[ _-]?travel)" },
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
      { field: "message", operator: "regex", value: "(?i)(npm[^\\n]{0,100}install[^\\n]{0,100}--registry(?![^\\n]{0,100}npmjs\\.com)|pip[^\\n]{0,100}install[^\\n]{0,100}--index-url(?![^\\n]{0,100}pypi\\.org)|gem[^\\n]{0,100}install[^\\n]{0,100}--source(?![^\\n]{0,100}rubygems\\.org)|installed[^\\n]{0,80}from[\\s_-]registry[\\s:=]{1,3}(?!https?://(?:registry\\.npmjs\\.org|pypi\\.org|rubygems\\.org))|integrity[\\s:=]{1,3}(?:sha\\d{3}-)?UNVERIFIED)" },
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
      // Absorbs "Secrets Exposed in CI/CD Pipeline", a critical prose chain
      // over ground this rule already held on the real artifact -- the
      // environment variable names themselves, and the runner reporting that
      // masking failed. Two things came across. GitHub Actions and its runner
      // join the job/build/pipeline group by name, because that is what the
      // retired rule looked for and it is the platform most of these logs come
      // from. And GOOGLE_APPLICATION_CREDENTIALS and AZURE_CLIENT_SECRET join
      // the variable list: the original held the AWS and GitHub names but not
      // the other two clouds, which is a gap that has nothing to do with the
      // retirement and was found while checking for one.
      { field: "message", operator: "regex", value: "(?i)((AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|GITHUB_TOKEN|NPM_TOKEN|DOCKER_PASSWORD|VAULT_TOKEN|SSH_PRIVATE_KEY|AZURE_CLIENT_SECRET|GOOGLE_APPLICATION_CREDENTIALS)\\s{0,2}=\\s{0,2}[^\\s*]{8,}|secret[^\\n]{0,30}(not[\\s_-]?masked|unmasked|exposed[\\s_-]?in[\\s_-]?log)|mask\\w{0,3}[\\s_-]{0,3}fail\\w{0,3}[^\\n]{0,20}secret|(job|build|pipeline|runner|actions?)[^\\n]{0,40}log[^\\n]{0,40}(contained|leaked|exposed)[^\\n]{0,20}(secret|credential|token))" },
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
      // (The PLC mode branch above had the same shape of bug in the other rule:
      // it wanted the change verb AFTER the mode value, and a PLC writes
      // "operating mode changed from RUN to STOP" with the verb in the middle.)
      //
      // THE FUNCTION CODES REQUIRED A LEADING ZERO AND HALF THE WORLD DOES NOT
      // WRITE ONE. Modbus codes 5, 6 and 8 are single digits, and Zeek, tcpdump
      // and most historians render them that way — `function_code=6` — while the
      // pattern wanted `06`. So `function_code=6 from rogue master 10.9.0.55`
      // missed and `function_code=06` on the same event hit, which is a coin
      // toss decided by the sensor's formatting rather than by anything about
      // the traffic. Confirmed by replaying both. `fc=` is added for the same
      // reason: it is the short spelling those tools use.
      //
      // Split into two conditions, and absorbs "Modbus Coil / Register Write from
      // Unexpected Host". The single-condition form alerted on ANY Modbus write --
      // WRITE_SINGLE_COIL, function code 0x06 -- and a write is what an ICS protocol
      // is FOR. A plant performs thousands a day; on a benign in-baseline write this
      // rule fired at critical, which is the healthy state raising an alarm. The
      // protocol vocabulary is now the first condition and the monitor's own verdict
      // is the second, so the rule only speaks when the ICS monitor says the source
      // or the command was outside the approved set.
      { field: "message", operator: "regex", value: "(?i)(modbus[^\\n]{0,40}((func(tion)?[\\s_-]?code|\\bfc)[\\s\"':=]{0,3}(0x)?(0?[568]|0F|10|15|16|43)\\b|write[\\s_-]?(single|multiple)?[\\s_-]?(coil|register|holding))|WRITE_(SINGLE|MULTIPLE)_(COIL|REGISTER|HOLDING)S?|dnp3[^\\n]{0,30}(0x0[56]\\b|direct[\\s_-]?operate|cold[\\s_-]?restart)|iec[\\s_-]?61850[^\\n]{0,20}\\bGOOSE\\b|s7comm[^\\n]{0,24}(write[\\s_-]?var|\\bplc[\\s_-]?stop)|\\bprofinet\\b|\\bIEC[\\s_-]?104\\b[^\\n]{0,20}(C_SC|C_DC|C_RC)_NA)" },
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
      // THE MODE BRANCH WANTED THE VERB LAST AND A PLC PUTS IT IN THE MIDDLE.
      // It read `mode … (RUN|STOP) … (chang|switch|forced)`, so it needed a line
      // shaped "mode RUN changed" — but what a controller writes is "operating
      // mode changed from RUN to STOP", and that missed. Stopping a PLC halts
      // the physical process (ICS ATT&CK T0858), so this was the rule's most
      // consequential branch and it could not fire on the ordinary rendering.
      // Replayed before and after. The verb now sits between the noun and the
      // mode, which is where controllers put it, and `CPU`/`controller` join
      // `PLC` because Siemens and Rockwell name the device rather than the type.
      // `keyswitch` left with it: the physical key positions are already covered
      // by `Safety Instrumented System Bypass`, confirmed by replay.
      //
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
      { field: "message", operator: "regex", value: "(?i)(s7comm[^\\n]{0,60}(request[\\s_-]?download|download[\\s_-]?block|plc[\\s_-]?(control|stop|start))|(TIA[\\s_-]?Portal|STEP\\s?7|Studio\\s?5000|RSLogix|Unity[\\s_-]?Pro|CODESYS|Allen[\\s_-]?Bradley)[^\\n]{0,60}(download|program[\\s_-]?(chang|updat|writ)|online[\\s_-]?edit)|(ladder[\\s_-]?logic|function[\\s_-]?block|\\bOB1\\b|PLC[\\s_-]?(program|code))[^\\n]{0,50}(download|modif|overwrit|chang|writ)|(PLC|CPU|controller)[^\\n]{0,34}mode[^\\n]{0,24}(chang|switch|set|forc)\\w{0,4}[^\\n]{0,24}(RUN|PROG|STOP))" },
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
      { field: "message", operator: "regex", value: "(?i)(jailbroken.*device|rooted.*device|device.*compliance.*failed.*jailbreak|MDM.*jailbreak.*detected|device.*integrity.*compromised|root[\\s_-]?detection[^\\n]{0,40}(?:triggered|detected)|compromised[\\s_-]?device[^\\n]{0,40}detected)" },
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

  // ── Authentication Advanced Attacks ──────────────────────────────────────
  // "OAuth Token Theft and Replay" was WITHDRAWN here. All four chains asked the log
  // to have already reached the conclusion — `token.*reuse.*different.*ip`,
  // `token.*replay.*detected`, `token.*anomalous.*location`,
  // `refresh.*token.*unexpected.*client`. A token being replayed from somewhere else
  // is a comparison across two events, which is either a threshold rule's job or the
  // identity provider's; it is never a phrase in a single record.
  //
  // The provider does publish it, and a rule already reads that: `OAuth Token Abuse -
  // Refresh Token Reuse` keys on `invalid_grant`, `riskEventType: anomalousToken` and
  // `tokenIssuerAnomaly` — the values Entra ID Protection actually writes when it
  // decides a token was replayed. Two names for one finding, one of which cannot fire,
  // is a worse position than one name that can.
  // Declared in RETIRED_RULE_NAMES.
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
      { field: "message", operator: "regex", value: "(?i)(rows.{0,3}(\\bsent|\\breturned|\\baffected).{0,3}[0-9]{4,12}|limit\\s+[0-9]{4,12}|\\bexport\\b|\\bdump\\b|\\bbulk|select\\s+\\*|[0-9]{4,12}\\s*(\\brows|\\brecords))" },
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
      // `COPY … TO <path>` and `INTO OUTFILE` added here for the same measured
      // reason as the bulk-export rule in this pack: a server-side write of a card
      // table to a file carries no row count, no LIMIT and none of the words
      // `export`, `dump` or `bulk`, so the one record that states the whole finding
      // satisfied the cardholder condition and failed this one.
      { field: "message", operator: "regex", value: "(?i)(rows.{0,3}(\\bsent|\\breturned|\\baffected).{0,3}[0-9]{4,12}|limit\\s+[0-9]{4,12}|\\bexport\\b|\\bdump\\b|\\bbulk|select\\s+\\*|COPY[^\\n]{0,120}\\bTO\\s+(PROGRAM|['\"/])|INTO\\s+(\\bOUT|\\bDUMP)FILE|[0-9]{4,12}\\s*(\\brows|\\brecords))" },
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
      { field: "message", operator: "regex", value: "(?i)(no free leases|dhcp[^\\n]{0,100}pool[^\\n]{0,100}(\\bexhaust|\\bdeplet)|scope[^\\n]{0,100}is\\s*100%\\s*full|no ip addresses (are )?available|address pool[^\\n]{0,100}(\\bexhaust|\\bempty)|%DHCPD?[\\s_-]?\\d?-\\d-(?:POOL_EXHAUSTED|OUT_OF_ADDRESSES|NO_FREE_LEASES))" },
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
    // `uniqueField` added: the name says Multiple USERS and the rule counted
    // three RETRIEVALS, so one person checking the same shared password out
    // three times satisfied it — the exact defect the promise audit was
    // written for. `user` is a real security_logs column, so this is a
    // COUNT(DISTINCT "user"); `account_name` is not, and falls back to
    // count-all, which is why the grouping was not restricting anything either.
    ruleLogic: { threshold: 3, groupBy: "account_name", uniqueField: "user" },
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
      { field: "message", operator: "regex", value: "(?i)(alternate.*data.*stream|NTFS.*ADS|\\.(?:\\btxt|\\bpdf|\\bdoc|\\bjpg|\\bpng):\\w+\\.exe|file.*stream.*created.*:\\w+\\.exe|(?:Get-Item|Get-Content|Set-Content|Add-Content)[^\\n]{0,80}-Stream\\b|dir.*/r.*:.*\\.(\\bexe|\\bdll|\\bbat|\\bps1)|echo.*>.*:\\w|type.*con.*>.*:\\w)" },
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
    name: "Hypervisor Shell or SSH Access Enabled",
    description: "Detects access to vSphere, Hyper-V, or other hypervisor management consoles from IPs outside the approved admin range.",
    ruleType: "pattern_match",
    conditions: [
      // Renamed and rewritten. The old name promised an IP judgement the rule
      // never made, and no regex can make it -- which IP is unexpected is a
      // baseline question. All five branches were also prose, each needing the
      // hypervisor to volunteer the adjective. What IS a pattern question, and
      // is what ransomware crews do to an ESXi estate, is turning on the shell:
      // SSH and the ESXi Shell are off by default and stay off. The surface
      // condition keeps ordinary Linux sshd out -- `session was opened for` is
      // a pam_unix message every Linux host emits all day. ESXi carries a [\w-]
      // tail because hosts are named esxi01 and esxi-prod-02, and a bare
      // \bESXi\b fails on both: the first draft missed `vim-cmd
      // hostsvc/enable_ssh` on esxi01 for exactly that reason.
      // AND THE AUDIT CHANNEL THE HOST ITSELF WRITES WAS NOT IN THE LIST. ESXi records
      // its own security audit through `vobd`, as `[esx.audit.ssh.enabled] SSH access
      // has been enabled` — the canonical form of the very event this rule is named
      // for. It missed, on both ingest paths, because `vobd` is not a hypervisor marker
      // here and the line contains no other one: a host called `esx01` does not match
      // `\bESXi`, which needs the letter i. The hostd spelling of the same fact fired,
      // so the rule looked healthy while the vendor's own audit event went unread.
      //
      // `\besx[\w-]` replaces `\bESXi[\w-]` for the same reason the comment below
      // records for the tail: hosts are named esx01 and esx-prod-02 at least as often
      // as esxi01, and the scoping condition is ANDed with the shell/SSH vocabulary
      // below, so widening it cannot fire on its own.
      { field: "message", operator: "regex", value: "(?i)(\\besx[\\w-]{0,14}|\\bvCenter\\b|\\bvSphere\\b|\\bhostd\\b|\\bvobd\\b|\\bvmkwarning\\b|\\bvpxa\\b|\\bvpxd\\b|\\bvmkernel\\b|\\bProxmox\\b|\\bpvedaemon\\b|\\bpveproxy\\b|Hyper-V|\\bXenServer\\b|\\bNutanix\\b|\\bAHV\\b)" },
      { field: "message", operator: "regex", value: "(?i)((?:TSM-)?SSH\\b[^\\n]{0,70}(?:\\benabl|\\bstarted|\\bturned\\s+on|session\\s+was\\s+opened)|vim-cmd\\s+hostsvc/(?:enable|start)_(?:ssh|esx_shell)|esxcli\\s+system[^\\n]{0,60}(?:TSM|shell)|ESXi\\s?Shell[^\\n]{0,50}(?:\\benabl|\\bstarted|\\baccess)|\\bDCUI\\b[^\\n]{0,50}\\benabl|Shell[\\s_-]?access[^\\n]{0,40}\\benabl|lockdown[\\s_-]?mode[^\\n]{0,40}(?:\\bdisabl|\\bexit|\\bnormal))" },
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
      // THE WINDOWS-NATIVE WRITERS WERE NOT IN THE VENDOR LIST, and they are the ones
      // every small business has whether or not it bought a backup product. `sc config
      // VSS start= disabled` stops any new shadow copy being made at all, and `net stop
      // SQLWriter` stops the database being snapshotted consistently — measured, both
      // reached NOTHING while `net stop "Veeam Backup Service"` beside them fired
      // immediately. A `sc query VSS` stays quiet, because reading a service's state is
      // not changing it.
      //
      // AND THE JOB CAN BE DELETED INSTEAD OF STOPPED. `schtasks /delete /tn
      // "VeeamNightlyBackup" /f` removes the schedule rather than the service, so there
      // is nothing running to stop; the existing branch wanted the word `backup` BEFORE
      // the verb and this record has it after. `schtasks /create` of a backup task stays
      // quiet, which is the same distinction in the other direction.
      { field: "message", operator: "regex", value: "(?i)(((net|sc)[^\\n]{0,6}(stop|delete|config)|Stop-Service|taskkill|Set-Service)[^\\n]{0,60}\\b(veeam|acronis|commvault|networker|netbackup|rubrik|cohesity|datto|backupexec|bacula|arcserve|shadowprotect|sqlwriter|\\bvss\\b)|(veeam|commvault|acronis|netbackup|rubrik|cohesity|datto)[^\\n]{0,50}(service|agent)[^\\n]{0,40}(stopp|disabl|halt)|backup[^\\n]{0,24}(job|schedule|polic|plan|service)[^\\n]{0,40}(disabl|delet|remov|suspend)|schtasks[^\\n]{0,8}/delete[^\\n]{0,40}backup|(Disable|Remove)-VBR\\w{0,12})" },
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
    name: "High Volume File Download by One User",
    description:
      "One account downloading or copying more than a hundred files in an hour. That is a fact a log carries and this rule can count. Whether the person is leaving is not: no statement of resignation reaches a file server, and this rule was named and titled as though one did — a high-severity accusation about somebody's employment, raised by a download count. Its sibling 'Departing Employee Data Staging' reads a DLP product's own departing-employee tag, which is the only place that fact legitimately comes from.",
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
    alertTitle: "High Volume File Download by One User",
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
      // Absorbs `SSH Authorized Key Added`, retired into this rule. Three rules
      // matched the same authorized_keys event, so one key addition raised
      // three alerts; this is now the any-user rule at high, and `SSH
      // Authorized Keys Added to Root` is the root-scoped one at critical. The
      // retired rule's `Accepted publickey.*authori[sz]ed_keys` branch is
      // dropped outright: that is what sshd logs on an ORDINARY successful key
      // login, not on a key being added. `.*modified` is replaced by the append
      // itself, since a public key landing in the file is the observable event.
      { field: "message", operator: "regex", value: "(?i)(authori[sz]ed_keys[^\\n]{0,120}(?:>>|\\btee\\s+-a|\\bappend|\\bmodif|\\bwritten|\\bcreated|\\bchanged|\\bupdated)|(?:>>|\\btee\\s+-a|\\bsyscall=(?:82|87|257|263|316))[^\\n]{0,120}authori[sz]ed_keys|ssh-(?:rsa|ed25519|dss|ecdsa)[^\\n]{0,30}AAAA[^\\n]{0,300}authori[sz]ed_keys|authori[sz]ed_keys[^\\n]{0,160}ssh-(?:rsa|ed25519|dss|ecdsa)[^\\n]{0,20}AAAA|authori[sz]ed_keys[^\\n]{0,160}(?:exe|comm)=\"?[^\"\\n]{0,30}\\b(?:vi|vim|nano|tee|sed|bash|sh|zsh|python\\d?|perl|cp|mv|scp)\\b)" },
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
      // `wmic recoveros set` IS THE SAME INSTRUCTION WITHOUT bcdedit. It writes the
      // recovery options the boot configuration holds — `AutoReboot = False` keeps a
      // machine sitting at the failure instead of attempting repair — and measured, a
      // real record of it reached nothing while the bcdedit form beside it fired. The
      // `get` verb stays quiet.
      { field: "message", operator: "regex", value: "(?i)(bcdedit[^\\n]{0,60}(\\bset|\\bmodify|\\bdelete|deletevalue)|bcdedit[^\\n]{0,60}(\\bsafeboot|nointegritychecks|testsigning|recoveryenabled|bootstatuspolicy)|BCD[^\\n]{0,20}(\\bmodif|\\btamper|store[^\\n]{0,20}modif)|wmic[^\\n]{0,20}recoveros[^\\n]{0,10}set|bootloader[^\\n]{0,20}chang|Boot[^\\n]{0,20}Configuration[^\\n]{0,20}Data[^\\n]{0,20}tamper)" },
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
      // Absorbs "DLL Side-Loading Attack", which was a prose chain for the same
      // technique under the other name it goes by. This rule was already PROVEN
      // and already held both halves -- the phrase in either spelling, and the
      // observable one: a small Windows library appearing under a user-writable
      // path where a legitimate binary will find it before System32. That
      // second branch is the whole rule, because side-loading has no other
      // signature: the executable is signed, the load is normal, and the only
      // thing wrong is WHERE the library came from. Two names came across from
      // the retired rule, wsc.dll and dbgcore.dll, both used for exactly this.
      // A generic branch matching any DLL loaded from a user path was drafted
      // and thrown away: Chrome, Teams and every Electron application load
      // dozens that way, all day.
      { field: "message", operator: "regex", value: "(?i)(DLL[^\\n]{0,10}(\\bhijack|\\bsideload|side-load|\\bplanting|\\bpreload)|dll[^\\n]{0,20}search[^\\n]{0,10}order[^\\n]{0,10}(\\bhijack|\\babuse)|phantom[^\\n]{0,10}dll|(Image\\s?[Ll]oad|ImageLoaded)[^\\n]{0,200}\\\\{1,2}(Users|Temp|AppData|Public|Downloads)\\\\{1,2}[^\\n]{0,140}(\\bversion|\\bdbghelp|\\bdbgcore|\\bwininet|\\bsecur32|\\bmsimg32|\\bdwmapi|\\bcryptsp|\\bprofapi|textshaping|\\bwinmm|\\buserenv|\\bdnsapi|\\bedputil|\\burlmon|\\bwsc)\\.dll)" },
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
      // Was a machine-made union of two prose chains whose branches read a
      // verdict rather than an event: AppInit.*persistence,
      // AppInit_DLLs.*backdoor and AppInit_DLLs.*malicious.*add all need the
      // log to have already concluded what this rule exists to conclude.
      // AppInit_DLLs is EMPTY on a healthy Windows box, so the evidence is
      // simply a DLL path arriving in that value, the LoadAppInit_DLLs switch
      // being turned on, or the RequireSignedAppInit_DLLs guard being turned
      // off.
      { field: "message", operator: "regex", value: "(?i)(AppInit_DLLs[^\\n]{0,60}(?:[A-Za-z]:\\\\|\\\\\\\\|%\\w{3,12}%)[^\\n]{0,90}\\.dll\\b|\\.dll\\b[^\\n]{0,60}\\bAppInit_DLLs\\b|LoadAppInit_DLLs[^\\n]{0,30}(?:0x0*1\\b|=\\s*1\\b|REG_DWORD[^\\n]{0,10}\\b1\\b)|RequireSignedAppInit_DLLs[^\\n]{0,30}(?:0x0*0\\b|=\\s*0\\b|REG_DWORD[^\\n]{0,10}\\b0\\b)|(?:reg(?:\\.exe)?\\s+add|RegSetValue\\w{0,12}|SetValueKey)[^\\n]{0,120}AppInit_DLLs)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "AppInit DLLs Registry Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1546.010"],
  },
  {
    name: "Prisma Cloud Open Alert of High or Critical Severity",
    description: "Prisma Cloud opened an alert of high or critical severity against a cloud resource — a bucket made public, a security group opened to the internet, a key left unrotated. Until this rule, a Prisma Cloud alert was parsed and stored and raised nothing: the product's own verdict on the cloud estate reached no analyst. Reads the alert as Prisma Cloud sends it (webhook notification or the alerts API), in either of the two shapes the parsers accept.",
    ruleType: "pattern_match",
    conditions: [
      // `source` also matches the product identity the parser stamped, so this
      // holds whether the record arrived by webhook, poller or syslog relay.
      { field: "source", operator: "contains", value: "prisma" },
      // An alert being OPENED. Prisma re-sends a record when an alert is
      // dismissed, snoozed or resolved; those are not findings.
      { field: "message", operator: "contains", value: "status=open" },
      // The severity as Prisma writes it in the record itself (flat in the
      // notification, under `policy` in the API form).
      { field: "message", operator: "regex", value: "(?i)\"severity\"\\s*:\\s*\"(?:high|critical)\"" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Cloud Security",
    alertTitle: "Prisma Cloud: High-Severity Alert Opened",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1578"],
  },
  {
    name: "Mimecast URL Protect Blocked a Malicious Link Click",
    description: "A user clicked a link in a delivered email and Mimecast URL Protect judged the destination malicious and blocked it. The block worked; the finding is that a malicious message reached the mailbox and the user acted on it — the same message is usually in other mailboxes, and the next click may be on a link the scanner passes. Reads Mimecast's TTP URL log.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "mimecast" },
      // The TTP URL record: the definition that scanned it and its verdict.
      { field: "message", operator: "regex", value: "(?i)(\"scanResult\"\\s*:\\s*\"malicious\"|URL Protect: malicious)" },
      { field: "action", operator: "equals", value: "block" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "Initial Access",
    alertTitle: "Mimecast: User Clicked a Malicious Link (Blocked)",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.002"],
  },
  {
    name: "Mimecast Impersonation Protect Held a Message",
    description: "Mimecast Impersonation Protect held an inbound message because it imitates someone inside the organisation — a display name or a lookalike of an internal domain, typically from a newly observed domain. This is the opening move of business email compromise, and the held message names who is being impersonated and who was targeted. The record is terse (sender, recipient, a verdict), so the log gate used to discard it as routine mail flow.",
    ruleType: "pattern_match",
    conditions: [
      { field: "source", operator: "contains", value: "mimecast" },
      // The policy definition that acted, as the SIEM log names it.
      { field: "message", operator: "regex", value: "(?i)\"Definition\"\\s*:\\s*\"[^\"\\n]{0,60}Impersonation[^\"\\n]{0,40}\"|\\bDefinition=[^|\\n]{0,60}Impersonation" },
      // Held, bounced or tagged — not a message the definition let through.
      { field: "message", operator: "regex", value: "(?i)(\"Action\"\\s*:\\s*\"(?:Hold|Bounce|Reject|Tag)|\\bAct(?:ion)?=(?:Hld|Hold|Bnc|Bounce|Rej))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "Mimecast: Impersonation Attempt Held",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566.002", "T1656"],
  },
  {
    name: "Internal Host Repeatedly Blocked by the Firewall",
    description: "One internal address had fifty or more connections denied by a firewall inside five minutes. A machine on the inside that keeps trying things policy forbids is either scanning (a compromised host looking for somewhere to go), running malware that is calling out to blocked destinations, or misconfigured — and each is worth a look. Written on the stored fields, not on a vendor's words, so it holds for any firewall whose records are parsed: it was missing for Juniper SRX, whose denies were stored and counted toward nothing.",
    ruleType: "threshold",
    conditions: [
      { field: "category", operator: "equals", value: "firewall" },
      { field: "action", operator: "equals", value: "block" },
      // Inside addresses only. The internet scanning the perimeter is constant
      // and fills this window every minute of every day.
      { field: "sourceIp", operator: "regex", value: "^(?:10\\.|192\\.168\\.|172\\.(?:1[6-9]|2[0-9]|3[01])\\.)" },
    ],
    ruleLogic: { threshold: 50, groupBy: "sourceIp" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Discovery",
    alertTitle: "Internal Host Blocked by the Firewall 50+ Times in 5 Minutes",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1046"],
  },
];
