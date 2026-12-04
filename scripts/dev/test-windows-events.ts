/**
 * Exhaustive Windows Security Event Log Parser Test
 * Tests every EventID in WIN_EVENT_MAP against parseWindowsEventLog.
 * Run: DATABASE_URL="postgresql://test:test@localhost:5432/test" npx tsx scripts/dev/test-windows-events.ts
 */

import { parseLogLine } from "../../server/logParsers.js";

// ── All EventIDs from WIN_EVENT_MAP with their expected descriptions ──────────
const WIN_EVENT_MAP: Record<string, { category: string; desc: string; level: string }> = {
  "1100": { level: "warn",  category: "system",             desc: "Event logging service shut down" },
  "1102": { level: "error", category: "defense_evasion",    desc: "Audit log was cleared" },
  "4608": { level: "info",  category: "system",             desc: "Windows is starting up" },
  "4609": { level: "info",  category: "system",             desc: "Windows is shutting down" },
  "4610": { level: "info",  category: "system",             desc: "Authentication package loaded by LSA" },
  "4611": { level: "info",  category: "system",             desc: "Trusted logon process registered with LSA" },
  "4612": { level: "warn",  category: "system",             desc: "Audit message queue exhausted — audits lost" },
  "4614": { level: "info",  category: "system",             desc: "Notification package loaded by SAM" },
  "4615": { level: "warn",  category: "system",             desc: "Invalid use of LPC port" },
  "4616": { level: "warn",  category: "system",             desc: "System time was changed" },
  "4618": { level: "warn",  category: "system",             desc: "Monitored security event pattern occurred" },
  "4621": { level: "warn",  category: "system",             desc: "Admin recovered system from CrashOnAuditFail" },
  "4622": { level: "info",  category: "system",             desc: "Security package loaded by LSA" },
  "4624": { level: "info",  category: "authentication",     desc: "Account successfully logged on" },
  "4625": { level: "warn",  category: "authentication",     desc: "Account failed to log on" },
  "4626": { level: "info",  category: "authentication",     desc: "User/Device claims information" },
  "4627": { level: "info",  category: "authentication",     desc: "Group membership information" },
  "4634": { level: "info",  category: "authentication",     desc: "Account was logged off" },
  "4647": { level: "info",  category: "authentication",     desc: "User initiated logoff" },
  "4648": { level: "warn",  category: "credential_access",  desc: "Logon attempted using explicit credentials" },
  "4649": { level: "error", category: "authentication",     desc: "Replay attack was detected" },
  "4656": { level: "info",  category: "object_access",      desc: "Handle to object requested" },
  "4657": { level: "warn",  category: "object_access",      desc: "Registry value modified" },
  "4658": { level: "info",  category: "object_access",      desc: "Handle to object closed" },
  "4659": { level: "warn",  category: "object_access",      desc: "Handle requested with intent to delete" },
  "4660": { level: "warn",  category: "object_access",      desc: "Object was deleted" },
  "4663": { level: "info",  category: "object_access",      desc: "Attempt to access an object" },
  "4670": { level: "warn",  category: "policy_change",      desc: "Permissions on object changed" },
  "4671": { level: "warn",  category: "object_access",      desc: "Application accessed blocked ordinal via TBS" },
  "4672": { level: "warn",  category: "privilege",          desc: "Special privileges assigned to new logon" },
  "4673": { level: "warn",  category: "privilege",          desc: "Privileged service was called" },
  "4674": { level: "warn",  category: "privilege",          desc: "Operation on privileged object" },
  "4675": { level: "info",  category: "authentication",     desc: "SIDs were filtered" },
  "4688": { level: "info",  category: "process",            desc: "New process created" },
  "4689": { level: "info",  category: "process",            desc: "Process exited" },
  "4691": { level: "info",  category: "object_access",      desc: "Indirect access to object requested" },
  "4696": { level: "info",  category: "process",            desc: "Primary token assigned to process" },
  "4697": { level: "warn",  category: "persistence",        desc: "Service installed in the system" },
  "4698": { level: "warn",  category: "persistence",        desc: "Scheduled task created" },
  "4699": { level: "warn",  category: "persistence",        desc: "Scheduled task deleted" },
  "4700": { level: "warn",  category: "persistence",        desc: "Scheduled task enabled" },
  "4701": { level: "warn",  category: "persistence",        desc: "Scheduled task disabled" },
  "4702": { level: "warn",  category: "persistence",        desc: "Scheduled task updated" },
  "4703": { level: "info",  category: "policy_change",      desc: "Token right adjusted" },
  "4704": { level: "warn",  category: "policy_change",      desc: "User right assigned" },
  "4705": { level: "warn",  category: "policy_change",      desc: "User right removed" },
  "4706": { level: "warn",  category: "policy_change",      desc: "New domain trust created" },
  "4707": { level: "warn",  category: "policy_change",      desc: "Domain trust removed" },
  "4713": { level: "warn",  category: "policy_change",      desc: "Kerberos policy changed" },
  "4714": { level: "warn",  category: "policy_change",      desc: "Encrypted data recovery policy changed" },
  "4715": { level: "info",  category: "policy_change",      desc: "Audit policy (SACL) on object changed" },
  "4716": { level: "warn",  category: "policy_change",      desc: "Trusted domain information modified" },
  "4717": { level: "warn",  category: "policy_change",      desc: "System security access granted" },
  "4718": { level: "warn",  category: "policy_change",      desc: "System security access removed" },
  "4719": { level: "warn",  category: "defense_evasion",    desc: "System audit policy changed" },
  "4720": { level: "warn",  category: "account_management", desc: "User account created" },
  "4722": { level: "info",  category: "account_management", desc: "User account enabled" },
  "4723": { level: "warn",  category: "account_management", desc: "Attempt to change account password" },
  "4724": { level: "warn",  category: "account_management", desc: "Attempt to reset account password" },
  "4725": { level: "warn",  category: "account_management", desc: "User account disabled" },
  "4726": { level: "warn",  category: "account_management", desc: "User account deleted" },
  "4727": { level: "warn",  category: "account_management", desc: "Security-enabled global group created" },
  "4728": { level: "warn",  category: "account_management", desc: "Member added to security-enabled global group" },
  "4729": { level: "warn",  category: "account_management", desc: "Member removed from security-enabled global group" },
  "4730": { level: "warn",  category: "account_management", desc: "Security-enabled global group deleted" },
  "4731": { level: "warn",  category: "account_management", desc: "Security-enabled local group created" },
  "4732": { level: "warn",  category: "account_management", desc: "Member added to security-enabled local group" },
  "4733": { level: "warn",  category: "account_management", desc: "Member removed from security-enabled local group" },
  "4734": { level: "warn",  category: "account_management", desc: "Security-enabled local group deleted" },
  "4735": { level: "warn",  category: "account_management", desc: "Security-enabled local group changed" },
  "4737": { level: "warn",  category: "account_management", desc: "Security-enabled global group changed" },
  "4738": { level: "info",  category: "account_management", desc: "User account changed" },
  "4740": { level: "error", category: "account_management", desc: "User account locked out" },
  "4754": { level: "warn",  category: "account_management", desc: "Security-enabled universal group created" },
  "4755": { level: "warn",  category: "account_management", desc: "Security-enabled universal group changed" },
  "4756": { level: "warn",  category: "account_management", desc: "Member added to security-enabled universal group" },
  "4757": { level: "warn",  category: "account_management", desc: "Member removed from security-enabled universal group" },
  "4758": { level: "warn",  category: "account_management", desc: "Security-enabled universal group deleted" },
  "4764": { level: "warn",  category: "account_management", desc: "Group type changed" },
  "4765": { level: "warn",  category: "account_management", desc: "SID History added to account" },
  "4766": { level: "warn",  category: "account_management", desc: "Attempt to add SID History to account failed" },
  "4767": { level: "info",  category: "account_management", desc: "User account unlocked" },
  "4768": { level: "info",  category: "authentication",     desc: "Kerberos TGT was requested" },
  "4769": { level: "info",  category: "authentication",     desc: "Kerberos service ticket was requested" },
  "4770": { level: "info",  category: "authentication",     desc: "Kerberos service ticket was renewed" },
  "4771": { level: "error", category: "authentication",     desc: "Kerberos pre-authentication failed" },
  "4774": { level: "info",  category: "authentication",     desc: "Account mapped for logon" },
  "4775": { level: "warn",  category: "authentication",     desc: "Account could not be mapped for logon" },
  "4776": { level: "info",  category: "authentication",     desc: "DC validated credentials (NTLM)" },
  "4777": { level: "warn",  category: "authentication",     desc: "DC failed to validate credentials (NTLM)" },
  "4778": { level: "info",  category: "authentication",     desc: "Session reconnected to Window Station" },
  "4779": { level: "info",  category: "authentication",     desc: "Session disconnected from Window Station" },
  "4780": { level: "warn",  category: "account_management", desc: "ACL set on administrators group members" },
  "4781": { level: "warn",  category: "account_management", desc: "Account name changed" },
  "4783": { level: "info",  category: "account_management", desc: "Basic application group created" },
  "4784": { level: "info",  category: "account_management", desc: "Basic application group changed" },
  "4785": { level: "info",  category: "account_management", desc: "Member added to basic application group" },
  "4786": { level: "info",  category: "account_management", desc: "Member removed from basic application group" },
  "4787": { level: "info",  category: "account_management", desc: "Non-member added to basic application group" },
  "4788": { level: "info",  category: "account_management", desc: "Non-member removed from basic application group" },
  "4789": { level: "info",  category: "account_management", desc: "Basic application group deleted" },
  "4790": { level: "info",  category: "account_management", desc: "LDAP query group created" },
  "4791": { level: "info",  category: "account_management", desc: "Basic application group changed" },
  "4792": { level: "info",  category: "account_management", desc: "LDAP query group deleted" },
  "4794": { level: "error", category: "account_management", desc: "Attempt to set DSRM administrator password" },
  "4797": { level: "warn",  category: "account_management", desc: "Attempt to query blank password" },
  "4798": { level: "warn",  category: "account_management", desc: "User's local group membership enumerated" },
  "4799": { level: "warn",  category: "account_management", desc: "Security-enabled local group membership enumerated" },
  "4800": { level: "info",  category: "authentication",     desc: "Workstation was locked" },
  "4801": { level: "info",  category: "authentication",     desc: "Workstation was unlocked" },
  "4802": { level: "info",  category: "authentication",     desc: "Screen saver invoked" },
  "4803": { level: "info",  category: "authentication",     desc: "Screen saver dismissed" },
  "4817": { level: "info",  category: "policy_change",      desc: "Auditing settings on object changed" },
  "4819": { level: "warn",  category: "policy_change",      desc: "Central Access Policies changed" },
  "4821": { level: "warn",  category: "authentication",     desc: "Kerberos service ticket denied (access control)" },
  "4822": { level: "warn",  category: "authentication",     desc: "NTLM authentication failed — Protected User group" },
  "4823": { level: "warn",  category: "authentication",     desc: "NTLM authentication failed — access control restrictions" },
  "4824": { level: "warn",  category: "authentication",     desc: "Kerberos pre-auth failed — DES/RC4 with Protected User" },
  "4825": { level: "warn",  category: "authentication",     desc: "User denied Remote Desktop access" },
  "4826": { level: "info",  category: "system",             desc: "Boot Configuration Data loaded" },
  "4830": { level: "warn",  category: "account_management", desc: "SID History removed from account" },
  "4865": { level: "warn",  category: "policy_change",      desc: "Trusted forest information entry added" },
  "4866": { level: "warn",  category: "policy_change",      desc: "Trusted forest information entry removed" },
  "4867": { level: "warn",  category: "policy_change",      desc: "Trusted forest information entry modified" },
  "4902": { level: "info",  category: "policy_change",      desc: "Per-user audit policy table created" },
  "4904": { level: "info",  category: "policy_change",      desc: "Attempt to register security event source" },
  "4905": { level: "info",  category: "policy_change",      desc: "Attempt to unregister security event source" },
  "4906": { level: "warn",  category: "policy_change",      desc: "CrashOnAuditFail value changed" },
  "4907": { level: "info",  category: "policy_change",      desc: "Auditing settings on object changed" },
  "4908": { level: "warn",  category: "policy_change",      desc: "Special Groups Logon table modified" },
  "4911": { level: "info",  category: "policy_change",      desc: "Resource attributes of object changed" },
  "4912": { level: "warn",  category: "policy_change",      desc: "Per User Audit Policy changed" },
  "4913": { level: "warn",  category: "policy_change",      desc: "Central Access Policy on object changed" },
  "4944": { level: "info",  category: "firewall",           desc: "Policy active when Windows Firewall started" },
  "4945": { level: "info",  category: "firewall",           desc: "Rule listed when Windows Firewall started" },
  "4946": { level: "warn",  category: "firewall",           desc: "Windows Firewall exception rule added" },
  "4947": { level: "warn",  category: "firewall",           desc: "Windows Firewall exception rule modified" },
  "4948": { level: "warn",  category: "firewall",           desc: "Windows Firewall exception rule deleted" },
  "4949": { level: "info",  category: "firewall",           desc: "Windows Firewall settings restored to default" },
  "4950": { level: "info",  category: "firewall",           desc: "Windows Firewall setting changed" },
  "4951": { level: "warn",  category: "firewall",           desc: "Windows Firewall rule ignored (major version)" },
  "4952": { level: "warn",  category: "firewall",           desc: "Windows Firewall rule partially ignored (minor version)" },
  "4954": { level: "warn",  category: "firewall",           desc: "Windows Firewall Group Policy settings changed" },
  "4956": { level: "info",  category: "firewall",           desc: "Windows Firewall active profile changed" },
  "4957": { level: "warn",  category: "firewall",           desc: "Windows Firewall rule not applied" },
  "4958": { level: "warn",  category: "firewall",           desc: "Windows Firewall rule not applied (missing config)" },
  "4964": { level: "warn",  category: "authentication",     desc: "Special groups assigned to new logon" },
  "5024": { level: "info",  category: "firewall",           desc: "Windows Firewall Service started" },
  "5025": { level: "warn",  category: "firewall",           desc: "Windows Firewall Service stopped" },
  "5027": { level: "warn",  category: "firewall",           desc: "Windows Firewall Service cannot retrieve security policy" },
  "5028": { level: "warn",  category: "firewall",           desc: "Windows Firewall Service cannot parse security policy" },
  "5029": { level: "error", category: "firewall",           desc: "Windows Firewall Service failed to initialize driver" },
  "5030": { level: "error", category: "firewall",           desc: "Windows Firewall Service failed to start" },
  "5032": { level: "warn",  category: "firewall",           desc: "Windows Firewall unable to notify user" },
  "5033": { level: "info",  category: "firewall",           desc: "Windows Firewall Driver started" },
  "5034": { level: "warn",  category: "firewall",           desc: "Windows Firewall Driver stopped" },
  "5035": { level: "error", category: "firewall",           desc: "Windows Firewall Driver failed to start" },
  "5037": { level: "error", category: "firewall",           desc: "Windows Firewall Driver critical runtime error" },
  "5038": { level: "error", category: "system",             desc: "Code integrity: file image hash not valid" },
  "5056": { level: "info",  category: "system",             desc: "Cryptographic self test performed" },
  "5058": { level: "info",  category: "system",             desc: "Key file operation" },
  "5059": { level: "info",  category: "system",             desc: "Key migration operation" },
  "5061": { level: "info",  category: "system",             desc: "Cryptographic operation" },
  "5063": { level: "warn",  category: "system",             desc: "Cryptographic provider operation attempted" },
  "5064": { level: "warn",  category: "system",             desc: "Cryptographic context operation attempted" },
  "5065": { level: "warn",  category: "system",             desc: "Cryptographic context modification attempted" },
  "5066": { level: "warn",  category: "system",             desc: "Cryptographic function operation attempted" },
  "5067": { level: "warn",  category: "system",             desc: "Cryptographic function modification attempted" },
  "5068": { level: "warn",  category: "system",             desc: "Cryptographic function provider operation attempted" },
  "5069": { level: "warn",  category: "system",             desc: "Cryptographic function property operation attempted" },
  "5070": { level: "warn",  category: "system",             desc: "Cryptographic function property operation attempted" },
  "5071": { level: "warn",  category: "system",             desc: "Key access denied by Microsoft key distribution service" },
  "5140": { level: "info",  category: "file_access",        desc: "Network share object accessed" },
  "5142": { level: "warn",  category: "file_access",        desc: "Network share object added" },
  "5143": { level: "warn",  category: "file_access",        desc: "Network share object modified" },
  "5144": { level: "warn",  category: "file_access",        desc: "Network share object deleted" },
  "5145": { level: "info",  category: "file_access",        desc: "Network share access check" },
  "5146": { level: "warn",  category: "firewall",           desc: "WFP blocked a packet" },
  "5147": { level: "warn",  category: "firewall",           desc: "Restrictive WFP filter blocked a packet" },
  "5148": { level: "error", category: "firewall",           desc: "WFP detected DoS attack — defensive mode" },
  "5149": { level: "info",  category: "firewall",           desc: "DoS attack subsided — normal processing resumed" },
  "5168": { level: "warn",  category: "file_access",        desc: "SPN check for SMB/SMB2 failed" },
  "5376": { level: "info",  category: "credential_access",  desc: "Credential Manager credentials backed up" },
  "5377": { level: "warn",  category: "credential_access",  desc: "Credential Manager credentials restored from backup" },
  "5378": { level: "warn",  category: "authentication",     desc: "Credentials delegation disallowed by policy" },
  "5379": { level: "warn",  category: "credential_access",  desc: "Credential Manager credentials read" },
  "5380": { level: "info",  category: "credential_access",  desc: "Vault Find Credential" },
  "5381": { level: "warn",  category: "credential_access",  desc: "Vault credentials read" },
  "5382": { level: "warn",  category: "credential_access",  desc: "Vault credentials read" },
  "5447": { level: "warn",  category: "firewall",           desc: "Windows Filtering Platform filter changed" },
  "5478": { level: "info",  category: "system",             desc: "IPsec Services started" },
  "5479": { level: "info",  category: "system",             desc: "IPsec Services shut down" },
  "5480": { level: "warn",  category: "system",             desc: "IPsec Services failed to get network interfaces" },
  "5483": { level: "error", category: "system",             desc: "IPsec Services failed to initialize RPC server" },
  "5484": { level: "error", category: "system",             desc: "IPsec Services critical failure" },
  "5485": { level: "warn",  category: "system",             desc: "IPsec Services failed to process IPsec filters" },
  "5632": { level: "info",  category: "authentication",     desc: "Authentication to wireless network requested" },
  "5633": { level: "info",  category: "authentication",     desc: "Authentication to wired network requested" },
  "5888": { level: "info",  category: "system",             desc: "COM+ Catalog object modified" },
  "5889": { level: "warn",  category: "system",             desc: "COM+ Catalog object deleted" },
  "5890": { level: "info",  category: "system",             desc: "COM+ Catalog object added" },
  "6144": { level: "info",  category: "policy_change",      desc: "Security policy in GPO applied successfully" },
  "6145": { level: "warn",  category: "policy_change",      desc: "Errors processing security policy in GPO" },
  "6281": { level: "error", category: "system",             desc: "Code integrity: page hashes of image file not valid" },
  "6410": { level: "error", category: "system",             desc: "Code integrity: file does not meet security requirements" },
  "6416": { level: "info",  category: "system",             desc: "New external device recognized by system" },
  "6418": { level: "error", category: "system",             desc: "FIPS mode crypto selftests failed" },
  "6419": { level: "info",  category: "system",             desc: "Request to disable device" },
  "6420": { level: "info",  category: "system",             desc: "Device disabled" },
  "6421": { level: "info",  category: "system",             desc: "Request to enable device" },
  "6422": { level: "info",  category: "system",             desc: "Device enabled" },
  "6423": { level: "warn",  category: "system",             desc: "Device installation forbidden by system policy" },
  "6424": { level: "info",  category: "system",             desc: "Device installation allowed after prior policy block" },
  "7040": { level: "warn",  category: "system",             desc: "Service start type changed" },
  "7045": { level: "warn",  category: "persistence",        desc: "New service installed" },
};

// ── Realistic extra fields per EventID for richer log lines ──────────────────
const EXTRA_FIELDS: Record<string, string> = {
  "4624": "TargetUserName=jdoe LogonType=3 IpAddress=10.0.0.5",
  "4625": "TargetUserName=administrator IpAddress=203.0.113.99 LogonType=3 FailureReason=%%2313",
  "4648": "TargetUserName=svc-sql TargetServerName=DB01.corp.local IpAddress=10.1.1.5",
  "4649": "TargetUserName=krbtgt IpAddress=192.168.1.200",
  "4657": "ObjectName=\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Tcpip SubjectUserName=attacker",
  "4660": "ObjectName=C:\\sensitive\\file.txt SubjectUserName=jdoe",
  "4663": "ObjectName=C:\\Windows\\NTDS\\ntds.dit SubjectUserName=attacker AccessMask=0x1",
  "4670": "ObjectName=C:\\Windows\\System32\\cmd.exe SubjectUserName=jdoe",
  "4672": "SubjectUserName=svc-backup SubjectDomainName=CORP",
  "4673": "SubjectUserName=admin PrivilegeList=SeTcbPrivilege",
  "4688": "NewProcessName=C:\\Windows\\System32\\cmd.exe CommandLine=cmd.exe /c whoami SubjectUserName=jdoe",
  "4697": "ServiceName=EvilSvc ServiceFileName=C:\\Windows\\Temp\\evil.exe ServiceType=0x10 ServiceStartType=0x2",
  "4698": "SubjectUserName=attacker TaskName=\\Evil\\Persist TaskContent=powershell -enc abc123",
  "4699": "SubjectUserName=jdoe TaskName=\\Microsoft\\Windows\\SomeTask",
  "4700": "SubjectUserName=jdoe TaskName=\\Microsoft\\Windows\\SomeTask",
  "4701": "SubjectUserName=jdoe TaskName=\\Microsoft\\Windows\\SomeTask",
  "4702": "SubjectUserName=jdoe TaskName=\\Microsoft\\Windows\\SomeTask",
  "4704": "SubjectUserName=admin PrivilegeList=SeDebugPrivilege",
  "4705": "SubjectUserName=admin PrivilegeList=SeDebugPrivilege",
  "4706": "DomainName=evil.corp SubjectUserName=admin TrustType=2",
  "4707": "DomainName=old.corp SubjectUserName=admin",
  "4713": "KerberosPolicyChange=0x1 SubjectUserName=admin",
  "4716": "DomainName=corp.local SubjectUserName=admin TrustType=2",
  "4719": "CategoryId=%%8274 SubjectUserName=attacker AuditPolicyChanges=%%8448",
  "4720": "TargetUserName=haxor99 SubjectUserName=administrator TargetDomainName=CORP",
  "4722": "TargetUserName=haxor99 SubjectUserName=administrator",
  "4723": "TargetUserName=jdoe SubjectUserName=jdoe",
  "4724": "TargetUserName=jdoe SubjectUserName=administrator",
  "4725": "TargetUserName=jdoe SubjectUserName=administrator",
  "4726": "TargetUserName=ex-employee SubjectUserName=administrator",
  "4727": "TargetUserName=SecurityGroup SubjectUserName=administrator",
  "4728": "MemberName=CN=hacker,DC=corp,DC=local TargetUserName=Domain Admins SubjectUserName=administrator",
  "4729": "MemberName=CN=jdoe,DC=corp,DC=local TargetUserName=Domain Admins SubjectUserName=administrator",
  "4731": "TargetUserName=LocalAdmins SubjectUserName=administrator",
  "4732": "MemberName=CN=hacker,DC=corp,DC=local TargetUserName=Administrators SubjectUserName=administrator",
  "4735": "TargetUserName=Administrators SubjectUserName=administrator",
  "4738": "TargetUserName=jdoe SubjectUserName=administrator PasswordLastSet=2025-05-03",
  "4740": "TargetUserName=administrator TargetDomainName=CORP IpAddress=203.0.113.99",
  "4756": "MemberName=CN=attacker,DC=corp,DC=local TargetUserName=Enterprise Admins SubjectUserName=admin",
  "4765": "TargetUserName=jdoe SubjectUserName=administrator SidHistory=S-1-5-21-old",
  "4767": "TargetUserName=jdoe SubjectUserName=administrator",
  "4768": "TargetUserName=krbtgt IpAddress=10.0.0.50 TicketEncryptionType=0x17",
  "4769": "TargetUserName=svc-sql ServiceName=MSSQLSvc/DB01:1433 TicketEncryptionType=0x17 IpAddress=10.0.0.5",
  "4771": "TargetUserName=administrator IpAddress=203.0.113.99 FailureCode=0x18",
  "4776": "TargetUserName=jdoe IpAddress=10.0.0.5 Workstation=WS01",
  "4777": "TargetUserName=administrator IpAddress=203.0.113.99 ErrorCode=0xC0000064",
  "4778": "AccountName=jdoe ClientName=WS01 ClientAddress=10.0.0.5",
  "4781": "OldTargetUserName=oldname NewTargetUserName=newname SubjectUserName=admin",
  "4794": "SubjectUserName=attacker TargetDomainName=CORP",
  "4798": "TargetUserName=administrator SubjectUserName=recon-tool",
  "4799": "TargetUserName=Administrators CallerProcessName=C:\\Windows\\Temp\\recon.exe",
  "4825": "AccountName=jdoe IpAddress=203.0.113.100 FailureReason=NLA",
  "4946": "RuleName=Allow-EvilApp RuleId=5f9c4a5b SubjectUserName=administrator",
  "4947": "RuleName=Block-SMB SubjectUserName=administrator",
  "4948": "RuleName=OldRule SubjectUserName=administrator",
  "4954": "SubjectUserName=SYSTEM SettingType=WindowsFirewall",
  "5140": "ShareName=\\\\*\\C$ IpAddress=10.0.0.5 SubjectUserName=jdoe",
  "5145": "ShareName=\\\\*\\ADMIN$ IpAddress=192.168.5.99 SubjectUserName=jdoe RelativeTargetName=test.txt",
  "5146": "FilterRTID=12345 LayerName=TRANSPORT IpAddress=203.0.113.1",
  "5148": "FilterRTID=99999 LayerName=TRANSPORT IpAddress=203.0.113.100",
  "5377": "SubjectUserName=attacker TargetName=Windows Credentials",
  "5379": "SubjectUserName=jdoe TargetName=WindowsLive",
  "5381": "SubjectUserName=jdoe TargetName=VaultEntry",
  "5447": "FilterName=EvilFilter FilterType=callout SubjectUserName=administrator",
  "6145": "GPOName=DefaultDomainPolicy ErrorCode=0x2 SubjectUserName=SYSTEM",
  "6281": "FileName=C:\\Windows\\System32\\malware.dll SubjectUserName=SYSTEM",
  "6416": "DeviceDescription=USB Storage DeviceId=USB\\VID_1234 SubjectUserName=jdoe",
  "6423": "DeviceDescription=USB Thumb Drive SubjectUserName=jdoe PolicyChange=Forbidden",
  "7045": "ServiceName=SvcHost64 ServiceFileName=C:\\Windows\\Temp\\svch0st.exe ServiceType=kernel ServiceStartType=auto",
};

function buildLogLine(eid: string): string {
  const extra = EXTRA_FIELDS[eid] ?? "";
  return `EventID=${eid} TimeCreated=2025-05-03T10:00:00Z Computer=DC01.corp.local ${extra}`.trim();
}

interface TestResult {
  eid: string;
  desc: string;
  category: string;
  level: string;
  parserUsed: string;
  parsedMessage: string;
  parsedCategory: string;
  parsedLevel: string;
  eidInMessage: boolean;
  descInMessage: boolean;
  categoryMatch: boolean;
  levelMatch: boolean;
  pass: boolean;
}

function runWindowsEventTests(): void {
  const eids = Object.keys(WIN_EVENT_MAP).sort((a, b) => parseInt(a) - parseInt(b));
  const results: TestResult[] = [];
  let passed = 0;
  let failed = 0;
  const failures: TestResult[] = [];

  console.log("\n═══════════════════════════════════════════════════════════════════════");
  console.log("  ExSIEM Windows Security Event Log — Exhaustive Parser Test");
  console.log(`  Testing ${eids.length} EventIDs from WIN_EVENT_MAP`);
  console.log("═══════════════════════════════════════════════════════════════════════\n");

  for (const eid of eids) {
    const expected = WIN_EVENT_MAP[eid];
    const line = buildLogLine(eid);
    const parsed = parseLogLine(line, "test-tenant");

    const eidInMessage   = parsed.message.includes(`[EventID ${eid}]`);
    const descInMessage  = parsed.message.toLowerCase().includes(expected.desc.toLowerCase().slice(0, 20));
    const categoryMatch  = parsed.category === expected.category;
    const levelMatch     = parsed.level === expected.level;
    const parserOk       = parsed.parserUsed === "windows";
    const pass           = parserOk && eidInMessage && descInMessage;

    const r: TestResult = {
      eid, desc: expected.desc, category: expected.category, level: expected.level,
      parserUsed: parsed.parserUsed ?? "none",
      parsedMessage: parsed.message,
      parsedCategory: parsed.category,
      parsedLevel: parsed.level,
      eidInMessage, descInMessage, categoryMatch, levelMatch, pass,
    };

    results.push(r);
    if (pass) passed++; else { failed++; failures.push(r); }
  }

  // ── Print full EventID table ────────────────────────────────────────────────
  console.log("EventID  Level  Category               Description                                    Status");
  console.log("───────  ─────  ─────────────────────  ─────────────────────────────────────────────  ──────");
  for (const r of results) {
    const icon   = r.pass ? "✅" : "❌";
    const lvl    = r.level.padEnd(5);
    const cat    = r.category.padEnd(22);
    const dsc    = r.desc.padEnd(46).slice(0, 46);
    const detail = !r.pass
      ? ` [parser=${r.parserUsed} eid=${r.eidInMessage} desc=${r.descInMessage}]`
      : "";
    console.log(`${r.eid.padEnd(8)} ${lvl}  ${cat}  ${dsc}  ${icon}${detail}`);
  }

  // ── Failure detail ─────────────────────────────────────────────────────────
  if (failures.length > 0) {
    console.log("\n───────────────────────────────────────────────────────────────────────");
    console.log("  FAILURES — detail");
    console.log("───────────────────────────────────────────────────────────────────────");
    for (const r of failures) {
      console.log(`\n❌ EventID ${r.eid} — ${r.desc}`);
      console.log(`   Parser used:    ${r.parserUsed}`);
      console.log(`   Parsed message: ${r.parsedMessage.substring(0, 140)}`);
      console.log(`   EID in msg:     ${r.eidInMessage}`);
      console.log(`   Desc in msg:    ${r.descInMessage}`);
      console.log(`   Category:       expected=${r.category}  got=${r.parsedCategory}`);
      console.log(`   Level:          expected=${r.level}  got=${r.parsedLevel}`);
    }
  }

  // ── Category & level breakdown ────────────────────────────────────────────
  const catMap: Record<string, number> = {};
  const lvlMap: Record<string, number> = {};
  for (const r of results) {
    catMap[r.category] = (catMap[r.category] ?? 0) + 1;
    lvlMap[r.level] = (lvlMap[r.level] ?? 0) + 1;
  }

  console.log("\n═══════════════════════════════════════════════════════════════════════");
  console.log("  SUMMARY");
  console.log("═══════════════════════════════════════════════════════════════════════");
  console.log(`  Total EventIDs tested: ${eids.length}`);
  console.log(`  Passed:  ${passed}`);
  console.log(`  Failed:  ${failed}`);

  console.log("\n  By category:");
  for (const [cat, cnt] of Object.entries(catMap).sort((a, b) => b[1] - a[1])) {
    console.log(`    ${cat.padEnd(24)} ${cnt}`);
  }
  console.log("\n  By level:");
  for (const [lvl, cnt] of Object.entries(lvlMap).sort()) {
    console.log(`    ${lvl.padEnd(8)} ${cnt}`);
  }

  console.log("\n  Full EventID list:");
  const eidList = eids.join(", ");
  // Print in rows of ~10
  for (let i = 0; i < eids.length; i += 10) {
    console.log(`    ${eids.slice(i, i + 10).join(", ")}`);
  }

  console.log("═══════════════════════════════════════════════════════════════════════\n");

  if (failed > 0) process.exit(1);
}

runWindowsEventTests();
