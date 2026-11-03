/** ExSIEM — release regression test. */
/**
 * Detection rule precision: the near-miss stays quiet, the attack still fires.
 * Assessment 110 detection findings DET-11..DET-37 (rule precision), plus the
 * two EXSIEM-110-R07 rewrites.
 *
 * Each shipped rule below raised a HIGH (or critical) alert on routine activity
 * that only looks like the attack: an enforced WDAC block titled a bypass, a
 * Security log GROWN to 1 GB titled "reduced", `reg query` titled a
 * modification, a PR job assuming a read-only role titled token abuse, a
 * PASSED Checkov check titled hardcoded credentials, and so on. Each rule was
 * narrowed to the evidence that makes it true, and this gate pins both sides:
 *
 *   fire      — every line the rule matched before that is genuinely the attack
 *               (the efficacy scenarios and rule fixtures that reach it, taken
 *               from the shipped corpus) plus the attack shape the finding
 *               named. Each must match on the compiled matcher AND the
 *               threshold recount.
 *   nearMiss  — the assessor's own reproduction line for the finding, plus a
 *               second benign variant. Each must match on neither.
 *
 * Lines are parsed the way production ingest parses them (parseLogLine), as in
 * tests/rule-fixtures.test.ts, and the rules come from the library the seeder
 * inserts (resolveRuleLibrary), so a rule the shape gate would refuse fails
 * here as "never fires" rather than passing vacuously.
 *
 * DET-26 (one BatchGetSecretValue call returning 87 secrets never reaches the
 * bulk rule's ten-EVENT threshold) does NOT reproduce against what AWS logs:
 * CloudTrail writes a GetSecretValue record for EACH secret a batch call
 * requests (1–20 per call; no call returns 87), so the event count is a secret
 * count. tests/det-26-batch-secret-retrieval-counts-each-secret.test.ts pins
 * that through the streaming threshold engine. What is pinned here is only
 * that the batch record itself is not silent — `AWS Secrets Manager Secret
 * Accessed` fires on it.
 *
 * Run: npx tsx tests/rule-precision-near-misses-stay-quiet.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const oob: any = await import("../server/outOfBoxRules");
const { isSafeRegexShape } = await import("../server/customParserEngine");
const { compileRuleBody } = await import("../server/ruleEvaluator");
const rp = await import("../server/realtimePipeline");
const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

export const DET_RULE_CASES: Array<{ finding: string; rule: string; fire: string[]; nearMiss: string[] }> = [
 {
  "finding": "DET-11",
  "rule": "Windows Defender Application Control (WDAC) Bypass",
  "fire": [
   "<13>Oct 26 09:49:00 WS-04 Microsoft-Windows-CodeIntegrity: 3077 Code Integrity determined that a process C:\\Users\\Public\\a.exe attempted to load C:\\Users\\Public\\b.dll that did not meet the Enterprise signing level requirements or violated code integrity policy, WDAC policy in audit mode",
   "CodeIntegrity 3076: Code Integrity determined that unsigned.exe violated code integrity policy; WDAC policy in audit mode, allowed to run"
  ],
  "nearMiss": [
   "Code Integrity determined that unsigned.exe violated policy; enforcement blocked the image",
   "Microsoft-Windows-CodeIntegrity: 3077 Code Integrity determined that C:\\Users\\Public\\x.dll violated code integrity policy and was blocked from loading"
  ]
 },
 {
  "finding": "DET-12",
  "rule": "Security Log Maximum Size Reduced",
  "fire": [
   "<13>Oct 26 09:40:00 WS-04 Sysmon: Process Create: CommandLine: wevtutil.exe sl Security /ms:1048576 ParentImage: cmd.exe User: CORP\\attacker"
  ],
  "nearMiss": [
   "Process Create: CommandLine: wevtutil sl Security /ms:1073741824; approved increase from 20971520",
   "Process Create: CommandLine: wevtutil.exe sl Security /ms:20971520",
   "Process Create: CommandLine: wevtutil sl Security /ms:4194304000"
  ]
 },
 {
  "finding": "DET-13",
  "rule": "Proxy PAC File Modified",
  "fire": [
   "<13>Oct 26 09:35:00 WS-04 Sysmon: Registry value set: TargetObject: HKU\\S-1-5-21-9f2b\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\AutoConfigURL Details: http://203.0.113.9/proxy.pac Image: powershell.exe",
   "Process Create: CommandLine: reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\" /v AutoConfigURL /d http://203.0.113.9/p.pac /f"
  ],
  "nearMiss": [
   "Process Create: CommandLine: reg query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings /v AutoConfigURL",
   "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' -Name AutoConfigURL"
  ]
 },
 {
  "finding": "DET-14",
  "rule": "DNS Server Configuration Change",
  "fire": [
   "<13>Oct 26 09:05:00 DNS01 Microsoft-Windows-DNS-Server-Service: 541 The setting serverlevelplugindll on scope . has been configured to C:\\Windows\\Temp\\evil.dll by CORP\\administrator",
   "Process Create: CommandLine: dnscmd dc01 /config /serverlevelplugindll C:\\Windows\\Temp\\evil.dll"
  ],
  "nearMiss": [
   "Process Create: CommandLine: dnscmd dc01 /info /serverlevelplugindll",
   "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\DNS\\Parameters /v ServerLevelPluginDll"
  ]
 },
 {
  "finding": "DET-15",
  "rule": "Sandbox Evasion - Anti-Analysis Techniques",
  "fire": [
   "<13>Oct 26 09:39:00 WS-04 Sysmon: Process Create: CommandLine: wmic.exe computersystem get model,manufacturer ParentImage: C:\\Users\\Public\\dropper.exe",
   "Process Create: CommandLine: wmic computersystem get model | findstr /i VMware ParentImage: C:\\Users\\Public\\x.exe"
  ],
  "nearMiss": [
   "Process Create: CommandLine: wmic computersystem get model,manufacturer; User: CORP\\inventory",
   "Process Create: CommandLine: wmic computersystem get model,manufacturer ParentImage: C:\\Program Files\\Lansweeper\\agent.exe"
  ]
 },
 {
  "finding": "DET-16",
  "rule": "RPA Bot Credential Theft",
  "fire": [
   "<134>Nov  1 09:15:00 rpa01 uipath: Robot \"InvoiceBot\" asset credential \"SAP_PROD_SVC\" retrieved by process InvoiceProcess outside its scheduled window by user contractor_acme, orchestrator folder Finance, credential store CyberArk"
  ],
  "nearMiss": [
   "UiPath asset credential retrieved by process InvoiceWorker during its approved scheduled window",
   "uipath: Robot \"InvoiceBot\" asset credential \"SAP_PROD_SVC\" retrieved by process InvoiceProcess in its scheduled window"
  ]
 },
 {
  "finding": "DET-17",
  "rule": "Compile After Delivery - Source Code Execution",
  "fire": [
   "<13>Oct 26 09:03:00 WS-04 Sysmon: Process Create: Image: C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe CommandLine: csc.exe /noconfig /out:C:\\Users\\Public\\a.exe C:\\Users\\Public\\a.cs ParentImage: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
  ],
  "nearMiss": [
   "Process Create: CommandLine: csc.exe /target:exe /out:C:\\src\\hello.exe C:\\src\\hello.cs",
   "Process Create: CommandLine: csc.exe /noconfig /out:D:\\build\\app.dll D:\\repo\\src\\Program.cs ParentImage: C:\\Program Files\\Microsoft Visual Studio\\MSBuild.exe"
  ]
 },
 {
  "finding": "DET-18",
  "rule": "Process Injection via QueueUserAPC",
  "fire": [
   "<134>Aug 22 16:40:00 ws-4471 edr: GlobalAddAtomW followed by NtQueueApcThread into explorer.exe by pid 4412",
   "<134>Oct 26 09:34:00 edr01 SentinelOne: Threat on WS-09: process injection via QueueUserAPC into svchost.exe, early-bird APC pattern, engine=Behavioral"
  ],
  "nearMiss": [
   "Application diagnostic: QueueUserAPC requested asynchronous completion on its own worker thread",
   "ETW: NtQueueApcThread completion routine queued on the calling thread by app.exe"
  ]
 },
 {
  "finding": "DET-19",
  "rule": "Group Policy Preferences Password Exposure",
  "fire": [
   "PowerShell ScriptBlock: Get-GPPPassword -Server dc01"
  ],
  "nearMiss": [
   "Process Create: CommandLine: Get-Content \\\\corp.example\\SYSVOL\\corp.example\\Policies\\{11111111-1111-1111-1111-111111111111}\\Machine\\Preferences\\Groups\\Groups.xml; existing local group policy; non-sensitive configuration"
  ]
 },
 {
  "finding": "DET-20",
  "rule": "Kernel Credential Access via /proc",
  "fire": [
   "<85>Aug 23 09:21:00 lnx01 auditd: /proc/4412/mem read by pid 9001 scanning for password strings, uid=0",
   "<85>Nov  1 09:10:00 lnx01 audispd: type=SYSCALL msg=audit(1762002600.200:9410): arch=c000003e syscall=257 success=yes comm=\"dd\" exe=\"/usr/bin/dd\" key=\"proc_mem_read\" SYSCALL_PATH name=\"/proc/1842/mem\" uid=0 auid=1002 proctitle=646420696 if=/proc/1842/mem",
   "auditd: type=SYSCALL comm=\"cat\" exe=\"/usr/bin/cat\" success=yes type=PATH name=\"/proc/2211/environ\""
  ],
  "nearMiss": [
   "auditd: type=PATH name=\"/proc/1842/environ\"; pid=1842 uid=1000 exe=\"/usr/bin/app\"; self-inspection"
  ]
 },
 {
  "finding": "DET-21",
  "rule": "SSH Key Theft from Filesystem",
  "fire": [
   "<85>Nov  1 09:05:00 lnx01 audispd: type=SYSCALL msg=audit(1762002300.100:9401): arch=c000003e syscall=257 success=yes comm=\"cat\" exe=\"/usr/bin/cat\" key=\"ssh_key_read\" a0=ffffff9c SYSCALL_PATH name=\"/home/jdoe/.ssh/id_rsa\" uid=1002 auid=1002",
   "{\"tool\":\"trivy\",\"artifact\":\"registry.corp.example/api:1.4.2\",\"class\":\"secret\",\"severity\":\"HIGH\",\"rule_id\":\"private-key\",\"title\":\"Asymmetric Private Key\",\"target\":\"layer sha256:9f2b41c /root/.ssh/id_rsa\",\"detail\":\"secret found in container image layer\"}"
  ],
  "nearMiss": [
   "auditd: type=PATH name=\"/home/user/.ssh/id_ed25519\"; exe=\"/usr/bin/ssh\" success=yes; approved login",
   "auditd: type=SYSCALL key=\"ssh_key_read\" exe=\"/usr/bin/ssh-agent\" type=PATH name=\"/home/user/.ssh/id_rsa\""
  ]
 },
 {
  "finding": "DET-22",
  "rule": "Active Directory Recycle Bin Credential Recovery",
  "fire": [
   "<13>Nov  1 09:03:00 DC01 Microsoft-Windows-Security-Auditing: 5136 A directory service object was modified. Object DN: CN=svc_backup\\0ADEL:9f2b41c,CN=Deleted Objects,DC=corp,DC=example Attribute: isDeleted Operation: Value Deleted Subject: CORP\\attacker",
   "PowerShell ScriptBlock: Get-ADObject -Filter 'samaccountname -eq \"svc_backup\"' -IncludeDeletedObjects | Restore-ADObject"
  ],
  "nearMiss": [
   "Directory query ObjectDN: CN=old\\0ADEL:12345678-1111-2222-3333-444444444444,CN=Deleted Objects,DC=corp,DC=example; isDeleted=TRUE; no update"
  ]
 },
 {
  "finding": "DET-23",
  "rule": "Cloud Workload Federation Token Abuse",
  "fire": [
   "{\"eventSource\":\"sts.amazonaws.com\",\"eventName\":\"AssumeRoleWithWebIdentity\",\"awsRegion\":\"us-east-1\",\"sourceIPAddress\":\"203.0.113.9\",\"requestParameters\":{\"roleArn\":\"arn:aws:iam::123456789012:role/github-actions-deploy\",\"roleSessionName\":\"gha\"},\"additionalEventData\":{\"identityProvider\":\"token.actions.githubusercontent.com\",\"sub\":\"repo:corp/api:pull_request\"},\"eventTime\":\"2026-11-01T09:19:00Z\"}"
  ],
  "nearMiss": [
   "AssumeRoleWithWebIdentity provider=token.actions.githubusercontent.com sub=repo:corp/repo:pull_request role=read-only-tests",
   "AssumeRoleWithWebIdentity provider=token.actions.githubusercontent.com sub=repo:corp/repo:ref:refs/heads/main role=github-actions-deploy"
  ]
 },
 {
  "finding": "DET-24",
  "rule": "Terraform/IaC State File Exfiltration",
  "fire": [
   "<134>Nov  1 09:25:00 s3-access aws: REST.GET.OBJECT corp-infra-tfstate prod/terraform.tfstate \"GET /prod/terraform.tfstate HTTP/1.1\" 200 - 4812934 203.0.113.9 arn:aws:iam::123456789012:user/contractor_acme referrer=- useragent=curl/8.4.0",
   "REST.GET.OBJECT prod/terraform.tfstate 200 userAgent=aws-sdk-go/1.2; caller=untrusted arn:aws:iam::123456789012:user/contractor_acme",
   "REST.GET.OBJECT prod/terraform.tfstate 200 arn:aws:iam::123456789012:user/contractor_acme userAgent=Terraform/1.8.0"
  ],
  "nearMiss": [
   "REST.GET.OBJECT prod/terraform.tfstate 200 arn:aws:sts::123456789012:assumed-role/terraform-ci/run-42 userAgent=Terraform/1.8.0 aws-sdk-go/1.55",
   "REST.GET.OBJECT prod/terraform.tfstate 200 arn:aws:sts::123456789012:assumed-role/atlantis-plan/gh-81 userAgent=APN/1.0 HashiCorp/1.0 Terraform/1.9.2"
  ]
 },
 {
  "finding": "DET-25",
  "rule": "Cloud Secrets Manager Bulk Retrieval",
  "fire": [
   "{\"eventVersion\":\"1.09\",\"eventSource\":\"secretsmanager.amazonaws.com\",\"eventName\":\"GetSecretValue\",\"awsRegion\":\"us-east-1\",\"sourceIPAddress\":\"203.0.113.9\",\"userIdentity\":{\"type\":\"IAMUser\",\"userName\":\"svc_deploy\",\"arn\":\"arn:aws:iam::123456789012:user/svc_deploy\"},\"requestParameters\":{\"secretId\":\"prod/db/master\"},\"eventTime\":\"2026-11-01T09:01:00Z\"}",
   "{\"eventSource\":\"secretsmanager.amazonaws.com\",\"eventName\":\"BatchGetSecretValue\",\"awsRegion\":\"us-east-1\",\"sourceIPAddress\":\"203.0.113.9\",\"userIdentity\":{\"type\":\"AssumedRole\",\"arn\":\"arn:aws:sts::123456789012:assumed-role/ci-runner/gha\"},\"requestParameters\":{\"maxResults\":100},\"responseElements\":{\"secretValuesRetrieved\":87},\"eventTime\":\"2026-11-01T09:23:00Z\"}",
   "{\"protoPayload\":{\"@type\":\"type.googleapis.com/google.cloud.audit.AuditLog\",\"serviceName\":\"secretmanager.googleapis.com\",\"methodName\":\"google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion\",\"authenticationInfo\":{\"principalEmail\":\"contractor@corp.example\"},\"requestMetadata\":{\"callerIp\":\"203.0.113.9\"},\"resourceName\":\"projects/corp/secrets/prod-db-password/versions/3\"},\"insertId\":\"9f2b41c\",\"logName\":\"projects/corp/logs/cloudaudit.googleapis.com%2Fdata_access\"}"
  ],
  "nearMiss": [
   "serviceName=secretmanager.googleapis.com methodName=SecretManagerService.CreateSecret",
   "secretmanager.googleapis.com methodName=google.cloud.secretmanager.v1.SecretManagerService.GetSecret user=normal-app",
   "{\"eventSource\":\"secretsmanager.amazonaws.com\",\"eventName\":\"GetSecretValue\",\"errorCode\":\"AccessDeniedException\",\"userIdentity\":{\"userName\":\"svc\"}}",
   "{\"operationName\":\"SecretList\",\"resourceId\":\"/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/PROD-KV\",\"properties\":{\"id\":\"https://prod-kv.vault.azure.net/secrets\"}}"
  ]
 },
 {
  "finding": "DET-27",
  "rule": "Sysmon Configuration Tampered",
  "fire": [
   "<13>Aug 19 14:15:00 WS01 Service Control Manager: Sysmon service stopped by CORP\\attacker, EventID=7036",
   "<13>Oct 26 09:43:00 WS-04 Microsoft-Windows-Sysmon: 16 Sysmon config state changed: Configuration file was updated, UtcTime 2026-10-26 09:43:00, Configuration: C:\\Users\\Public\\empty.xml",
   "Process Create: CommandLine: sysmon64.exe -u force"
  ],
  "nearMiss": [
   "Sysmon config state changed; approved deployment of enhanced detection configuration",
   "Microsoft-Windows-Sysmon: 16 Sysmon config state changed: Configuration file was updated, Configuration: C:\\Program Files\\Sysmon\\sysmonconfig-v15.xml"
  ]
 },
 {
  "finding": "DET-28",
  "rule": "Network Device Syslog Stopped",
  "fire": [
   "<134>Oct 26 09:28:00 sw01 %SYS-5-CONFIG_I: Configured from console by admin on vty0, no logging host 10.0.0.5",
   "%SYS-5-CONFIG_I: Configured from console by admin on vty0, no logging trap"
  ],
  "nearMiss": [
   "Cisco CONFIG_I: no logging console; logging host 192.0.2.50 unchanged",
   "%SYS-5-CONFIG_I: Configured from console by admin on vty0, no logging buffered"
  ]
 },
 {
  "finding": "DET-29",
  "rule": "Log Forwarding Configuration Changed",
  "fire": [
   "<85>Oct 26 09:21:00 lnx01 audispd: type=PATH msg=audit(1761000100.200:9100): item=0 name=\"/etc/rsyslog.conf\" nametype=NORMAL key=\"log_forwarding_change\" comm=\"vi\" AUID=1002",
   "audispd: type=PATH name=\"/etc/rsyslog.d/50-forward.conf\" nametype=CREATE comm=\"tee\""
  ],
  "nearMiss": [
   "auditd: type=PATH name=\"/etc/rsyslog.conf\"; exe=\"/usr/bin/cat\" success=yes; read only"
  ]
 },
 {
  "finding": "DET-30",
  "rule": "Obfuscated PowerShell with String Concatenation",
  "fire": [
   "<13>Oct 26 09:30:00 WS-04 Microsoft-Windows-PowerShell: 4104 Creating Scriptblock text: $a='In'+'voke-Mimi'+'katz'; $b='IE'+'X'; & (Get-Command $b) $a"
  ],
  "nearMiss": [
   "ScriptBlock: Write-Output ('hello' + 'world' + '!')",
   "ScriptBlock: $path = 'C:\\' + 'Logs' + '\\app.log'; Get-Content $path"
  ]
 },
 {
  "finding": "DET-31",
  "rule": "Secrets in Container Image Layer",
  "fire": [
   "{\"tool\":\"trivy\",\"artifact\":\"registry.corp.example/api:1.4.2\",\"class\":\"secret\",\"severity\":\"HIGH\",\"rule_id\":\"private-key\",\"title\":\"Asymmetric Private Key\",\"target\":\"layer sha256:9f2b41c /root/.ssh/id_rsa\",\"detail\":\"secret found in container image layer\"}"
  ],
  "nearMiss": [
   "Trivy image scan secret checks: passed; aws-access-key rule clear",
   "trivy: scanned registry.corp.example/api:1.4.2 with rules private-key, aws-access-key: 0 secrets"
  ]
 },
 {
  "finding": "DET-32",
  "rule": "Dockerfile/Helm Chart Secret Hardcoding",
  "fire": [
   "{\"tool\":\"checkov\",\"check_id\":\"CKV_SECRET_6\",\"check_name\":\"Base64 High Entropy String\",\"file_path\":\"/charts/api/values.yaml\",\"resource\":\"helm.values.database.password\",\"severity\":\"HIGH\",\"result\":\"FAILED\",\"repository\":\"corp/api\",\"commit\":\"9f2b41c\",\"detail\":\"hardcoded secret in Helm chart values\"}"
  ],
  "nearMiss": [
   "Checkov CKV_SECRET_6 check: PASSED; no finding",
   "{\"tool\":\"checkov\",\"check_id\":\"CKV_SECRET_6\",\"check_name\":\"Base64 High Entropy String\",\"result\":\"SKIPPED\"}"
  ]
 },
 {
  "finding": "DET-33",
  "rule": "Android Root Detection Bypass",
  "fire": [
   "<134>Oct 26 09:01:00 mdm01 intune: device SM-G998B compliance evaluation failed, SafetyNet attestation ctsProfileMatch=false basicIntegrity=false, Magisk root hiding detected, user jdoe@corp.example",
   "mdm: Play Integrity verdict spoofed via Shamiko + LSPosed hook on device SM-A515F"
  ],
  "nearMiss": [
   "SafetyNet verdict: basicIntegrity=false; legacy device failed integrity check",
   "intune: Play Integrity MEETS_NONE for device SM-J200 (unsupported OS) \u2014 marked non-compliant"
  ]
 },
 {
  "finding": "DET-34",
  "rule": "WPA2/WPA3 Handshake Capture",
  "fire": [
   "<134>Nov  1 09:02:00 wlc01 wips: EAPOL 4-way handshake captured by unassociated station 00:11:22:33:44:55 on channel 6, BSSID aa:bb:cc:dd:ee:ff, SSID CORP-WIFI, monitor mode detected",
   "<134>Nov  1 09:26:00 wlc01 wips: PMKID retrieval attempt detected, station 00:11:22:33:44:55 sent association request with RSN IE requesting PMKID from BSSID aa:bb:cc:dd:ee:ff SSID CORP-WIFI, hcxdumptool signature, 14 attempts"
  ],
  "nearMiss": [
   "EAPOL 4-way handshake captured by authorized network diagnostic packet trace",
   "wlc01: 4-way handshake captured during roaming troubleshooting session by netops"
  ]
 },
 {
  "finding": "DET-35",
  "rule": "Parent Process Spoofing (PPID Spoofing)",
  "fire": [
   "<134>Oct 26 09:32:00 edr01 CrowdStrike: Detection on WS-04: parent process spoofing, PPID 1234 (explorer.exe) does not match the creating process, UpdateProcThreadAttribute abuse, severity high",
   "EDR: CreateProcess with PROC_THREAD_ATTRIBUTE_PARENT_PROCESS set to lsass.exe handle by C:\\Users\\Public\\x.exe"
  ],
  "nearMiss": [
   "Application diagnostic: UpdateProcThreadAttribute updated mitigation policy; no parent process attribute"
  ]
 },
 {
  "finding": "DET-36",
  "rule": "ZTNA Policy Bypass via Legacy Protocol",
  "fire": [
   "<134>Oct 26 09:51:00 zscaler zpa: user jdoe@corp.example bypassed ZTNA policy by connecting over legacy protocol SMBv1 directly to 10.0.0.20, application segment not matched",
   "zpa: application segment not matched; connection allowed by default-allow policy to 10.0.0.20:445"
  ],
  "nearMiss": [
   "ZTNA application segment not matched; policy denied connection"
  ]
 },
 {
  "finding": "DET-37",
  "rule": "OIDC Token Leakage via Redirect URI",
  "fire": [
   "<134>Nov  1 09:27:00 idp01 keycloak: type=CODE_TO_TOKEN_ERROR realmId=corp clientId=portal error=invalid_redirect_uri redirect_uri=https://portal.corp.example.attacker.io/cb ipAddress=203.0.113.9 note=authorization code delivered to unregistered redirect URI, id_token in fragment"
  ],
  "nearMiss": [
   "Keycloak LOGIN_ERROR error=invalid_redirect_uri; request rejected with no code issued",
   "keycloak: type=LOGIN_ERROR error=invalid_redirect_uri redirect_uri=https://evil.example/cb mismatch, request rejected"
  ]
 },
 {
  "finding": "R07",
  "rule": "Password Policy Discovery",
  "fire": [
   "WS-04: net accounts domain policy enum run by cmd.exe under jdoe"
  ],
  "nearMiss": [
   "k8s: kubernetes service accounts domain policy enum completed for namespace prod"
  ]
 },
 {
  "finding": "R07",
  "rule": "Water Treatment Facility Attack",
  "fire": [
   "<134>Aug 19 15:07:00 wtp-scada01 hmi: chlorine setpoint changed from 1.2 to 11.0 ppm by operator station 3",
   "<134>Aug 19 15:08:00 wtp01 net: TeamViewer session to the HMI from an external address 203.0.113.9",
   "<134>Aug 22 09:05:00 hmi01 termsrv: RDP session to the HMI from 203.0.113.5",
   "<134>Aug 27 21:11:00 scada01 ignition: chlorine dosing rate changed to 12.0 ppm \u2014 outside operating envelope 0.8-1.6"
  ],
  "nearMiss": [
   "<134>Aug 19 15:07:00 wtp-scada01 hmi: chlorine setpoint changed from 1.2 to 1.99 ppm by operator station 3"
  ]
 }
];

const library: any[] = oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, isSafeRegexShape);
const compiled = (name: string): any => {
  const r = library.find((x) => x.name === name);
  if (!r) return null;
  return compileRuleBody({ id: name, name, tenantId: "t", conditions: r.conditions, ruleLogic: r.ruleLogic, timeWindowMinutes: r.timeWindowMinutes });
};
const toEvent = (line: string): any => {
  const p: any = parseLogLine(line);
  return {
    tenantId: "t", source: p?.source ?? "unknown", level: p?.level ?? "info", category: p?.category ?? "general",
    message: p?.message ?? "", sourceIp: p?.sourceIp, destinationIp: p?.destinationIp, user: p?.user, action: p?.action,
    protocol: p?.protocol, port: p?.port, normalizedPayload: p?.normalizedPayload, rawPayload: { raw: line }, timestamp: new Date(),
  };
};
const verdict = (rule: any, line: string) => {
  const e = toEvent(line);
  return { compiled: !!rule.match(e, rp.buildLowerCache(e)), recount: rp._evaluateRuleForTests(e, rule) };
};

for (const c of DET_RULE_CASES) {
  const rule = compiled(c.rule);
  ok(!!rule, `${c.finding} "${c.rule}" is in the shipped library`);
  if (!rule) continue;
  const raw = oob.OUT_OF_BOX_RULES.find((r: any) => r.name === c.rule);
  for (const cond of raw.conditions) {
    if (cond.operator === "regex" || cond.operator === "not_regex") ok(!!rp._compileRuleRegexForTests(cond.value), `${c.finding} "${c.rule}": its ${cond.operator} passes the shape and budget gates`);
  }
  ok(c.fire.length > 0 && c.nearMiss.length > 0, `${c.finding} "${c.rule}" has both positive and near-miss controls`);
  for (const line of c.fire) {
    const v = verdict(rule, line);
    ok(v.compiled && v.recount, `${c.finding} "${c.rule}" fires (compiled=${v.compiled}, recount=${v.recount}): ${line.slice(0, 110)}`);
  }
  for (const line of c.nearMiss) {
    const v = verdict(rule, line);
    ok(!v.compiled && !v.recount, `${c.finding} "${c.rule}" stays quiet on the near-miss (compiled=${v.compiled}, recount=${v.recount}): ${line.slice(0, 110)}`);
  }
  console.log(`  ${c.finding.padEnd(7)} ${c.rule}: ${c.fire.length} fire / ${c.nearMiss.length} near-miss`);
}

console.log("\n=== DET-26 the batch record itself is not silent (per-secret counting: det-26-batch-secret-retrieval-counts-each-secret) ===");
{
  const batch = JSON.stringify({ eventSource: "secretsmanager.amazonaws.com", eventName: "BatchGetSecretValue", userIdentity: { type: "AssumedRole", arn: "arn:aws:sts::123456789012:assumed-role/ci-runner/gha" }, responseElements: { secretValuesRetrieved: 87 } });
  const single = compiled("AWS Secrets Manager Secret Accessed");
  ok(!!single && verdict(single, batch).compiled, "AWS Secrets Manager Secret Accessed (threshold 1) fires on one BatchGetSecretValue");
  const bulk = compiled("Cloud Secrets Manager Bulk Retrieval");
  ok(!!bulk && verdict(bulk, batch).compiled && (bulk.threshold ?? 1) === 10, "…and the bulk rule counts it as ONE of its ten events (the engine counts events, not identifiers)");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} rule-precision-near-misses-stay-quiet: ${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
process.exit(0);
