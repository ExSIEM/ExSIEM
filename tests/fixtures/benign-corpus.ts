/**
 * Benign traffic corpus — the input to the false-positive benchmark.
 *
 * WHY A SEPARATE CORPUS. tests/fixtures/parser-corpus/* is built to exercise
 * PARSERS, so it is deliberately full of attacks and malformed lines; measuring
 * false positives against it would be measuring true positives. This corpus is
 * the opposite by construction: every template is routine enterprise activity
 * that a SOC would be furious to be paged about.
 *
 * TWO BUCKETS, because "false positive" is a claim that has to be defensible:
 *
 *   CLEAN  — unambiguously routine. A successful login, a 200 on a health check,
 *            an allowed firewall flow, a delivered email. If a rule fires on one
 *            of these it is simply wrong, in any environment. These are the only
 *            lines counted in the false-positive rate.
 *
 *   POLICY — real administrative activity that a REASONABLE org might or might
 *            not want alerting on: an admin using sudo, a service restart, a new
 *            IAM user. Calling an alert here a "false positive" would be a
 *            judgement about someone else's risk appetite, so these are measured
 *            and reported SEPARATELY and never counted against the FP rate. They
 *            are the tuning conversation, not a defect.
 *
 * Each template is expanded with per-event variation (host, user, IP, port,
 * timestamp) by the benchmark, so the measurement covers many distinct events
 * rather than the same string N times.
 */

export interface BenignTemplate {
  /** Short id used in the per-template report. */
  id: string;
  /** CLEAN = must never alert. POLICY = alerting here is a tuning choice. */
  bucket: "clean" | "policy";
  /** Why this is routine — the justification for calling any match a defect. */
  why: string;
  /** `{i}` `{ip}` `{user}` `{host}` `{port}` are substituted per event. */
  line: string;
}

export const BENIGN_TEMPLATES: BenignTemplate[] = [
  // ── Web / proxy: the highest-volume source in almost every deployment ──────
  { id: "nginx-200-health", bucket: "clean", why: "Kubernetes liveness probe returning 200.",
    line: `{ip} - - [03/Aug/2026:12:00:00 +0000] "GET /healthz HTTP/1.1" 200 612 "-" "kube-probe/1.29"` },
  { id: "nginx-200-asset", bucket: "clean", why: "Static asset served successfully.",
    line: `{ip} - - [03/Aug/2026:12:00:00 +0000] "GET /static/app.{i}.js HTTP/1.1" 200 84213 "https://portal.corp.example.com/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0"` },
  { id: "nginx-200-api", bucket: "clean", why: "Authenticated API read returning 200.",
    line: `{ip} - - [03/Aug/2026:12:00:00 +0000] "GET /api/v2/orders?page={i} HTTP/1.1" 200 4213 "-" "corp-mobile/3.2.1"` },
  { id: "nginx-304", bucket: "clean", why: "Cache revalidation — 304 with '-' bytes is normal CLF.",
    line: `{ip} - - [03/Aug/2026:12:00:00 +0000] "GET /static/logo.png HTTP/1.1" 304 - "https://portal.corp.example.com/" "Mozilla/5.0 Chrome/126.0"` },
  { id: "nginx-404-typo", bucket: "clean", why: "An ordinary missing favicon — every site serves these all day.",
    line: `{ip} - - [03/Aug/2026:12:00:00 +0000] "GET /favicon.ico HTTP/1.1" 404 162 "-" "Mozilla/5.0 Chrome/126.0"` },
  { id: "squid-allowed", bucket: "clean", why: "Proxy allowed a business SaaS domain.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: {ip} TCP_MISS/200 84213 GET https://teams.microsoft.com/api/csa/{i} - HIER_DIRECT/52.113.194.132 application/json` },

  // ── DNS: second-highest volume ────────────────────────────────────────────
  { id: "dns-query-saas", bucket: "clean", why: "Routine resolution of a corporate SaaS domain.",
    line: `<14>Aug  3 12:00:00 dns01 named[812]: client @0x7f {ip}#54321 (outlook.office365.com): query: outlook.office365.com IN A + (10.0.0.53)` },
  { id: "dns-query-internal", bucket: "clean", why: "Internal service discovery lookup.",
    line: `<14>Aug  3 12:00:00 dns01 named[812]: client @0x7f {ip}#54321 (svc-{i}.internal.corp): query: svc-{i}.internal.corp IN A + (10.0.0.53)` },
  { id: "dns-query-cdn", bucket: "clean", why: "CDN hostname — long-ish label but a legitimate provider.",
    line: `<14>Aug  3 12:00:00 dns01 named[812]: client @0x7f {ip}#54321 (d1{i}abcdef.cloudfront.net): query: d1{i}abcdef.cloudfront.net IN A + (10.0.0.53)` },

  // ── Firewall / network: allowed flows ─────────────────────────────────────
  { id: "asa-allow", bucket: "clean", why: "Permitted outbound HTTPS session.",
    line: `<134>Aug  3 12:00:00 fw01 %ASA-6-302013: Built outbound TCP connection {i} for outside:52.113.194.132/443 ({ip}/443) to inside:{ip}/{port}` },
  { id: "asa-teardown", bucket: "clean", why: "Normal session teardown.",
    line: `<134>Aug  3 12:00:00 fw01 %ASA-6-302014: Teardown TCP connection {i} for outside:52.113.194.132/443 to inside:{ip}/{port} duration 0:02:11 bytes 84213 TCP FINs` },
  { id: "vpc-flow-accept", bucket: "clean", why: "AWS VPC flow log ACCEPT between internal subnets.",
    line: `2 123456789012 eni-0a{i} {ip} 10.0.2.44 {port} 443 6 42 8452 1754222400 1754222460 ACCEPT OK` },
  { id: "dhcp-lease", bucket: "clean", why: "Ordinary DHCP lease renewal.",
    line: `<30>Aug  3 12:00:00 dhcp01 dhcpd: DHCPACK on {ip} to 00:1a:2b:3c:4d:{i} (LAPTOP-{i}) via eth0` },

  // ── Authentication: successful, expected ──────────────────────────────────
  { id: "win-4624-success", bucket: "clean", why: "Successful interactive logon — the most common security event there is.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 4624 An account was successfully logged on. Account Name: {user} Logon Type: 3 Source Network Address: {ip}` },
  { id: "sshd-accepted-key", bucket: "clean", why: "Key-based SSH login by a known user.",
    line: `<38>Aug  3 12:00:00 app{i} sshd[{i}]: Accepted publickey for {user} from {ip} port {port} ssh2: RSA SHA256:8Xy2{i}` },
  { id: "okta-login-success", bucket: "clean", why: "Successful SSO authentication.",
    line: `{"published":"2026-08-03T12:00:00.000Z","eventType":"user.session.start","outcome":{"result":"SUCCESS"},"actor":{"alternateId":"{user}@corp.example.com","displayName":"User {i}"},"client":{"ipAddress":"{ip}"}}` },
  { id: "win-4634-logoff", bucket: "clean", why: "Normal logoff.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 4634 An account was logged off. Account Name: {user} Logon Type: 3` },
  { id: "vpn-connect", bucket: "clean", why: "Employee VPN session established.",
    line: `<38>Aug  3 12:00:00 vpn01 openvpn: user={user} CONNECTED from {ip}:{port} proto=UDP cipher=AES-256-GCM` },
  { id: "kerberos-tgt-aes", bucket: "clean", why: "Normal TGT request with modern AES encryption (0x12), not the RC4 downgrade attackers force.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 4768 A Kerberos authentication ticket (TGT) was requested. Account Name: {user} Ticket Encryption Type: 0x12 Client Address: {ip}` },

  // ── Endpoint: legitimate software doing legitimate things ─────────────────
  { id: "sysmon-office", bucket: "clean", why: "A user opening Excel.",
    line: `<13>Aug  3 12:00:00 WKS-{i} Sysmon: Process Create: Image: C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE CommandLine: EXCEL.EXE /dde User: CORP\\{user}` },
  { id: "sysmon-chrome", bucket: "clean", why: "Browser launch.",
    line: `<13>Aug  3 12:00:00 WKS-{i} Sysmon: Process Create: Image: C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe CommandLine: chrome.exe --type=renderer User: CORP\\{user}` },
  { id: "sysmon-teams", bucket: "clean", why: "Collaboration client starting.",
    line: `<13>Aug  3 12:00:00 WKS-{i} Sysmon: Process Create: Image: C:\\Users\\{user}\\AppData\\Local\\Microsoft\\Teams\\Teams.exe CommandLine: Teams.exe --system-initiated User: CORP\\{user}` },
  { id: "linux-cron", bucket: "clean", why: "Scheduled log rotation — cron runs these constantly.",
    line: `<85>Aug  3 12:00:00 app{i} CRON[{i}]: (root) CMD (/usr/sbin/logrotate /etc/logrotate.conf)` },
  { id: "linux-systemd-start", bucket: "clean", why: "A service STARTING (the benign twin of the 'service stopped' evasion signal).",
    line: `<85>Aug  3 12:00:00 app{i} systemd[1]: Started Session {i} of user {user}.` },

  // ── Cloud control plane: read-only and routine ────────────────────────────
  { id: "cloudtrail-describe", bucket: "clean", why: "Read-only EC2 describe from an autoscaler role.",
    line: `{"eventVersion":"1.08","eventSource":"ec2.amazonaws.com","eventName":"DescribeInstances","userIdentity":{"type":"AssumedRole","userName":"autoscaler"},"sourceIPAddress":"{ip}","awsRegion":"us-east-1","readOnly":true}` },
  { id: "cloudtrail-s3-get", bucket: "clean", why: "Application reading its own object.",
    line: `{"eventVersion":"1.08","eventSource":"s3.amazonaws.com","eventName":"GetObject","userIdentity":{"type":"AssumedRole","userName":"app-svc"},"sourceIPAddress":"{ip}","requestParameters":{"bucketName":"corp-app-assets","key":"img/{i}.png"}}` },
  { id: "cloudtrail-assumerole", bucket: "clean", why: "Standard cross-account role assumption by CI.",
    line: `{"eventVersion":"1.08","eventSource":"sts.amazonaws.com","eventName":"AssumeRole","userIdentity":{"type":"AWSService"},"sourceIPAddress":"{ip}","requestParameters":{"roleArn":"arn:aws:iam::123456789012:role/ci-deploy"}}` },
  { id: "k8s-pod-scheduled", bucket: "clean", why: "Normal pod scheduling event.",
    line: `<14>Aug  3 12:00:00 k8s-master kubelet: Successfully pulled image "registry.corp/app:1.4.{i}" in 2.1s, pod default/app-{i}` },

  // ── Email / SaaS ──────────────────────────────────────────────────────────
  { id: "email-delivered", bucket: "clean", why: "Ordinary internal mail delivery.",
    line: `<14>Aug  3 12:00:00 mx01 postfix/smtp[{i}]: A1B2C{i}: to=<{user}@corp.example.com>, relay=mail.corp.example.com[10.0.0.25]:25, delay=0.8, dsn=2.0.0, status=sent (250 2.0.0 OK)` },
  { id: "o365-filedownload", bucket: "clean", why: "A user opening a document they own.",
    line: `{"CreationTime":"2026-08-03T12:00:00","Operation":"FileAccessed","UserId":"{user}@corp.example.com","ClientIP":"{ip}","ObjectId":"https://corp.sharepoint.com/sites/team/Q3-plan-{i}.docx"}` },

  // ── Database / storage ────────────────────────────────────────────────────
  { id: "db-select-small", bucket: "clean", why: "A single-row application query.",
    line: `<14>Aug  3 12:00:00 db01 mysqld: Query SELECT id, status FROM orders WHERE id = {i} rows_sent=1 user=app@10.0.0.55` },
  { id: "db-connect", bucket: "clean", why: "Connection-pool connect from the app tier.",
    line: `<14>Aug  3 12:00:00 db01 mysqld: Connect app@10.0.0.55 on orders using TCP/IP` },
  { id: "backup-success", bucket: "clean", why: "Nightly backup completing normally.",
    line: `<14>Aug  3 12:00:00 backup01 veeam: Job 'Daily-VM-Backup' finished with Success, {i} VMs processed, 0 errors` },

  // ── Monitoring noise ──────────────────────────────────────────────────────
  { id: "app-heartbeat", bucket: "clean", why: "Application heartbeat metric line.",
    line: `<14>Aug  3 12:00:00 app{i} app: heartbeat ok queue_depth={i} latency_ms={i}` },
  { id: "snmp-poll", bucket: "clean", why: "Monitoring system polling an interface counter.",
    line: `<14>Aug  3 12:00:00 sw01 snmpd[{i}]: Connection from UDP: [{ip}]:{port}->[10.0.0.9]:161 GET ifInOctets.{i}` },
  { id: "ntp-sync", bucket: "clean", why: "Clock synchronisation.",
    line: `<30>Aug  3 12:00:00 app{i} ntpd[{i}]: synchronized to 10.0.0.10, stratum 2, offset 0.00{i} sec` },

  // ── POLICY bucket — real admin activity; alerting is a tuning choice ───────
  // Sanctioned remote-support tooling. An MSP or a small business IT contractor
  // runs these every day; the shipped Scattered Spider rule lists them as actor
  // indicators, so if that rule is not scoped they raise a CRITICAL on routine
  // support sessions. Clean bucket, deliberately: using the helpdesk tool your
  // org bought is not a policy question.
  { id: "remote-support-anydesk", bucket: "clean", why: "Sanctioned remote-support session by the IT helpdesk.",
    line: `<14>Aug  3 12:00:00 WKS-{i} AnyDesk: Session started: incoming connection from helpdesk-{i} accepted by {user}` },
  { id: "remote-support-teamviewer", bucket: "clean", why: "Sanctioned TeamViewer support session.",
    line: `<14>Aug  3 12:00:00 WKS-{i} TeamViewer: Remote control session established, partner ID 1{i}, user {user}` },
  { id: "backup-rclone", bucket: "clean", why: "Nightly rclone backup to the org's own object storage.",
    line: `<14>Aug  3 12:00:00 backup01 rclone[{i}]: Transferred: 4.211 GiB / 4.211 GiB, 100%, 21.4 MiB/s, ETA 0s (corp-backups:nightly/{i})` },
  // ── Second batch of routine-IT-that-looks-like-an-attack ──────────────────
  // Same purpose as the batch below: put traffic in front of threshold rules the
  // corpus could not reach. Chosen against the LOW-threshold unexercised rules,
  // since those are the ones ordinary volume can actually trip.
  { id: "ci-slack-webhook", bucket: "clean", why: "CI posting a build result to Slack — every engineering org does this hundreds of times a day.",
    line: `<14>Aug  3 12:00:00 build{i} curl: POST https://hooks.slack.com/services/T0/B0/xxx{i} 200 payload_bytes=412 job=build-{i}` },
  { id: "offboard-service-account", bucket: "policy", why: "Decommissioning a service account during offboarding. Expected, and worth an audit trail.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 4726 A user account was deleted. Target Account Name: svc_legacy{i} Subject Account Name: svc_hr_provision` },
  { id: "winrm-remote-admin", bucket: "policy", why: "An admin managing a server over WinRM/PowerShell Remoting — the sanctioned remote-management path on Windows.",
    line: `<13>Aug  3 12:00:00 SRV{i} Microsoft-Windows-WinRM: 91 Creating WSMan shell on server with ResourceUri http://schemas.microsoft.com/powershell/Microsoft.PowerShell User: CORP\\{user}` },
  { id: "scheduled-task-backup-agent", bucket: "clean", why: "The backup agent registering its nightly job. Every monitoring and backup product creates scheduled tasks.",
    line: `<13>Aug  3 12:00:00 SRV{i} Microsoft-Windows-TaskScheduler: 106 User CORP\\svc_backup registered Task Scheduler task \\\\Veeam\\\\NightlyBackup-{i}` },
  { id: "published-service-inbound", bucket: "clean", why: "An inbound connection to the company's own published web service — what a firewall publish rule is for.",
    line: `<134>Aug  3 12:00:00 fw01 %ASA-6-302013: Built inbound TCP connection {i} for outside:203.0.113.{i}/44{i} to dmz:10.20.0.10/443 (www-prod)` },
  { id: "acme-cert-renewal", bucket: "clean", why: "Automated TLS certificate renewal. Runs unattended on a schedule.",
    line: `<14>Aug  3 03:00:00 lb0{i} certbot: Certificate renewed for www.corp.example.com (account {i}) — reloading nginx` },
  { id: "git-clone-ci", bucket: "clean", why: "CI cloning the org's own repository for a build — hundreds of times a day.",
    line: `<14>Aug  3 12:00:00 build{i} git: clone git@github.com:acme/app.git succeeded ref=refs/heads/main by=ci-runner-{i} bytes=48213` },
  { id: "av-definition-update", bucket: "clean", why: "Endpoint protection updating its signatures — unattended, several times a day.",
    line: `<13>Aug  3 12:00:00 WKS-{i} Microsoft-Windows-Windows Defender: 2000 Security intelligence version updated. Current version: 1.42{i}.0 User: NT AUTHORITY\\SYSTEM` },

  // ── Routine IT work that LOOKS like an attack primitive ───────────────────
  // These exist because tools/bench-threshold-false-positives.ts measured only
  // 3.1% of threshold rules — the corpus simply did not contain the traffic most
  // of them target, so "zero false positives" was a claim about nine rules. Each
  // template below is something a small business's IT does every week and which
  // a threshold rule could mistake for the real thing.
  { id: "sudo-wrong-password", bucket: "policy", why: "A developer mistyping their sudo password. Happens constantly; only volume from one account means anything.",
    line: `<85>Aug  3 12:00:00 app{i} sudo: {user} : {i} incorrect password attempts ; TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx` },
  { id: "smb-admin-share-backup", bucket: "clean", why: "Backup agent reading the admin share — how every Windows backup product works.",
    line: `<13>Aug  3 12:00:00 FS0{i} Microsoft-Windows-Security-Auditing: 5140 A network share object was accessed. Share Name: \\\\*\\C$ Account Name: svc_backup Source Address: 10.0.0.{i}` },
  // POLICY, not clean, and the distinction is the honest one. A scheduled pg_dump
  // IS a bulk data export — that is what a backup is — so "Database Bulk Data
  // Export" firing on it is the rule working as designed, not a defect. Whether a
  // given org wants to see it is a tuning choice, which is exactly what the policy
  // bucket means. A flat rule cannot tell a backup service account from a person
  // running the same command; that is what suppression rules are for.
  { id: "nightly-pg-dump", bucket: "policy", why: "The nightly database backup. A bulk export by definition — alerting on it is a tuning choice, not a defect.",
    line: `<14>Aug  3 02:00:00 db0{i} postgres: backup: pg_dump --format=custom --file=/backups/app-{i}.dump appdb (user=svc_backup)` },
  { id: "ssh-port-forward-dev", bucket: "policy", why: "A developer tunnelling to a staging database. Normal in engineering shops, worth knowing about in regulated ones.",
    line: `<38>Aug  3 12:00:00 bastion{i} sshd[{i}]: {user}: Local forwarding listening on 127.0.0.1 port {port}, connecting to db-staging:5432` },
  { id: "vault-credential-checkout", bucket: "clean", why: "An engineer checking a shared credential out of the password vault — the sanctioned workflow.",
    line: `<14>Aug  3 12:00:00 vault0{i} HashiCorp Vault: credential checked out by {user} path=secret/data/shared/db-readonly ttl=3600` },
  { id: "container-pull-private-registry", bucket: "clean", why: "CI pulling the org's own image from its private registry.",
    line: `<14>Aug  3 12:00:00 build{i} containerd: pull from registry registry.corp.example.com/app:1.4.{i} digest=sha256:ab{i}cd status=complete` },
  { id: "sudo-admin", bucket: "policy", why: "A sysadmin using sudo. Routine in most orgs, alertable in high-security ones.",
    line: `<85>Aug  3 12:00:00 app{i} sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl status nginx` },
  { id: "service-restart", bucket: "policy", why: "Planned service restart during a maintenance window.",
    line: `<85>Aug  3 12:00:00 app{i} systemd[1]: Stopping nginx.service - A high performance web server...` },
  { id: "iam-create-user", bucket: "policy", why: "Provisioning a new IAM user — expected during onboarding, worth reviewing.",
    line: `{"eventVersion":"1.08","eventSource":"iam.amazonaws.com","eventName":"CreateUser","userIdentity":{"type":"IAMUser","userName":"identity-automation"},"sourceIPAddress":"{ip}","requestParameters":{"userName":"svc-new-{i}"}}` },
  { id: "win-4720-create", bucket: "policy", why: "AD account creation by the HR provisioning service.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 4720 A user account was created. New Account Name: newhire{i} Creator: CORP\\svc_hr_provision` },
  { id: "fw-rule-change", bucket: "policy", why: "Firewall change pushed through the approved change process.",
    line: `<134>Aug  3 12:00:00 fw01 %ASA-5-111008: User '{user}' executed the 'access-list outside_access_in line {i} permit tcp any host 10.0.0.{i} eq 443' command.` },
  { id: "failed-login-once", bucket: "policy", why: "ONE mistyped password. Only meaningful in volume — a single occurrence should not page anyone.",
    line: `<38>Aug  3 12:00:00 app{i} sshd[{i}]: Failed password for {user} from {ip} port {port} ssh2` },

  // ── Second tranche ────────────────────────────────────────────────────────
  // Sources the first 42 templates did not represent. Every expansion of this
  // corpus so far has exposed real rule defects, so it is meant to keep growing.
  { id: "win-4672-admin-logon", bucket: "clean", why: "Special privileges assigned at logon — emitted for every admin/service logon on every DC.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 4672 Special privileges assigned to new logon. Account Name: svc_sql{i}` },
  { id: "win-4776-credential-validation", bucket: "clean", why: "Successful NTLM credential validation.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 4776 The computer attempted to validate the credentials for an account. Logon Account: {user} Error Code: 0x0` },
  { id: "win-defender-scan-clean", bucket: "clean", why: "Scheduled antivirus scan completing with nothing found.",
    line: `<13>Aug  3 12:00:00 WKS-{i} Microsoft-Windows-Windows Defender: 1001 Malware scan completed. Scan ID: {i} Resources scanned: 84213 Threats detected: 0` },
  { id: "edr-benign-verdict", bucket: "clean", why: "EDR telemetry with an explicitly clean verdict — must not be read as a detection.",
    line: `{"metadata":{"eventType":"UserActivityAuditEvent","eventCreationTime":1754222400},"event":{"UserName":"{user}","ComputerName":"WKS-{i}","OperationName":"userAuthenticate"}}` },
  { id: "linux-auditd-execve", bucket: "clean", why: "auditd recording an ordinary command execution.",
    line: `<86>Aug  3 12:00:00 app{i} audispd: type=SYSCALL msg=audit(1754222400.{i}:{i}): arch=c000003e syscall=59 success=yes exe="/usr/bin/ls" key="exec"` },
  { id: "linux-sshd-disconnect", bucket: "clean", why: "Client closing an SSH session normally.",
    line: `<38>Aug  3 12:00:00 app{i} sshd[{i}]: Received disconnect from {ip} port {port}:11: disconnected by user` },
  { id: "azure-signin-success", bucket: "clean", why: "Successful Entra ID sign-in with MFA satisfied.",
    line: `{"time":"2026-08-03T12:00:00Z","category":"SignInLogs","resultType":"0","identity":"{user}@corp.example.com","callerIpAddress":"{ip}","properties":{"authenticationRequirement":"multiFactorAuthentication"}}` },
  { id: "gcp-audit-list", bucket: "clean", why: "Read-only GCP list call by a monitoring service account.",
    line: `{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","methodName":"v1.compute.instances.list","authenticationInfo":{"principalEmail":"monitor@corp.iam.gserviceaccount.com"},"requestMetadata":{"callerIp":"{ip}"}},"severity":"INFO"}` },
  { id: "waf-allow", bucket: "clean", why: "WAF passing a legitimate request.",
    line: `{"ClientIP":"{ip}","Action":"allow","Source":"waf","ClientRequestMethod":"GET","ClientRequestHost":"portal.corp.example.com","ClientRequestPath":"/api/profile","EdgeResponseStatus":200}` },
  { id: "k8s-audit-get", bucket: "clean", why: "Kubernetes read of a configmap by a controller.",
    line: `{"kind":"Event","verb":"get","user":{"username":"system:serviceaccount:kube-system:deployment-controller"},"objectRef":{"resource":"configmaps","namespace":"default","name":"app-config-{i}"},"responseStatus":{"code":200},"sourceIPs":["{ip}"]}` },
  { id: "mfa-push-approved", bucket: "clean", why: "User approved an MFA push — the successful case.",
    line: `<14>Aug  3 12:00:00 duo01 duo: authentication_factor=push result=SUCCESS user={user} ip={ip} integration="Corp VPN"` },
  { id: "printer-job", bucket: "clean", why: "Print job — high-volume, zero security relevance.",
    line: `<14>Aug  3 12:00:00 print01 cups: Job {i} queued on "HP-LaserJet-3F" by {user}, 4 pages` },
  { id: "db-admin-analyze", bucket: "clean", why: "Routine table maintenance by the database's own scheduler.",
    line: `<14>Aug  3 12:00:00 db01 postgres[{i}]: LOG:  automatic analyze of table "orders.public.line_items" system usage: CPU 0.0{i}s` },
  { id: "storage-lifecycle", bucket: "clean", why: "S3 lifecycle policy expiring old objects — automated, expected.",
    line: `{"eventVersion":"1.08","eventSource":"s3.amazonaws.com","eventName":"DeleteObject","userIdentity":{"type":"AWSService","invokedBy":"s3.amazonaws.com"},"requestParameters":{"bucketName":"corp-logs-archive","key":"2025/07/{i}.gz"}}` },
  { id: "patch-install", bucket: "clean", why: "Managed OS patching during the maintenance window.",
    line: `<13>Aug  3 12:00:00 WKS-{i} Microsoft-Windows-WindowsUpdateClient: 19 Installation Successful: Windows successfully installed the following update: Security Update KB50{i}` },
  { id: "loadbalancer-health", bucket: "clean", why: "Load-balancer health check succeeding.",
    line: `<14>Aug  3 12:00:00 lb01 haproxy[{i}]: Health check for server web/app{i} succeeded, reason: Layer7 check passed, code: 200, check duration: {i}ms` },
  { id: "cert-renewal", bucket: "clean", why: "Automated ACME certificate renewal succeeding.",
    line: `<14>Aug  3 12:00:00 lb01 certbot: Certificate renewed successfully for portal.corp.example.com, expires 2026-11-01` },
  { id: "ntlm-machine-auth", bucket: "clean", why: "Machine account authenticating to the domain — constant background traffic.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 4624 An account was successfully logged on. Account Name: WKS-{i}$ Logon Type: 3 Source Network Address: {ip}` },

  // ── Integers that collide with Windows event ids ──────────────────────────
  // A whole class of rules keyed on a BARE event-id number, so any log merely
  // CONTAINING that integer alerted — a destination port of 4720 raised "Multiple
  // Account Creations" (critical) and a 4732-byte HTTP response raised "User Added
  // to Privileged Group" (critical, i.e. a Domain Admins page from a web asset).
  // These templates keep that class dead: each is unambiguously routine traffic
  // whose only sin is containing the number.
  { id: "collide-port-4720", bucket: "clean", why: "Permitted firewall flow whose destination port happens to be 4720.",
    line: `<134>Aug  3 12:00:00 fw01 %ASA-6-302013: Built outbound TCP connection {i} for outside:52.113.194.132/443 to inside:{ip}/4720` },
  { id: "collide-bytes-4732", bucket: "clean", why: "HTTP 200 whose response size happens to be 4732 bytes.",
    line: `{ip} - - [03/Aug/2026:12:00:00 +0000] "GET /static/app.js HTTP/1.1" 200 4732 "-" "Mozilla/5.0 Chrome/126.0"` },
  { id: "collide-port-7045", bucket: "clean", why: "VPN session whose ephemeral source port happens to be 7045.",
    line: `<38>Aug  3 12:00:00 vpn01 openvpn: user={user} CONNECTED from {ip}:7045 proto=UDP cipher=AES-256-GCM` },
  { id: "collide-bytes-4625", bucket: "clean", why: "Proxy allow whose transferred byte count happens to be 4625.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: {ip} TCP_MISS/200 4625 GET https://teams.microsoft.com/api/{i} - HIER_DIRECT/52.113.194.132 application/json` },
  { id: "collide-id-4769", bucket: "clean", why: "Load-balancer health check whose connection id happens to be 4769.",
    line: `<14>Aug  3 12:00:00 lb01 haproxy[4769]: Health check for server web/app{i} succeeded, reason: Layer7 check passed, code: 200` },
  // Added with the audit-policy / DSRM / 4697 rules. Every new rule keyed on a
  // bare event id inherits this failure mode, so every new id gets a decoy the
  // same day the rule ships — otherwise the collision is found by a customer.
  { id: "collide-port-4719", bucket: "clean", why: "Permitted firewall flow whose destination port happens to be 4719.",
    line: `<134>Aug  3 12:00:00 fw01 %ASA-6-302013: Built outbound TCP connection {i} for outside:52.113.194.132/443 to inside:{ip}/4719` },
  { id: "collide-bytes-4739", bucket: "clean", why: "HTTP 200 whose response size happens to be 4739 bytes.",
    line: `{ip} - - [03/Aug/2026:12:00:00 +0000] "GET /assets/vendor.css HTTP/1.1" 200 4739 "-" "Mozilla/5.0 Chrome/126.0"` },
  { id: "collide-pid-4713", bucket: "clean", why: "Cron job whose process id happens to be 4713.",
    line: `<78>Aug  3 12:00:00 app01 CRON[4713]: ({user}) CMD (/usr/local/bin/rotate-logs.sh >/dev/null 2>&1)` },
  { id: "collide-bytes-4794", bucket: "clean", why: "Proxy allow whose transferred byte count happens to be 4794.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: {ip} TCP_MISS/200 4794 GET https://outlook.office365.com/owa/{i} - HIER_DIRECT/52.113.194.132 application/json` },
  { id: "collide-port-4697", bucket: "clean", why: "VPN session whose ephemeral source port happens to be 4697.",
    line: `<38>Aug  3 12:00:00 vpn01 openvpn: user={user} CONNECTED from {ip}:4697 proto=UDP cipher=AES-256-GCM` },
  { id: "collide-bytes-4726", bucket: "clean", why: "HTTP 200 whose response size happens to be 4726 bytes — the account-deletion rule shipped with the same bare-integer flaw and no decoy to catch it.",
    line: `{ip} - - [03/Aug/2026:12:00:00 +0000] "GET /api/v2/inventory/{i} HTTP/1.1" 200 4726 "-" "python-requests/2.32.3"` },
  { id: "collide-port-4743", bucket: "clean", why: "Permitted firewall flow whose destination port happens to be 4743.",
    line: `<134>Aug  3 12:00:00 fw01 %ASA-6-302013: Built outbound TCP connection {i} for outside:52.113.194.132/443 to inside:{ip}/4743` },
  // From tools/rule-integer-collision-audit.mjs, which generates decoys from the
  // library's own numeric constants instead of waiting for someone to think of
  // them. These four are the shapes it caught: the Tor rule listed 9001/9050/9150
  // bare, so a response size, a pid and a haproxy timer each raised "Tor Network
  // Communication" at critical.
  { id: "collide-bytes-9050", bucket: "clean", why: "HTTP 200 whose response size happens to be 9050 bytes — not a Tor connection.",
    line: `{ip} - - [03/Aug/2026:12:00:00 +0000] "GET /assets/bundle.{i}.css HTTP/1.1" 200 9050 "-" "Mozilla/5.0 Chrome/126.0"` },
  { id: "collide-pid-9001", bucket: "clean", why: "Cron job whose process id happens to be 9001.",
    line: `<78>Aug  3 12:00:00 app01 CRON[9001]: ({user}) CMD (/usr/local/bin/rotate-logs.sh >/dev/null 2>&1)` },
  { id: "collide-duration-9150", bucket: "clean", why: "haproxy timer field — five slash-separated durations, one of which is 9150ms. Reads exactly like ip/port to a rule that is not looking.",
    line: `<14>Aug  3 12:00:00 lb01 haproxy[{i}]: {ip}:52180 [03/Aug/2026:12:00:00.000] fe_https be_app/web01 0/0/0/9150/9150 200 4310 - - ---- 12/12/0/0/0 0/0 "GET /health HTTP/1.1"` },
  { id: "asa-flow-port-4625", bucket: "clean", why: "Cisco ASA flow to port 4625. Every ASA line contains 'ASA-', which an unanchored service-account prefix read as a service account.",
    line: `<134>Aug  3 12:00:00 fw01 %ASA-6-302013: Built outbound TCP connection {i} for outside:52.113.194.132/443 to inside:{ip}/4625` },
  // The impossible-travel rule now reads the identity provider's own verdict, so
  // the routine shape of that same record has to be here or the rule's precision
  // is unmeasured. Okta emits the behaviours map on EVERY session start — almost
  // always NEGATIVE — so this is high-volume traffic, not an edge case.
  { id: "okta-behaviors-negative", bucket: "clean", why: "Ordinary Okta sign-in. The velocity and new-geo behaviours are evaluated and come back NEGATIVE, which is what they do all day.",
    line: `{"eventType":"user.session.start","outcome":{"result":"SUCCESS"},"actor":{"alternateId":"{user}@corp.com"},"client":{"ipAddress":"{ip}","geographicalContext":{"country":"United States"}},"debugContext":{"debugData":{"logOnlySecurityData":"{\\"risk\\":{\\"level\\":\\"LOW\\"},\\"behaviors\\":{\\"New Geo-Location\\":\\"NEGATIVE\\",\\"New Device\\":\\"NEGATIVE\\",\\"Velocity\\":\\"NEGATIVE\\"}}"}},"displayMessage":"User login to Okta"}` },
  // The default Downloads folder appears in the path of an enormous share of
  // endpoint telemetry, and `file.*download` read it as a download ACTION. These
  // three keep that distinction pinned. They cannot move the single-event FP rate
  // (the rules involved are per-user thresholds, which one event never fills) —
  // they are here so the PATTERN is exercised and a future widening is caught.
  { id: "sysmon-filecreate-downloads", bucket: "clean", why: "A user saving an installer to their Downloads folder — the single most ordinary endpoint event there is.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: File created: TargetFilename: C:\\Users\\{user}\\Downloads\\setup-{i}.msi Image: C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe` },
  // NOT a Defender detection. The first draft of this template had Defender
  // quarantining Trojan:Win32/Emotet.A, and the FP gate flagged it at 100/100 —
  // correctly. A line naming a real malware family SHOULD alert; the template was
  // mislabelled, not the rules. What is under test here is the PATH, so the
  // malware was removed and the scan-completed event kept.
  { id: "defender-scan-downloads", bucket: "clean", why: "Defender finishing a scheduled scan that walked the Downloads folder and found nothing.",
    line: `<13>Aug  3 12:00:00 {host} Microsoft-Windows-Windows Defender: EventID=1001 Microsoft Defender Antivirus scan has finished. Scan Type: Antimalware Scan Parameters: Quick Scan User: CORP\\{user} Scan Resources: C:\\Users\\{user}\\Downloads Threats Detected: 0 Duration: {i}s` },
  { id: "auditd-path-downloads", bucket: "clean", why: "Linux auditd naming a file under ~/Downloads. Same collision, other operating system.",
    line: `<86>Aug  3 12:00:00 lnx01 audispd: type=PATH msg=audit(1754220000.{i}:991): item=0 name="/home/{user}/Downloads/report.pdf" nametype=NORMAL` },
  // Four rules were rewritten to read VENDOR text instead of an analyst's
  // description of the technique, which necessarily widened them. These are the
  // routine versions of the same events — the ones an admin generates all day —
  // so the rewrite is measured against the traffic it could plausibly catch,
  // not just against the attack it was meant to catch.
  // Two more rules were widened to read vendor text: LD_PRELOAD (which needed
  // the word "modified" and so missed the auditd CREATE that is how the technique
  // actually appears) and the boot-configuration rule (which absorbed a duplicate).
  // These are the routine forms of both.
  // Three more rules were rewritten to read vendor text — browser credential
  // stores, repository clone counts, Vault unseal. Each widening gets the routine
  // form of the same event, because "it detects the attack" is only half a claim.
  // The rogue-DHCP and DoH rules now read vendor text rather than a verdict, so
  // the routine form of each has to be on the record. Both are HIGH volume: every
  // device on the network gets a DHCP lease, and DNS runs constantly.
  // Consumer cloud is Microsoft 365 — used legitimately all day — so the two
  // rewritten cloud rules are measured against the routine forms. These are the
  // discriminators made explicit: the official sync client identifies itself, a
  // browser identifies itself as a browser, and a document save is kilobytes.
  // The SSM false positive, and the read-only verbs the rewritten rules must
  // ignore. Routine cloud patching is one of the highest-volume events an estate
  // produces, and it was raising a HIGH persistence alert on every run.
  { id: "aws-ssm-patch-baseline", bucket: "clean", why: "Routine AWS patching. Every CloudTrail record carries awsRe(g)ion and sourceIPA(dd)ress, and AWS-RunPatchBaseline supplies the 'Run' — which is how `reg.*add.*Run` raised 'Registry Run Key Persistence' at HIGH on patch day.",
    line: `{"eventVersion":"1.08","eventSource":"ssm.amazonaws.com","eventName":"SendCommand","awsRegion":"us-east-1","sourceIPAddress":"{ip}","userIdentity":{"userName":"svc-patch"},"requestParameters":{"documentName":"AWS-RunPatchBaseline","instanceIds":["i-0abc{i}"]}}` },
  { id: "reg-query-run-key", bucket: "clean", why: "A support script READING the Run key. Reconnaissance of a persistence location is not persistence, and this rule is titled Persistence.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Process Create: CommandLine: reg.exe query "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" Image: C:\\Windows\\System32\\reg.exe` },
  { id: "ec2-nightly-snapshot", bucket: "clean", why: "The nightly backup snapshot. The VM-snapshot rule needs a snapshot to be SHARED or ATTACHED elsewhere, not merely taken.",
    line: `{"eventVersion":"1.08","eventSource":"ec2.amazonaws.com","eventName":"CreateSnapshot","awsRegion":"us-east-1","sourceIPAddress":"{ip}","userIdentity":{"userName":"svc-backup"},"requestParameters":{"volumeId":"vol-0abc{i}","description":"nightly"}}` },
  { id: "pam-single-checkout", bucket: "clean", why: "One engineer checking out one password with a ticket. The PAM rule keys on a COUNT between the verb and the noun — a first attempt matched the 4412 in ticket=INC-4412.",
    line: `<14>Aug  3 12:00:00 pam01 CyberArk: PSMConnect user={user} safe=Prod-Windows retrieved 1 password reason="scheduled maintenance" ticket=INC-{i}` },
  { id: "onedrive-sync-client", bucket: "clean", why: "The official OneDrive sync client doing its job. The C2 rule keys on SCRIPTED access to the storage API, which announces itself as python-requests or PowerShell, not as SkyDriveSync.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: {ip} TCP_MISS/200 41200 GET https://api.onedrive.com/v1.0/drives/me/root - HIER_DIRECT/13.107.42.12 user-agent="Microsoft SkyDriveSync 23.184.0902.0001" user={user}` },
  { id: "onedrive-small-doc-save", bucket: "clean", why: "Someone saving a 41 KB Word document to OneDrive. The exfil rule requires an 8-digit byte count next to the storage host, so this stays quiet and a multi-gigabyte archive does not.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: {ip} TCP_MISS/200 41200 PUT https://api.onedrive.com/v1.0/me/drive/items/root:/notes-{i}.docx:/content - HIER_DIRECT/13.107.42.12 user={user}` },
  { id: "dropbox-browser-visit", bucket: "clean", why: "A person opening dropbox.com in Chrome — a tunnel to a named host on 443, which is also what the rewritten proxy-tunnelling rule must ignore.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: {ip} TCP_TUNNEL/200 8200 CONNECT www.dropbox.com:443 - HIER_DIRECT/162.125.1.15 user-agent="Mozilla/5.0 Chrome/126.0" user={user}` },
  { id: "dhcp-normal-lease", bucket: "clean", why: "A laptop getting its address from the real DHCP server. The rule keys on DHCP snooping rejecting an offer from an untrusted port, not on leases as such.",
    line: `<30>Aug  3 12:00:00 dhcp01 dhcpd: DHCPACK on 10.0.5.{i} to 00:1a:2b:3c:4d:5e ({host}) via eth0 lease-time 86400` },
  { id: "dns-internal-resolver", bucket: "clean", why: "Ordinary DNS to the internal resolver. The DoH rule keys on the public DoH endpoints and the dns-query path, neither of which appear here.",
    line: `<30>Aug  3 12:00:00 dns01 named: client {ip}#51234 (www.microsoft.com): query: www.microsoft.com IN A + (10.0.0.53)` },
  { id: "https-to-cdn", bucket: "clean", why: "An ordinary HTTPS tunnel to a Microsoft CDN — the shape a DoH tunnel is distinguished from.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: {ip} TCP_TUNNEL/200 41200 CONNECT teams.microsoft.com:443 - HIER_DIRECT/52.113.194.132` },
  { id: "chrome-normal-launch", bucket: "clean", why: "Chrome starting a renderer. The browser-credential rule now matches the profile PATH in both directions, so ordinary Chrome activity has to be measured against it.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Process Create: Image: C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe CommandLine: "chrome.exe" --type=renderer --lang=en-GB --user-data-dir="C:\\Users\\{user}\\AppData\\Local\\Google\\Chrome\\User Data" ProcessId: {i}` },
  { id: "git-single-clone-ci", bucket: "clean", why: "A CI runner checking out one repository — thousands a day. The mass-clone rule keys on a COUNT next to 'repositories', which a single checkout has not got.",
    line: `<14>Aug  3 12:00:00 runner-{i} gitlab-runner: Cloning repository... git clone --depth 1 --branch main https://git.corp.local/apps/api.git /builds/apps/api` },
  { id: "vault-seal-status", bucket: "clean", why: "A health check reading Vault's seal status, and a routine startup. Neither is an unseal from an unexpected host.",
    line: `<14>Aug  3 12:00:00 vault01 vault: core: seal status checked  sealed=false  initialized=true  cluster=vault-cluster-{i}  request_id=abc-{i}` },
  { id: "mongo-normal-query", bucket: "clean", why: "An application query with no injection operator. The NoSQL rule absorbed two others, so its precision is worth measuring rather than assuming.",
    line: `<14>Aug  3 12:00:00 mongo01 mongod: command corp.orders appName="app" command: find { find: "orders", filter: { status: "shipped", customerId: {i} }, limit: 50 } planSummary: IXSCAN durationMillis:3` },
  { id: "mssql-parameterised-select", bucket: "clean", why: "An ordinary parameterised query. The SQL-injection rule absorbed two others and its union is wider than any of them was.",
    line: `<14>Aug  3 12:00:00 db01 MSSQLSERVER: sp_executesql N'SELECT id,name,total FROM dbo.Orders WHERE CustomerId = @p1 AND Status = @p2', N'@p1 int,@p2 nvarchar(16)', {i}, N'shipped'` },
  { id: "ldconfig-routine", bucket: "clean", why: "Ordinary dynamic-linker activity and a package install touching libraries. The ld.so.preload rule keys on that one file, which has no legitimate use.",
    line: `<86>Aug  3 12:00:00 lnx01 ldconfig[{i}]: /sbin/ldconfig.real: /usr/lib/x86_64-linux-gnu/libc.so.6 is the dynamic linker, ignoring` },
  { id: "bcdedit-enum-readonly", bucket: "clean", why: "A support script READING the boot store. `bcdedit /enum` is the read-only verb the widened boot rule must stay quiet on.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Process Create: CommandLine: bcdedit.exe /enum all Image: C:\\Windows\\System32\\bcdedit.exe ParentImage: C:\\Windows\\System32\\cmd.exe` },
  { id: "ad-gpo-routine-edit", bucket: "clean", why: "An admin editing a group policy. AD writes versionNumber and gPCMachineExtensionNames on every legitimate edit — the GPO rule must key on gPCFileSysPath, which a real edit does not touch.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 5136 A directory service object was modified. Object DN: CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=local Attribute LDAP Display Name: versionNumber Value: {i} Subject Account Name: {user}` },
  { id: "adcs-routine-machine-cert", bucket: "clean", why: "A workstation auto-enrolling for its machine certificate. Thousands of these a week, and none of them supply a SAN.",
    line: `<13>Aug  3 12:00:00 CA01 Microsoft-Windows-Security-Auditing: 4886 Certificate Services received a certificate request. Request ID: {i} Requester: CORP\\{host}$ Attributes: CertificateTemplate:Machine` },
  { id: "smb-named-pipe-srvsvc", bucket: "clean", why: "An ordinary SMB named-pipe connect. The PetitPotam rule keys on the efsrpc pipe specifically, not on pipes in general.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Pipe connected: PipeName: \\srvsvc Image: System ProcessId: {i}` },
  { id: "switch-admin-login", bucket: "clean", why: "The network admin logging into a switch under their own name. `admin` and `root` are deliberately not in the default-username list for exactly this reason.",
    line: `<38>Aug  3 12:00:00 sw-core-01 %AAA-5-LOGIN: User {user} logged in from {ip} tty{i}` },
  { id: "windows-hello-enrolment", bucket: "clean", why: "Windows Hello for Business enrolment — the ONE legitimate writer of msDS-KeyCredentialLink. Included so the shadow-credentials rule's real cost is on the record rather than assumed to be zero.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 5136 A directory service object was modified. Object DN: CN={user},CN=Users,DC=corp,DC=local Attribute LDAP Display Name: msDS-KeyCredentialLink Subject Account Name: {user} Operation Type: Value Added` },
  { id: "asa-svc-compression", bucket: "clean", why: "A staff member connecting to the VPN. Cisco logs whether the tunnel negotiated compression, and 'co(mpress)ion' contains the packer name MPRESS — so this raised 'Packing or Obfuscation Tool Detected' on every single VPN login.",
    line: `<134>Aug  3 12:00:00 asa-fw01 %ASA-6-722022: Group <SSL-VPN-Users> User <{user}> IP <{ip}> TCP SVC connection established without compression` },
  { id: "order-velocity-check", bucket: "clean", why: "An e-commerce fraud check that passed. Shares the word 'velocity' with the travel rule and means something entirely different.",
    line: `<14>Aug  3 12:00:00 shop01 checkout: velocity check passed for order {i} user={user} country=US amount=42.10` },
  { id: "auditpol-get-readonly", bucket: "clean", why: "Compliance script READING the audit policy — the read-only verb an over-broad auditpol rule would flag as tampering.",
    line: `<13>Aug  3 12:00:00 WIN-{i} Sysmon: Process Create: CommandLine: auditpol.exe /get /category:* Image: C:\\Windows\\System32\\auditpol.exe ParentImage: C:\\Windows\\System32\\cmd.exe` },

  // ── AI control plane ──────────────────────────────────────────────────────
  // Added with the AI-security pack. Without these the false-positive rate was
  // being measured on an estate that runs no AI at all, so a 0% claim said
  // nothing about the new rules. Routine AI usage is HIGH volume — an agent
  // makes hundreds of model calls and tool calls per task — which makes it
  // exactly the kind of source where an over-broad rule becomes a pager storm.
  { id: "ai-bedrock-invoke", bucket: "clean", why: "Ordinary Bedrock model invocation by a workload identity — the single most common AI event there is.",
    line: `{"schemaType":"ModelInvocationLog","schemaVersion":"1.0","timestamp":"2026-08-03T12:00:00Z","accountId":"123456789012","region":"us-east-1","requestId":"req-{i}","operation":"InvokeModel","modelId":"anthropic.claude-3-5-sonnet-20241022-v2:0","identity":{"arn":"arn:aws:sts::123456789012:assumed-role/AppRole/svc-rag"},"input":{"inputTokenCount":1204},"output":{"outputTokenCount":830}}` },
  { id: "ai-bedrock-embed", bucket: "clean", why: "Embedding call during routine document indexing.",
    line: `{"schemaType":"ModelInvocationLog","schemaVersion":"1.0","timestamp":"2026-08-03T12:00:00Z","accountId":"123456789012","region":"us-east-1","requestId":"req-{i}","operation":"InvokeModel","modelId":"amazon.titan-embed-text-v2:0","identity":{"arn":"arn:aws:sts::123456789012:assumed-role/AppRole/svc-index"},"input":{"inputTokenCount":512},"output":{"outputTokenCount":0}}` },
  { id: "ai-azure-openai-chat", bucket: "clean", why: "Successful Azure OpenAI chat completion, HTTP 200, no content filter hit.",
    line: `{"time":"2026-08-03T12:00:00Z","resourceId":"/SUBSCRIPTIONS/8F3A/RESOURCEGROUPS/RG-AI/PROVIDERS/MICROSOFT.COGNITIVESERVICES/ACCOUNTS/CORP-AOAI","operationName":"ChatCompletions_Create","category":"RequestResponse","resultSignature":"200","durationMs":{i},"callerIpAddress":"{ip}","properties":{"apiName":"openai","modelDeploymentName":"gpt-4o-prod","modelName":"gpt-4o"}}` },
  { id: "ai-vertex-predict", bucket: "clean", why: "Routine Vertex prediction by a service account.",
    line: `{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"aiplatform.googleapis.com","methodName":"google.cloud.aiplatform.v1.PredictionService.Predict","authenticationInfo":{"principalEmail":"ml-svc@corp-prod.iam.gserviceaccount.com"},"requestMetadata":{"callerIp":"{ip}"},"resourceName":"projects/corp-prod/locations/us-central1/publishers/google/models/gemini-1.5-pro"},"resource":{"type":"aiplatform.googleapis.com/Endpoint"},"severity":"INFO"}` },
  { id: "ai-anthropic-chat", bucket: "clean", why: "Completed Claude turn with an ordinary end_turn stop reason.",
    line: `{"model":"claude-sonnet-4-20250514","workspace_id":"wrkspc-{i}","usage":{"input_tokens":2400,"output_tokens":610,"cache_read_input_tokens":1800},"stop_reason":"end_turn"}` },
  { id: "ai-mcp-tools-list", bucket: "clean", why: "Agent enumerating the tools a server offers — every MCP session starts this way.",
    line: `{"jsonrpc":"2.0","id":{i},"method":"tools/list","params":{"clientInfo":{"name":"support-agent"}},"server":"docs-mcp"}` },
  { id: "ai-mcp-initialize", bucket: "clean", why: "MCP session handshake.",
    line: `{"jsonrpc":"2.0","id":{i},"method":"initialize","params":{"clientInfo":{"name":"support-agent","version":"1.4.0"}},"server":"docs-mcp"}` },
  { id: "ai-mcp-read-doc", bucket: "clean", why: "Retrieval agent reading a document it is meant to read — the core RAG loop.",
    line: `{"jsonrpc":"2.0","id":{i},"method":"resources/read","params":{"uri":"file:///srv/docs/handbook-{i}.md","clientInfo":{"name":"rag-agent"}},"server":"fs-mcp"}` },
  { id: "ai-mcp-read-http-doc", bucket: "clean", why: "Agent fetching an internal wiki page over HTTP.",
    line: `{"jsonrpc":"2.0","id":{i},"method":"resources/read","params":{"uri":"https://wiki.corp.example.com/page/{i}","clientInfo":{"name":"rag-agent"}},"server":"web-mcp"}` },
  { id: "ai-mcp-readonly-tool", bucket: "clean", why: "Agent calling a read-only lookup tool — the overwhelming majority of tool calls.",
    line: `{"jsonrpc":"2.0","id":{i},"method":"tools/call","params":{"name":"search_tickets","arguments":{"query":"printer offline","limit":20},"clientInfo":{"name":"support-agent"}},"server":"itsm-mcp"}` },
  { id: "ai-mcp-tool-result", bucket: "clean", why: "Successful tool response.",
    line: `{"jsonrpc":"2.0","id":{i},"result":{"content":[{"type":"text","text":"3 matching tickets"}],"isError":false},"server":"itsm-mcp"}` },
  // POLICY: real administrative AI activity a reasonable org may or may not
  // want paged on. Measured, reported separately, never counted in the rate.
  { id: "ai-mcp-write-file", bucket: "policy", why: "A coding agent writing a file is its whole job — and is also exactly what a hijacked one would do.",
    line: `{"jsonrpc":"2.0","id":{i},"method":"tools/call","params":{"name":"write_file","arguments":{"path":"/srv/app/src/module{i}.ts","contents":"export const x = 1;"},"clientInfo":{"name":"coding-agent"}},"server":"repo-mcp"}` },
  { id: "ai-openai-key-created", bucket: "policy", why: "Minting an AI tenant API key is legitimate onboarding and also the way access is made durable.",
    line: `{"id":"audit_log-{i}","type":"api_key.created","effective_at":1785000000,"project":{"id":"proj_abc","name":"prod"},"actor":{"type":"session","session":{"user":{"id":"u1","email":"{user}@example.com"},"ip_address":"{ip}"}}}` },

  // ── Routine high-volume traffic, swept as a batch ─────────────────────────
  // Added after a deliberate sweep: sixteen events an ordinary small business
  // produces constantly, run against the whole library to see what fired. The
  // answer was ZERO single-event alerts, which is the result worth locking in —
  // the previous two sweeps of this kind each found a real false positive (a
  // proxy CONNECT raising a tunnelling alert on every HTTPS request, and AWS
  // patch day raising a Windows persistence alert). A clean sweep only means
  // something if the corpus keeps the traffic.
  { id: "m365-teams-message", bucket: "clean", why: "Someone sending a Teams message. The highest-volume event in a Microsoft shop.",
    line: '{"CreationTime":"2026-08-03T12:00:00","Operation":"MessageSent","Workload":"MicrosoftTeams","UserId":"alice@corp.com","ClientIP":"10.0.0.5","ChannelName":"General"}' },
  { id: "m365-file-accessed", bucket: "clean", why: "Opening a PowerPoint in SharePoint.",
    line: '{"CreationTime":"2026-08-03T12:00:00","Operation":"FileAccessed","Workload":"SharePoint","UserId":"alice@corp.com","ClientIP":"10.0.0.5","SourceFileName":"Q3-plan.pptx","SiteUrl":"https://corp.sharepoint.com/sites/Marketing"}' },
  { id: "gworkspace-doc-view", bucket: "clean", why: "Viewing a Google Doc.",
    line: '{"id":{"time":"2026-08-03T12:00:00Z","applicationName":"drive"},"actor":{"email":"alice@corp.com"},"events":[{"name":"view","parameters":[{"name":"doc_title","value":"Team Roster"},{"name":"doc_type","value":"document"}]}]}' },
  { id: "win-4624-service-logon", bucket: "clean", why: "A Windows service logging on as itself (Logon Type 5) at boot.",
    line: '<13>Aug  3 12:00:00 SQL01 Microsoft-Windows-Security-Auditing: 4624 An account was successfully logged on. Account Name: MSSQLSERVER Logon Type: 5 Source Network Address: - Logon Process: Advapi' },
  { id: "win-defender-update", bucket: "clean", why: "Defender pulling a signature update \u2014 several times a day on every endpoint.",
    line: '<13>Aug  3 12:00:00 WIN01 Microsoft-Windows-Windows Defender: EventID=2000 Microsoft Defender Antivirus signature version has been updated. Current Signature Version: 1.415.892.0 Update Source: Microsoft Update Server' },
  { id: "win-group-policy-applied", bucket: "clean", why: "Group Policy refreshing with no changes. Every domain machine, every 90 minutes.",
    line: '<13>Aug  3 12:00:00 WIN01 Microsoft-Windows-GroupPolicy: EventID=1502 The Group Policy settings for the computer were processed successfully. There were no changes detected since the last successful processing of Group Policy.' },
  { id: "linux-apt-upgrade", bucket: "clean", why: "Unattended security upgrades installing an openssl patch.",
    line: '<86>Aug  3 12:00:00 lnx01 apt: Upgrading openssl:amd64 from 3.0.13-1 to 3.0.14-1 ; unattended-upgrade successful' },
  { id: "linux-systemd-restart", bucket: "clean", why: "systemd starting a timer unit and restarting nginx.",
    line: '<86>Aug  3 12:00:00 lnx01 systemd[1]: Started Daily apt download activities. ; nginx.service: Scheduled restart job, restart counter is at 1.' },
  { id: "backup-veeam-success", bucket: "clean", why: "The nightly backup succeeding.",
    line: '<14>Aug  3 12:00:00 veeam01 Veeam.Backup.Service: Backup job "Daily-Fileserver" finished with Success. Processed 412 GB, 42 restore points retained, next run 2026-08-04 22:00' },
  { id: "monitoring-nagios-ok", bucket: "clean", why: "A Nagios HTTP check returning OK.",
    line: '<14>Aug  3 12:00:00 nagios01 nagios: SERVICE ALERT: web01;HTTP;OK;HARD;1;HTTP OK: HTTP/1.1 200 OK - 8412 bytes in 0.012 second response time' },
  { id: "cicd-github-push", bucket: "clean", why: "A CI workflow completing successfully on main.",
    line: '{"action":"completed","workflow_run":{"name":"CI","conclusion":"success","head_branch":"main","actor":{"login":"alice"},"repository":{"full_name":"corp/api"}}}' },
  { id: "aws-s3-getobject", bucket: "clean", why: "An application reading its own logo out of S3.",
    line: '{"eventVersion":"1.08","eventSource":"s3.amazonaws.com","eventName":"GetObject","awsRegion":"eu-west-2","sourceIPAddress":"10.0.0.5","userIdentity":{"userName":"svc-app"},"requestParameters":{"bucketName":"corp-assets","key":"img/logo.png"},"readOnly":true}' },
  { id: "printer-job-cups-detail", bucket: "clean", why: "Printing a three-page invoice. The CUPS wording is 'for user X' rather than 'user=X', which is why the print rule's per-user grouping needed a parser fix to work at all.",
    line: `<14>Aug  3 12:00:00 print01 cups: [Job {i}] Sent 3 pages to printer HP-LaserJet for user {user}, document "Invoice-2026-08.pdf"` },
  { id: "ad-password-change-self", bucket: "clean", why: "A user changing their OWN password \u2014 subject and target are the same account, which is what makes it routine rather than an admin reset.",
    line: '<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 4723 An attempt was made to change an account password. Subject Account Name: alice Target Account Name: alice' },
  { id: "intune-device-checkin", bucket: "clean", why: "A compliant laptop checking in to Intune.",
    line: '{"time":"2026-08-03T12:00:00Z","category":"DeviceComplianceOrg","operationName":"Device check-in","properties":{"deviceName":"LAPTOP-42","userPrincipalName":"alice@corp.com","complianceState":"compliant","osVersion":"10.0.22631.3880"}}' },
  { id: "zoom-meeting-join", bucket: "clean", why: "Joining the weekly standup.",
    line: '{"event":"meeting.participant_joined","payload":{"object":{"id":"891234","topic":"Weekly standup","participant":{"user_name":"Alice","email":"alice@corp.com","join_time":"2026-08-03T12:00:00Z"}}}}' },

  // ── Second routine sweep: sources the first one did not touch ─────────────
  // macOS, network gear, databases, mail delivery, VPN teardown, EDR heartbeat,
  // Kubernetes, the container registry, NTP, LDAP, storage and the ticket queue.
  // Zero single-event alerts again — but the sweep found a threshold rule reading
  // a VPN DISCONNECT as a connect, which is why the traffic is kept and not just
  // the verdict.
  { id: "macos-softwareupdate", bucket: "clean", why: "macOS installing a security update.",
    line: '<13>Aug  3 12:00:00 mac01 softwareupdate[412]: Installed macOS Sonoma 14.6.1 security update; restart required' },
  { id: "macos-login-window", bucket: "clean", why: "Someone logging in at a Mac console.",
    line: '<13>Aug  3 12:00:00 mac01 loginwindow[91]: USER_PROCESS: user alice logged in at console session 257' },
  { id: "switch-port-up", bucket: "clean", why: "A network port coming up when a laptop is plugged in.",
    line: '<134>Aug  3 12:00:00 sw-core-01 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/14, changed state to up' },
  { id: "switch-config-saved", bucket: "clean", why: "The network admin saving a switch config from the console.",
    line: '<134>Aug  3 12:00:00 sw-core-01 %SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (10.0.0.9)' },
  { id: "postgres-checkpoint", bucket: "clean", why: "PostgreSQL completing a checkpoint \u2014 continuous background activity.",
    line: '<14>Aug  3 12:00:00 db01 postgres[1234]: LOG:  checkpoint complete: wrote 8412 buffers (2.1%); 0 WAL file(s) added; sync=0.412 s, total=1.204 s' },
  { id: "mysql-slow-query", bucket: "clean", why: "A slow-query log entry for an ordinary reporting query.",
    line: '<14>Aug  3 12:00:00 db01 mysqld: # Query_time: 2.412  Lock_time: 0.000 Rows_sent: 412  Rows_examined: 84120  SELECT id,total FROM orders WHERE created_at > ?' },
  { id: "exchange-mail-delivered", bucket: "clean", why: "An invoice email delivered from a known supplier.",
    line: '{"CreationTime":"2026-08-03T12:00:00","Operation":"MessageTrace","Workload":"Exchange","SenderAddress":"supplier@partner.com","RecipientAddress":"ap@corp.com","Subject":"Invoice 2026-08","Status":"Delivered","Size":84213}' },
  { id: "proofpoint-clean", bucket: "clean", why: "The mail gateway scoring a message clean and delivering it.",
    line: '<14>Aug  3 12:00:00 mx01 proofpoint: msgid=<abc@partner.com> from=supplier@partner.com to=ap@corp.com verdict=clean spam_score=0.1 action=delivered' },
  { id: "anyconnect-session-end", bucket: "clean", why: "A VPN session ENDING. The rule about simultaneous sessions read 'dis(connected)' as a connect.",
    line: '<134>Aug  3 12:00:00 asa01 %ASA-4-113019: Group = SSL-VPN-Users, Username = alice, IP = 10.0.0.5, Session disconnected. Session Type: SSL, Duration: 8h:12m:04s, Bytes xmt: 84213000, Bytes rcv: 41200000, Reason: User Requested' },
  { id: "crowdstrike-healthy", bucket: "clean", why: "An EDR sensor heartbeat reporting healthy.",
    line: '{"event_simpleName":"SensorHeartbeat","ComputerName":"WIN01","AgentVersion":"7.14.18605.0","SensorState":"healthy","aid":"abc123"}' },
  { id: "k8s-pod-scheduled-by-controller", bucket: "clean", why: "The deployment controller scheduling a pod \u2014 the most common Kubernetes audit event.",
    line: '{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"create","user":{"username":"system:serviceaccount:kube-system:deployment-controller"},"objectRef":{"resource":"pods","namespace":"prod","name":"api-7d9f-xk2"},"responseStatus":{"code":201}}' },
  { id: "registry-image-pull", bucket: "clean", why: "A node pulling an image from the company's own registry.",
    line: '<14>Aug  3 12:00:00 node01 containerd: pulled image corp.azurecr.io/api:1.42.0 digest sha256:9b74c98 size 84213000 in 4.2s' },
  { id: "ntp-chrony-sync", bucket: "clean", why: "Clock synchronisation against the internal time source.",
    line: '<14>Aug  3 12:00:00 lnx01 chronyd[812]: Selected source 10.0.0.53 (time.corp.local) offset -0.000412 seconds' },
  { id: "ldap-bind-success", bucket: "clean", why: "A service account binding to LDAP successfully.",
    line: '<14>Aug  3 12:00:00 dc01 slapd[912]: conn=4412 op=0 BIND dn="cn=svc-app,ou=Services,dc=corp,dc=local" method=128 mech=SIMPLE ssf=128 result=0' },
  { id: "san-storage-ok", bucket: "clean", why: "Storage reporting healthy capacity and a completed snapshot schedule.",
    line: '<14>Aug  3 12:00:00 san01 netapp: volume vol_prod_data at 62% capacity, snapshot schedule hourly completed, 0 failed disks' },
  { id: "jira-ticket-created", bucket: "clean", why: "An IT ticket raised for a new starter's laptop.",
    line: '{"webhookEvent":"jira:issue_created","issue":{"key":"IT-4412","fields":{"summary":"New laptop for starter","reporter":{"emailAddress":"hr@corp.com"},"priority":{"name":"Medium"}}}}' },

  // The routine counterparts of the three rewritten endpoint rules. Signed driver
  // loads in particular are near-continuous on a real machine, so a generic
  // "Signed: false" branch has to be measured against them, not assumed safe.
  { id: "sethc-normal-launch", bucket: "clean", why: "Someone pressed shift five times at the lock screen. Launching sethc.exe is not replacing it.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Process Create: Image: C:\\Windows\\System32\\sethc.exe CommandLine: sethc.exe ParentImage: C:\\Windows\\System32\\winlogon.exe User: NT AUTHORITY\\SYSTEM` },
  { id: "trustedinstaller-servicing", bucket: "clean", why: "Windows Update replacing a System32 binary through TrustedInstaller — the legitimate version of 'a file appeared in System32'.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: File created: TargetFilename: C:\\Windows\\System32\\notepad.exe Image: C:\\Windows\\servicing\\TrustedInstaller.exe Hashes: SHA256=9b74c98{i}` },
  { id: "driver-load-signed-ms", bucket: "clean", why: "A signed Microsoft storage driver loading at boot. Every Windows machine does dozens of these.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Driver loaded: ImageLoaded: C:\\Windows\\System32\\drivers\\storport.sys Signed: true SignatureStatus: Valid Signature: Microsoft Windows` },
  { id: "driver-load-signed-vendor", bucket: "clean", why: "A signed NVIDIA display driver loading.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Driver loaded: ImageLoaded: C:\\Windows\\System32\\drivers\\nvlddmkm.sys Signed: true SignatureStatus: Valid Signature: NVIDIA Corporation` },
  { id: "exchange-mailbox-move", bucket: "clean", why: "A mailbox migration between databases — an admin operation that is not an export.",
    line: `{"CreationTime":"2026-08-03T12:00:00","Operation":"MailboxMoveRequest","Workload":"Exchange","UserId":"admin@corp.com","Parameters":[{"Name":"Identity","Value":"{user}@corp.com"}]}` },

  // The routine counterparts of the eighth pass. Each of these is the thing the
  // new pattern must NOT confuse itself with: the admin ADDING a firewall rule,
  // the browser talking to a webhook host, one file downloaded, one sign-in, one
  // ping, one post-deploy restart.
  { id: "fw-rule-added", bucket: "clean", why: "An admin adding a firewall exception. EventID 2004 is routine; 2003 (EnableFirewall=No) is not.",
    line: `<13>Aug  3 12:00:00 {host} Microsoft-Windows-Windows Firewall With Advanced Security: EventID=2004 A rule has been added to the Windows Defender Firewall exception list. Rule Name: Corp VPN Profile: Domain` },
  { id: "fw-profile-enabled", bucket: "clean", why: "Group Policy turning the firewall back ON — the same event ID family, the opposite value.",
    line: `<13>Aug  3 12:00:00 {host} Microsoft-Windows-Windows Firewall With Advanced Security: EventID=2003 A Windows Defender Firewall setting in the Domain profile has changed. New Setting: EnableFirewall Value: Yes` },
  { id: "teams-webhook-browser", bucket: "clean", why: "A browser tab talking to a Teams webhook host over CONNECT. Same host, no automation UA, no bulk body.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: 10.0.0.{i} TCP_TUNNEL/200 8200 CONNECT corp.webhook.office.com:443 - HIER_DIRECT/52.113.194.132 user-agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0"` },
  { id: "slack-desktop-traffic", bucket: "clean", why: "The Slack desktop app doing what it does all day.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: 10.0.0.{i} TCP_TUNNEL/200 41200 CONNECT app.slack.com:443 - HIER_DIRECT/52.113.194.132 user-agent="Slack/4.38.125"` },
  { id: "sharepoint-single-download", bucket: "clean", why: "One person opening one document. The bulk rule keys on an ItemCount in the hundreds.",
    line: `{"CreationTime":"2026-08-03T12:00:00","Operation":"FileDownloaded","Workload":"SharePoint","UserId":"{user}@corp.com","SourceFileName":"Q3-plan.pptx","SiteUrl":"https://corp.sharepoint.com/sites/Sales","ItemCount":1}` },
  { id: "entra-interactive-signin", bucket: "clean", why: "An ordinary interactive sign-in with no risk detail — the negative case for the OAuth token rule.",
    line: `{"time":"2026-08-03T12:00:00Z","category":"SignInLogs","properties":{"userPrincipalName":"{user}@corp.com","ipAddress":"10.0.0.{i}","authenticationProtocol":"none","riskDetail":"none","conditionalAccessStatus":"success","isInteractive":true}}` },
  { id: "helpdesk-single-ping", bucket: "clean", why: "Someone pinging one server. A sweep is a counted loop; this is a keystroke.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Process Create: Image: C:\\Windows\\System32\\PING.EXE CommandLine: ping -n 4 fileserver01 User: CORP\\{user}` },
  { id: "systemd-restart-once", bucket: "clean", why: "A service restarted once after a deploy. The crash-loop rule needs the counter in double figures.",
    line: `<14>Aug  3 12:00:00 {host} systemd[1]: nginx.service: Scheduled restart job, restart counter is at 1.` },

  // The routine counterparts of the ninth pass. The MFA one matters most: a user
  // enrolling their own authenticator is a new starter, and the rule that used to
  // be aimed at T1098.005 would have alerted on every one of them.
  { id: "entra-self-mfa-enrol", bucket: "clean", why: "A new starter registering their own authenticator app. Routine every Monday — the rule only wants an ADMIN registering on someone else's account.",
    line: `{"time":"2026-08-03T12:00:00Z","category":"AuditLogs","properties":{"activityDisplayName":"User registered security info","targetResources":[{"userPrincipalName":"{user}@corp.com"}],"additionalDetails":[{"key":"Method","value":"Authenticator App"}],"result":"success"}}` },
  { id: "okta-factor-activate", bucket: "clean", why: "Okta MFA enrollment completing for a user — the opposite of factor deactivation.",
    line: `{"eventType":"user.mfa.factor.activate","actor":{"alternateId":"{user}@corp.com"},"outcome":{"result":"SUCCESS"},"client":{"ipAddress":"10.0.0.{i}"}}` },
  { id: "chrome-webstore-extension", bucket: "clean", why: "An ordinary extension whose update_url is the Chrome Web Store. Every managed machine has several.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Registry value set: TargetObject: HKLM\\SOFTWARE\\Wow6432Node\\Google\\Chrome\\Extensions\\aapbdbdomjkkjkaonfhkkikfgjllcleb\\update_url Details: https://clients2.google.com/service/update2/crx` },
  { id: "usb-keyboard-enumerated", bucket: "clean", why: "A USB keyboard enumerating at boot. USB is not storage.",
    line: `<13>Aug  3 12:00:00 {host} kernel: input: Dell Dell USB Keyboard as /devices/pci0000:00/usb1/1-1/input/input{i}` },
  { id: "exchange-team-email-pdf", bucket: "clean", why: "An internal mail with a PDF to a dozen colleagues — the negative case for internal spearphishing.",
    line: `{"CreationTime":"2026-08-03T12:00:00","Operation":"Send","Workload":"Exchange","UserId":"{user}@corp.com","AttachmentName":"Q3-report.pdf","RecipientCount":12}` },
  { id: "apt-install-ok", bucket: "clean", why: "A package installing normally, signature checks passing silently.",
    line: `<14>Aug  3 12:00:00 {host} apt: Setting up corp-agent (3.2.{i}) ...` },
  { id: "dns-established-domain", bucket: "clean", why: "A query for a domain that has existed for years — the negative case for the newly-registered-domain rule.",
    line: `<14>Aug  3 12:00:00 dns01 named[912]: client 10.0.0.{i}#51234: query: www.microsoft.com IN A + (10.0.0.53)` },
  { id: "nginx-health-200", bucket: "clean", why: "An ordinary health check. The exhaustion rule needs nginx to say it ran out of something.",
    line: `<14>Aug  3 12:00:00 {host} nginx: 10.0.0.{i} - - "GET /health HTTP/1.1" 200 2 "-" "kube-probe/1.29"` },

  // The routine counterparts of the tenth pass. The NTLM one is the important
  // one: a bare "Logon Type 3 + NTLM" rule would alert on half the logons in a
  // Windows estate, so the key length has to be measured against a real one.
  { id: "win-4624-ntlm-share", bucket: "clean", why: "An ordinary NTLM logon to a file share. Key Length 128 — the pass-the-hash signature is Key Length 0.",
    line: `<13>Aug  3 12:00:00 {host} Microsoft-Windows-Security-Auditing: 4624 An account was successfully logged on. Logon Type: 3 Account Name: {user} Logon Process: NtLmSsp Authentication Package: NTLM Key Length: 128 Source Network Address: 10.0.0.{i}` },
  { id: "win-4624-kerberos-net", bucket: "clean", why: "A Kerberos network logon. Key Length is 0 here too, which is why the NTLM package has to be part of the match.",
    line: `<13>Aug  3 12:00:00 {host} Microsoft-Windows-Security-Auditing: 4624 Logon Type: 3 Account Name: {user} Authentication Package: Kerberos Key Length: 0 Source Network Address: 10.0.0.{i}` },
  { id: "printer-driver-install", bucket: "clean", why: "A legitimate printer driver DLL landing under spool\\drivers — the same directory PrintNightmare uses, without the UNC source or the spawned shell.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: File created: Image: C:\\Windows\\System32\\spoolsv.exe TargetFilename: C:\\Windows\\System32\\spool\\drivers\\x64\\3\\New\\hpcu190u.dll` },
  { id: "print-job-completed", bucket: "clean", why: "A document printing. The spooler doing its job.",
    line: `<14>Aug  3 12:00:00 {host} Microsoft-Windows-PrintService: EventID=307 Document {i}, Invoice.pdf owned by {user} was printed on HP-LJ-4th-Floor` },
  { id: "sshd-publickey-login", bucket: "clean", why: "A normal key-based SSH login. Using a key is not adding one.",
    line: `<86>Aug  3 12:00:00 {host} sshd[912]: Accepted publickey for {user} from 10.0.0.{i} port 51234 ssh2: RSA SHA256:9b74c98` },
  { id: "auditd-known-hosts", bucket: "clean", why: "auditd naming a file in .ssh that is not authorized_keys.",
    line: `<86>Aug  3 12:00:00 {host} audispd: type=PATH msg=audit(1754220000.{i}:991): item=0 name="/home/{user}/.ssh/known_hosts" nametype=NORMAL` },

  // The routine counterparts of the eleventh pass. Snapshot rotation is the one
  // that matters: it is the benign source of exactly the API call the mass-
  // deletion rule keys on, which is why that rule excludes the lifecycle
  // manager by name rather than trying to infer intent from volume.
  { id: "aws-dlm-snapshot-rotation", bucket: "clean", why: "AWS Data Lifecycle Manager expiring an old snapshot on schedule. Same API call as a destructive wipe, different caller.",
    line: `{"eventVersion":"1.08","eventSource":"ec2.amazonaws.com","eventName":"DeleteSnapshot","awsRegion":"us-east-1","userIdentity":{"type":"AWSService","invokedBy":"dlm.amazonaws.com","arn":"arn:aws:sts::111122223333:assumed-role/AWSDataLifecycleManagerDefaultRole/DataLifecycleManager"},"requestParameters":{"snapshotId":"snap-0a{i}"}}` },
  { id: "gcp-log-sink-created", bucket: "clean", why: "A platform engineer wiring up a new log sink — the opposite of deleting one.",
    line: `{"protoPayload":{"serviceName":"logging.googleapis.com","methodName":"google.logging.v2.ConfigServiceV2.CreateSink","authenticationInfo":{"principalEmail":"platform@corp.com"},"resourceName":"projects/corp-prod/sinks/analytics-{i}"}}` },
  { id: "aide-library-update", bucket: "clean", why: "An integrity monitor reporting a library changed by a package update. Every patch Tuesday produces hundreds of these.",
    line: `<86>Aug  3 12:00:00 {host} aide: changed file /usr/lib/x86_64-linux-gnu/libssl.so.3  SHA256 was 3f2c81 now 9b74c9{i}` },
  { id: "dd-write-to-file", bucket: "clean", why: "dd writing to a FILE, not a raw disk — making a swapfile. The wiper rule keys on the whole-device target.",
    line: `<86>Aug  3 12:00:00 {host} bash: dd if=/dev/zero of=/var/swapfile bs=1M count=2048` },
  { id: "smartd-temperature", bucket: "clean", why: "SMART reporting a disk temperature change. Names /dev/sda without touching it.",
    line: `<86>Aug  3 12:00:00 {host} smartd: Device: /dev/sda [SAT], SMART Usage Attribute: 194 Temperature_Celsius changed from 30 to 3{i}` },
  { id: "ec2-create-snapshot", bucket: "clean", why: "A snapshot being taken before a maintenance window.",
    line: `{"eventVersion":"1.08","eventSource":"ec2.amazonaws.com","eventName":"CreateSnapshot","userIdentity":{"userName":"{user}"},"requestParameters":{"volumeId":"vol-0dc{i}"}}` },

  // The routine counterparts of the twelfth pass. The two Fortinet lines matter
  // most: a failed VPN login is the single most common line a small business's
  // firewall emits, and the CVE rule sits right next to it.
  { id: "forti-vpn-login-ok", bucket: "clean", why: "A successful SSL VPN login. Same subtype and device as the exploit line, none of the overflow evidence.",
    line: `<190>date=2026-08-03 time=12:00:00 devname="fg-100f" devid="FG100F" type="event" subtype="vpn" level="notice" action="ssl-login-success" user="{user}" remip=10.0.0.{i} tunneltype="ssl-tunnel" msg="SSL VPN tunnel up"` },
  { id: "forti-vpn-login-fail", bucket: "clean", why: "Somebody mistyped their VPN password. Same action= as the exploit line.",
    line: `<190>date=2026-08-03 time=12:00:00 devname="fg-100f" devid="FG100F" type="event" subtype="vpn" level="alert" action="ssl-login-fail" user="{user}" remip=10.0.0.{i} reason="wrong password"` },
  { id: "ivanti-vpn-login-ok", bucket: "clean", why: "An ordinary Ivanti Connect Secure authentication.",
    line: `<14>Aug  3 12:00:00 ics01 ive: pri=5 user={user} realm="Users" roles="Staff" op=login result="Primary authentication successful" src=10.0.0.{i}` },
  { id: "sshd-single-timeout", bucket: "clean", why: "One pre-auth timeout — a laptop that closed its lid. regreSSHion is hundreds of these from one source.",
    line: `<86>Aug  3 12:00:00 {host} sshd[912]: Timeout before authentication for 10.0.0.{i} port 51234` },
  { id: "screenconnect-normal", bucket: "clean", why: "A normal ScreenConnect remote-support session.",
    line: `<14>Aug  3 12:00:00 sc01 nginx: 10.0.0.{i} - - "GET /Script.ashx HTTP/1.1" 200 812 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0"` },
  { id: "elastic-internal-query", bucket: "clean", why: "An application querying its own index with a sane page size.",
    line: `<14>Aug  3 12:00:00 es01 elasticsearch: [o.e.r.RestController] 10.0.0.{i} GET /logs-2026.08.03/_search?size=50 200` },
  { id: "bmc-sensor-poll", bucket: "clean", why: "A BMC reporting sensor readings. Management processors talk constantly.",
    line: `<14>Aug  3 12:00:00 {host} ipmi: sensor reading: Inlet Temp 2{i}C, PSU1 OK, Fan1 4200 RPM` },
  { id: "web-inbound-443", bucket: "clean", why: "The internet reaching a web server on 443 — the whole point of a web server. The exposure rule keys on management ports.",
    line: `<14>Aug  3 12:00:00 fw01 %ASA-6-302013: Built inbound TCP connection 99{i} for outside:203.0.113.9/51234 to inside:10.0.0.9/443` },
  { id: "sysmon-pipe-normal", bucket: "clean", why: "An ordinary Windows named pipe. Every workstation creates dozens.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: EventID=17 Pipe Created: PipeName: \\Winsock2\\CatalogChangeListener-2f4-{i} Image: C:\\Windows\\System32\\svchost.exe` },
  { id: "gcp-compute-insert", bucket: "clean", why: "A GCP instance being created — 'compute' contains the letters p-u-t, which is how a file-upload rule used to fire on it.",
    line: `{"protoPayload":{"serviceName":"compute.googleapis.com","methodName":"v1.compute.instances.insert","authenticationInfo":{"principalEmail":"platform@corp.com"},"resourceName":"projects/corp-prod/zones/us-east1-b/instances/web-{i}"}}` },

  // The routine counterparts of the thirteenth pass.
  { id: "gpupdate-routine", bucket: "clean", why: "A machine refreshing Group Policy. Reading policy is not editing it.",
    line: `<13>Aug  3 12:00:00 {host} Microsoft-Windows-GroupPolicy: EventID=1502 The Group Policy settings for the computer were processed successfully. There were no changes detected since the last successful processing.` },
  { id: "mmc-console-open", bucket: "clean", why: "An admin opening Computer Management. mmc is only interesting when it becomes a parent of a shell.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Process Create: Image: C:\\Windows\\System32\\mmc.exe CommandLine: mmc.exe compmgmt.msc ParentImage: C:\\Windows\\explorer.exe User: CORP\\{user}` },
  { id: "dll-load-system32", bucket: "clean", why: "version.dll loading from System32 — the legitimate copy, loaded thousands of times a day.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Image loaded: ImageLoaded: C:\\Windows\\System32\\version.dll Signed: true SignatureStatus: Valid Image: C:\\Windows\\explorer.exe` },
  { id: "setcap-net-bind", bucket: "clean", why: "A web server package granting itself the right to bind port 80. Every nginx install does this.",
    line: `<86>Aug  3 12:00:00 {host} apt: setcap cap_net_bind_service+ep /usr/sbin/nginx` },
  { id: "msiexec-local-install", bucket: "clean", why: "An MSI installing from Program Files. The remote-package case is the one that matters.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Process Create: Image: C:\\Windows\\System32\\msiexec.exe CommandLine: msiexec.exe /i "C:\\Program Files\\Vendor\\setup{i}.msi" /qn` },
  { id: "ec2-home-region-launch", bucket: "clean", why: "An instance launched where the company actually operates.",
    line: `{"eventVersion":"1.08","eventSource":"ec2.amazonaws.com","eventName":"RunInstances","awsRegion":"eu-west-2","userIdentity":{"userName":"{user}"},"requestParameters":{"instanceType":"t3.medium","maxCount":{i}}}` },

  // The routine counterparts of the fourteenth pass — the same cloud APIs doing
  // the harmless thing, so the source/category scoping is measured rather than
  // assumed.
  { id: "gcp-viewer-role-granted", bucket: "clean", why: "A viewer role granted through the same setIamPolicy call. Only the primitive roles (owner/editor) are the finding.",
    line: `{"protoPayload":{"serviceName":"cloudresourcemanager.googleapis.com","methodName":"SetIamPolicy","authenticationInfo":{"principalEmail":"platform@corp.com"},"serviceData":{"policyDelta":{"bindingDeltas":[{"action":"ADD","role":"roles/viewer","member":"user:{user}@corp.com"}]}}}}` },
  { id: "gcp-firewall-scoped", bucket: "clean", why: "A firewall rule scoped to the office range — the same API, a real source range.",
    line: `{"protoPayload":{"serviceName":"compute.googleapis.com","methodName":"v1.compute.firewalls.insert","authenticationInfo":{"principalEmail":"platform@corp.com"},"request":{"name":"office-https-{i}","sourceRanges":["203.0.113.0/24"],"allowed":[{"IPProtocol":"tcp","ports":["443"]}]}}}` },
  { id: "entra-nonprivileged-role", bucket: "clean", why: "Somebody given Reports Reader. Role assignment is routine; the role is what matters.",
    line: `{"time":"2026-08-03T12:00:00Z","category":"AuditLogs","properties":{"activityDisplayName":"Add member to role","targetResources":[{"userPrincipalName":"{user}@corp.com","modifiedProperties":[{"displayName":"Role.DisplayName","newValue":"\\"Reports Reader\\""}]}]}}` },
  { id: "o365-single-delete", bucket: "clean", why: "One message deleted. Mass deletion is the finding, not deletion.",
    line: `{"CreationTime":"2026-08-03T12:00:00","Operation":"SoftDelete","Workload":"Exchange","UserId":"{user}@corp.com","AffectedItems":[{"Subject":"Newsletter {i}"}],"ItemCount":1}` },

  { id: "rds-snapshot-unpublish", bucket: "clean", why: "The REMEDIATION for a public RDS snapshot — revoking the 'all' grant. 'AWS RDS Snapshot Made Public' used to fire on this identically to the grant, so fixing the exposure paged the person who fixed it.",
    line: `{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","userName":"secops"},"eventSource":"rds.amazonaws.com","eventName":"ModifyDBSnapshotAttribute","sourceIPAddress":"10.0.0.{i}","requestParameters":{"dBSnapshotIdentifier":"prod-db-snap","attributeName":"restore","valuesToRemove":["all"]},"eventType":"AwsApiCall"}` },
  { id: "rds-snapshot-unshare", bucket: "clean", why: "Withdrawing a partner account's access to a snapshot — the same event name as the grant, distinguished only by valuesToRemove.",
    line: `{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","userName":"secops"},"eventSource":"rds.amazonaws.com","eventName":"ModifyDBSnapshotAttribute","sourceIPAddress":"10.0.0.{i}","requestParameters":{"dBSnapshotIdentifier":"reporting-snap","attributeName":"restore","valuesToRemove":["999988887777"]},"eventType":"AwsApiCall"}` },
  { id: "accessibility-binary-read", bucket: "clean", why: "sethc.exe being LOADED, which happens whenever anyone touches Shift five times. The backdoor is the binary being WRITTEN, so a rule keying on any mention of it would fire here.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: EventID=7 Image loaded: ImageLoaded: C:\\Windows\\System32\\sethc.exe Signed: true SignatureStatus: Valid Image: C:\\Windows\\System32\\winlogon.exe` },
  { id: "edr-agent-upgrade-restart", bucket: "clean", why: "The EDR agent's own installer cycling its service during a version upgrade — the same service name a tamper rule keys on, stopped for a legitimate reason.",
    line: `<14>Aug  3 12:00:00 {host} msiexec: product=CrowdStrike Windows Sensor upgrade 7.11.1{i} -> 7.12.0 service CSFalconService restarting by TrustedInstaller` },
  { id: "k8s-webhook-list", bucket: "clean", why: "A controller listing admission webhook configurations. Reading them is what every reconcile loop does; deleting them is the attack.",
    line: `{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"list","user":{"username":"system:serviceaccount:kube-system:controller-manager"},"objectRef":{"resource":"validatingwebhookconfigurations"},"responseStatus":{"code":200},"sourceIPs":["10.0.0.{i}"]}` },
  { id: "sysmon-lsass-granted-access", bucket: "clean", why: "A Sysmon ProcessAccess with GrantedAccess — the field whose name contains the letters g-r-a-n-t, which is how a database GRANT rule used to raise a critical alert on Windows events.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: EventID=10 ProcessAccess: SourceImage: C:\\Program Files\\Windows Defender\\MsMpEng.exe TargetImage: C:\\Windows\\System32\\svchost.exe GrantedAccess: 0x1000 User: NT AUTHORITY\\SYSTEM CallTrace: 10.0.0.{i}` },
  { id: "mysql-grant-select", bucket: "clean", why: "Granting read access on one reporting schema — routine onboarding. The privilege-escalation rule keys on ALL PRIVILEGES / SUPERUSER / sysadmin, not on the word GRANT.",
    line: `<14>Aug  3 12:00:00 db0{i} mysqld: Query GRANT SELECT, SHOW VIEW ON reporting.* TO 'analyst'@'10.0.0.%'` },

  // The routine counterparts of the fifteenth pass.
  { id: "github-browse", bucket: "clean", why: "A developer with a browser open on github.com. The dead-drop rule needs an automation user-agent on a raw gist.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: 10.0.0.{i} TCP_TUNNEL/200 41200 CONNECT github.com:443 - HIER_DIRECT/140.82.121.4 user-agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0"` },
  { id: "git-clone-https", bucket: "clean", why: "A git clone over HTTPS — the git user-agent, not a scripting one.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: 10.0.0.{i} TCP_MISS/200 8120 GET https://github.com/corp/app.git/info/refs?service=git-upload-pack - HIER_DIRECT/140.82.121.4 user-agent="git/2.43.0"` },
  { id: "lambda-invoke", bucket: "clean", why: "A Lambda being invoked, which is what Lambdas are for. Only code and permission changes are the finding.",
    line: `{"eventVersion":"1.08","eventSource":"lambda.amazonaws.com","eventName":"Invoke","awsRegion":"eu-west-2","userIdentity":{"userName":"{user}"},"requestParameters":{"functionName":"prod-auth-handler-{i}"}}` },
  { id: "mailbox-permission-removed", bucket: "clean", why: "A leaver's mailbox access being revoked. Revoking is not granting.",
    line: `{"CreationTime":"2026-08-03T12:00:00","Operation":"Remove-MailboxPermission","Workload":"Exchange","UserId":"admin@corp.com","Parameters":[{"Name":"Identity","Value":"ceo@corp.com"},{"Name":"User","Value":"{user}"},{"Name":"AccessRights","Value":"FullAccess"}]}` },
  { id: "cdn-low-ttl-single-a", bucket: "clean", why: "A CDN with a 60-second TTL and ONE address. Low TTL alone is not fast flux — the count is.",
    line: `<14>Aug  3 12:00:00 dns01 named[912]: client 10.0.0.{i}#51234: query: assets.example.com IN A + (10.0.0.53) TTL=60 answer 203.0.113.10` },
  { id: "jsdelivr-cdn", bucket: "clean", why: "A public CDN lookup — not a dynamic-DNS provider.",
    line: `<14>Aug  3 12:00:00 dns01 named[912]: client 10.0.0.{i}#51234: query: cdn.jsdelivr.net IN A + (10.0.0.53)` },
  { id: "registry-query-run-key", bucket: "clean", why: "Reading the Run key, not writing it. Sysmon distinguishes 'value queried' from 'value set'.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Registry value queried: TargetObject: HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run Image: C:\\Windows\\System32\\svchost.exe` },

  { id: "auditd-shadow-read-by-root", bucket: "policy", why: "Root reading /etc/shadow — what every password-policy audit and backup does. It is NOT a web path-traversal attack, which is how 'Path Traversal Attack' used to report it.",
    line: `<85>Aug  3 12:00:00 {host} auditd: type=SYSCALL msg=audit(1754913960.1:4{i}): arch=c000003e syscall=257 success=yes exe="/usr/bin/cat" comm="cat" name="/etc/shadow" uid=0 auid=0 key="shadow_read"` },
  { id: "systemd-unit-started", bucket: "clean", why: "systemd starting a service that already exists. The persistence signal is a unit FILE being written, not a unit being started.",
    line: `<85>Aug  3 12:00:00 {host} systemd[1]: Started nginx.service - A high performance web server (pid 4{i}12)` },
  { id: "sudo-routine-command", bucket: "policy", why: "An admin running a command under sudo. The rule keys on /etc/sudoers being WRITTEN, not on sudo being used.",
    line: `<85>Aug  3 12:00:00 {host} sudo: alice : TTY=pts/{i} ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx` },
  // ── Sixteenth pass: the routine traffic the folded rules used to accuse ─────
  { id: "temp-dll-signed-installer", bucket: "clean", why: "A SIGNED DLL loaded out of a Temp directory — what every installer on earth does. The reflective-injection rule read `ImageLoaded.*\\Temp\\.*\\.dll` and called this a CRITICAL injection.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: EventID=7 Image loaded: ImageLoaded: C:\\Users\\{user}\\AppData\\Local\\Temp\\chrome_installer_{i}\\setup.dll Signed: true SignatureStatus: Valid Image: C:\\Users\\{user}\\Downloads\\ChromeSetup.exe` },
  { id: "azure-signin-foreign-country", bucket: "clean", why: "An ordinary successful Azure sign-in from abroad. The MFA-registration rule keyed on `countryOrRegion.*RU` alone, so a salesperson in Moscow raised 'MFA Method Registered from Suspicious Location' — an alert about an event that did not happen.",
    line: `{"category":"SignInLogs","operationName":"Sign-in activity","userPrincipalName":"{user}@corp.com","location":{"countryOrRegion":"RU","city":"Moscow"},"appDisplayName":"Office 365","status":{"errorCode":0},"ipAddress":"203.0.113.{i}"}` },
  { id: "setcap-tcpdump-netraw", bucket: "clean", why: "`cap_net_raw+eip` on tcpdump — set by the package's own postinst on every install. The retired capabilities twin read `setcap.*CAP_NET_RAW` with no scoping and raised a high on install day.",
    line: `<85>Aug  3 12:00:00 {host} dpkg: postinst tcpdump: setcap cap_net_raw,cap_net_admin+eip /usr/bin/tcpdump (run {i})` },
  { id: "gcp-firewall-office-scoped", bucket: "clean", why: "A firewall rule created for the office range. 'Opened' means opened to somewhere — a correctly scoped rule is the routine case.",
    line: `{"protoPayload":{"methodName":"v1.compute.firewalls.insert","authenticationInfo":{"principalEmail":"platform@corp.com"},"request":{"sourceRanges":["203.0.113.{i}/32"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}},"resource":{"type":"gce_firewall_rule"}}` },
  { id: "gcp-firewall-deleted", bucket: "clean", why: "A firewall rule being removed. Deleting a rule is not opening one.",
    line: `{"protoPayload":{"methodName":"v1.compute.firewalls.delete","resourceName":"projects/p/global/firewalls/legacy-{i}"},"resource":{"type":"gce_firewall_rule"}}` },
  { id: "gcp-sa-key-deleted", bucket: "clean", why: "A service-account key being revoked during rotation — the opposite of the finding.",
    line: `{"protoPayload":{"methodName":"google.iam.admin.v1.DeleteServiceAccountKey","authenticationInfo":{"principalEmail":"platform@corp.com"},"resourceName":"projects/p/serviceAccounts/sa-{i}@p.iam.gserviceaccount.com/keys/abc"}}` },
  { id: "sethc-serviced-by-trustedinstaller", bucket: "clean", why: "Windows servicing rewriting sethc.exe during a cumulative update. The binary really is replaced; the replacer is TrustedInstaller.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: EventID=11 FileCreate: TargetFilename: C:\\Windows\\System32\\sethc.exe Image: C:\\Windows\\WinSxS\\amd64_microsoft-windows-s..{i}\\TrustedInstaller.exe User: NT AUTHORITY\\SYSTEM` },
  { id: "ec2-runinstances-home-region", bucket: "clean", why: "An autoscaling group launching an instance in the home region — continuous on a normal account, and the reason the AWS region twin measured 100/100 on the false-positive bench before it was scoped.",
    line: `{"eventVersion":"1.08","eventSource":"ec2.amazonaws.com","eventName":"RunInstances","awsRegion":"eu-west-2","userIdentity":{"type":"AssumedRole","userName":"asg-{i}"},"requestParameters":{"instanceType":"t3.medium"}}` },
  // ── Seventeenth pass: what the folded families used to accuse ──────────────
  { id: "file-rename-ordinary", bucket: "clean", why: "Somebody saving a spreadsheet. The ransomware rule's pattern started `file.*rename`, so this raised a CRITICAL ransomware alert on a file being renamed.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: EventID=11 FileCreate: TargetFilename: D:\\share\\finance\\Q3-report-final-v{i}.xlsx Image: C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE User: CORP\\{user}` },
  { id: "locale-charset-enc", bucket: "clean", why: "A locale message containing the three letters '.enc'. The ransomware rule carried a bare `\\.enc` alternative, so this was a CRITICAL alert about an application starting up.",
    line: `<14>Aug  3 12:00:00 app0{i} python: loaded module charset.enc for locale en_GB, 41 codecs registered` },
  { id: "kerberos-4768-aes-preauth", bucket: "clean", why: "An ordinary Kerberos TGT request: AES encryption, pre-authentication performed. The AS-REP rules bridged with `.*`, so `4768.*0x17` could pair a normal ticket with an unrelated 0x17 elsewhere in the line.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: EventID=4768 A Kerberos authentication ticket (TGT) was requested. Account Name: {user} Ticket Encryption Type: 0x12 Pre-Authentication Type: 2 Result Code: 0x0 Client Address: 10.0.0.{i}` },
  { id: "nginx-chunked-upload", bucket: "clean", why: "A chunked upload — one length header, no disagreement. Smuggling is the two headers CONFLICTING on one request.",
    line: `<14>Aug  3 12:00:00 web01 nginx: 10.0.0.{i} - - "POST /upload HTTP/1.1" 201 0 "-" "curl/8.5.0" Transfer-Encoding: chunked` },
  { id: "snmp-routine-poll", bucket: "clean", why: "The monitoring system polling a switch every minute. The rules keyed on the word 'brute'; the observable is the authentication FAILURE, which this is not.",
    line: `<30>Aug  3 12:00:00 sw0{i} snmpd[812]: Connection from UDP: [10.0.0.20]:41234->[10.0.0.1]:161 GET 1.3.6.1.2.1.1.3.0` },
  { id: "relative-redirect", bucket: "clean", why: "A login redirect back to a path on the same site — the normal case. An open redirect is one that leaves the site.",
    line: `<14>Aug  3 12:00:00 web01 nginx: 10.0.0.{i} - - "GET /login?next=/dashboard HTTP/1.1" 302 0 "-" "Mozilla/5.0"` },
  { id: "graphql-ordinary-query", bucket: "clean", why: "An application asking GraphQL for a user record. Introspection is `__schema`, not any POST to /graphql.",
    line: `<14>Aug  3 12:00:00 api01 nginx: 10.0.0.{i} "POST /graphql HTTP/1.1" 200 812 body={"query":"{ user(id: 41) { name email } }"}` },
  { id: "llm-ordinary-prompt", bucket: "clean", why: "A prompt that mentions the word 'instructions'. Writing installation instructions is not a prompt injection.",
    line: `{"tenant":"acme","model":"gpt-4o","user":"{user}","prompt":"Write installation instructions for the new VPN client, step {i}","blocked":false}` },
  { id: "zoom-recording-stopped", bucket: "clean", why: "A meeting recording being stopped. One of the two privileged-session rules had no vendor scoping at all, so this was a Defense Evasion alert.",
    line: `<14>Aug  3 12:00:00 app0{i} zoom: meeting 4129{i} recording stopped by host {user}@corp.com` },
  { id: "guardduty-low-severity", bucket: "clean", why: "A severity-2 port-probe finding. One of the two GuardDuty rules had no finding scope — source plus level error — so every GuardDuty error was a high alert.",
    line: `{"schemaVersion":"2.0","type":"Recon:EC2/PortProbeUnprotectedPort","severity":2,"service":{"serviceName":"guardduty","count":{i}},"resource":{"instanceDetails":{"instanceId":"i-04{i}"}}}` },
  { id: "defender-low-alert", bucket: "clean", why: "A low-severity Defender alert. The rule is the HIGH-severity one; severity is a field, not a mood.",
    line: `{"AlertName":"Anomalous sign-in properties","AlertSeverity":"Low","ProductName":"Microsoft Defender for Cloud","CompromisedEntity":"vm-dev-{i}"}` },
  { id: "wireguard-full-tunnel", bucket: "clean", why: "A WireGuard peer routing everything through the VPN — a FULL tunnel, the compliant configuration. The old rule read `AllowedIPs.*0.0.0.0.*split`, which had it backwards.",
    line: `<14>Aug  3 12:00:00 vpn01 wg: peer {user} AllowedIPs = 0.0.0.0/0, ::/0 endpoint 203.0.113.{i}:51820` },
  { id: "modern-tls-handshake", bucket: "clean", why: "A TLS 1.3 handshake with AES-GCM. The weak-crypto rule used to read `MD5.*signature` and `RSA.*512` with unbounded bridges.",
    line: `<14>Aug  3 12:00:00 lb01 haproxy: SSL handshake with 10.0.0.{i} negotiated TLS_AES_256_GCM_SHA384 on TLSv1.3` },
  { id: "md5sum-package-check", bucket: "clean", why: "A checksum being computed on a downloaded package. Using MD5 to verify a download is not negotiating MD5 in a cipher suite.",
    line: `<86>Aug  3 12:00:00 {host} bash: md5sum /var/cache/apt/archives/nginx_1.2{i}.deb` },
  { id: "postgres-single-row-query", bucket: "clean", why: "An ordinary parameterised SELECT. Bulk export is the dump tool, a file write, or a five-figure row count.",
    line: `<14>Aug  3 12:00:00 db02 postgres[4412]: statement: SELECT id, name FROM customers WHERE id = {i}` },
  { id: "doh-browser-normal", bucket: "clean", why: "Firefox resolving names over DNS-over-HTTPS, which it does by default. The DNS-tunnel rule needs the tunnel or exfil wording beside DoH, not merely a CONNECT to a DoH resolver.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: 10.0.0.{i} TCP_TUNNEL/200 41200 CONNECT cloudflare-dns.com:443 - HIER_DIRECT/104.16.248.249 user-agent="Mozilla/5.0 Firefox/128.0"` },
  { id: "firewall-epoch-and-bytes-out", bucket: "clean", why: "A firewall session-end carrying an epoch timestamp and a small byte count. The retired outbound-transfer twin ANDed 'bytes out' with a bare [0-9]{8,}, and an epoch timestamp is ten digits, so every one of these was a HIGH exfiltration alert.",
    line: `<134>Aug  3 12:00:00 fw01 pan: SESSION_END time=1754913960 src=10.0.0.{i} dst=203.0.113.9 bytes out 8120 app=ssl action=allow` },
  { id: "firewall-session-id-eight-digits", bucket: "clean", why: "An eight-digit session id on a 412-byte DNS lookup — the other half of the same defect.",
    line: `<134>Aug  3 12:00:00 fw01 pan: SESSION_END sessionid=4129188{i} src=10.0.0.{i} dst=8.8.8.8 sent bytes 412 app=dns action=allow` },
  { id: "aspnet-form-post", bucket: "clean", why: "An ordinary ASP.NET login form submitting. The malicious-extension rule read `POST` within 80 characters of `.aspx`, so every form submission on every intranet raised a HIGH malware alert.",
    line: `<14>Aug  3 12:00:00 web01 iis: 10.0.0.{i} - - "POST /Account/Login.aspx HTTP/1.1" 302 0 "https://intranet.corp/Default.aspx" "Mozilla/5.0 (Windows NT 10.0) Chrome/126.0"` },
  { id: "jsp-form-post", bucket: "clean", why: "The same defect on the Java side — a POST to a .jsp page is a form, not an upload.",
    line: `<14>Aug  3 12:00:00 web01 tomcat: 10.0.0.{i} "POST /app/order.jsp HTTP/1.1" 200 41{i}0 "Mozilla/5.0 Firefox/128.0"` },
  { id: "pdf-multipart-upload", bucket: "clean", why: "Somebody attaching an invoice. The rule keys on the executable and script extensions, not on uploading being possible.",
    line: `<14>Aug  3 12:00:00 web01 nginx: 10.0.0.{i} "POST /upload HTTP/1.1" 201 12 content-type="multipart/form-data; boundary=x" filename="invoice-{i}.pdf" size=41209` },
  // ── Nineteenth pass: what the whole-record conjunctions used to accuse ─────
  { id: "chrome-ua-with-winrm", bucket: "clean", why: "A favicon 404 with a Chrome user-agent, logged beside a WinRM shell creation. The zero-day rule was TWO whole-record conditions — a browser name anywhere AND a shell name anywhere — so any record containing both was a CRITICAL exploit.",
    line: `10.0.0.{i} - - [03/Aug/2026:12:00:00 +0000] "GET /favicon.ico HTTP/1.1" 404 162 "-" "Mozilla/5.0 Chrome/126.0" 91 Creating WSMan shell on server with ResourceUri http://schemas.microsoft.com/powershell/Microsoft.PowerShell` },
  { id: "mcp-file-uri-read", bucket: "clean", why: "An agent reading a local document by file:// URI. The SSRF rule read 'localhost or file:// within 200 characters of the letters uri', which this satisfies twice over.",
    line: `[AI] provider=mcp operation=resource_read principal=rag-agent resource=fs-mcp method=resources/read uri=file:///srv/docs/handbook-{i}.md outcome=success` },
  { id: "nginx-localhost-healthz", bucket: "clean", why: "A kubelet probing /healthz from loopback. A request FROM 127.0.0.1 is not a request TO it.",
    line: `<14>Aug  3 12:00:00 web01 nginx: 127.0.0.1 - - "GET /healthz HTTP/1.1" 200 2 "-" "kube-probe/1.2{i}"` },
  { id: "zoom-participant-numeric-id", bucket: "clean", why: "A meeting id. The PCI rule read `PAN.*in.*log`, and the letters p-a-n sit inside 'participant_joined', so a standup raised a CRITICAL cardholder-data alert.",
    line: `Zoom meeting.participant_joined meeting=89123{i} topic="Weekly standup" user=alice@corp.com recording=false region=eu` },
  { id: "asa-flow-source-port-4625", bucket: "clean", why: "An outbound flow whose SOURCE PORT is 4625 — the number of the Windows failed-logon event. A firewall writes thousands of ephemeral ports an hour.",
    line: `<134>Aug  3 12:00:00 fw01 %ASA-6-302013: Built outbound TCP connection 7 for outside:52.113.194.132/443 to inside:10.0.0.{i}/4625` },
  { id: "internet-url-with-user-field", bucket: "clean", why: "A proxy record containing the letters 'net' and, later, 'user='. The drive-enumeration rule read `net.*use`, which matched thirty-three different pairs of benign records.",
    line: `<14>Aug  3 12:00:00 proxy01 squid: 10.0.0.{i} TCP_MISS/200 8120 GET https://internet.example.com/docs - HIER_DIRECT/93.184.216.34 user=alice` },
  { id: "sudo-with-command-field", bucket: "clean", why: "A routine sudo record. Every one of them carries `COMMAND=`, and the webshell rule read `POST.*command=` with no bound between the two.",
    line: `<85>Aug  3 12:00:00 {host} sudo: {user} : TTY=pts/{i} ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx` },
  { id: "windows-hello-keycredential", bucket: "clean", why: "A Windows Hello enrolment writing msDS-KeyCredentialLink. The admin-group rule read the word 'added' and, two hundred characters later, the word 'root'.",
    line: `<13>Aug  3 12:00:00 DC01 Microsoft-Windows-Security-Auditing: 5136 A directory service object was modified. Object DN: CN={user},CN=Users,DC=corp,DC=local Attribute LDAP Display Name: msDS-KeyCredentialLink Operation Type: Value Added Subject Account Name: {user} id={i}` },
  // ── Twentieth pass: the traffic the verdict-word rewrites must not accuse ──
  { id: "apt-remove-firmware", bucket: "clean", why: "A package being removed. The security-tool rule was a product word ANYWHERE and a stop word ANYWHERE, and 'linux-firmware-image' carries one while 'Removing' carries the other.",
    line: `<85>Aug  3 12:00:00 {host} apt: Removing linux-firmware-image (5.15.0-9{i}) ...` },
  { id: "firewall-rule-removed", bucket: "clean", why: "An admin tidying a firewall policy. 'firewall' plus 'removed' is not a security tool being disabled.",
    line: `<134>Aug  3 12:00:00 fw01 pan: admin removed firewall rule allow-office-{i} from vsys1 by {user}` },
  { id: "net-stop-spooler", bucket: "clean", why: "Restarting the print spooler, which every helpdesk does. The service being stopped has to be a security or backup product.",
    line: `<13>Aug  3 12:00:00 {host} Sysmon: Process Create: CommandLine: net stop spooler ParentImage: C:\\Windows\\System32\\cmd.exe User: CORP\\{user}` },
  { id: "sensitive-file-business-hours", bucket: "clean", why: "A finance user opening a confidential spreadsheet at 11am. The rule is named 'After Business Hours' and used to fire regardless of the hour, so the alert title contradicted the timestamp beside it.",
    line: `<85>Aug  3 11:0{i}:00 fs01 smbd: user {user} opened /finance/confidential/forecast-2026.xlsx from 10.0.0.{i}` },
  { id: "thunderbolt-dock-authorized", bucket: "clean", why: "A laptop docking. The DMA rule needs protection to be off, IOMMU disabled, or the device to appear at the lock screen.",
    line: `<13>Aug  3 12:00:00 {host} kernel: thunderbolt 0-{i}: new device found, Dell WD19TB dock, authorized by user, security level=user` },
  { id: "wlc-ap-joined", bucket: "clean", why: "An access point joining its controller — the routine wireless event. The rogue rule needs the controller's own rogue classification.",
    line: `<14>Aug  3 12:00:00 wlc01 Cisco: AP AP-3rd-Floor-{i} joined controller, channel 11, clients 14, SSID CORP-WIFI` },
  { id: "nessus-scheduled-scan", bucket: "clean", why: "The monthly authorised vulnerability scan. The exploitation-framework rule keys on the offensive tool, not on scanning happening.",
    line: `<14>Aug  3 12:00:00 scan01 nessus: scan policy "Monthly Credentialed" completed on 10.0.0.0/24, {i} hosts, 0 critical` },
  { id: "ml-routine-inference", bucket: "clean", why: "A classifier scoring records normally. The adversarial rule needs a named method, a perturbation, or a confidence collapse.",
    line: `<14>Aug  3 12:00:00 ml01 svc: classifier fraud-v3 scored 412{i} records, mean confidence 0.94, latency 12ms` },
  { id: "trading-order-filled", bucket: "clean", why: "An order filling. The manipulation rule needs a strategy or risk limit to be changed, not a trade to happen.",
    line: `<14>Aug  3 12:00:00 trade01 app: order 4120{i} filled 100 shares at 41.20 by strategy mm-eu-01` },

  // ── Decoys for the duplicate-fold pass (2.1028.0) ──────────────────────────
  // Every one of these is a line a narrowed rule used to fire on. They are the
  // reason the narrowing happened, so they belong in the corpus permanently.
  { id: "migration-drop-table", bucket: "policy", why: "A scheduled schema migration dropping a legacy table. \"Database - Bulk DELETE or DROP Statement\" fires here and is right to: on one statement nothing distinguishes a planned migration from a destructive wipe, so this is a tuning choice, not a defect. It is a decoy because the SQL-INJECTION rule also used to fire on it, via a bare `DROP.{0,10}TABLE` branch — a planned schema change is not an injection, and that branch is gone. The injection signature is the statement terminator that precedes it, `; DROP TABLE`.",
    line: `<86>Aug 19 09:0{i}:00 db01 postgres[4410]: LOG: statement: DROP TABLE legacy_sessions_2024; user=migrator db=prod application_name=flyway` },
  { id: "tcp-connection-refused", bucket: "clean", why: "A closed port refusing one connection — what every health check and mistyped hostname produces. The port-scan rule counted this as a scan.",
    line: `<134>Aug 19 09:0{i}:00 fw01 kernel: TCP connection refused from 10.0.0.{i} to 10.0.0.5 port 8443` },
  { id: "lb-connection-reset", bucket: "clean", why: "A load balancer resetting an idle upstream connection. Same rule, same defect: normal TCP is not reconnaissance.",
    line: `<14>Aug 19 09:0{i}:00 lb01 nginx: upstream connection reset by peer while reading response header from upstream 10.0.0.{i}:8080` },
  { id: "tsql-exec-procedure", bucket: "clean", why: "An ordinary stored-procedure call. The SQL-injection rule matched bare `EXEC(`; it now needs the dynamic-SQL argument that makes EXEC an injection primitive.",
    line: `<14>Aug 19 09:0{i}:00 db01 mssql: EXEC (dbo.RebuildIndexes) completed in 41{i}ms, login=svc_maint` },
  { id: "nessus-credentialed-audit", bucket: "clean", why: "An authorised scanner naming itself in its own log. The scanner rule needs an offensive tool name, not the word scan.",
    line: `<14>Aug 19 09:0{i}:00 scan01 nessus: credentialed scan of 10.0.0.0/24 finished, {i} hosts, plugin set 2026.08` },
  { id: "ehr-client-update", bucket: "clean", why: "The EHR client patching itself. The PHI rule matches chart ACCESS and counts distinct records; a version string is neither.",
    line: `<14>Aug 19 09:0{i}:00 ehr01 Epic Hyperspace: client updated to 2026.2 build 41{i} on WS-RAD-0{i}` },
  { id: "ad-user-lookup-helpdesk", bucket: "clean", why: "A help-desk agent looking up one account. `LDAP.*query` and bare Get-ADUser used to page on this; AD enumeration now needs a filter, a bulk read or a named collector.",
    line: `<13>Aug 19 09:0{i}:00 DC01 PowerShell: Get-ADUser jdoe{i} -Properties Department by CORP\\helpdesk` },
  { id: "ad-account-rename", bucket: "clean", why: "A 4738 account change with nothing to do with delegation. The delegation rule now needs the attribute or the UAC flag within bounded distance.",
    line: `<13>Aug 19 09:0{i}:00 DC01 Microsoft-Windows-Security-Auditing: 4738 A user account was changed. Account Name: jdoe{i} Display Name: Jane Doe changed by CORP\\helpdesk` },

  // ── Decoys for the second duplicate-cluster pass (2.1033.0) ────────────────
  { id: "cloudtrail-console-success", bucket: "clean", why: "A successful console login. The failure rule keys on responseElements.ConsoleLogin = Failure, which is the field CloudTrail actually writes.",
    line: `{"eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","userIdentity":{"userName":"user{i}"},"sourceIPAddress":"10.0.0.{i}","responseElements":{"ConsoleLogin":"Success"}}` },
  { id: "postgres-auth-ok", bucket: "clean", why: "A normal database connection. The brute-force rule now needs a real engine's authentication-failure string, not `sa.*login.*fail` bridged across the record.",
    line: `<86>Aug 19 10:0{i}:00 db01 postgres[44{i}]: LOG: connection authorized: user=app database=prod SSL=on` },
  { id: "k8s-get-pods", bucket: "clean", why: "A routine read against the API server. The RBAC rules need a binding to cluster-admin or a wildcard grant.",
    line: `{"kind":"Event","verb":"get","objectRef":{"resource":"pods","namespace":"default","name":"web-{i}"},"user":{"username":"system:serviceaccount:default:reader"}}` },
  { id: "tls-pinning-enforced", bucket: "clean", why: "Pinning working as designed. The bypass rule keys on the unpinning TOOLS — Frida, objection, SSL Kill Switch — not on the word pinning.",
    line: `<14>Aug 19 10:0{i}:00 app01 mobile: TLS certificate validated for api.corp.com, pinning enforced, session {i}` },
  { id: "container-unprivileged-start", bucket: "clean", why: "A container starting normally. The escape rule needs a CVE, a namespace break-out primitive, or release_agent — not the word container near the word escape.",
    line: `<13>Aug 19 10:0{i}:00 node01 kubelet: container web-{i} started, securityContext.privileged=false, runtime containerd 1.7` },
  { id: "mfa-enrollment", bucket: "clean", why: "A user enrolling in MFA. `FAILURE.*MFA` used to fire on any CloudTrail login failure carrying additionalEventData.MFAUsed — a failed password is not an MFA bypass.",
    line: `<14>Aug 19 10:0{i}:00 okta01 okta: MFA factor enrolled for user{i} via Okta Verify, policy Default` },
  { id: "git-readme-created", bucket: "clean", why: "A repository checkout writing README.md. The ransom-note rule used unescaped dots as wildcards; it now needs a decrypt/recover instruction filename.",
    line: `<13>Aug 19 10:0{i}:00 WS0{i} Sysmon: File created: TargetFilename: C:\\repo\\README.md Image: C:\\Program Files\\Git\\git.exe` },

  // ── Decoys for the substring-collision pass (2.1036.0) ─────────────────────
  // Every one buries a rule's own token inside an identifier — the shape that
  // made ten rules fire on ordinary traffic.
  { id: "ticket-id-esc-prefix", bucket: "clean", why: "A help-desk ticket whose id starts ESC. `\\bESC8` had no trailing boundary and matched ESC81042 at CRITICAL.",
    line: `<14>Aug 19 11:0{i}:00 app01 svc: ticket ESC8{i}042 escalated to tier 2 by agent jdoe` },
  { id: "ticket-id-apt-prefix", bucket: "clean", why: "A ticket id beginning APT28. The threat-actor rule matched it at CRITICAL.",
    line: `<14>Aug 19 11:0{i}:00 app01 svc: ticket APT28{i}042 assigned to queue Facilities` },
  { id: "export-avmlist-csv", bucket: "clean", why: "An asset-inventory export. `\\bavml` matched inside avmlist-2026.csv.",
    line: `<85>Aug 19 11:0{i}:00 lnx01 bash: mv /data/exports/avmlist-202{i}.csv /archive/` },
  { id: "etl-msf-mapping-file", bucket: "clean", why: "An ETL mapping file. `\\bmsf\\d?\\b` matched msf-mapping.yaml — both boundaries hold against / and -.",
    line: `<85>Aug 19 11:0{i}:00 build01 bash: cp /opt/etl/transforms/msf-mapping-{i}.yaml /etc/etl/` },
  { id: "ssrf-training-deck", bucket: "clean", why: "A security-awareness deck. A bare `\\bSSRF\\b` matched the filename at CRITICAL; the rule now needs a verdict context.",
    line: `<14>Aug 19 11:0{i}:00 fs01 smbd: user jdoe opened /docs/training/ssrf-and-xxe-slides-{i}.pdf` },
  { id: "msft-connect-test", bucket: "clean", why: "Windows' own connectivity probe, resolved constantly by every estate. The long-label DGA rule's bar was 15 and msftconnecttest is exactly 15.",
    line: `<14>Aug 19 11:0{i}:00 dns01 named: client 10.0.0.{i} query: www.msftconnecttest.com IN A` },
  { id: "google-user-content", bucket: "clean", why: "A CDN hostname 17 characters long — no length bar a real DGA label also clears can exclude it, which is why the rule names it outright.",
    line: `<14>Aug 19 11:0{i}:00 dns01 named: client 10.0.0.{i} query: lh3.googleusercontent.com IN A` },
  { id: "webpack-bundle-asset", bucket: "clean", why: "A bundled front-end asset. `mshta.*http` matched wmshtabundle.min.js followed by any URL on the line.",
    line: `<14>Aug 19 11:0{i}:00 web01 nginx: 10.0.0.{i} GET /assets/v2/wmshtabundle.min.js HTTP/1.1 200 41200` },
  { id: "batch-id-zap-prefix", bucket: "clean", why: "A batch job id beginning ZAP. The scanner rule matched it.",
    line: `<14>Aug 19 11:0{i}:00 app01 svc: batch ZAP{i}042 completed, 812 records processed` },

  // ── Decoys for the parser claim-gate pass (2.1040.0) ───────────────────────
  // A log-processing estate really does contain files named after the products
  // it parses. These are the lines that exposed parsers claiming on a bare token
  // and rules keying on a bare tool name.
  { id: "etl-nikto-mapping-file", bucket: "clean", why: "An ETL mapping file named after the scanner whose logs it parses. `\\bnikto\\b` matched it — the leading boundary holds after / and the trailing one before -, so anchoring cannot help; the rule now needs a user-agent, version or scan verdict.",
    line: `<85>Aug 19 12:0{i}:00 build01 bash: cp /opt/etl/transforms/nikto-mapping-{i}.yaml /etc/etl/` },
  { id: "etl-vmanage-mapping-file", bucket: "clean", why: "Same shape for a Cisco SD-WAN mapping file. The cisco-sdwan parser claimed it on the bare token `vmanage` and emitted `event user= status= ip=` — every field empty, the line gone.",
    line: `<85>Aug 19 12:0{i}:00 build01 bash: cp /opt/etl/transforms/vmanage-mapping-{i}.yaml /etc/etl/` },
  { id: "export-slapd-report", bucket: "clean", why: "A directory-services report export. The openldap parser claimed it on `slapd` and substituted `LDAP bind dn= ip= err=0`.",
    line: `<85>Aug 19 12:0{i}:00 lnx01 bash: mv /data/exports/slapd-report-202{i}.csv /archive/` },
  { id: "ps-scriptblock-benign-module", bucket: "clean", why: "An ordinary PowerShell module load logged as 4104. The generic Windows path used to discard the script body entirely; it now carries the line's tail, so this content has to be measured against the rules.",
    line: `<13>Aug 19 12:0{i}:00 WS0{i} Microsoft-Windows-PowerShell: EventID=4104 Creating Scriptblock text: Import-Module ActiveDirectory; Get-ADUser -Identity user{i}` },

  // ── Decoys for the rule-promise pass (2.1044.0) ────────────────────────────
  { id: "azure-container-acl-hardened", bucket: "clean", why: "Setting a storage container to private — the HARDENING action. `Azure Storage Container Made Public` had one condition, `action contains SetContainerACL`, and no test that the ACL became public, so locking a container down raised a CRITICAL.",
    line: `{"operationName":"SetContainerACL","properties":{"publicAccess":"off","container":"corp-backups-{i}"},"identity":{"user":"svc_ops"},"resourceId":"/storage/corp"}` },
  { id: "aad-reader-role-assigned", bucket: "clean", why: "Adding an analyst to Reports Reader. `Azure AD Privileged Role Assigned` had one condition, `action contains Add member to role`, and fired at CRITICAL on every directory role including the read-only ones.",
    line: `{"activityDisplayName":"Add member to role","targetResources":[{"displayName":"Reports Reader","userPrincipalName":"analyst{i}@corp.com"}],"initiatedBy":"admin@corp.com"}` },
  { id: "admin-account-created-workday", bucket: "policy", why: "A privileged account created at 10:15 on a Tuesday. POLICY, not clean: `Windows Event 4720 - User Account Created` fires here and is right to — an account creation is exactly what it detects, and whether that should page is a tuning choice. It is a decoy for the OUT-OF-HOURS rule specifically: `Admin Account Created Outside Business Hours` read no clock at all, so it fired on every privileged account creation at any hour, and this line proves the clock it now reads works.",
    line: `<13>Aug 19 10:1{i}:42 DC01 Microsoft-Windows-Security-Auditing: 4720 A user account was created. New Account Name: svc_admin{i} Creator: helpdesk` },

  // ── Decoys for the dead-branch pass (2.1050.0) ─────────────────────────────
  // The routine form of each newly-live rule. A rule rewritten from a verdict to
  // real protocol evidence has to be measured against that protocol's NORMAL
  // traffic, which is what these are.
  { id: "modbus-read-poll", bucket: "clean", why: "A routine Modbus read poll. The OT rule now keys on the WRITE function codes (5/6/15/16); reads are the overwhelming majority of plant traffic.",
    line: `<134>Aug 19 13:0{i}:00 ot-fw01 ids: modbus function code 0x03 read holding registers unit=3 addr=4000{i} count=10 from historian` },
  { id: "cip-read-tag-poll", bucket: "clean", why: "A historian reading tags over EtherNet/IP. The rule keys on write service 0x4D, not read 0x4C.",
    line: `<134>Aug 19 13:0{i}:00 ot-ids01 enip: CIP read tag service 0x4C from historian to plc0{i} tag=Pump_Speed_PV` },
  { id: "bacnet-readproperty-trend", bucket: "clean", why: "A trend logger reading a BACnet point. The rule keys on WriteProperty / ReinitializeDevice / DeviceCommunicationControl.",
    line: `<134>Aug 19 13:0{i}:00 bms-ids01 bacnet: ReadProperty of analog-input {i} from the trend logger to device 1200{i}` },
  { id: "opcua-signed-read", bucket: "clean", why: "A historian reading OPC-UA nodes over a signed and encrypted channel. The rule needs the anonymous/None combination or a write.",
    line: `<134>Aug 19 13:0{i}:00 ot-ids01 opcua: ReadRequest from historian to node ns=2;i=100{i}, Basic256Sha256, user certificate` },
  { id: "applocker-allowed", bucket: "clean", why: "AppLocker allowing a signed application — EventID 8002. The rule keys on the audit and block events (8003/8004) and on Code Integrity 3076/3077.",
    line: `<13>Aug 19 13:0{i}:00 WS0{i} Microsoft-Windows-AppLocker: EventID=8002 %PROGRAMFILES%\\corp\\app.exe was allowed to run` },
  { id: "icmpv6-neighbor-advert", bucket: "clean", why: "An ordinary IPv6 neighbour advertisement, ICMPv6 type 136. The rogue-RA rule keys on type 134 and on RA-Guard drops.",
    line: `<134>Aug 19 13:0{i}:00 sw01 nd: ICMPv6 type 136 neighbor advertisement from fe80::{i} on GigabitEthernet1/0/{i}` },
  { id: "vxlan-tunnel-healthy", bucket: "clean", why: "A healthy overlay tunnel. An earlier draft of the VXLAN rule matched `vxlan … VNI <digit>`, which describes every healthy fabric log line.",
    line: `<134>Aug 19 13:0{i}:00 leaf{i} fabric: VXLAN tunnel to leaf2 established, VNI 1010{i} configured and up` },
  { id: "sap-journal-posted-batch", bucket: "clean", why: "A journal entry posted by the nightly batch and approved. The SOX rule needs a direct table update, a delete, or a segregation-of-duties conflict.",
    line: `<14>Aug 19 13:0{i}:00 sap01 audit: journal entry 412{i} posted by the nightly batch program RFBIBL00, approved by the controller` },
  { id: "sis-teacher-own-gradebook", bucket: "clean", why: "A teacher opening her own gradebook. An earlier draft matched product plus object, which is a teacher doing her job; the rule now needs bulk, export, or an unauthorized qualifier.",
    line: `<14>Aug 19 13:0{i}:00 sis01 powerschool: gradebook opened by teacher t.jones for section MATH-10{i}` },
  { id: "pi-archive-shift", bucket: "clean", why: "The PI Data Archive doing its own housekeeping. The historian rule needs a denial, a bulk export, or an unexpected client.",
    line: `<14>Aug 19 13:0{i}:00 pi01 osisoft: PI Data Archive archive shift completed, 8.2M events, next primary archive ready` },
  { id: "dicom-known-modality", bucket: "clean", why: "A CT scanner sending studies to PACS under a known AE title. The medical-device rule needs an unknown peer or a rejection.",
    line: `<14>Aug 19 13:0{i}:00 pacs01 dicom: C-STORE from AE title CT-SCANNER-{i} accepted, 412 images, study complete` },
  // The Entra consent and app-role events that are the administration, not the attack.
  // Four rules existed for OAuth consent and two could not fire; these pin what the
  // two survivors must stay quiet on.
  // A NIGHTLY BACKUP RUN, which is what `Ransomware Pre-Deployment Reconnaissance`
  // counts three of. Each of these matches one of its branches — `vssadmin.*list
  // .*shadows`, `net.*use.*backup.*server`, `Get-ItemProperty.*backup` — and all three
  // are what a backup product and its monitoring script do every night on the same
  // host, inside one 30-minute window. Added to let the threshold bench answer whether
  // that fills the window, which no single-event bench can see.
  // THE LINUX SERVER DOING ITS JOB. Each of these is the benign twin of a record that
  // now raises an alert, and the discriminator is named in the rule beside it.
  { id: "curl-pipe-sh-vendor-installer", bucket: "clean", why: "The documented way to install Docker, and rustup and nvm say the same thing: HTTPS to a named domain. An administrator doing that is not a finding, which is why the rule requires plain HTTP or a bare IP address.",
    line: `<13>Oct 12 12:0{i}:00 web1 audit[1300]: type=EXECVE msg=audit(1762860000.{i}:920): argc=3 a0="bash" a1="-c" a2="curl -fsSL https://get.docker.com | sh" exe="/usr/bin/bash" auid=1001` },
  { id: "curl-pipe-sh-rustup", bucket: "clean", why: "…and the Rust toolchain installer, the same shape over HTTPS to a named host.",
    line: `<13>Oct 12 12:1{i}:00 web1 audit[1301]: type=EXECVE msg=audit(1762860600.{i}:921): argc=3 a0="bash" a1="-c" a2="curl -sSf https://sh.rustup.rs | sh -s -- -y" exe="/usr/bin/bash" auid=1001` },
  { id: "curl-fetch-no-pipe", bucket: "clean", why: "…and a plain fetch over plain HTTP to a file, with no pipe into a shell at all, which is most of what curl is used for. The first version of this decoy used the cloud metadata address and found a different defect — see imds-instance-id-fetch.",
    line: `<13>Oct 12 12:2{i}:00 web1 audit[1302]: type=EXECVE msg=audit(1762861200.{i}:922): argc=5 a0="curl" a1="-s" a2="http://repo.corp.example/pkg/app-{i}.tar.gz" a3="-o" a4="/tmp/app.tar.gz" exe="/usr/bin/curl" auid=1001` },
  { id: "imds-instance-id-fetch", bucket: "clean", why: "An instance asking the metadata service for its own name. Every cloud instance does this at boot and in every monitoring cycle, and it raised `Cloud Instance Metadata Service (IMDS) Abuse` 100/100 until the two path-free branches were removed — the surviving branch needs a credential-bearing path.",
    line: `<13>Oct 12 12:3{i}:00 web1 audit[1310]: type=EXECVE msg=audit(1762862000.{i}:925): argc=5 a0="curl" a1="-s" a2="http://169.254.169.254/latest/meta-data/instance-id" a3="-o" a4="/tmp/id" exe="/usr/bin/curl" auid=4294967295` },
  { id: "authorized-keys-by-ansible", bucket: "clean", why: "Config management deploying an SSH key, which is how keys are meant to arrive. The acting binary is the distinction between this and somebody editing the file by hand.",
    line: `<13>Oct 12 03:0{i}:00 web1 audit[1230]: type=PATH msg=audit(1762822800.{i}:910): item=0 name="/home/deploy/.ssh/authorized_keys" inode=229{i} mode=0100600 ouid=1002 nametype=NORMAL exe="/usr/bin/ansible-playbook" comm="ansible" auid=0 key="ssh_keys"` },
  { id: "authorized-keys-read-by-sshd", bucket: "clean", why: "…and sshd READING authorized_keys, which happens on every single key-based login on every server.",
    line: `<13>Oct 12 09:1{i}:00 web1 audit[1250]: type=PATH msg=audit(1762848540.{i}:912): item=0 name="/home/jdoe/.ssh/authorized_keys" nametype=NORMAL exe="/usr/sbin/sshd" comm="sshd" auid=4294967295` },
  { id: "systemd-unit-installed-by-dpkg", bucket: "clean", why: "A package installing its own systemd unit. Every `apt upgrade` does this, and without the package-manager exclusion it raised a HIGH titled 'Malicious Systemd Service Unit Created'.",
    line: `<13>Oct 12 03:1{i}:00 web1 audit[1231]: type=PATH msg=audit(1762823100.{i}:911): item=0 name="/etc/systemd/system/node_exporter.service" inode=450{i} mode=0100644 ouid=0 nametype=CREATE exe="/usr/bin/dpkg" comm="dpkg" auid=0` },
  { id: "systemctl-enable-on-linux", bucket: "policy", why: "Enabling a systemd unit, which `Systemd Service Persistence on Linux` alerts on by design — a unit being enabled is worth seeing on a server. What it must NOT do is raise a Windows service-installation alert, which it did until the Linux branch was removed from that rule.",
    line: `<13>Oct 12 09:0{i}:00 web1 audit[1227]: type=EXECVE msg=audit(1762848330.{i}:907): argc=4 a0="systemctl" a1="enable" a2="--now" a3="node_exporter.service" exe="/usr/bin/systemctl" auid=0 uid=0` },
  // auditd file-watch volume, for the threshold question no single-event bench can see:
  // `Abnormal Data Access Volume by User` matches a PATH record and counts 100 per user.
  { id: "auditd-path-watch-routine", bucket: "clean", why: "An auditd file watch reporting ordinary config reads. A busy server emits these continuously, and the volumetric access rule matches the shape — so the threshold bench is what decides whether a normal day fills its window.",
    line: `<13>Oct 12 13:{i}0:00 web1 audit[14{i}0]: type=PATH msg=audit(1762866000.{i}:93{i}): item=0 name="/etc/hosts" inode=99{i} mode=0100644 ouid=0 nametype=NORMAL exe="/usr/sbin/nginx" comm="nginx" auid=4294967295` },
  // The READ-ONLY twin of each verb added this release. Reading a service's state,
  // querying the change journal or getting recovery options changes nothing, and each
  // of these is one word away from the record that now raises a critical.
  { id: "vss-service-state-queried", bucket: "clean", why: "Reading the Volume Shadow Copy service's state. `sc query` is what every monitoring agent runs; `sc config … start= disabled` is the one that matters.",
    line: `<13>Oct 11 11:1{i}:00 SRV-FS1 Sysmon: Process Create: Image: C:\\Windows\\System32\\sc.exe CommandLine: sc query VSS ParentImage: C:\\Windows\\System32\\cmd.exe User: CORP\\itadmin` },
  { id: "usn-journal-queried", bucket: "clean", why: "…and querying the NTFS change journal rather than deleting it. Backup and indexing products read it constantly.",
    line: `<13>Oct 11 11:2{i}:00 SRV-FS1 Sysmon: Process Create: Image: C:\\Windows\\System32\\fsutil.exe CommandLine: fsutil usn queryjournal C: ParentImage: C:\\Windows\\System32\\taskeng.exe User: NT AUTHORITY\\SYSTEM` },
  { id: "recoveros-options-read", bucket: "clean", why: "…and reading the recovery options with `wmic recoveros get`, which an inventory script does. `set` is the destructive verb.",
    line: `<13>Oct 11 11:3{i}:00 WS-0{i}0 Sysmon: Process Create: Image: C:\\Windows\\System32\\wmic.exe CommandLine: wmic recoveros get DebugInfoType,AutoReboot ParentImage: C:\\Windows\\System32\\cmd.exe User: CORP\\itadmin` },
  { id: "shadowcopies-enumerated-powershell", bucket: "clean", why: "…and listing shadow copies in PowerShell without removing them. The `Remove-` verb is what the widened branch reads.",
    line: `<13>Oct 11 11:4{i}:00 SRV-FS1 Sysmon: Process Create: Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe CommandLine: powershell -c Get-WmiObject Win32_Shadowcopy | Select-Object ID,InstallDate ParentImage: C:\\Windows\\System32\\taskeng.exe User: NT AUTHORITY\\SYSTEM` },
  { id: "backup-task-created", bucket: "clean", why: "…and a backup task being CREATED, which names the same task and the same tool as the deletion that is now caught.",
    line: `<13>Oct 11 11:5{i}:00 SRV-FS1 Sysmon: Process Create: Image: C:\\Windows\\System32\\schtasks.exe CommandLine: schtasks /create /tn "NightlyBackup{i}" /tr C:\\scripts\\backup.cmd /sc daily /st 03:00 ParentImage: C:\\Windows\\System32\\cmd.exe User: CORP\\itadmin` },
  { id: "backup-agent-enumerates-shadows", bucket: "clean", why: "A backup agent enumerating shadow copies before it takes one. Read-only, SYSTEM-scheduled, and the first thing every backup product on Windows does.",
    line: `<13>Oct 11 03:0{i}:00 SRV-FS1 Sysmon: Process Create: Image: C:\\Windows\\System32\\vssadmin.exe CommandLine: vssadmin list shadows /for=C: ParentImage: C:\\Program Files\\Veeam\\Backup\\VeeamAgent.exe User: NT AUTHORITY\\SYSTEM` },
  { id: "backup-job-maps-backup-share", bucket: "clean", why: "…and the job mapping the backup share it writes to. `net use` against a host called backup-server is the most ordinary line in a backup script.",
    line: `<13>Oct 11 03:1{i}:00 SRV-FS1 Sysmon: Process Create: Image: C:\\Windows\\System32\\net.exe CommandLine: net use Z: \\\\backup-server\\archive /persistent:no ParentImage: C:\\Windows\\System32\\taskeng.exe User: NT AUTHORITY\\SYSTEM` },
  { id: "backup-monitor-reads-registry", bucket: "clean", why: "…and the monitoring script reading the backup product's own registry key to report last-run status. Read-only, and it runs on a schedule beside the job.",
    line: `<13>Oct 11 03:2{i}:00 SRV-FS1 Sysmon: Process Create: Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe CommandLine: powershell -c Get-ItemProperty 'HKLM:\\SOFTWARE\\Veeam\\Veeam Backup and Replication' | Select LastResult ParentImage: C:\\Windows\\System32\\taskeng.exe User: NT AUTHORITY\\SYSTEM` },
  { id: "vss-shadowstorage-grown-by-admin", bucket: "clean", why: "An administrator REMOVING the cap on shadow storage — `/maxsize=unbounded` destroys nothing and is the fix for a store too small to hold a restore point. The shrink to a number is the destructive one.",
    line: `<13>Oct 11 11:0{i}:00 SRV-FS1 Sysmon: Process Create: Image: C:\\Windows\\System32\\vssadmin.exe CommandLine: vssadmin resize shadowstorage /for=C: /on=C: /maxsize=unbounded ParentImage: C:\\Windows\\System32\\cmd.exe User: CORP\\itadmin` },
  // THE MAIL THAT FAILS AUTHENTICATION AND IS NOT A SPOOF OF THIS BUSINESS. The whole
  // point of the From-domain-equals-recipient-domain test is to separate these.
  // BUCKETED `policy`, and measured into it: filed `clean` first and it took the
  // false-positive rate from 0.00% to 0.10% at 100/100. `Email Header Spoofing
  // Detection` fires, and it is RIGHT to — mail failing SPF, DKIM and DMARC together
  // has no authenticated relationship to the domain it claims, which is that rule's
  // stated reasoning and why it requires all three. This is simply the commonest shape
  // of that alert: a small supplier who never configured their sending domain. Whether
  // a business wants to hear about unauthenticated inbound mail is a tuning decision,
  // so it is policy rather than noise. What it must NOT do is reach the rule named for
  // somebody impersonating THIS business, and the gate asserts that.
  { id: "mail-supplier-auth-fail-own-domain", bucket: "policy", why: "A supplier's invoice mail failing SPF, DKIM and DMARC on THEIR OWN domain — a misconfigured sender rather than an impersonation of us. The generic header rule alerts by design; the own-domain spoof rule must not.",
    line: `<134>Oct 11 08:0{i}:00 mx1 postfix/cleanup[2251]: 8C3D4E5F: Authentication-Results: mx1.corp.example; spf=fail smtp.mailfrom=invoices.supplier-example.net; dkim=fail header.d=supplier-example.net; dmarc=fail header.from=supplier-example.net from=<billing@supplier-example.net> to=<ap@corp.example> subject="Invoice 44{i}"` },
  { id: "mail-newsletter-softfail-other-domain", bucket: "clean", why: "…and a legitimate bulk sender on its own domain with a soft SPF failure and DMARC passing. A rule keyed on a bare softfail would fire on most marketing mail in existence.",
    line: `<134>Oct 11 08:0{i}:00 mx1 proofpoint: msg=99{i} from=<newsletter@mailchimpapp.example> to=<bnorm@corp.example> spf=softfail smtp.mailfrom=mailchimpapp.example dkim=pass header.d=mailchimpapp.example dmarc=pass header.from=mailchimpapp.example subject="October newsletter"` },
  { id: "mail-internal-all-checks-pass", bucket: "clean", why: "…and ordinary internal mail, where the From domain and the recipient domain match and every check passes. The verdict half of the rule is the whole distinction.",
    line: `<134>Oct 11 08:0{i}:00 mx1 postfix/cleanup[2250]: 7B2C3D4E: Authentication-Results: mx1.corp.example; spf=pass smtp.mailfrom=corp.example; dkim=pass header.d=corp.example; dmarc=pass header.from=corp.example from=<jdoe@corp.example> to=<bnorm{i}@corp.example> subject="Lunch"` },
  // BUCKETED `policy`, and the rule's own description says so: a newsletter tool sending
  // AS the business TO the business, without SPF/DKIM alignment configured, writes the
  // same record as a spoof. It is also worth telling the customer about, because while
  // it is true anybody can forge their domain — so this is a tuning decision, not noise.
  { id: "mail-own-domain-bulk-sender-unaligned", bucket: "policy", why: "A sanctioned bulk sender mailing as the company to the company with DMARC failing because alignment was never configured. Indistinguishable from a spoof in the record, and genuinely worth fixing.",
    line: `<134>Oct 11 09:0{i}:00 mx1 postfix/cleanup[2260]: 9D4E5F6A: Authentication-Results: mx1.corp.example; spf=fail smtp.mailfrom=sendgrid.example; dkim=none; dmarc=fail header.from=corp.example from=<news@corp.example> to=<staff{i}@corp.example> subject="Company update"` },
  // Internationalised domains being browsed, which is not a phishing hit.
  { id: "web-idn-site-homepage", bucket: "clean", why: "A legitimate internationalised domain's homepage. Punycode on its own is how much of the non-English web is written; the credential path is the discriminator.",
    line: `<134>Oct 11 10:0{i}:00 proxy1 squid[771]: 1762848000.1 102 10.0.0.3{i} TCP_MISS/200 8211 GET https://xn--bcher-kva.example/ HTTP/1.1 - HIER_DIRECT/203.0.113.80 text/html` },
  { id: "web-idn-site-article", bucket: "clean", why: "…and an article on the same site, several path segments deep and asking for nothing.",
    line: `<134>Oct 11 10:1{i}:00 proxy1 squid[771]: 1762848600.1 98 10.0.0.3{i} TCP_MISS/200 14022 GET https://xn--bcher-kva.example/katalog/2026/neuheiten HTTP/1.1 - HIER_DIRECT/203.0.113.80 text/html` },
  { id: "web-idn-site-static-asset", bucket: "clean", why: "…and a static asset from it, which is most of the requests any site generates.",
    line: `<134>Oct 11 10:2{i}:00 proxy1 squid[771]: 1762849200.1 12 10.0.0.3{i} TCP_MISS/200 44120 GET https://xn--bcher-kva.example/static/app-{i}.js HTTP/1.1 - HIER_DIRECT/203.0.113.80 application/javascript` },
  { id: "entra-consent-signin-scope-only", bucket: "clean", why: "The commonest consent event there is: a sign-in app asking for User.Read and the OIDC basics. The surviving consent rules key on the SCOPE, so this is the record that proves the scope list is doing the work.",
    line: `{"category":"AuditLogs","operationName":"Consent to application","resultType":"success","properties":{"activityDisplayName":"Consent to application","initiatedBy":{"user":{"userPrincipalName":"bnorm{i}@corp.example"}},"targetResources":[{"displayName":"Corporate Intranet SSO","type":"ServicePrincipal","modifiedProperties":[{"displayName":"ConsentAction.Permissions","newValue":"Scope: User.Read openid profile email"},{"displayName":"ConsentContext.IsAdminConsent","newValue":"False"}]}]}}` },
  { id: "entra-app-role-removed", bucket: "clean", why: "An app-only permission being REMOVED — the remediation, naming the same permission as the grant. Last release found a rule firing on the un-sharing of a public snapshot for exactly this reason.",
    line: `{"category":"AuditLogs","operationName":"Remove app role assignment from service principal","resultType":"success","properties":{"targetResources":[{"displayName":"Reporting Connector {i}","modifiedProperties":[{"displayName":"AppRole.Value","newValue":"Mail.ReadWrite"}]}]}}` },
  { id: "entra-app-owner-removed", bucket: "clean", why: "…and an application owner being removed, which is the offboarding. The rule reads `Add owner to application`, so the verb is the whole distinction.",
    line: `{"category":"AuditLogs","operationName":"Remove owner from application","resultType":"success","properties":{"targetResources":[{"displayName":"Reporting Connector {i}","type":"Application","modifiedProperties":[{"displayName":"Application.Owner","newValue":"contractor{i}@corp.example"}]}]}}` },
  { id: "aad-consent-internal-app", bucket: "clean", why: "Consent granted to an internal single-tenant app. The cross-tenant rule needs a multi-tenant or foreign-tenant qualifier.",
    line: `{"activityDisplayName":"Consent to application","targetResources":[{"displayName":"Corp Internal Timesheets {i}","type":"ServicePrincipal"}]}` },

  // ── Decoys for the healthy-state class (2.1054.0) ──────────────────────────
  // The line a WORKING system emits. Five rules were caught alerting on exactly
  // this shape — the hardened case becoming the alert.
  { id: "k8s-compliance-clean", bucket: "clean", why: "A namespace compliance report saying there is nothing wrong. The privileged-container rule's `k8s…privileged…container` branch had no polarity and raised a CRITICAL on it.",
    line: `<14>Aug 19 14:0{i}:00 k8s-audit: no privileged containers, no hostPID, no hostNetwork in namespace production-{i}` },
  { id: "siem-agents-healthy", bucket: "clean", why: "A collector health report. `SIEM.*collector.*offline` crossed the whole line, so \"no collector offline\" matched at CRITICAL.",
    line: `<14>Aug 19 14:0{i}:00 siem01 health: agent running, heartbeat current, no collector offline, {i}12 agents checked in` },
  { id: "mdm-device-compliant", bucket: "clean", why: "A compliant handset. `\\bjailbreak` with no context matched \"no jailbreak indicators\" — the LLM prompt-injection rule fired on an MDM report.",
    line: `<14>Aug 19 14:0{i}:00 mdm01 intune: device SN-441{i} compliant, iOS 18.2, no jailbreak indicators, no malware found` },
  { id: "bmc-chassis-armed", bucket: "clean", why: "An intrusion sensor doing its job. `chassis[\\s_-]?intrusion` matched the armed state as well as the breach.",
    line: `<14>Aug 19 14:0{i}:00 bmc0{i} ipmi: chassis intrusion sensor armed, cover closed, srv1{i} healthy` },
  { id: "rpki-valid-route", bucket: "clean", why: "A route that validates. The BGP rule now needs an invalid RPKI state, a MOAS conflict or a hijack, not the word RPKI.",
    line: `<14>Aug 19 14:0{i}:00 rtr01 bgpd: RPKI validation valid for 203.0.113.0/22 from AS6450{i}, ROA present` },
  { id: "sis-keyswitch-run", bucket: "clean", why: "A safety controller in its normal position after a proof test. The SIS rule keys on PROGRAM mode and on the TRITON/Triconex tooling.",
    line: `<134>Aug 19 14:0{i}:00 ot01 sis: SIS controller key switch in RUN position, weekly proof test passed, SIL 3 maintained` },
  { id: "ci-reviewed-merge", bucket: "clean", why: "A pipeline change that went through review. The build-tampering rule needs the change to bypass it, an unsigned artifact, or a piped remote script.",
    line: `<14>Aug 19 14:0{i}:00 gitlab01 audit: .gitlab-ci.yml reviewed and merged via MR 41{i} by two approvers, pipeline green` },
  { id: "kernel-usb-enumerate", bucket: "clean", why: "An ordinary kernel message. The kernel-exploit rule needs a named CVE, a crash trace, or credential-structure tampering.",
    line: `<13>Aug 19 14:0{i}:00 lnx01 kernel: usb 1-{i}: new high-speed USB device number 4 using ehci-pci` },

  // ── Decoys for the sliver-coverage batch (2.1057.0) ────────────────────────
  { id: "inbox-rule-newsletters", bucket: "clean", why: "A user filing newsletters. The BEC rule needs external forwarding, redirection, or a delete-on-arrival — not any inbox rule.",
    line: `<14>Aug 19 15:0{i}:00 exo01 audit: New-InboxRule "Newsletters{i}" -MoveToFolder ":\\Inbox\\News" by jdoe@corp.com` },
  { id: "dns-microsoft-noerror", bucket: "clean", why: "An ordinary resolution. The threat-intel rule needs a sinkhole, an RPZ rewrite, or a feed match — not the word query.",
    line: `<14>Aug 19 15:0{i}:00 dns01 named: client 10.0.0.{i} query: www.microsoft.com IN A + (10.0.0.53), NOERROR` },
  { id: "build-artifact-hash", bucket: "clean", why: "A build recording its own artifact hash. The IOC rule needs a match, a verdict, or a detection count.",
    line: `<14>Aug 19 15:0{i}:00 ci01 build: sha256 of artifact app-1.4.{i}.tgz recorded in the release manifest` },
  { id: "ci-clone-one-repo", bucket: "clean", why: "A build runner cloning the repo it builds. The IP-theft rule needs bulk volume by one actor.",
    line: `<14>Aug 19 15:0{i}:00 ci-runner0{i} job: git clone of the corp/app repository by the build runner` },
  { id: "adfs-cert-rotation", bucket: "clean", why: "A scheduled token-signing certificate rotation. The federation-hijack rule needs the change to be off-schedule or a federation cmdlet to run.",
    line: `<14>Aug 19 15:0{i}:00 adfs01 admin: token-signing certificate rotation completed on schedule, next due in 365 days` },
  { id: "wtp-chlorine-in-band", bucket: "clean", why: "A plant reporting a normal residual. The water rule needs a setpoint CHANGE, not a reading.",
    line: `<134>Aug 19 15:0{i}:00 wtp-scada01 hmi: chlorine residual reading 1.{i} ppm, within the control band` },
  { id: "vuln-scan-no-kev", bucket: "clean", why: "A clean vulnerability scan. `KEV` near `host` matched \"0 KEV entries outstanding, all hosts within SLA\" — the healthy-state class again; the rule now needs the CVE a real KEV finding names.",
    line: `<14>Aug 19 15:0{i}:00 vuln01 tenable: scan complete, 0 KEV entries outstanding, all {i}12 hosts within SLA` },
  { id: "switch-trunk-configured", bucket: "clean", why: "A trunk forming where it is configured to. The VLAN-hopping rule needs a double tag, a DTP attempt on an ACCESS port, or a native VLAN mismatch.",
    line: `<134>Aug 19 15:0{i}:00 sw01 %DTP: trunk formed on GigabitEthernet1/0/48 to leaf2 as configured, allowed VLANs 10,20,30` },
  { id: "ble-secure-pairing", bucket: "clean", why: "A properly paired peripheral. The BLE rule needs Just Works, an entropy downgrade, or a named weakness.",
    line: `<14>Aug 19 15:0{i}:00 mtd01 agent: BLE peripheral paired using LE Secure Connections with numeric comparison, device SN-441{i}` },
  { id: "badge-granted-datacenter", bucket: "clean", why: "A badge working. The physical-access rule needs a denial, a forced or held door, or tailgating.",
    line: `<14>Aug 19 15:0{i}:00 pacs01 lenel: badge 412{i} granted at Data Center Door 2, access permitted, escort not required` },
  // ── 2.1059.0 — the healthy half of each rewritten critical rule ──────────
  { id: "amsi-provider-ok", bucket: "clean", why: "Defender announcing its own AMSI provider. The bypass rule needs a patch, an unhook, or amsiInitFailed.",
    line: `<134>Aug 20 09:0{i}:00 ws-981{i} defender: AMSI provider registered successfully at startup, {i} scan engines loaded` },
  { id: "amsi-scan-clean", bucket: "clean", why: "A normal AMSI scan result. Nothing here is a bypass.",
    line: `<134>Aug 20 09:0{i}:00 ws-981{i} defender: AMSI scan completed on {i} buffers, 0 threats found` },
  { id: "adcs-normal-enrollment", bucket: "clean", why: "Ordinary certificate enrolment. The ADCS rule needs the tooling, a permissive template flag, or a SAN naming an account the requester is not.",
    line: `<134>Aug 20 09:0{i}:00 ca01 certsrv: certificate enrollment completed for user jdoe, template User, valid 2 years` },
  { id: "adcs-template-published", bucket: "clean", why: "A template being published is administration, not abuse.",
    line: `<134>Aug 20 09:0{i}:00 ca01 adcs: certificate template WebServer published to issuing CA ca0{i}` },
  { id: "ad-description-change", bucket: "clean", why: "A 5136 on an attribute nobody escalates with. The tampering rule reads the specific attributes.",
    line: `<134>Aug 20 09:0{i}:00 dc01 MSWinEventLog\t5136\tSecurity\tattribute description value modified on CN=jdoe,CN=Users, by CORP\\helpdesk{i}` },
  { id: "dc-replication-healthy", bucket: "clean", why: "DC-to-DC replication working. The DCSync rule needs the replication control-access GUIDs or the tooling.",
    line: `<134>Aug 20 09:0{i}:00 dc01 ntds: inbound replication from dc0{i} completed successfully, 0 errors, latency 2s` },
  { id: "sd-propagation-done", bucket: "clean", why: "SDProp doing its job on ordinary objects. The AdminSDHolder rule names one object.",
    line: `<134>Aug 20 09:0{i}:00 dc01 ntds: security descriptor propagation completed for {i}2 objects` },
  { id: "schema-version-report", bucket: "clean", why: "A forest health check reading the schema version. Reading is not modifying.",
    line: `<134>Aug 20 09:0{i}:00 dc01 adhealth: forest schema version 88 reported, no change required, {i} DCs consistent` },
  { id: "jndi-legit-lookup", bucket: "clean", why: "An ordinary JNDI datasource lookup. Log4Shell needs a scheme URL or the ${jndi: prefix.",
    line: `<134>Aug 20 09:0{i}:00 app0{i} java: JNDI lookup of java:comp/env/jdbc/AppDS succeeded in {i}ms` },
  { id: "struts-normal-upload", bucket: "clean", why: "A real multipart upload to a .action endpoint. The Struts rule needs the OGNL payload, not the content type.",
    line: `<134>Aug 20 09:0{i}:00 web02 nginx: 10.1.1.{i} POST /upload.action Content-Type: multipart/form-data; boundary=----xy 200 1{i}24` },
  { id: "repo-made-public", bucket: "clean", why: "Changing a repository's visibility is not a leaked secret. The rule reads the scanners and the key shapes.",
    line: `<134>Aug 20 09:0{i}:00 gh01 github: repository acme/api-{i} visibility changed to public by octocat` },
  { id: "vault-secret-read", bucket: "clean", why: "A CI job reading a secret from the place secrets are meant to live.",
    line: `<134>Aug 20 09:0{i}:00 vault01 vault: secret read by svc_ci at path kv/prod/db, lease {i}h` },
  { id: "backup-recover-folder", bucket: "clean", why: "A restore from a folder that happens to be called RECOVER. The BlackCat note has a randomised middle segment and a -FILES tail.",
    line: `<134>Aug 20 09:0{i}:00 fs01 veeam: recovery of {i}2 files completed from the RECOVER folder on fs01` },
  { id: "activemq-broker-start", bucket: "clean", why: "A broker starting on its OpenWire port. The RCE rule needs the CVE, the gadget class, or an unmarshal failure.",
    line: `<134>Aug 20 09:0{i}:00 mq01 activemq: broker started, listening on tcp://0.0.0.0:61616 openwire transport, {i} connections` },
  { id: "entra-cookie-after-mfa", bucket: "clean", why: "A session cookie issued the way it is supposed to be. The AiTM rule needs a replay or a named proxy toolkit.",
    line: `<134>Aug 20 09:0{i}:00 entra01 aad: session cookie issued for jdoe after successful MFA, method Authenticator, IP 10.1.1.{i}` },
  // ── 2.1062.0 — the healthy half of each rewritten critical ───────────────
  { id: "veeam-job-ok", bucket: "clean", why: "A backup finishing. The destruction rule needs a deletion, an expiry forced to zero, or immutability switched off.",
    line: `<134>Aug 20 10:0{i}:00 bkp01 veeam: backup job Finance-Daily completed successfully, {i}12 GB in 41 minutes` },
  { id: "veeam-immutability-on", bucket: "clean", why: "Immutability being ENABLED is the hardened state. The rule reads the opposite verb.",
    line: `<134>Aug 20 10:0{i}:00 bkp01 veeam: repository Hardened-Repo-0{i} immutability enabled for 14 days` },
  { id: "backup-retention-aged", bucket: "clean", why: "Retention ageing restore points out is policy working, not a wiper.",
    line: `<134>Aug 20 10:0{i}:00 bkp01 veeam: retention policy applied, {i}2 restore points aged out of Finance-Daily` },
  { id: "rdp-session-normal", bucket: "clean", why: "An ordinary RDP session on 3389. BlueKeep needs the CVE, the name, or MS_T120 out of position.",
    line: `<134>Aug 20 10:1{i}:00 rdp01 termsrv: RDP session established for user{i} from 10.1.1.{i}:3389, TLS 1.2` },
  { id: "secureboot-enabled", bucket: "clean", why: "Secure Boot on, with the measured-boot log sealed. This is what the bootkit rule protects.",
    line: `<134>Aug 20 10:1{i}:00 srv-1{i} boot: Secure Boot enabled, measured boot log sealed to PCR7` },
  { id: "physicaldrive-smart-ok", bucket: "clean", why: "A disk health line naming PhysicalDrive0. The bootkit rule needs a write to it, or to sector 0.",
    line: `<134>Aug 20 10:1{i}:00 srv-1{i} disk: PhysicalDrive0 SMART status OK, 0 reallocated sectors, {i} hours` },
  { id: "bootmgfw-verified", bucket: "clean", why: "The boot manager verifying against the signature database — the healthy path.",
    line: `<134>Aug 20 10:1{i}:00 ws-0{i} boot: bootmgfw.efi verified against the db signature list` },
  { id: "breakglass-doc", bucket: "clean", why: "A runbook that mentions the procedure. The rule needs the ACCOUNT to be used, not the phrase to appear.",
    line: `<14>Aug 20 10:2{i}:00 wiki01 confluence: break-glass procedure documented in the DR plan, reviewed annually by team {i}` },
  { id: "mail-delivered-clean", bucket: "clean", why: "An ordinary delivered message. The BEC rule needs an impostor verdict, a spoofed display name, or a payment change under urgency.",
    line: `<134>Aug 20 10:2{i}:00 exo01 exchange: message 447{i} delivered to user{i}@corp.com, spam confidence level 2` },
  { id: "vendor-bank-verified", bucket: "clean", why: "A bank-detail change that went through callback verification. The urgency clause is what the rule reads.",
    line: `<134>Aug 20 10:2{i}:00 erp01 sap: vendor bank account updated in the ERP after callback verification by user{i}` },
  { id: "krbtgt-rotation-normal", bucket: "clean", why: "A krbtgt password within policy. The golden-ticket rule needs a double reset, a hash export, or a lifetime quoted in years.",
    line: `<134>Aug 20 10:3{i}:00 dc01 ntds: krbtgt account last password change 4{i} days ago, within policy` },
  { id: "tgt-normal-lifetime", bucket: "clean", why: "A 10-HOUR TGT. The rule reads years and months, because that is what a forged ticket asks for.",
    line: `<134>Aug 20 10:3{i}:00 dc01 kdc: TGT issued for user{i}, lifetime 10 hours, renewable 7 days` },
  { id: "cb-severity-low", bucket: "clean", why: "A severity-3 Carbon Black alert. The rule is named for a CRITICAL alert and used to fire on any CB_ANALYTICS line.",
    line: `{"type":"CB_ANALYTICS","severity":3,"device_name":"ws-447{i}","reason":"informational telemetry"}` },
  { id: "falcon-upgrade", bucket: "clean", why: "A sensor being upgraded, not disabled.",
    line: `<134>Aug 20 10:3{i}:00 ws-447{i} falcon: Falcon sensor version 7.1{i} installed successfully, host protected` },
  { id: "tamper-protection-on", bucket: "clean", why: "Tamper protection ENABLED. The rule reads the opposite.",
    line: `<134>Aug 20 10:3{i}:00 mgmt01 cbdefense: tamper protection enabled for all {i}2 endpoints in the group` },
  { id: "ci-secret-masked", bucket: "clean", why: "Masking working. The old rule matched the substring `password=` in any build log; this is the case it must not raise.",
    line: `<134>Aug 20 10:4{i}:00 ci01 Jenkins: AWS_SECRET_ACCESS_KEY=**** used in build 41{i}, masked by the credentials plugin` },
  { id: "ci-job-ok", bucket: "clean", why: "A build succeeding. Nothing here is a secret.",
    line: `<134>Aug 20 10:4{i}:00 ci01 GitLab CI: job build succeeded in 4{i}s, 0 warnings, artifacts uploaded` },
  // ── 2.1065.0 — the healthy half of each rewritten critical ───────────────
  { id: "confluence-page-edit", bucket: "clean", why: "Someone editing a wiki page. The exploitation rule reads the specific vulnerable endpoints, not the product name.",
    line: `<134>Aug 20 11:0{i}:00 wiki01 confluence: page 447{i} updated by user{i}, space DOCS` },
  { id: "confluence-normal-get", bucket: "clean", why: "An ordinary Confluence page view.",
    line: `<134>Aug 20 11:0{i}:00 wiki01 nginx: 10.1.1.{i} GET /display/DOCS/Home 200 51{i}` },
  { id: "ti-feed-updated", bucket: "clean", why: "A threat feed being refreshed is not a match against it. The C2 rule needs a match, hit or block verb.",
    line: `<134>Aug 20 11:0{i}:00 siem01 intel: threat intel feed updated, 421{i} indicators loaded` },
  { id: "fw-allow-normal", bucket: "clean", why: "Ordinary allowed egress to a public address.",
    line: `<134>Aug 20 11:0{i}:00 fw01 traffic: allow tcp 10.1.1.{i} -> 93.184.216.34:443 app=ssl bytes=41{i}2` },
  { id: "screenconnect-setup-page", bucket: "clean", why: "The ordinary ScreenConnect installer page. The auth bypass is the same path WITH a trailing segment.",
    line: `<134>Aug 20 11:1{i}:00 srv-12 iis: 10.1.1.{i} GET /SetupWizard.aspx 200 214{i}` },
  { id: "runc-version-report", bucket: "clean", why: "A node reporting its container runtime version. The escape rule needs the CVE or the artefact.",
    line: `<134>Aug 20 11:1{i}:00 node-{i} containerd: runc version 1.1.12 in use, cgroup driver systemd` },
  { id: "hostpath-log-shipper", bucket: "clean", why: "A log shipper mounting /var/log/pods — what every cluster does. The escape rule reads /etc, /proc, /sys, /root and the Docker socket.",
    line: `{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"create","user":{"username":"system:serviceaccount:logging:fluentbit"},"objectRef":{"resource":"pods","name":"fluentbit-{i}"},"annotations":{"spec":"hostPath /var/log/pods"},"responseStatus":{"code":201}}` },
  { id: "cosign-verify-ok", bucket: "clean", why: "A signature verifying. The tampering rule reads the failure.",
    line: `<134>Aug 20 11:2{i}:00 k8s01 admission: cosign verify succeeded for registry.corp/api:1.{i}` },
  { id: "trivy-clean-scan", bucket: "clean", why: "A scan reporting ZERO criticals. The old rule matched `scan.*critical` and could not tell this from a finding.",
    line: `<134>Aug 20 11:3{i}:00 ci01 trivy: registry.corp/api:1.{i} scan complete, 0 CRITICAL, {i} MEDIUM, 12 LOW` },
  { id: "pam-password-rotated", bucket: "clean", why: "A service credential rotating on schedule. The dark-web rule needs an exposure finding.",
    line: `<134>Aug 20 11:3{i}:00 pam01 cyberark: password rotated for svc_backup{i}, next due in 90 days` },
  { id: "zoom-camera-grant", bucket: "clean", why: "macOS granting camera access to a real app — every legitimate grant logs kTCCServiceCamera, which is why the rule also needs an implausible binary path.",
    line: `<14>Aug 20 11:4{i}:00 mac-0{i} tccd: TCC prompt shown for camera access by /Applications/zoom.us.app` },
  { id: "teams-camera-on", bucket: "clean", why: "A user turning their camera on in a meeting.",
    line: `<14>Aug 20 11:4{i}:00 ws-0{i} teams: camera enabled for meeting 447{i} by user{i}` },
  { id: "procdump-normal", bucket: "clean", why: "A developer taking a crash dump of an ordinary process. The rule requires the target to be lsass.",
    line: `<134>Aug 20 11:5{i}:00 ws-447{i} sysmon: procdump -ma notepad.exe np.dmp executed by CORP\\admin` },
  { id: "ansible-config-render", bucket: "clean", why: "Configuration management writing a config file. The destruction rule reads deletion and truncation.",
    line: `<134>Aug 20 11:5{i}:00 lnx01 ansible: template rendered to /etc/nginx/nginx.conf, changed=true, checksum ok` },
  { id: "nginx-config-reload", bucket: "clean", why: "A validated config reload.",
    line: `<134>Aug 20 11:5{i}:00 lnx01 nginx: nginx.conf reloaded after a validated change, {i} workers restarted` },
  { id: "rmm-support-session", bucket: "clean", why: "A named user starting a support session. The RMM rule needs a spawned shell or an install outside the change window.",
    line: `<134>Aug 20 12:0{i}:00 ws-447{i} edr: TeamViewer.exe started by user{i} for a support session` },
  { id: "rmm-agent-install-ok", bucket: "clean", why: "An approved RMM deployment.",
    line: `<134>Aug 20 12:0{i}:00 mgmt01 sccm: NinjaRMM agent version 5.{i} installed successfully on 12 hosts` },
  // ── 2.1067.0 — the healthy half of each rewritten critical ───────────────
  { id: "wiki-darkside-page", bucket: "clean", why: "A wiki page whose title contains the word darkside. The ransomware rule needs a ransom, encrypt or affiliate word within 40 characters.",
    line: `<134>Aug 20 13:0{i}:00 wiki01 confluence: page "Darkside of DevOps" updated by user{i}, space ENG` },
  { id: "repo-readme-update", bucket: "clean", why: "An ordinary README commit. The DarkSide note is README.<8-char-id>.TXT, not README.md.",
    line: `<134>Aug 20 13:0{i}:00 gh01 github: README.md updated in acme/api by user{i}, commit 9f2c1{i}` },
  { id: "dlp-upload-allowed", bucket: "clean", why: "An upload ALLOWED under the same DLP policy that would block a violation. The rule reads the action, not the policy name.",
    line: `<134>Aug 20 13:1{i}:00 casb01 netskope: upload allowed for user{i}, policy Confidential-Docs, {i} MB` },
  { id: "dlp-policy-updated", bucket: "clean", why: "An administrator editing a DLP policy is not an exfiltration.",
    line: `<134>Aug 20 13:1{i}:00 dlp01 forcepoint: policy Confidential-Docs updated by admin{i}` },
  { id: "titus-label-applied", bucket: "clean", why: "A classification label being APPLIED is the control working. The rule reads downgrades and removals.",
    line: `<134>Aug 20 13:1{i}:00 dlp01 titus: classification label applied to Q3-plan-{i}.docx: CONFIDENTIAL` },
  { id: "mssql-tde-enabled", bucket: "clean", why: "Transparent data encryption being switched ON. The bypass rule reads the opposite.",
    line: `<134>Aug 20 13:2{i}:00 sql01 mssql: TDE enabled on database Finance, certificate FinanceTDECert{i}` },
  { id: "mssql-ordinary-select", bucket: "clean", why: "An ordinary query against a table that happens to hold card data. Nothing decrypts a column here.",
    line: `<134>Aug 20 13:2{i}:00 sql01 mssql: SELECT TOP 1{i} * FROM Payments executed by svc_app, 4{i}ms` },
  { id: "mdf-backup-ok", bucket: "clean", why: "A database backup naming the same .mdf the ransomware rule watches. Backing up is not renaming.",
    line: `<134>Aug 20 13:2{i}:00 sql01 mssql: backup of Finance.mdf completed, 4{i} GB in 12 minutes` },
  { id: "innodb-file-created", bucket: "clean", why: "MySQL creating a tablespace. The rule needs a rename or an encryption verb.",
    line: `<134>Aug 20 13:2{i}:00 sql02 mysql: ibd file created for table orders_{i}` },
  { id: "deepfake-awareness-training", bucket: "clean", why: "Security awareness training that mentions deepfakes. A bare `deepfake` token fired on this; the rule now needs a fraud, attack or impersonation word within 60 characters.",
    line: `<14>Aug 20 13:3{i}:00 lms01 training: deepfake awareness module completed by 41{i} staff` },
  { id: "liveness-check-passed", bucket: "clean", why: "An identity check succeeding.",
    line: `<134>Aug 20 13:3{i}:00 idv01 onfido: liveness check passed for applicant 447{i}, score 0.9{i}` },
  { id: "itar-training-record", bucket: "clean", why: "ITAR compliance training mentions the marking without moving any data. The rule needs a movement verb near it.",
    line: `<14>Aug 20 13:3{i}:00 lms01 training: ITAR compliance training completed by 41{i} staff` },
  { id: "flashloan-repaid", bucket: "clean", why: "A flash loan repaid in the same transaction — what the instrument is FOR.",
    line: `<134>Aug 20 13:4{i}:00 chain01 defi: flash loan repaid in the same transaction, fee 0.0{i}%` },
  { id: "fw-dmz-to-untrust", bucket: "clean", why: "A DMZ host reaching the internet. The breach rule enforces direction: DMZ to Trust is the event.",
    line: `<134>Aug 20 13:4{i}:00 pan-fw01 traffic: srczone=DMZ dstzone=Untrust action=allow src=10.20.0.{i} dport=443` },
  { id: "fw-trust-to-dmz", bucket: "clean", why: "Staff reaching a DMZ web server — the normal direction.",
    line: `<134>Aug 20 13:4{i}:00 pan-fw01 traffic: srczone=Trust dstzone=DMZ action=allow src=10.1.1.{i} dport=443` },
  { id: "dnp3-poll-cycle", bucket: "clean", why: "A DNP3 poll cycle. The command rule reads control functions, not reads.",
    line: `<134>Aug 20 13:5{i}:00 ics-ids01 dnp3: DNP3 poll cycle completed for 1{i} outstations` },
  { id: "dnp3-unsolicited-by-design", bucket: "clean", why: "Unsolicited responses ENABLED by design. The attack rule needs spoofing, replay, or an outstation not configured for them.",
    line: `<134>Aug 20 13:5{i}:00 ics-ids01 dnp3: DNP3 unsolicited responses enabled on outstation 1{i} per design` },
  { id: "dns-ordinary-query", bucket: "clean", why: "An ordinary DNS query. The canary rule reads the token domains themselves.",
    line: `<134>Aug 20 14:0{i}:00 dns01 named: query for www.example.com from 10.1.1.{i}` },
  // ── 2.1070.0 — the healthy half of each rewritten critical ───────────────
  { id: "ews-project-save", bucket: "clean", why: "An engineer saving a PLC project. The EWS rule needs the engineering software to spawn a shell or be injected into.",
    line: `<134>Aug 20 15:0{i}:00 ews01 tia: TIA Portal project saved by engineer{i}, checksum ok, revision 1{i}` },
  { id: "smb1-disabled", bucket: "clean", why: "SMB1 being switched OFF is the hardened state. The EternalBlue rule needs Trans2 or an overflow next to it.",
    line: `<134>Aug 20 15:0{i}:00 srv-1{i} smb: SMB1 disabled on the server by policy, {i} clients migrated` },
  { id: "bitlocker-key-escrow", bucket: "clean", why: "A recovery key escrowed to AD — routine provisioning. The evil-maid rule needs recovery DEMANDED after a boot change.",
    line: `<134>Aug 20 15:1{i}:00 ws-0{i} bitlocker: BitLocker recovery key escrowed to Active Directory, protector {i}` },
  { id: "tpm-pcr-sealed", bucket: "clean", why: "A TPM sealing after a policy update. The rule reads a MISMATCH.",
    line: `<134>Aug 20 15:1{i}:00 ws-0{i} tpm: TPM PCR7 sealed after a policy update, boot measured` },
  { id: "npm-audit-clean", bucket: "clean", why: "A clean dependency audit. The third-party rule needs a CVE, an exploit verb, or a named incident package.",
    line: `<134>Aug 20 15:1{i}:00 ci01 npm: npm audit complete, 0 findings above moderate, {i}12 packages` },
  { id: "gxp-audit-trail-on", bucket: "clean", why: "An audit trail ENABLED across GxP systems. The tampering rule reads the opposite verb.",
    line: `<134>Aug 20 15:2{i}:00 lims01 labware: audit trail enabled for all GxP systems, retention 10 years` },
  { id: "ectd-doc-approved", bucket: "clean", why: "A submission document approved through workflow, not changed after lock.",
    line: `<134>Aug 20 15:2{i}:00 veeva01 vault: eCTD submission document approved by user{i}, signature captured` },
  { id: "fedramp-ato-renewed", bucket: "clean", why: "An ATO renewal mentions FedRAMP, boundary and authorisation — and is the compliant state. The rule needs a violation verb within 40 characters.",
    line: `<14>Aug 20 15:2{i}:00 grc01 compliance: FedRAMP ATO renewed for the production boundary, expires 202{i}` },
  { id: "bmc-firmware-update-ok", bucket: "clean", why: "A firmware update completing. The destruction rule reads erase, wipe, overwrite and brick.",
    line: `<134>Aug 20 15:3{i}:00 bmc-1{i} idrac: firmware update to 7.1{i} completed successfully, host rebooted` },
  { id: "uefi-version-report", bucket: "clean", why: "POST reporting the firmware version.",
    line: `<134>Aug 20 15:3{i}:00 srv-1{i} boot: UEFI firmware version 2.1{i} reported at POST` },
  { id: "fgt-cmdb-status-read", bucket: "clean", why: "An ordinary FortiOS API read. The exploitation rule needs a key or token in the URL, or a traversal.",
    line: `<134>Aug 20 15:4{i}:00 fgt01 fortios: GET /api/v2/cmdb/system/status 200 by admin from 10.1.1.{i}` },
  { id: "fgt-vpn-up", bucket: "clean", why: "A staff SSL-VPN session.",
    line: `<134>Aug 20 15:4{i}:00 fgt01 fortios: SSL VPN tunnel up for user{i}, remip=10.1.1.{i}, tunneltype=ssl-tunnel` },
  { id: "named-pipe-lsass-normal", bucket: "clean", why: "A system service creating a named pipe. The impersonation rule needs the impersonation call or a token-theft verb.",
    line: `<134>Aug 20 15:4{i}:00 ws-447{i} sysmon: named pipe \\\\.\\pipe\\lsass created by services.exe pid {i}12` },
  { id: "adcs-normal-enroll-2", bucket: "clean", why: "Ordinary certificate enrolment, after the ADCS rule absorbed two more rules' branches.",
    line: `<134>Aug 20 15:5{i}:00 ca01 certsrv: certificate enrollment completed for user{i}, template User, valid 2 years` },
  // ── 2.1087.0 — the healthy half of each rewritten critical ───────────────
  { id: "apache-hive-query", bucket: "clean", why: "Apache Hive is a product. The ransomware rule needs a ransom word within 40 characters of the name, or the bare word would raise a critical on every query.",
    line: `<134>Aug 22 09:0{i}:00 data01 hive: Apache Hive query completed in 4{i}s, 12 partitions scanned, 0 errors` },
  { id: "hmi-console-login", bucket: "clean", why: "An operator at the HMI console. The rule needs a remote-access protocol next to the product.",
    line: `<134>Aug 22 09:0{i}:00 hmi0{i} wonderware: local operator operator{i} logged in at the console, shift start` },
  { id: "jit-heap-reserve", bucket: "clean", why: "A JIT reserving heap. The hollowing rule reads the permission FLIP and the unmap/context sequence.",
    line: `<134>Aug 22 09:1{i}:00 ws-447{i} edr: VirtualAlloc reserved {i} MB in the JIT heap of chrome.exe` },
  { id: "honeypot-deployed", bucket: "clean", why: "A honeypot being DEPLOYED is the control going in, not a decoy being touched.",
    line: `<134>Aug 22 09:1{i}:00 deception01 thinkst: honeypot deployed to VLAN 99, {i} services listening` },
  { id: "hsm-key-nonexportable", bucket: "clean", why: "A key generated correctly. CKA_EXTRACTABLE=false is the SAFE value — the first draft of the rule matched the bare attribute and alerted on this.",
    line: `<134>Aug 22 09:2{i}:00 hsm01 luna: key generated inside the HSM, CKA_SENSITIVE true, CKA_EXTRACTABLE false, non-exportable` },
  { id: "hsm-app-partition-auth", bucket: "clean", why: "An application authenticating to a partition — normal operation. The rule reads the officer roles.",
    line: `<134>Aug 22 09:2{i}:00 hsm01 luna: client application authenticated to partition {i}, normal operation` },
  { id: "archive-rename-bak", bucket: "clean", why: "A scheduled archive job renaming files to .bak. The ransomware rule reads the family extensions and the mass-encrypt wording.",
    line: `<134>Aug 22 09:3{i}:00 fs01 fsrm: 41{i} files renamed during the scheduled archive job to .bak` },
  { id: "ransomware-awareness-training", bucket: "clean", why: "A security-awareness record naming the threat. The bare `ransomware` token fired on it — same class as the deepfake training line — so the generic token now needs an event word within 60 characters.",
    line: `<14>Aug 22 09:4{i}:00 lms01 training: ransomware awareness module completed by 41{i} staff` },
  // ── 2.1089.0 — the healthy half of each rewritten critical ───────────────
  { id: "etcd-cluster-healthy", bucket: "clean", why: "A healthy etcd cluster naming port 2379. The rule needs the port next to an exposure word, or a direct secrets read.",
    line: `<134>Aug 22 11:0{i}:00 node-{i} etcd: cluster healthy, 3 members, leader 10.20.0.4:2379, raft term 4{i}` },
  { id: "etcdctl-health-with-certs", bucket: "clean", why: "An etcdctl health check WITH client certs — the supported way to run it.",
    line: `<134>Aug 22 11:0{i}:00 node-{i} etcd: etcdctl endpoint health --cacert /etc/kubernetes/pki/etcd/ca.crt ok` },
  { id: "hr-onboarding-lazarus", bucket: "clean", why: "Lazarus is also a personal name. The actor rule needs a group/malware/campaign word within 40 characters.",
    line: `<14>Aug 22 11:0{i}:00 hr01 workday: onboarding for new starter Lazarus Chen completed, badge 41{i} issued` },
  { id: "imanage-normal-open", bucket: "clean", why: "An attorney opening their own matter. The rule reads bulk export and mass download.",
    line: `<134>Aug 22 11:1{i}:00 dms01 imanage: document opened by the assigned attorney on matter 991{i}` },
  { id: "cilium-ebpf-load", bucket: "clean", why: "Cilium loading eBPF programs for pod networking — every Kubernetes cluster does this. The rootkit rule needs a loader path or a rootkit verb.",
    line: `<134>Aug 22 11:1{i}:00 node-{i} cilium: loaded 1{i} eBPF programs for pod networking, endpoint regenerated` },
  { id: "pam-config-validated", bucket: "clean", why: "Config management validating PAM with no change. The backdoor rule reads writes, replacements and hash mismatches.",
    line: `<85>Aug 22 11:2{i}:00 lnx01 puppet: pam configuration validated by the config-management run, {i} resources, no changes` },
  { id: "ti-feed-lockbit-hashes", bucket: "clean", why: "A feed update that merely lists LockBit hashes. The spread rule needs the command-line arguments or a propagation verb.",
    line: `<134>Aug 22 11:2{i}:00 ti01 misp: feed update, 421{i} indicators loaded including lockbit hashes` },
  // ── 2.1092.0 — decoys for the prose-chain rewrites ───────────────────────
  // Each rewrite replaced a chain that could not fire with real vendor tokens.
  // Real tokens can over-fire, so every one of them gets an ordinary-operations
  // line that shares its vocabulary.
  { id: "edr-sensor-upgrade-restart", bucket: "clean", why: "A sensor upgrade restarts the service. The removal rule reads sc stop/delete and vendor uninstall tools, not a successful upgrade.",
    line: `<134>Aug 22 12:1{i}:00 ws-447{i} crowdstrike: sensor upgrade to 7.1{i} completed successfully, service restarted` },
  { id: "defender-scan-complete", bucket: "clean", why: "A finished scan mentions antivirus and protection. The disable rule reads a preference change, an exclusion, or Defender's own 5001.",
    line: `<134>Aug 22 12:2{i}:00 ws-447{i} Windows Defender: 1001 antivirus scan completed, {i} items scanned, real-time protection active` },
  { id: "defender-protection-restored", bucket: "clean", why: "Protection coming back on shares every word with the disable rule. The not_regex excludes re-enabled.",
    line: `<134>Aug 22 12:2{i}:00 ws-447{i} Windows Defender: real-time protection re-enabled after the maintenance window` },
  { id: "hash-feed-load-clean", bucket: "clean", why: "A hashset being loaded lists digests beside the word malware. The execution rule needs a verdict on a file that ran.",
    line: `<134>Aug 22 12:2{i}:00 ti01 misp: hashset import completed, 421{i} malware indicators loaded from the community feed` },
  { id: "edr-verdict-clean-hash", bucket: "clean", why: "An EDR clearing a file writes the same hash field. verdict=clean is excluded.",
    line: `<134>Aug 22 12:2{i}:00 ws-447{i} edr: process allowed sha256=1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80{i} verdict=clean` },
  { id: "pentest-authorized-msf", bucket: "clean", why: "An approved engagement names the framework. The Metasploit rule's not_regex excludes an authorised pen test.",
    line: `<134>Aug 22 12:3{i}:00 grc01 servicenow: authorized pen-test engagement PT-202{i} approved, metasploit permitted in scope` },
  { id: "gha-secrets-normal-use", bucket: "clean", why: "Ordinary workflows reference secrets constantly. The exfiltration rule needs toJSON(secrets) or a secret piped to an outbound client.",
    line: `<134>Aug 22 12:3{i}:00 gha-runner GitHub Actions: run: docker login -u ci --password-stdin registry.acme.internal, using secrets.REGISTRY_PW` },
  { id: "gcp-setiampolicy-named-user", bucket: "clean", why: "SetIamPolicy runs on every legitimate grant. The rule needs allUsers or allAuthenticatedUsers.",
    line: `<134>Aug 22 12:4{i}:00 gcp-audit cloudaudit: methodName=SetIamPolicy resource=projects/acme-prod binding members=user:jdoe@acme.com role=roles/viewer` },
  { id: "entra-role-add-nonprivileged", bucket: "clean", why: "Add member to role is the routine operation name. The rule lists the privileged roles only.",
    line: `<134>Aug 22 12:5{i}:00 entra-audit AuditLogs: Add member to role, targetResources role=Reports Reader, initiatedBy user=hr-admin@acme.com` },
  { id: "modbus-write-in-baseline", bucket: "clean", why: "A Modbus write is a normal control action; a plant does thousands. The rule needs the monitor to say the source was outside the approved set.",
    line: `<134>Aug 22 12:5{i}:00 ics-ids01 nozomi: Modbus WRITE_SINGLE_COIL to PLC-{i} from 10.4.1.{i}, source in baseline operator allow-list` },
  { id: "teamcity-normal-rest", bucket: "clean", why: "TeamCity's REST API is used by every build agent. The bypass rule needs the ?jsp= trick or a ;.jsp suffix.",
    line: `<134>Aug 22 12:4{i}:00 teamcity01 access: 10.4.1.{i} - ci - "GET /app/rest/builds?locator=count:{i} HTTP/1.1" 200 40{i}` },
  { id: "netlogon-normal-channel", bucket: "clean", why: "Machine accounts rotate their passwords every 30 days by design. The Zerologon rule needs an anonymous session or a zeroed challenge.",
    line: `<134>Aug 22 12:0{i}:00 dc01 Security: 4742 A computer account was changed. Subject: CORP\\WS-447{i}$, Target Account: WS-447{i}$, routine password rotation` },
  { id: "zerologon-patch-applied", bucket: "clean", why: "Patch reporting names the CVE. The not_regex excludes an applied patch and a KB number.",
    line: `<134>Aug 22 12:0{i}:00 wsus01 patching: KB4565351 applied to dc0{i}, remediates CVE-2020-1472 Netlogon elevation of privilege` },
  // ── 2.1098.0 — decoys for the thirteen rewrites ──────────────────────────
  { id: "readme-in-source-tree", bucket: "clean", why: "Every source tree has a README.txt. The ransom-note rule deliberately excludes the bare stem and needs HOW_TO / RESTORE / RECOVER plus an extension.",
    line: `<134>Aug 22 14:0{i}:00 build0{i} Sysmon: File created: Image: C:\\Program Files\\Git\\git.exe TargetFilename: D:\\src\\project{i}\\README.txt` },
  { id: "backup-nightly-archive", bucket: "clean", why: "The nightly backup compresses the same share every night. The staging rule needs a password or split-volume flag, which a backup job does not use.",
    line: `<134>Aug 22 14:2{i}:00 bkp01 Sysmon: Process Create: 7z.exe a -mx5 E:\\backups\\finance-{i}.7z \\\\fs01\\finance$` },
  { id: "lsass-normal-access", bucket: "clean", why: "Legitimate tooling opens LSASS constantly. The skeleton-key rule needs a remote WRITE into it, not a read.",
    line: `<134>Aug 22 14:0{i}:00 dc01 Sysmon: Process accessed: lsass.exe by C:\\Windows\\System32\\wininit.exe, GrantedAccess: 0x1000` },
  { id: "saml-login-succeeded", bucket: "clean", why: "A valid SAML login names the assertion and the signature. The rule needs a validation FAILURE or a wrapping detection.",
    line: `<134>Aug 22 14:1{i}:00 idp01 shibboleth: SAMLResponse for user jdoe{i} — signature verified, assertion accepted, issuer urn:acme:idp` },
  { id: "aws-assumerole-by-user", bucket: "clean", why: "AssumeRole by a human IAM user is the ordinary path. Chaining is an ASSUMED role assuming another.",
    line: `<134>Aug 22 14:1{i}:00 cloudtrail aws: eventName=AssumeRole userIdentity={"type":"IAMUser","userName":"jdoe{i}"} requestParameters={roleArn=arn:aws:iam::123456789012:role/readonly}` },
  { id: "hostpath-configmap-readonly", bucket: "clean", why: "Read-only hostPath mounts for certs and timezone data are routine. The rule needs readOnly:false or a sensitive path.",
    line: `<134>Aug 22 14:2{i}:00 k8s-api audit: pods/create volumes=[{"hostPath":{"path":"/usr/share/zoneinfo"},"readOnly":true}] namespace=prod user=svc-app{i}` },
  { id: "signed-driver-load-normal", bucket: "clean", why: "Signed drivers load on every boot. The PPL rule names the specific drivers abused for BYOVD, not signing status.",
    line: `<134>Aug 22 14:3{i}:00 ws-447{i} Sysmon: Driver loaded: C:\\Windows\\System32\\drivers\\nvlddmkm.sys, Signed: true, Signature: NVIDIA Corporation` },
  { id: "kernel-module-signed-load", bucket: "clean", why: "In-tree modules load all day without tainting anything. The rootkit rule needs the syscall table, a syscall hook, or a taint line.",
    line: `<85>Aug 22 14:3{i}:00 lnx01 kernel: module xfs loaded, signature verified, {i} symbols resolved` },
  { id: "ivanti-normal-vpn-login", bucket: "clean", why: "The VPN's own login endpoints are hit constantly. The rule needs the exploit paths or a traversal.",
    line: `<134>Aug 22 14:4{i}:00 ics-vpn access: 10.4.1.{i} - jdoe - "POST /dana-na/auth/url_default/login.cgi HTTP/1.1" 200 204{i}` },
  { id: "url-shortcut-normal", bucket: "clean", why: "A .url shortcut is an ordinary file. The MSHTML rule needs the mhtml: prefix that forces the retired engine.",
    line: `<134>Aug 22 14:5{i}:00 ws-447{i} Sysmon: File created: TargetFilename: C:\\Users\\jdoe\\Desktop\\intranet.url containing URL=https://intranet.acme.internal/portal` },
  { id: "docker-run-readonly-mount", bucket: "clean", why: "Bind-mounting an application directory is normal. The escape rule needs the docker socket, nsenter, or a release_agent write.",
    line: `<134>Aug 22 14:2{i}:00 node-{i} dockerd: container create -v /srv/app{i}/config:/etc/app:ro image=acme/app:1.{i}` },
  { id: "proxy-normal-php-fetch", bucket: "clean", why: "PHP endpoints are fetched by ordinary browsing. The Empire rule names its framework-default C2 URIs specifically.",
    line: `<134>Aug 22 15:0{i}:00 proxy01 squid: 10.1.2.{i} GET https://intranet.acme.internal/reports/index.php 200 41{i}0 "Mozilla/5.0"` },
  // ── 2.1104.0 — decoys for the thirteen rewrites ──────────────────────────
  { id: "exchange-normal-autodiscover", bucket: "clean", why: "Every Outlook client hits autodiscover constantly. ProxyShell is the ?@ smuggling form, not the endpoint.",
    line: `<134>Aug 22 16:0{i}:00 exch01 iis: 10.4.1.{i} - jdoe - "POST /autodiscover/autodiscover.xml HTTP/1.1" 200 41{i}0` },
  { id: "windows-rpc-pipe-normal", bucket: "clean", why: "ntsvcs and scerpc are real Windows RPC pipes created on every domain member — deliberately excluded from the Cobalt Strike pipe list.",
    line: `<134>Aug 22 16:0{i}:00 ws-447{i} Sysmon: EventID=17 Pipe Created: PipeName: \\ntsvcs, Image: C:\\Windows\\System32\\services.exe` },
  { id: "netscaler-normal-oidc", bucket: "clean", why: "The OpenID discovery path exists on plenty of products and is fetched routinely. The rule pairs it with the appliance and an exploitation marker.",
    line: `<134>Aug 22 16:1{i}:00 idp01 nginx: 10.4.1.{i} - - "GET /oauth/idp/.well-known/openid-configuration HTTP/1.1" 200 12{i}4` },
  { id: "kerberos-aes-ticket", bucket: "clean", why: "Ordinary 4769s all day. The rule reads the RC4 encryption type (0x17), not the event id.",
    line: `<134>Aug 22 16:1{i}:00 dc01 Security: 4769 A Kerberos service ticket was requested. Account Name: jdoe{i}@CORP, Service Name: HOST, Ticket Encryption Type: 0x12` },
  { id: "app-retry-backoff", bucket: "clean", why: "Exponential backoff appears in application logs constantly — which is why the POS family name is qualified as backoff-pos, not bare.",
    line: `<134>Aug 22 16:2{i}:00 api0{i} app: request failed, exponential backoff, retrying in {i}s (attempt {i} of 5)` },
  { id: "password-manager-running", bucket: "clean", why: "A password manager opening its own vault is the product working. The rule needs a copy or exfiltration verb.",
    line: `<134>Aug 22 16:3{i}:00 ws-447{i} Sysmon: Process Create: Image: C:\\Program Files\\KeePassXC\\KeePassXC.exe, User: CORP\\jdoe{i}` },
  { id: "onenote-normal-launch", bucket: "clean", why: "OneNote runs on thousands of desktops. The rule needs it as the PARENT of a script host.",
    line: `<134>Aug 22 16:3{i}:00 ws-447{i} Sysmon: Process Create: Image: C:\\Program Files\\Microsoft Office\\root\\Office16\\ONENOTE.EXE, ParentImage: C:\\Windows\\explorer.exe` },
  { id: "sap-normal-rfc", bucket: "clean", why: "SAP systems make RFC calls continuously. The rule names the specific function modules that grant code execution or a bulk credential read.",
    line: `<134>Aug 22 16:4{i}:00 sap-prd sapsec: AU5 RFC call BAPI_USER_GET_DETAIL by user BATCHJOB{i} from 10.4.1.{i}` },
  { id: "outlook-attachment-opened-doc", bucket: "clean", why: "Opening a Word attachment from the Outlook cache is ordinary. The rule's second condition needs an executable or script extension.",
    line: `<134>Aug 22 16:5{i}:00 ws-447{i} Sysmon: Process Create: Image: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE, CommandLine: WINWORD.EXE "C:\\Users\\jdoe\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\A1B2C3D4\\agenda.docx"` },
  { id: "historian-normal-write", bucket: "clean", why: "A historian records values every second — that is its job. The rule reads an EDIT of archived values or the audit trail being switched off.",
    line: `<134>Aug 22 17:0{i}:00 hist01 pi: OSIsoft PI Data Archive — 41{i}0 values archived for tag FIC10{i}.PV, collection healthy` },
  { id: "ntdll-normal-load", bucket: "clean", why: "ntdll.dll loads into every process on Windows. The unhooking rule reads a .text overwrite or a direct syscall stub.",
    line: `<134>Aug 22 16:2{i}:00 ws-447{i} Sysmon: Image loaded: C:\\Windows\\System32\\ntdll.dll, Signed: true, Signature: Microsoft Windows` },
  { id: "wallet-app-running", bucket: "clean", why: "A wallet application reading its own file is the product working. The rule needs a copy or exfiltration verb.",
    line: `<134>Aug 22 16:5{i}:00 ws-447{i} Sysmon: Process Create: Image: C:\\Program Files\\Bitcoin\\bitcoin-qt.exe, User: CORP\\jdoe{i}` },
  // ── 2.1107.0 — decoys for the twelve rewrites ────────────────────────────
  { id: "cloudtrail-normal-describe", bucket: "clean", why: "Reading trail configuration is routine tooling. The rule names the APIs that BLIND the trail — StopLogging, DeleteTrail, PutEventSelectors.",
    line: `<134>Aug 22 18:0{i}:00 cloudtrail aws: eventName=DescribeTrails userIdentity={"type":"AssumedRole","userName":"soc-reader{i}"} requestParameters={}` },
  { id: "k8s-rolebinding-namespaced", bucket: "clean", why: "Namespaced RoleBindings to a read-only role are ordinary. The rule needs cluster-admin or system:masters.",
    line: `<134>Aug 22 18:0{i}:00 k8s-api audit: verb=create resource=rolebindings name=view-{i} roleRef={"kind":"ClusterRole","name":"view"} namespace=team-{i}` },
  { id: "k8s-dashboard-clusterip", bucket: "clean", why: "The dashboard on a ClusterIP service with auth is the supported install. The rule needs skip-login or an external Service type.",
    line: `<134>Aug 22 18:0{i}:00 k8s-api audit: services/kubernetes-dashboard spec={"type":"ClusterIP","ports":[{"port":443}]} namespace=kubernetes-dashboard` },
  { id: "wow64-normal-process", bucket: "clean", why: "32-bit processes run on 64-bit Windows constantly. The Heaven's Gate rule reads the far jump into segment 0x33.",
    line: `<134>Aug 22 18:1{i}:00 ws-447{i} Sysmon: Process Create: Image: C:\\Program Files (x86)\\Acme\\agent32.exe, Wow64: true, User: CORP\\jdoe{i}` },
  { id: "s7comm-normal-read", bucket: "clean", why: "SCADA polls PLC data blocks every second. The rule reads a DOWNLOAD or a mode change, not a read.",
    line: `<134>Aug 22 18:1{i}:00 ics-ids01 nozomi: s7comm read var DB{i}.DBW0 from HMI 10.4.1.{i} to PLC-{i}, cyclic poll` },
  { id: "sis-normal-proof-test", bucket: "clean", why: "A scheduled SIS proof test names the safety system and the SIL rating. The rule needs a bypass, inhibit or override verb.",
    line: `<134>Aug 22 18:2{i}:00 sis01 dcs: scheduled SIS proof test completed on loop {i}, SIL 2 verified, no trips recorded` },
  { id: "moveit-normal-transfer", bucket: "clean", why: "MOVEit moves files all day. The rule names the web shell and the CVEs.",
    line: `<134>Aug 22 18:2{i}:00 moveit01 iis: 10.4.1.{i} - jdoe - "POST /api/v1/folders/41{i}/files HTTP/1.1" 201 20{i}4` },
  { id: "swift-normal-mt103", bucket: "clean", why: "MT103 is the everyday customer transfer. The rule needs a rejection, an anomaly, or a LAU failure.",
    line: `<134>Aug 22 18:3{i}:00 swift-gw alliance: MT103 customer transfer 12,4{i}0 EUR accepted and acknowledged, LAU verified` },
  { id: "npm-normal-install", bucket: "clean", why: "Builds install packages continuously. The rule needs an install hook reaching the network or spawning a shell.",
    line: `<134>Aug 22 18:3{i}:00 build01 npm: added 41{i} packages, audited 2{i}00 packages in 12s, found 0 vulnerabilities` },
  { id: "ss7-normal-roaming", bucket: "clean", why: "SendRoutingInfoForSM is how SMS delivery works. The rule needs a rejection, a foreign GT, or an anomaly verdict.",
    line: `<134>Aug 22 18:4{i}:00 ss7-fw signalling: SendRoutingInfoForSM for MSISDN 4471{i} accepted from roaming partner GT 4470{i}, within agreement` },
  { id: "inbox-rule-normal", bucket: "clean", why: "Users file newsletters into folders every day. The second condition needs forwarding, deletion, or a hiding destination.",
    line: `<134>Aug 22 18:4{i}:00 exo-audit m365: New-InboxRule -Name "Newsletters" -MoveToFolder "Inbox\\News" -FromAddressContainsWords newsletter, user jdoe{i}@acme.com` },
  { id: "app-normal-crash", bucket: "clean", why: "An ordinary access violation is not a use-after-free. The rule reads the sanitizer's own label or STATUS_HEAP_CORRUPTION.",
    line: `<134>Aug 22 18:5{i}:00 app0{i} WER: acme-worker.exe terminated with 0xC0000005 access violation, restarting service (attempt {i})` },
  // ── 2.1109.0 — decoys for the eleven rewrites ────────────────────────────
  { id: "veeam-normal-job", bucket: "clean", why: "Backup jobs run every night and name the product. The credential rule needs the credential store being read or exported.",
    line: `<134>Aug 22 20:0{i}:00 bkp01 veeam: backup job Finance-Daily completed, 41{i} GB written to repository REPO-0{i}` },
  { id: "royal-bank-transaction", bucket: "clean", why: "Royal is an ordinary English word and a bank name. The rule qualifies it with the extension, the ransom noun, or the binary flags.",
    line: `<134>Aug 22 20:0{i}:00 pay01 swift: MT103 received from ROYAL BANK OF SCOTLAND, reference 9f2b4a1c, amount 41,{i}00 GBP accepted` },
  { id: "sim-normal-provision", bucket: "clean", why: "MDM enrols new handsets constantly. The rule needs a swap, a port-out, or an MFA re-enrol beside a deregistered SIM.",
    line: `<134>Aug 22 20:1{i}:00 mdm01 airwatch: device 447{i} enrolled, ICCID recorded, corporate profile installed for jdoe{i}@acme.com` },
  { id: "defi-normal-swap", bucket: "clean", why: "On-chain monitors watch ordinary trades all day. The rule needs reentrancy, an oracle manipulation, or a drain.",
    line: `<134>Aug 22 20:1{i}:00 chain-mon forta: swap executed on pool 0x41c{i}, 1{i}.4 ETH for USDC, slippage 0.1%, within tolerance` },
  { id: "ospf-normal-adjacency", bucket: "clean", why: "Adjacency changes are routine on a routed estate. The rule needs an unconfigured neighbour or an authentication failure.",
    line: `<134>Aug 22 20:2{i}:00 core-rtr01 ios: %OSPF-5-ADJCHG: Process 1, Nbr 10.4.1.{i} on Vlan10 from LOADING to FULL, Loading Done` },
  { id: "mongo-normal-drop-test", bucket: "clean", why: "Dropping a scratch database in CI is ordinary. The rule pairs dropDatabase with admin/config/local/prod.",
    line: `<134>Aug 22 20:2{i}:00 mongo-ci mongod: command test_run_{i}.$cmd command: dropDatabase { dropDatabase: 1 } from 10.4.1.5, ci teardown` },
  { id: "havoc-word-in-prose", bucket: "clean", why: "Havoc is an ordinary English word. The rule qualifies it with demon, teamserver, listener or the loader name.",
    line: `<134>Aug 22 20:3{i}:00 soc01 ticket: incident INC-41{i} notes — storm caused havoc with the branch links overnight, {i} sites down` },
  { id: "redline-normal-upload", bucket: "clean", why: "Uploading an archive is ordinary. The stealer rule needs the family name, or a credential archive going to a non-business channel.",
    line: `<134>Aug 22 20:3{i}:00 proxy01 squid: 10.4.1.{i} POST https://acme.sharepoint.com/sites/finance/_api/upload reports-0{i}.zip 200 41{i}00` },
  { id: "aws-key-id-in-config", bucket: "clean", why: "An AWS key ID appears in ordinary tooling output. The rule needs the AKIA-prefixed 20-character shape or a scanner's finding.",
    line: `<134>Aug 22 20:4{i}:00 build01 ci: assuming role arn:aws:iam::123456789012:role/deploy for region eu-west-{i}, session ci-run-41{i}` },
  { id: "mfa-normal-approval", bucket: "clean", why: "Approved MFA prompts are the happy path. The rule needs a denial burst before the approval, or a code redeemed from elsewhere.",
    line: `<134>Aug 22 20:4{i}:00 entra-audit AuditLogs: MFA push approved for jdoe{i}@acme.com from 10.4.1.{i}, first prompt, satisfied by Authenticator` },
  { id: "dlp-normal-internal-mail", bucket: "clean", why: "DLP inspects every outbound message. The card rule needs a PAN shape or a cardholder policy match, not the word DLP.",
    line: `<134>Aug 22 20:5{i}:00 mail-gw symantec: DLP scan completed on outbound smtp message id 41{i}b, no policy matched, TLS=1.3, delivered` },
  { id: "order-number-16-digits", bucket: "clean", why: "Sixteen digits is not automatically a card number. The rule uses the issuer prefixes (4xxx, 51-55xx) that a PAN actually starts with.",
    line: `<134>Aug 22 20:5{i}:00 erp01 sap: order reference 8812 3344 5566 77{i}0 confirmed for customer ACME-{i}, invoice emailed` },
  // ── 2.1111.0 — decoys for the thirteen rewrites ──────────────────────────
  { id: "fortigate-normal-api", bucket: "clean", why: "The FortiGate REST API is used by every automation job. The bypass rule needs the forged loopback Forwarded header or the admin-creation call.",
    line: `<134>Aug 22 22:0{i}:00 fgt01 fortigate: 10.4.1.{i} "GET /api/v2/monitor/system/status HTTP/1.1" 200 41{i}0 User-Agent: acme-netops/2.{i}` },
  { id: "lsass-normal-restart", bucket: "clean", why: "A clean reboot restarts LSASS. The LDAP rule reads a 1000 crash naming wldap32 as the faulting module.",
    line: `<134>Aug 22 22:0{i}:00 dc01 System: 6005 The Event log service was started, lsass.exe running normally after scheduled reboot {i}` },
  { id: "gcp-list-service-accounts", bucket: "clean", why: "Listing service accounts is ordinary tooling. The rule names the key-CREATION method.",
    line: `<134>Aug 22 22:1{i}:00 gcp-audit cloudaudit: methodName=google.iam.admin.v1.ListServiceAccounts resource=projects/acme-prod principal=soc-reader{i}@acme.com` },
  { id: "okta-normal-login", bucket: "clean", why: "Okta writes thousands of sign-in events. The rule reads a lifecycle deactivation, and the mass comes from its threshold.",
    line: `<134>Aug 22 22:1{i}:00 okta-sys okta: eventType=user.session.start actor=jdoe{i}@acme.com outcome=SUCCESS, client 10.4.1.{i}` },
  { id: "ebs-normal-report", bucket: "clean", why: "EBS runs concurrent programs continuously. The rule needs an execution method of Host, or FNDCPASS.",
    line: `<134>Aug 22 22:2{i}:00 ebs-prd oracle: FND_CONCURRENT request 41{i}0 completed normally, program XXAR_AGING execution method SQL*Plus` },
  { id: "trading-normal-fill", bucket: "clean", why: "Order fills are the venue's ordinary output. The rule reads a surveillance alert naming a market-abuse pattern.",
    line: `<134>Aug 22 22:2{i}:00 surv01 nasdaq-smarts: order 41{i}0 filled 1,{i}00 ACME.L at 412.{i}0, no surveillance alert raised` },
  { id: "snake-word-in-prose", bucket: "clean", why: "Snake and carbon are ordinary words. The Turla rule matches Uroburos and ComRAT bare and qualifies the rest.",
    line: `<134>Aug 22 22:3{i}:00 facilities ticket: INC-41{i} — carbon monoxide sensor in the snake enclosure at the visitor centre reading low` },
  { id: "npm-internal-registry", bucket: "clean", why: "Internal packages resolving from the internal registry is the correct outcome. The rule needs the public registry serving an internal name.",
    line: `<134>Aug 22 22:3{i}:00 build01 npm: @acme/internal-auth@2.{i}.0 resolved from https://npm.acme.internal/, integrity verified` },
  { id: "firmware-signed-update", bucket: "clean", why: "Signed firmware updates are routine maintenance. The rule needs an unsigned image, a downgrade, or a skipped signature check.",
    line: `<134>Aug 22 22:4{i}:00 srv-12 bmc: firmware update applied to NIC slot {i}, vendor signature verified, version 7.1{i}` },
  // A USB mass-storage mount was tried here as a decoy for the firmware rule and
  // withdrawn: "USB Mass Storage Device Connected" fired on it, and that rule is
  // NOT wrong to. Reporting removable media is its entire purpose, it says so in
  // its name, and it is medium severity precisely because the finding is "this
  // happened", not "this was an attack". A decoy has to be benign for every rule
  // that sees it, and this one was only benign for the rule it was aimed at.
  // "firmware-signed-update" above covers the firmware rule without that problem.
  { id: "dlp-card-scan-no-match", bucket: "clean", why: "DLP logs every scan, including the ones that match nothing. Naming cardholder data in a scan record is not a finding — the not_regex on both DLP rules excludes it.",
    line: `<134>Aug 22 23:1{i}:00 mail-gw symantec: DLP scan of outbound smtp message id 88{i}c against the cardholder data policy — no policy matched, delivered` },
  { id: "tenant-normal-request", bucket: "clean", why: "Every request in a multi-tenant app carries a tenant id. The rule needs a mismatch, a denial, or a cross-tenant verdict.",
    line: `<134>Aug 22 22:5{i}:00 app01 acme-api: tenant acme-uk requested resource owned by tenant acme-uk, row level security passed, 200 in {i}2 ms` },
  { id: "dlp-phi-internal-ok", bucket: "clean", why: "Clinical mail moves inside the hospital constantly. The rule needs a DLP policy match on PHI, not the word patient.",
    line: `<134>Aug 22 22:5{i}:00 mail-gw proofpoint: DLP scan on internal smtp message id 41c{i}, patient referral to consultant@acme.nhs.internal, no policy matched` },
  { id: "prototype-word-in-doc", bucket: "clean", why: "Prototype is an ordinary engineering word. The rule matches the __proto__ payload itself, plain or URL-encoded.",
    line: `<134>Aug 22 23:0{i}:00 wiki01 confluence: page updated — \"Prototype design review notes, iteration {i}\" by jdoe{i}@acme.com` },
  // ── 2.1114.0 — decoys for the twelve rewrites ────────────────────────────
  { id: "netcat-normal-portcheck", bucket: "clean", why: "netcat is an ordinary connectivity test. The reverse-shell rule needs -e, a /dev/tcp redirect, or the mkfifo trick.",
    line: `<85>Aug 23 09:0{i}:00 lnx01 auditd: type=EXECVE argc=4 a0="nc" a1="-zv" a2="db0{i}.acme.internal" a3="5432" uid=1001` },
  { id: "office-normal-open", bucket: "clean", why: "Office applications launch from Explorer all day. The macro rule needs an Office binary as the PARENT of a script host.",
    line: `<134>Aug 23 09:0{i}:00 ws-447{i} Sysmon: Process Create: Image: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE, ParentImage: C:\\Windows\\explorer.exe` },
  { id: "k8s-anonymous-healthz", bucket: "clean", why: "Every load balancer and readiness probe hits /healthz as system:anonymous. That is the design, and the not_regex excludes it.",
    line: `<134>Aug 23 09:1{i}:00 k8s-api audit: user=system:anonymous verb=get resource=/healthz sourceIPs=[10.4.1.{i}] responseStatus=200` },
  { id: "csp-report-normal-cdn", bucket: "clean", why: "CSP reports fire on ordinary pages and approved CDNs. The skimmer rule needs the violation on a checkout or payment path.",
    line: `<134>Aug 23 09:1{i}:00 shop01 csp-report: content-security-policy report on /blog/article-{i} — blocked-uri https://fonts.gstatic.com, font-src directive` },
  { id: "edr-single-process-read", bucket: "clean", why: "Debuggers and AV read process memory routinely. The rule needs a sweep across processes or a credential-search verdict.",
    line: `<134>Aug 23 09:2{i}:00 ws-447{i} edr: ReadProcessMemory on notepad.exe by C:\\Program Files\\WinDbg\\windbg.exe, single process, debugger attached` },
  { id: "iec104-normal-switching", bucket: "clean", why: "Control rooms trip breakers deliberately during planned switching. The rule needs the monitor to say the source was outside the approved set.",
    line: `<134>Aug 23 09:2{i}:00 sub-ids01 nozomi: IEC-104 C_SC_NA_1 trip command to breaker CB-4{i} from 10.4.1.2, approved master, work order WO-88{i}` },
  // MOVED FROM `clean` TO `policy`, and the old `why` is why: it read "the rule needs
  // an unauthorised verdict or a missing change record", which was true and was the
  // defect. No switch labels its own mirror session unauthorised, so that requirement
  // meant the rule could not fire on any real SPAN record at all — measured, a genuine
  // `%SPANSESSION-5-CONFIGURED` line and an ERSPAN to a remote address both reached
  // nothing anywhere in the library. The requirement is gone, so this record alerts
  // now, and that is a tuning choice rather than a defect: a mirror session is how
  // traffic gets copied, the event is the CONFIGURATION rather than the session
  // sitting there, and a small business configures one about never. A shop whose NDR
  // sensor really is re-provisioned on a schedule turns it off, which is what this
  // bucket is for.
  { id: "span-normal-change", bucket: "policy", why: "A SPAN session configured for a monitoring sensor, with a change record referenced. `Unauthorized Network Tap Detected` alerts here BY DESIGN as of this release: a switch never calls its own mirror unauthorised, so requiring that verdict is what kept the rule from reading any real mirror record. Copying every packet on a port is worth one alert and a tuning decision.",
    line: `<134>Aug 23 09:3{i}:00 core-sw01 ios: monitor session {i} configured for the NDR sensor, change record CHG-41{i} referenced, approved` },
  { id: "msol-normal-sync", bucket: "clean", why: "The directory-sync account authenticates every 30 minutes from the AD Connect server. The rule needs an unexpected host or a password reset burst.",
    line: `<134>Aug 23 09:3{i}:00 entra-audit AuditLogs: sign-in for MSOL_9f2b4a1c8e7d from adconnect01.acme.internal 10.4.1.20, scheduled sync, success` },
  { id: "signed-release-normal", bucket: "clean", why: "Signed releases ship constantly. The rule needs a hash that differs from the build, or a certificate reported stolen.",
    line: `<134>Aug 23 09:4{i}:00 rel01 pipeline: signed package acme-agent-7.1.{i}.msi hash matches the artifact this pipeline built, signature valid, published` },
  { id: "aws-oidc-github-actions", bucket: "clean", why: "GitHub Actions assuming an AWS role via OIDC is the recommended pattern — but it is also cross-provider, so the rule names the issuers and a human judges the role.",
    line: `<134>Aug 23 09:4{i}:00 cloudtrail aws: eventName=AssumeRole userIdentity={"type":"IAMUser","userName":"ci-deploy{i}"} roleArn=arn:aws:iam::123456789012:role/ci-readonly` },
  { id: "ot-fw-normal-deny", bucket: "clean", why: "The IT/OT firewall denies enterprise traffic to the control network constantly — that is segmentation working. The rule reads a PERMIT.",
    line: `<134>Aug 23 09:5{i}:00 ot-fw01 fortigate: session denied from Level 4 corporate 10.4.1.{i} to Level 2 control network 192.168.10.5, policy DENY-IT-TO-OT` },
  { id: "hl7-normal-tls", bucket: "clean", why: "HL7 feeds carry PHI by design; the finding is the transport. This one is TLS 1.3.",
    line: `<134>Aug 23 09:5{i}:00 integ01 mirth: HL7 ADT feed to partner endpoint https://partner.example.net:8443/hl7 — TLS 1.3, certificate pinned, {i}20 messages` },
  // ── 2.1118.0 — decoys for the twelve rewrites ────────────────────────────
  { id: "debugger-normal-alloc", bucket: "clean", why: "Debuggers and installers allocate memory in other processes. The injection rule needs the allocate-write-thread sequence or unbacked executable memory.",
    line: `<134>Aug 23 11:0{i}:00 ws-447{i} edr: VirtualAllocEx into acme-app.exe by C:\\Program Files\\WinDbg\\windbg.exe, debugger attached, no write followed` },
  { id: "thread-suspend-normal", bucket: "clean", why: "Profilers suspend threads routinely. The hijack rule needs SetThreadContext, which almost nothing legitimate calls on another thread.",
    line: `<134>Aug 23 11:0{i}:00 ws-447{i} edr: SuspendThread on acme-app.exe tid 88{i}2 by dotnet-counters.exe, resumed after sampling` },
  { id: "iis-normal-restart", bucket: "clean", why: "IIS is restarted and reconfigured constantly. The backdoor rule needs a module install or a globalModules edit.",
    line: `<134>Aug 23 11:1{i}:00 web01 Sysmon: Process Create: CommandLine: iisreset.exe /restart, User: CORP\\svc-web{i}` },
  { id: "custody-normal-withdraw", bucket: "clean", why: "Exchanges process withdrawals continuously. The drain rule needs an anomalous outflow verdict, a freshly created destination, or a threshold change.",
    line: `<134>Aug 23 11:1{i}:00 custody01 fireblocks: withdraw from hot wallet 0x9f2b to whitelisted address 0x88{i}c — 1.{i} ETH, within policy, approved` },
  { id: "goose-normal-publish", bucket: "clean", why: "GOOSE messages publish continuously on a substation bus with an increasing state number. The rule reads a REGRESSION.",
    line: `<134>Aug 23 11:2{i}:00 sub-ids01 nozomi: GOOSE stNum incremented to 41{i}0 on IED bay-{i}, sqNum 0, publisher healthy` },
  { id: "profinet-normal-cycle", bucket: "clean", why: "PROFINET IO data cycles every few milliseconds. The rule reads a DCP set, an AR abort, or an unauthorised verdict.",
    line: `<134>Aug 23 11:2{i}:00 ics-ids01 nozomi: PROFINET cyclic IO data exchange controller to rack-{i}, {i}20 frames, AR established and healthy` },
  { id: "entra-normal-signin", bucket: "clean", why: "Entra writes a risk assessment on every sign-in, most of them clean. The rule reads the impossibleTravel risk event specifically.",
    line: `<134>Aug 23 11:3{i}:00 entra-risk AAD: riskEventType=none for jdoe{i}@acme.com, riskLevel=low, London, familiar device` },
  { id: "usb-archive-no-password", bucket: "clean", why: "Copying an ordinary archive to a USB drive is routine. The rule needs the archive to be encrypted, which is what defeats the DLP on the drive.",
    line: `<134>Aug 23 11:3{i}:00 ws-447{i} Sysmon: Process Create: CommandLine: 7z.exe a E:\\photos-{i}.7z D:\\pictures\\ — removable USB volume E:` },
  { id: "ec2-normal-internal", bucket: "clean", why: "Cloud workloads talk to on-prem services over Direct Connect by design. The rule needs an unexpected or first-time verdict.",
    line: `<134>Aug 23 11:4{i}:00 aws-vpcflow flowlogs: EC2 i-0a1b2c3d session to on-prem 10.20.30.4{i}:1433 over Direct Connect, established route, {i}20 flows today` },
  { id: "qbot-word-collision", bucket: "clean", why: "Three letters and a word are not a fact — \\bqbot\\b is qualified. Qakbot and Pinkslipbot are matched bare because nothing else is called that.",
    line: `<134>Aug 23 11:4{i}:00 chat01 slack: channel #qbot-project created by jdoe{i}@acme.com for the quarterly bot rollout` },
  { id: "turbine-normal-curtail", bucket: "clean", why: "Wind farms curtail turbines on grid instruction every day. The rule needs the monitor to say the source was unauthorised.",
    line: `<134>Aug 23 11:5{i}:00 wf-ids01 nozomi: IEC 61400-25 WTUR ctlVal write to turbine T-4{i} from the approved SCADA master 10.4.1.2, grid curtailment` },
  // Reshaped. This started as an IPS line reporting a BLOCKED exploit attempt
  // against a patched host, and "CVE Exploit Attempt" fired on it — correctly.
  // An attempt is an attempt whether or not it lands, and that rule is named for
  // exactly what it saw. A decoy has to be benign for every rule that reads it,
  // so the attempt framing is gone and what remains tests the thing it was aimed
  // at: a scanner reporting a host is NOT vulnerable, where `vulnerable` is a
  // substring of `not vulnerable` and the not_regex is what tells them apart.
  // The CVE number here is deliberately not a real one. A first version templated
  // over CVE-2023-3436{i}, which produces CVE-2023-34362 on one of its ten
  // variants -- the MOVEit CVE, which a shipped rule matches by name. Worth
  // recording as a lead rather than a fix: rules keyed on a bare CVE number will
  // fire on a scanner reporting that CVE REMEDIATED, and there are dozens of them.
  { id: "vuln-scan-patched-host", bucket: "clean", why: "A scanner confirming remediation names the CVE and the word vulnerable. The rule's not_regex separates 'not vulnerable' from 'vulnerable'.",
    line: `<134>Aug 23 11:5{i}:00 vuln01 tenable: scan of web0{i} — CVE-2019-1{i}234 remediated, patch KB5028166 present, host not vulnerable` },
  // ── 2.1120.0 — decoys for the twelve rewrites ────────────────────────────
  { id: "k8s-webhook-normal-update", bucket: "clean", why: "Webhook configurations are updated by every Helm upgrade. The rule needs failurePolicy=Ignore or the webhook being deleted.",
    line: `<134>Aug 23 13:0{i}:00 k8s-api audit: verb=update resource=validatingwebhookconfigurations name=gatekeeper-validating-webhook failurePolicy=Fail user=helm-{i}` },
  { id: "terraform-normal-apply", bucket: "clean", why: "Terraform applies run continuously in CI. The rule needs a local-exec provisioner or a module from an arbitrary account.",
    line: `<134>Aug 23 13:0{i}:00 build01 terraform: apply complete — {i} added, 0 changed, 0 destroyed, module source registry.terraform.io/acme/vpc/aws` },
  { id: "azure-normal-rbac", bucket: "clean", why: "Role assignments happen constantly. The hijack rule needs a tenant transfer or elevateAccess at root scope.",
    line: `<134>Aug 23 13:1{i}:00 azure-activity azure: operationName=Microsoft.Authorization/roleAssignments/write scope=/subscriptions/acme-prod/resourceGroups/rg-{i} role=Reader` },
  { id: "apollo-word-collision", bucket: "clean", why: "Apollo, Athena and Poseidon are ordinary words and common project names. Each is qualified with mythic/agent/payload/callback.",
    line: `<134>Aug 23 13:1{i}:00 jira01 atlassian: project APOLLO issue APOLLO-41{i} transitioned to Done by jdoe{i}@acme.com` },
  { id: "es-normal-secured", bucket: "clean", why: "Elasticsearch starts and serves searches all day. The rule needs security disabled, a public bind, or an authentication failure.",
    line: `<134>Aug 23 13:2{i}:00 es01 elasticsearch: node started, http bound to 10.4.1.{i}:9200, xpack.security.enabled true, TLS on transport` },
  { id: "dormant-account-no-priv", bucket: "clean", why: "Dormant accounts exist in every directory. The rule needs the orphaned account to be USED, and used for something privileged.",
    line: `<134>Aug 23 13:2{i}:00 dc01 iam: dormant account report — svc-legacy0{i} last logon 41{i} days ago, no owner, scheduled for review` },
  { id: "local-shutdown-normal", bucket: "clean", why: "Servers are rebooted locally for patching every month. The rule needs the remote qualifier — a UNC-prefixed initiating host or -ComputerName.",
    line: `<134>Aug 23 13:3{i}:00 srv-1{i} System: 1074 The process C:\\Windows\\System32\\shutdown.exe has initiated the restart of computer SRV-1{i} on behalf of user CORP\\svc-patch: Operating System: Service pack` },
  { id: "helpdesk-verified-reset", bucket: "clean", why: "Help desks reset MFA legitimately every day. The rule needs the reset to arrive without verification.",
    line: `<134>Aug 23 13:3{i}:00 okta-sys okta: MFA factor reset for jdoe{i}@acme.com by help desk agent — caller verified by callback to the number on record` },
  { id: "rail-normal-signalling", bucket: "clean", why: "Interlockings throw points on timetable all day. The rule needs an unauthorised or tampered verdict.",
    line: `<134>Aug 23 13:4{i}:00 rail-ids01 nozomi: EULYNX point machine throw command to interlocking IXL-{i} from the approved control centre 10.4.1.2, timetable move` },
  { id: "payment-normal-cop-match", bucket: "clean", why: "Confirmation of Payee runs on every payment and usually matches. The rule reads the mismatch.",
    line: `<134>Aug 23 13:4{i}:00 pay01 finastra: wire payment 12,{i}00 GBP released — confirmation of payee matched, dual control satisfied by two approvers` },
  { id: "suspended-process-normal", bucket: "clean", why: "Debuggers and installers start processes suspended. The hollowing rule needs the unmap, or an image-versus-memory mismatch.",
    line: `<134>Aug 23 13:5{i}:00 ws-447{i} Sysmon: Process Create: acme-installer.exe created child setup.exe with CREATE_SUSPENDED, resumed after configuration` },
  { id: "ti-feed-hash-import", bucket: "clean", why: "A feed being loaded lists thousands of hashes. The rule's not_regex separates a catalogue from a sighting.",
    line: `<134>Aug 23 13:5{i}:00 ti01 opencti: MISP feed import completed — 41{i}0 file hash indicators ingested from the community collection` },

  // ── 2.1122.0 ──────────────────────────────────────────────────────────────
  // Decoys for the cluster release. Several are deliberately one word away from
  // the attack: CONFIG SET is routine until the key is `dir`, MODULE LOAD is
  // routine until the path is world-writable, and a Clarity extract is routine
  // until the row count has four digits. A rule that cannot tell those apart is
  // not a detection, it is a page at 3am.
  { id: "redis-config-set-normal", bucket: "clean", why: "Operators tune Redis with CONFIG SET constantly. The rule needs the key to be dir or dbfilename AND the value to be a cron, ssh or webroot path.",
    line: `<134>Aug 25 09:0{i}:00 redis0{i} redis: MONITOR 1756112460.{i}23456 [0 10.4.1.{i}:44312] "CONFIG" "SET" "maxmemory-policy" "allkeys-lru"` },
  { id: "redis-module-startup", bucket: "clean", why: "RedisJSON and RediSearch are loaded from /usr/lib at start-up by the loadmodule directive. The rule is bounded to world-writable paths for exactly this reason.",
    line: `<134>Aug 25 09:0{i}:00 redis0{i} redis: Module 'ReJSON' v20{i}00 loaded from /usr/lib/redis/modules/rejson.so by the loadmodule directive` },
  { id: "redis-startup-secured", bucket: "clean", why: "A correctly configured Redis says protected mode is ON. The rule reads DENIED — the refusal, not the setting.",
    line: `<134>Aug 25 09:0{i}:00 redis0{i} redis: Ready to accept connections tcp, bound to 10.4.1.{i}:6379, protected mode enabled and requirepass configured` },
  { id: "rmm-agent-scheduled-patch", bucket: "clean", why: "Managed service providers run Atera and ScreenConnect legitimately. The APT rule needs a delivery context — a file-share lure, or an unapproved verdict.",
    line: `<134>Aug 25 09:1{i}:00 ws-447{i} edr: AteraAgent service started for the scheduled patch window, agent enrolled to the acme MSP tenant` },
  { id: "pwnkit-remediated-report", bucket: "clean", why: "A scanner reporting CVE-2021-4034 writes the same number an intrusion does. This line exists to hold the not_regex that separates a remediation report from an exploit.",
    line: `<134>Aug 25 09:1{i}:00 vulnmgmt tenable: host lnx0{i} — CVE-2021-4034 PwnKit privilege escalation remediated by polkit-0.115-13.el8_5.2, no longer vulnerable` },
  { id: "sap-su01-password-reset", bucket: "policy", why: "The service desk resets SAP passwords through SU01 every day. The rule needs a wide profile (SAP_ALL, S_A.SYSTEM) or the user master table itself.",
    line: `<134>Aug 25 09:2{i}:00 sap-prd sapsec: SU01 password reset for user MMUELLER{i} by the service desk, authorisation profile unchanged, client 100` },
  { id: "clarity-small-dim-extract", bucket: "clean", why: "Epic Clarity runs extracts nightly and most of them move a handful of dimension rows. The rule needs four digits of row count.",
    line: `<134>Aug 25 09:2{i}:00 ehr-etl epic: Epic Clarity extract job CLARITY_DIM_NIGHTLY finished — table ZC_DEPARTMENT unloaded rows=482 to the reporting warehouse` },
  { id: "scm-7040-other-service", bucket: "clean", why: "Event 7040 fires whenever any service start type changes, which is most patch Tuesdays. The rule requires the Windows Event Log service to be the one named.",
    line: `<13>Aug 25 09:3{i}:00 srv-1{i} Service Control Manager: 7040 The start type of the Background Intelligent Transfer Service was changed from demand start to auto start.` },
  { id: "sc-query-eventlog", bucket: "clean", why: "Querying a service is read-only and monitoring agents do it on a schedule. The rule reads config, stop and delete.",
    line: `<13>Aug 25 09:3{i}:00 srv-1{i} Sysmon: Process Create: CommandLine: sc.exe query eventlog` },
  { id: "edr-informational-heartbeat", bucket: "clean", why: "An EDR emits far more informational lines than detections. The alert-cluster rule reads the severity, so a low one must not reach the counter.",
    line: `<134>Aug 25 09:3{i}:00 ws-447{i} crowdstrike: SeverityName: Informational — Falcon sensor heartbeat received from host ws-447{i}, sensor 7.1{i}` },
  { id: "vulnscan-high-finding", bucket: "clean", why: "A vulnerability scan reports dozens of high-severity findings per host and would trip a three-per-host threshold on its own. The rule is bounded to detection and prevention verdicts.",
    line: `<134>Aug 25 09:3{i}:00 vulnmgmt qualys: QID 3801{i} severity High — TLS 1.0 enabled on 10.4.1.{i}:443, remediation available in the patch catalogue` },

  // ── 2.1124.0 ──────────────────────────────────────────────────────────────
  // The vendor-verdict tier is the easiest place in the library to be noisy,
  // because every EDR emits far more routine telemetry than detections and all
  // of it carries the product's name. These decoys are the routine half of each
  // vendor's own schema — a clean scan result, an informational status, a
  // sensor version. The proxy line is the reverse case: a benign category on a
  // block, which is what an allow-list violation looks like and is not malware.
  { id: "s1-clean-scan", bucket: "clean", why: "SentinelOne reports every completed scan, and most find nothing. The rule reads confidenceLevel, analystVerdict and mitigationStatus — the fields a real threat carries.",
    line: `<134>Aug 25 10:0{i}:00 ws-447{i} sentinelone: Full Disk Scan finished on ws-447{i}, filesScanned: 41{i}203, threatsFound: 0, agentVersion: 24.2.3.{i}` },
  { id: "s1-false-positive-verdict", bucket: "clean", why: "An analyst marking a detection a false positive is the workflow working. analystVerdict has to be true_positive for the rule to read it as a finding.",
    line: `<134>Aug 25 10:0{i}:00 ws-447{i} sentinelone: threatInfo: {"threatName":"Generic.Heuristic","confidenceLevel":"suspicious","analystVerdict":"false_positive","mitigationStatus":"mitigated"}` },
  { id: "falcon-sensor-informational", bucket: "clean", why: "Falcon streams status and inventory events continuously. PatternDisposition and FalconHostLink only appear on a detection.",
    line: `<134>Aug 25 10:0{i}:00 ws-447{i} crowdstrike: SensorHeartbeat — AgentVersion: 7.1{i}.17{i}06, SeverityName: Informational, ReducedFunctionalityMode: no` },
  { id: "defender-1001-scan-finished", bucket: "clean", why: "Defender logs a completed scan on every endpoint every day. ServiceSource, DetectionSource and ThreatFamilyName only appear on an alert.",
    line: `<13>Aug 25 10:1{i}:00 ws-447{i} Microsoft-Windows-Windows Defender: 1001 An antimalware scan has finished. ScanType: Antimalware, ThreatsDetected: 0, Duration: {i}m14s` },
  { id: "cortex-low-severity", bucket: "clean", why: "Cortex writes its severity as an enum, and most alerts are SEV_020_LOW or SEV_030_MEDIUM. The rule reads SEV_040 and SEV_050.",
    line: `<134>Aug 25 10:1{i}:00 cortex-xdr paloalto: alert_name=Uncommon parent process severity=SEV_020_LOW action_pretty=Detected (Reported) agent_hostname=ws-447{i}` },
  { id: "cylance-safe-file", bucket: "clean", why: "Cylance scores every executable it sees and the great majority come back safe. The rule needs a quarantine status or an unsafe-magnitude score.",
    line: `<134>Aug 25 10:2{i}:00 ws-447{i} cylance: Event Type: Threat, Event Name: threat_changed, File Name: setup{i}.exe, Cylance Score: 12, Status: Allowed, Classification: File Unavailable` },
  { id: "proxy-block-policy-category", bucket: "clean", why: "A proxy blocks far more on acceptable-use policy than on threats — streaming, shopping, social. The rule needs a malicious category or a threat field beside the block.",
    line: `<134>Aug 25 10:2{i}:00 zscaler-nss zscaler: action=Blocked reason=Policy urlcategory=Streaming Media url=hxxps://video{i}.example.com/ user=jdoe{i}@acme.com` },
  // WITHDRAWN, and worth leaving the reasoning here rather than a gap.
  //
  // A template read `sentinelone: agentDetectionInfo — classification: Malware,
  // filePath: C:\Users\Public\a.exe`, to hold open the fix that stopped
  // "Malicious Email Attachment Detected" claiming EDR verdicts as mail
  // findings. It did hold that open. It was also, plainly, a malware verdict —
  // so "SentinelOne Threat Detection" fired on it and was RIGHT to. A clean
  // template has to be benign for every rule in the library, not just the one
  // it was written for, and this one was benign for exactly one.
  //
  // The fix is proven on the scenario side instead, which is where it belongs:
  // before it, the SentinelOne attack scenarios raised "Malicious Email
  // Attachment Blocked"; after it, they do not. That is the same evidence
  // without asking the corpus to call an attack routine.
  { id: "jenkins-normal-build", bucket: "clean", why: "Jenkins serves build pages and console output all day. The rule reads the script console endpoints, the CLI @file form and the Groovy stack trace.",
    line: `<14>Aug 25 10:3{i}:00 jenkins01 jenkins: 10.4.1.{i} - jdoe [25/Aug/2026:10:30:00 +0000] "GET /jenkins/job/acme-api/41{i}/console HTTP/1.1" 200 88{i}1` },
  { id: "mysql-normal-outfile-report", bucket: "policy", why: "Analysts export query results with INTO OUTFILE legitimately. The rule needs the destination to be a webroot, an ssh directory or a script extension.",
    line: `<134>Aug 25 10:3{i}:00 db01 mysqld: Query  SELECT order_id, total FROM sales WHERE day = '2026-08-2{i}' INTO OUTFILE '/var/lib/mysql-files/sales-2{i}.csv'` },

  // ── 2.1128.0 ──────────────────────────────────────────────────────────────
  // Two of these are POLICY rather than clean, and the distinction is the whole
  // reason that bucket exists: an admin using su, or a Lambda being redeployed,
  // is real administrative activity that a reasonable org might or might not
  // want on a queue. Calling those false positives would be a judgement about
  // someone else's risk appetite. The rest are clean by any standard.
  { id: "arpwatch-new-station", bucket: "clean", why: "arpwatch announces every host it has not seen before, which is every new laptop and phone. The rule reads a flip flop, a bogon or a switch's own deny — a MAC that changed, not one that arrived.",
    line: `<134>Aug 26 09:0{i}:00 mon01 arpwatch: new station 10.20.30.{i} aa:bb:cc:dd:ee:0{i} on eth0` },
  { id: "sudo-successful-admin", bucket: "policy", why: "Admins use sudo all day and this is what success looks like. The failure rule needs sudo's own refusal wording; the escalation rule needs the outcome NOT to be a refusal.",
    line: `<85>Aug 26 09:0{i}:00 web01 sudo: svc-deploy : TTY=pts/{i} ; PWD=/opt/acme ; USER=root ; COMMAND=/usr/bin/systemctl restart acme-api` },
  { id: "su-session-closed", bucket: "clean", why: "Every su session that opens also closes, and PAM logs both. The rule reads the opening, and only for root.",
    line: `<85>Aug 26 09:0{i}:00 web01 su: pam_unix(su-l:session): session closed for user postgres` },
  { id: "entra-signin-no-risk", bucket: "clean", why: "Entra ID Protection scores every sign-in and nearly all of them come back clean. The rule reads the leakedCredentials risk event, not the field that names it.",
    line: `<134>Aug 26 09:1{i}:00 aad-conn azure: SignInLogs — userPrincipalName: jdoe{i}@acme.com, riskState: none, riskLevelDuringSignIn: none, resultType: 0` },
  { id: "azure-sdk-token-normal", bucket: "clean", why: "The Azure SDK acquires managed-identity tokens constantly and reads one environment variable at a time. The rule needs the identity endpoint path itself, or a process holding BOTH halves of the MSI pair.",
    line: `<134>Aug 26 09:1{i}:00 func-app appsvc: Azure.Identity DefaultAzureCredential acquired a token for https://storage.azure.com/ via ManagedIdentityCredential, cached {i}59s` },
  { id: "lambda-normal-deploy", bucket: "policy", why: "Every CI pipeline that ships a Lambda calls UpdateFunctionCode. This rule is a 'the function changed' rule by design and always was — the layer and runtime-hook branches added in 2.1128.0 fire on nothing this does not already.",
    line: `{"eventSource":"lambda.amazonaws.com","eventName":"UpdateFunctionCode","requestParameters":{"functionName":"acme-api"},"userIdentity":{"userName":"svc-deploy"},"sourceIPAddress":"10.4.1.{i}"}` },

  // ── 2.1135.0 ──────────────────────────────────────────────────────────────
  // Most of this release's rewrites detect a TOOL or a SETTING, and the routine
  // half of each is what these hold open: the same sync client on the corporate
  // tenant, the same screen recorder in a meeting, the same RDP session an admin
  // opens every morning. Two of them are the specific line the rule was written
  // NOT to fire on — a resolver answering normally, a NetworkPolicy being read.
  { id: "casb-corporate-tenant-upload", bucket: "clean", why: "The sanctioned OneDrive tenant is where corporate files are supposed to go. The rule reads a personal or unsanctioned instance, or an eight-digit byte count on a consumer endpoint.",
    line: `<134>Aug 26 11:0{i}:00 casb01 netskope: app=OneDrive instance_type=corporate user=jdoe{i}@acme.com activity=Upload object=Q3-plan.pptx bytes=41982 policy=allow` },
  { id: "k8s-networkpolicy-read", bucket: "clean", why: "Every controller and dashboard lists NetworkPolicies constantly. The rule reads delete and patch, and a pod that sidesteps the CNI.",
    line: `<134>Aug 26 11:0{i}:00 k8s-api audit: verb=list resource=networkpolicies namespace=payments user=system:serviceaccount:kube-system:controller` },
  { id: "fw-normal-asn-enrichment", bucket: "clean", why: "Every allowed flow carries an as_owner once enrichment is on. The rule needs the label to say bulletproof, or an abuse score of ninety and above.",
    line: `<134>Aug 26 11:1{i}:00 fw01 PaloAlto: TRAFFIC allow 10.4.1.{i} -> 151.101.1.{i}:443 as_owner=Fastly Inc threat_class=cdn abuse_score=0 app=ssl` },
  { id: "teams-meeting-recording", bucket: "clean", why: "Meeting recorders capture the screen by design and every org runs one. The rule reads the tools an operator reaches for — psr.exe headless, gdigrab, CopyFromScreen — not the fact of a capture.",
    line: `<13>Aug 26 11:1{i}:00 ws-447{i} Sysmon: Process Create: CommandLine: "C:\\Program Files\\Microsoft\\Teams\\current\\Teams.exe" --type=renderer --enable-features=ScreenCapture` },
  { id: "dnsmasq-normal-answer", bucket: "clean", why: "A resolver answers millions of queries a day. The rule reads the protection FIRING — dnsmasq's own rebind message, or unbound refusing a private address from upstream.",
    line: `<134>Aug 26 11:2{i}:00 gw01 dnsmasq[81{i}]: reply api.acme.com is 151.101.1.{i}` },
  { id: "usb-storage-enumerated", bucket: "clean", why: "USB devices are installed all day and most are storage or a mouse. The keylogger rule needs a KEYBOARD to enumerate, or one of the vendor names sold for the purpose.",
    line: `<13>Aug 26 11:2{i}:00 ws-447{i} Microsoft-Windows-UserPnp: 20001 Driver Management concluded the process to install driver for Device Instance ID USB\\VID_0781&PID_558{i} — mass storage device` },
  { id: "rdp-console-logon", bucket: "clean", why: "Logon type 2 is someone at the keyboard and type 5 is a service. Only type 10 is RemoteInteractive, which is what the lateral-movement counter reads.",
    line: `<13>Aug 26 11:3{i}:00 ws-447{i} Microsoft-Windows-Security-Auditing: 4624 An account was successfully logged on. Logon Type: 2 Account Name: jdoe{i} Source Network Address: -` },
  { id: "sysinternals-psexec-help", bucket: "policy", why: "Admins run PsExec legitimately, and the tooling rule is a 'this tool ran' rule by design. Kept as POLICY rather than counted against the rate, because whether PsExec should alert is a judgement about someone else's estate.",
    line: `<13>Aug 26 11:3{i}:00 srv-1{i} Sysmon: Process Create: CommandLine: psexec.exe \\\\srv-1{i} -s -accepteula cmd /c ipconfig /all` },

  // ── 2.1138.0 ──────────────────────────────────────────────────────────────
  // Three of this release's rewrites needed a decoy that is one field away from
  // the attack: a registry host that IS on the allow-list, an image tag that is
  // versioned rather than mutable, and a mailbox read by the person who owns the
  // mailbox. The last one is why that rule gained a second condition — without
  // it, a threshold of ten distinct messages alerts on everyone who read their
  // inbox this morning.
  { id: "dot1x-normal-auth", bucket: "clean", why: "Every laptop authenticates to the switch each morning and the facility code is the same one. The rule reads a FAILURE that lands the port in a guest or auth-fail VLAN, or MAB admitting a device with no supplicant.",
    line: `<134>Aug 26 14:0{i}:00 sw-acc07 %DOT1X-5-SUCCESS: Authentication successful for client (aabb.ccdd.ee0{i}) on Interface Gi1/0/1{i} AuditSessionID 0A040109` },
  { id: "image-pull-allowed-registry", bucket: "clean", why: "Nodes pull from the sanctioned registry constantly. The allow-list is a lookahead on the registry HOST, which is the only place the answer lives.",
    line: `<134>Aug 26 14:0{i}:00 k8s-node0{i} kubelet: Pulling image "123456789012.dkr.ecr.us-east-1.amazonaws.com/acme/api:1.4.{i}" for pod payments/api-7d9f` },
  { id: "ecr-versioned-push", bucket: "clean", why: "Every CI run pushes an image. The poisoning rule reads a MUTABLE tag being overwritten — latest, prod, stable — because that is what silently reaches a node on the next restart.",
    line: `{"eventSource":"ecr.amazonaws.com","eventName":"PutImage","requestParameters":{"repositoryName":"acme/api","imageTag":"1.4.{i}"},"userIdentity":{"userName":"svc-ci"},"sourceIPAddress":"10.4.1.{i}"}` },
  { id: "dhcp-ack-normal-lease", bucket: "clean", why: "A DHCP server issues leases all day. The starvation rules read the pool running out, or the snooping rate-limit tripping.",
    line: `<134>Aug 26 14:1{i}:00 dhcp01 dhcpd: DHCPACK on 10.20.30.{i} to aa:bb:cc:dd:ee:0{i} (ws-447{i}) via eth0 lease 43200s` },
  { id: "tmp-write-no-exec", bucket: "clean", why: "Package managers and installers write to /tmp on every run. The rule reads an execve WITH the path, or the chmod +x that precedes one.",
    line: `<85>Aug 26 14:1{i}:00 web01 apt: Fetched 41{i} kB in 1s — unpacking archive to /tmp/apt-dpkg-install-9f2b/` },
  { id: "log-agent-normal-start", bucket: "clean", why: "Agents restart on upgrade and on reboot, and systemd logs both halves. The rule reads the stop.",
    line: `<85>Aug 26 14:2{i}:00 srv-1{i} systemd: Started filebeat.service - Filebeat sends log files to Logstash or directly to Elasticsearch.` },
  { id: "mailbox-owner-reads-own-mail", bucket: "clean", why: "MailItemsAccessed fires when anyone reads a message including the owner. LogonType 0 is the owner; the rule needs 1 (admin) or 2 (delegate), which is the whole difference between collection and a Tuesday.",
    line: `{"CreationTime":"2026-08-26T14:2{i}:00","Operation":"MailItemsAccessed","Workload":"Exchange","UserId":"jdoe{i}@corp.com","MailboxOwnerUPN":"jdoe{i}@corp.com","LogonType":0,"OperationCount":3}` },
  { id: "nft-marketplace-listing", bucket: "clean", why: "setApprovalForAll is how every legitimate marketplace listing works — the seller approves the marketplace contract. The rule needs a drain, an attacker or an unknown operator beside it.",
    line: `<134>Aug 26 14:3{i}:00 chain-mon forta: setApprovalForAll on 0x41c2ab granted to OpenSea Seaport 0x00000000000000adc04c56bf30ac9d3c0aaf14dc by owner` },

  // ── 2.1141.0 ──────────────────────────────────────────────────────────────
  // Three of these guard rules that count rather than judge: an OAuth refresh, a
  // PIM activation, a duplicated-looking query string. A threshold rule is
  // excluded from the false-positive rate by design, so these are here to keep
  // the CONDITION honest — the counter is only as good as what feeds it.
  { id: "querystring-distinct-params", bucket: "clean", why: "Every request has multiple parameters. The HPP rule needs the SAME name twice, which is a backreference and not a count.",
    line: `<14>Aug 27 09:0{i}:00 web01 nginx: 10.4.1.{i} - - [27/Aug/2026:09:01:00 +0000] "GET /api/search?q=invoice&page={i}&sort=date&limit=50 HTTP/1.1" 200 41{i}2` },
  { id: "api-profile-update-safe", bucket: "clean", why: "Users update their own profiles constantly. The mass-assignment rule needs a privilege field and a privileged value together, not any PATCH body.",
    line: `<14>Aug 27 09:0{i}:00 api01 app: PATCH /api/v2/users/441{i} body={"displayName":"J Doe","timezone":"Europe/London","locale":"en-GB"} from 10.4.1.{i}` },
  { id: "url-percent-encoded-space", bucket: "clean", why: "Percent-encoding is how URLs work — %20, %2F and friends are everywhere. The rule reads OVERLONG and DOUBLE encodings, which no browser emits.",
    line: `<14>Aug 27 09:1{i}:00 web01 nginx: 10.4.1.{i} - - [27/Aug/2026:09:10:00 +0000] "GET /reports/Q3%20summary%20{i}.pdf HTTP/1.1" 200 8412{i}` },
  { id: "pim-activation-normal", bucket: "policy", why: "Activating a PIM role is what PIM is FOR. The alert rule reads the POLICY being weakened; counting activations is the JIT rule's job, at fifty per user.",
    line: `<134>Aug 27 09:1{i}:00 aad-audit azure: Add member to role completed (PIM activation) — role Exchange Administrator, user opsadmin{i}@acme.com, justification "ticket INC-41{i}", duration PT4H` },
  { id: "oauth-authorization-code", bucket: "clean", why: "The authorization-code exchange happens on every fresh sign-in. The rate rule counts refresh_token grants specifically.",
    line: `<14>Aug 27 09:2{i}:00 idp01 nginx: 10.4.1.{i} - - [27/Aug/2026:09:25:00 +0000] "POST /oauth2/v2.0/token HTTP/1.1" 200 141{i} grant_type=authorization_code client_id=9f2b4a1c` },
  { id: "lis-normal-result-release", bucket: "clean", why: "A lab releases results all day and the LIS names itself in every line. The rule needs a denial, a breach, or a bulk export beside the product name.",
    line: `<134>Aug 27 09:3{i}:00 lis01 sunquest: Sunquest Laboratory — result released for accession 26082{i}, panel CBC, verified by tech rtech0{i}` },
  { id: "sis-normal-enrolment", bucket: "clean", why: "Registration systems write student records constantly. The FERPA rule needs an unauthorized, bulk or without-consent verdict beside the product.",
    line: `<134>Aug 27 09:3{i}:00 sis01 ellucian: Ellucian Banner — enrolment updated for student 90210{i}, term 202609, by advisor advisor0{i}` },

  // ── 2.1142.0 ──────────────────────────────────────────────────────────────
  // Five of this release's survivors COUNT rather than judge — slowloris, toll
  // fraud, IDOR — and a threshold rule is excluded from the false-positive rate
  // by design. These are here to keep the CONDITION honest anyway: the counter
  // is only ever as good as what feeds it, and a condition that matches every
  // 403 in the estate makes a threshold of ten meaningless rather than safe.
  { id: "nginx-normal-keepalive-close", bucket: "clean", why: "Connections close all day and nginx logs it. The rule reads the header-read timeout specifically — the client that opened a request and never finished sending it.",
    line: `<14>Aug 27 15:0{i}:00 web01 nginx: 2026/08/27 15:01:00 [info] 812#812: *4120{i} client 10.4.1.{i} closed keepalive connection` },
  { id: "sip-successful-register", bucket: "clean", why: "Every desk phone re-registers on a timer. The rule reads Asterisk's SecurityEvent records and a 401 or 403 on the REGISTER.",
    line: `<134>Aug 27 15:0{i}:00 pbx01 asterisk: Registration from "441{i}" <sip:441{i}@10.4.1.5> succeeded, expires 120s` },
  { id: "sip-domestic-call", bucket: "clean", why: "A PBX dials ordinary numbers constantly. The premium branch is bounded to satellite and the West African ranges, which is where toll fraud actually goes.",
    line: `<134>Aug 27 15:0{i}:00 pbx01 asterisk: CDR dialed destination 020746{i}0123 from extension 441{i}, duration 21{i}s, disposition ANSWERED` },
  { id: "graphql-normal-query", bucket: "clean", why: "A GraphQL API answers thousands of ordinary queries. The DoS rule reads the server REFUSING one for depth, complexity or batch size.",
    line: `<14>Aug 27 15:1{i}:00 api01 apollo: operation getInvoice completed in 1{i}ms, depth 4, complexity 12, 200 OK` },
  { id: "api-404-not-403", bucket: "clean", why: "A missing record is a 404 and happens on every stale bookmark. The IDOR rule reads 401 and 403 — refused, not absent — because that is what probing someone else's id returns.",
    line: `<14>Aug 27 15:1{i}:00 api01 nginx: 10.4.1.{i} - jdoe{i} [27/Aug/2026:15:15:00 +0000] "GET /api/invoices/9920{i} HTTP/1.1" 404 41` },
  { id: "slack-normal-post", bucket: "clean", why: "chat.postMessage is how every bot in the workspace works. The rule reads the READ methods — conversations.history, search.messages — and the export events.",
    line: `<134>Aug 27 15:2{i}:00 slack-audit slack: api_call method=chat.postMessage channel=C4120{i}ACME user=U9F2B app=deploy-bot` },
  { id: "k8s-namespace-baseline-label", bucket: "clean", why: "Namespaces get pod-security labels on creation and baseline or restricted is the point of them. The rule reads the value `privileged`, which is enforcement switched off.",
    line: `<134>Aug 27 15:2{i}:00 k8s-api audit: verb=create resource=namespaces name=team-{i} object={"metadata":{"labels":{"pod-security.kubernetes.io/enforce":"restricted"}}} user=svc-platform` },
  { id: "dicom-normal-cstore", bucket: "clean", why: "A radiology department moves studies between known AE titles all day. The rule needs an anomaly, a rejection or an unknown peer.",
    line: `<134>Aug 27 15:3{i}:00 pacs01 dcm4che: C-STORE-RQ accepted from AE title CT_SCANNER_0{i} to PACS_MAIN, study 1.2.840.10008.41{i}, 214 objects` },
  { id: "doas-successful", bucket: "policy", why: "doas succeeding is an admin doing their job, exactly like sudo succeeding. The rule reads the refusal.",
    line: `<85>Aug 27 15:4{i}:00 bsd01 doas: jdoe{i} ran command /usr/sbin/pkg_add as root from /home/jdoe{i}` },

  // ── 2.1144.0 — decoys for the AI cluster rewrite ────────────────────────
  // The second entry is the one that earned its place: the first draft of the
  // weight-exfiltration rule matched any fetch of a .safetensors file, which is
  // an alert on every data scientist doing their job. This line is what caught
  // it, and it stays as the proof the rule now reads direction.
  { id: "ai-gateway-normal-completion", bucket: "clean", why: "An AI gateway logs every completion it forwards. The prompt-extraction rule reads the attack text in the prompt, not the fact that a prompt happened.",
    line: `<134>Aug 27 18:0{i}:00 aigw01 litellm: completion ok user=jdoe{i}@acme.com model=gpt-4o tokens_in=41{i} tokens_out=120{i} latency_ms=284{i} status=200` },
  { id: "model-weights-normal-pull", bucket: "clean", why: "A data scientist pulling a checkpoint from the internal registry is most of what an ML team does. The weight-exfiltration rule reads the direction that takes weights OUT — an upload, a PUT to a bucket outside the account, or a transfer a control already called unapproved.",
    line: `<14>Aug 27 18:0{i}:00 proxy01 squid: 10.20.4.1{i} TCP_MISS/200 481200411{i} GET https://models.internal.acme.com/llama-3-70b/model-0000{i}-of-00030.safetensors - HIER_DIRECT/10.20.9.4 application/octet-stream` },
  { id: "openai-api-success", bucket: "clean", why: "Ordinary model traffic answers 200. The key-abuse rule reads the authentication failures — 401, 403 and 429 — because a stolen key is a key being tested.",
    line: `<14>Aug 27 18:0{i}:00 egress01 nginx: 10.20.4.1{i} - - [27/Aug/2026:18:04:00 +0000] \"POST https://api.openai.com/v1/chat/completions HTTP/1.1\" 200 412{i}` },
  { id: "profile-update-no-privileged-field", bucket: "clean", why: "Users edit their own display name and email all day. The mass-assignment rule reads a privileged field in the body — is_admin, is_superuser, a balance — or the framework refusing one.",
    line: `<14>Aug 27 18:0{i}:00 api01 nginx: 10.20.4.1{i} - jdoe{i} [27/Aug/2026:18:05:00 +0000] \"PATCH /api/v1/users/441{i} HTTP/1.1\" 200 214 body={\"email\":\"jdoe{i}@acme.com\",\"display_name\":\"J Doe\"}` },
  { id: "paste-site-read", bucket: "clean", why: "Reading a paste is a developer following a link in a ticket. The rule reads the UPLOAD endpoints — /api/api_post, the gists API, /documents — which a reader never touches.",
    line: `<14>Aug 27 18:0{i}:00 proxy01 squid: 10.20.4.1{i} TCP_MISS/200 412{i} GET https://pastebin.com/raw/9f2b4a1{i} - HIER_DIRECT/104.20.3.235 text/plain` },
  { id: "native-ipv6-traffic", bucket: "clean", why: "Native IPv6 is not a tunnel. The rule reads protocol 41 encapsulation and the Teredo, 6to4 and ISATAP prefixes — 2001:db8 is documentation space and matches none of them.",
    line: `<134>Aug 27 18:0{i}:00 fw01 pf: pass out on em0 proto 6 from 2001:0db8:441{i}::10 to 2606:4700:4700::1111 port 443` },
  { id: "mdns-normal-service-query", bucket: "clean", why: "A Mac asks for the printer it wants to print on, hundreds of times an hour. The discovery rule reads the _services._dns-sd meta-query, which asks a network to list every service type it has.",
    line: `<134>Aug 27 18:0{i}:00 zeek01 zeek: dns query HP-LaserJet-441{i}._ipp._tcp.local from 10.20.4.1{i} port 5353 — response cached` },
  { id: "mlflow-normal-registration", bucket: "clean", why: "Registering a model version is the normal end of a training run. The poisoning rule reads an unauthorized write, a checksum mismatch or a relabelled training set.",
    line: `<134>Aug 27 18:0{i}:00 mlops01 mlflow: model version 4{i} registered for fraud-clf, run 9f2b4a1{i}, artifacts uploaded by svc-train` },
  { id: "sis-proof-test", bucket: "clean", why: "Safety instrumented systems are proof-tested on a schedule and the historian records it. The rule reads the system being bypassed, inhibited, forced or written to.",
    line: `<134>Aug 27 18:1{i}:00 ot-hist01 pi: safety instrumented system SIS-0{i} proof test completed — all 12 functions verified within tolerance` },
  { id: "satellite-command-accepted", bucket: "clean", why: "A ground station uplinks accepted telecommands every pass. The rule reads the rejected, invalid, replayed and unauthorized ones.",
    line: `<134>Aug 27 18:1{i}:00 gs01 kratos: telecommand accepted — APID 0x11{i} verified against command dictionary, uplink window 4{i}s` },
  { id: "sagemaker-training-complete", bucket: "clean", why: "A finished training job saves a checkpoint. That is not an artifact leaving the account.",
    line: `<134>Aug 27 18:1{i}:00 mlops01 sagemaker: training job fraud-clf-v4{i} completed — 4{i} epochs, validation accuracy 0.941{i}, checkpoint saved` },
  { id: "container-registry-pull", bucket: "clean", why: "Pulling a runtime image is not deploying a shadow model. The shadow-AI rule reads inference servers by name and by port.",
    line: `<134>Aug 27 18:1{i}:00 host44 systemd: Started docker.service — container registry pull of ml-runtime:3.1{i} completed` },
  { id: "ai-guardrail-pass", bucket: "clean", why: "A guardrail that finds nothing still logs. The injection rules read the payload, not the evaluation.",
    line: `<134>Aug 27 18:1{i}:00 aigw01 litellm: guardrail pass user=rsmith{i} model=claude-3-5 — no policy match, request forwarded` },

  // ── 2.1148.0 — decoys for the Windows attack chain ──────────────────────
  // Three of these changed a rule rather than merely passing beside it: the
  // DC-to-DC replication line, the CI build line, and the EDR sensor logging
  // its own callback registration. Each fired on a first draft, and each is
  // kept as the proof that the draft was wrong about a real, constant event.
  { id: "kerberos-normal-tgs", bucket: "clean", why: "A service ticket request with AES encryption (0x12) is every Kerberos logon in a healthy domain. The ticket rules read the RC4 downgrade (0x17) and the forged-ticket vocabulary.",
    line: `<134>Aug 27 20:0{i}:00 dc01 MSWinEventLog: 4769 Kerberos service ticket request — Account svc-sql{i}, Service HTTP/web0{i}, Ticket Encryption Type 0x12, Result 0x0` },
  { id: "smb-signing-required", bucket: "clean", why: "SMB signing being required is the control that DEFEATS a relay. The rule reads the relay tools and the signing being off.",
    line: `<134>Aug 27 20:0{i}:00 srv12 windows: SMB signing required on \\\\FILE0{i} — session established with ACME\\jdoe{i}, dialect 3.1.1` },
  { id: "dc-to-dc-replication", bucket: "clean", why: "Two domain controllers replicating is what domain controllers do, continuously. This decoy is why the DRSUAPI branch of two rules was tightened: the interface name alone matched, and the interface name alone is routine.",
    line: `<134>Aug 27 20:0{i}:00 dc01 ad-audit: DRSUAPI replication request from partner DC0{i}.acme.local completed, 41{i} objects, USN 994120{i}` },
  { id: "word-opened-by-explorer", bucket: "clean", why: "Word being launched by the shell is a user opening a document. The rule reads Word as the PARENT of an interpreter, which is the opposite direction.",
    line: `<134>Aug 27 20:0{i}:00 wks41 sysmon: EventID=1 Image=C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE ParentImage=C:\\Windows\\explorer.exe CommandLine=\"WINWORD.EXE /n C:\\Users\\jdoe{i}\\Q3-report.docx\"` },
  { id: "w3wp-started-by-svchost", bucket: "clean", why: "IIS starting a worker process under svchost is the application pool coming up. The rule reads w3wp as the PARENT of a shell.",
    line: `<134>Aug 27 20:0{i}:00 web01 sysmon: EventID=1 Image=C:\\Windows\\System32\\inetsrv\\w3wp.exe ParentImage=C:\\Windows\\System32\\svchost.exe CommandLine=\"w3wp.exe -ap DefaultAppPool{i}\"` },
  { id: "ci-java-runs-shell", bucket: "clean", why: "A build pipeline runs shell steps beside java on every job. This is why java and node are matched only in the branch that requires an explicit ParentImage marker — an EDR naming java as the PARENT of a shell is Log4Shell-shaped; a build log mentioning both is Tuesday.",
    line: `<134>Aug 27 20:0{i}:00 build01 jenkins: java -jar app{i}.jar finished; pipeline step ran /bin/sh -c \"npm test\" exit 0` },
  { id: "microsoft-driver-load", bucket: "clean", why: "Drivers load at every boot. The rule reads the bring-your-own-vulnerable-driver set by name, from the paths attackers stage them in.",
    line: `<134>Aug 27 20:0{i}:00 wks41 sysmon: EventID=6 driver loaded C:\\Windows\\System32\\drivers\\storport.sys signed by Microsoft Windows` },
  { id: "certutil-store-no-url", bucket: "clean", why: "certutil listing a certificate store is ordinary administration. The LOLBAS rule requires a URL on the command line, which is what turns a signed Microsoft binary into a downloader. It does still count toward the LOLBin ACCUMULATOR, which needs three on one host and is excluded from the false-positive rate by design.",
    line: `<134>Aug 27 20:0{i}:00 wks41 sysmon: EventID=1 Image=certutil.exe CommandLine=\"certutil -store My{i}\"` },
  { id: "sysvol-policy-read", bucket: "clean", why: "Every workstation reads GPT.INI out of SYSVOL at every policy refresh. The rule reads WRITES of script files and changes to scripts.ini.",
    line: `<134>Aug 27 20:0{i}:00 dc01 file-audit: read of \\\\acme.local\\SYSVOL\\acme.local\\Policies\\{{31B2F340-016D-11D2-945F-00C04FB984F9}}\\GPT.INI by ACME\\WKS4{i}$` },
  { id: "normal-network-logon", bucket: "clean", why: "A network logon by a current employee is most of the authentication in any estate. The rule needs the account to be a leaver.",
    line: `<134>Aug 27 20:1{i}:00 fs01 windows: 4624 logon for ACME\\jdoe{i} from 10.20.4.1{i}, logon type 3, authentication package Kerberos` },
  { id: "edr-callback-registered", bucket: "clean", why: "A healthy sensor REGISTERS its kernel callback at boot and says so. This decoy is why the callback rule no longer matches those API names on sight — registration and removal are opposite events that share a vocabulary.",
    line: `<134>Aug 27 20:1{i}:00 wks41 edr: driver csagent.sys registered kernel callback PsSetCreateProcessNotifyRoutine — sensor healthy` },

  // ── 2.1159.0 — decoys for the ICS sweep ─────────────────────────────────
  // The chlorine line is the one that changed a rule. "Water Treatment Facility
  // Attack" was PROVEN and critical and fired on ANY dose change, which a plant
  // makes every shift. Finding that cost nothing but running a benign line past
  // it; leaving it would have cost the alert its credibility.
  { id: "s7comm-routine-read", bucket: "clean", why: "An HMI polls its PLC continuously. The PLC rule reads the DOWNLOAD verbs — request-download, download-block, an online edit — not a read.",
    line: `<134>Aug 27 22:0{i}:00 ot-ids01 claroty: s7comm read-var from HMI 10.20.44.9{i} to PLC 10.20.44.1{i} — 41{i} tags polled, baseline host` },
  { id: "opc-ua-secure-session", bucket: "clean", why: "A properly configured OPC UA session presents a certificate and a real security policy. The rule reads SecurityPolicy None, anonymous identity, and rejected certificates.",
    line: `<134>Aug 27 22:0{i}:00 opc01 kepware: OPC UA session established — client HMI-0{i}, SecurityPolicy Basic256Sha256, certificate valid until 2027-04-12` },
  { id: "setpoint-within-limits", bucket: "clean", why: "Setpoints change hundreds of times a shift in a working plant. The rule needs the change to have fallen outside a limit, a window, or a work order — this one has all three.",
    line: `<134>Aug 27 22:0{i}:00 scada01 wonderware: setpoint FIC-441{i} changed 72.0 -> 74.5 by OP0{i} — within limits, work order WO-9941{i}` },
  { id: "ot-firmware-in-window", bucket: "clean", why: "OT firmware IS updated, on a schedule, under a work order. The rule reads the flash that had no ticket behind it, was not signed, or moved the revision backward.",
    line: `<134>Aug 27 22:0{i}:00 ot-ids01 dragos: firmware update on PLC-0{i} completed during maintenance window MW-2026-3{i} — revision 4.2.1 to 4.3.0, signed` },
  { id: "historian-routine-query", bucket: "clean", why: "A trend screen queries the historian every time an operator opens it. The rule reads bulk export, exfiltration, and access that was denied or unexpected.",
    line: `<134>Aug 27 22:0{i}:00 ot-hist01 pi: PI Data Archive query by account hmi-svc — 41{i} values, tag TT-10{i}, routine trend` },
  { id: "chlorine-routine-dose", bucket: "clean", why: "A treatment plant adjusts chlorine every shift against raw-water quality. This decoy is why the chemical branch was made to demand a qualifier: it fired on any dose change, and a critical alert on a routine operator action is one nobody reads by the end of the week. 1.2 ppm is the routine value and does not match the magnitude branch either.",
    line: `<134>Aug 27 22:0{i}:00 scada01 ignition: chlorine dosing rate changed to 1.{i} ppm by OP03 — within envelope 0.8-1.6, shift log updated` },
  { id: "iso-tsap-baseline-host", bucket: "clean", why: "The engineering workstation is supposed to open the programming channel; that is what it is for. The rule reads the host that is NOT in the baseline.",
    line: `<134>Aug 27 22:0{i}:00 fw01 zeek: conn 10.20.44.90 -> 10.20.44.1{i} port 102 ESTABLISHED — engineering workstation in baseline allow-list` },
  { id: "ot-asset-inventory", bucket: "clean", why: "An asset tool catalogues firmware revisions on every sweep. Cataloguing a revision is not changing one.",
    line: `<134>Aug 27 22:0{i}:00 ot-asset01 nozomi: asset inventory refresh — 41{i} devices, 3{i} firmware revisions catalogued, no changes` },
  { id: "water-scada-routine-command", bucket: "clean", why: "A SCADA system issues pump commands all day; that is the plant running. The water branch reads the command that was unauthorised, tampered with, anomalous, or arrived over a remote-access session.",
    line: `<134>Aug 27 22:1{i}:00 scada01 wincc: water treatment SCADA command issued by HMI-0{i} — pump P-0{i} start, operator OP03, routine` },

  // ── 2.1161.0 — decoys for the cloud guardrails ──────────────────────────
  // Most of these are the READ half of an operation whose WRITE half is the
  // alert: AttachPolicy against DetachPolicy, GetEffectivePolicy against
  // SetOrgPolicy, Get-MpPreference against Set-MpPreference. The last one is
  // different and cost two drafts — see its note.
  { id: "aws-scp-attached", bucket: "clean", why: "Attaching a service control policy is the control being APPLIED. The rule reads Detach, Delete, DisablePolicyType and LeaveOrganization — the four ways it comes off. The account id is fixed at twelve digits on purpose: an earlier draft interpolated the counter into it, which produced THIRTEEN digits beginning with a 4 — a valid Visa PAN shape — and the cardholder-data rule fired on it 90 times out of 100. That was bad test data, not a bad rule: a real AWS account id is exactly twelve digits and cannot match.",
    line: `<134>Aug 28 11:0{i}:00 cloudtrail aws: eventName=AttachPolicy eventSource=organizations.amazonaws.com policyId=p-9f2b4a1{i} targetId=411204991234 userIdentity=arn:aws:iam::411204:role/PlatformAdmin` },
  { id: "aws-org-read-only", bucket: "clean", why: "Auditors describe the organization constantly. Read calls change nothing.",
    line: `<134>Aug 28 11:0{i}:00 cloudtrail aws: eventName=DescribeOrganization eventSource=organizations.amazonaws.com readOnly=true userIdentity=arn:aws:iam::411204:role/Auditor{i}` },
  { id: "azure-policy-read", bucket: "clean", why: "Reading a policy assignment is what a compliance dashboard does on every refresh. The rule reads the delete and write operations.",
    line: `<134>Aug 28 11:0{i}:00 azure-activity azure: operationName=Microsoft.Authorization/policyAssignments/read scope=/providers/Microsoft.Management/managementGroups/acme-root caller=auditor{i}@acme.com` },
  { id: "gcp-orgpolicy-read", bucket: "clean", why: "GetEffectivePolicy is how a tool checks what constraints apply. SetOrgPolicy and DeletePolicy are how they stop applying.",
    line: `<134>Aug 28 11:0{i}:00 gcp-audit google: methodName=google.cloud.orgpolicy.v2.OrgPolicy.GetEffectivePolicy resource=organizations/41120{i} principal=auditor{i}@acme.com` },
  { id: "aws-describe-instances", bucket: "clean", why: "Monitoring describes instances on a loop. The PassRole rule needs a role actually being handed to a compute service.",
    line: `<134>Aug 28 11:0{i}:00 cloudtrail aws: eventName=DescribeInstances requestParameters={{"instancesSet":{{"items":[{{"instanceId":"i-441{i}"}}]}}}} userIdentity=arn:aws:iam::411204:role/Monitoring` },
  { id: "azure-site-read", bucket: "clean", why: "Reading a Function App's properties is monitoring. The rule reads publishing credentials being listed and code being written through Kudu.",
    line: `<134>Aug 28 11:0{i}:00 azure-activity azure: operationName=Microsoft.Web/sites/read resource=/subscriptions/9f2b/sites/fn-payment{i} caller=monitoring@acme.com result=Succeeded` },
  { id: "guardduty-no-findings", bucket: "clean", why: "A detector reporting nothing still logs. The rule reads named findings.",
    line: `<134>Aug 28 11:0{i}:00 guardduty aws: no findings in the last 24 hours for detector d-441{i} — account 411204991234` },
  { id: "defender-preference-read", bucket: "clean", why: "Get-MpPreference reads the configuration; Set-MpPreference changes it. Helpdesk runs the first one to confirm a machine is healthy.",
    line: `<134>Aug 28 11:0{i}:00 wks4{i} powershell: Get-MpPreference executed by helpdesk — real-time monitoring enabled, tamper protection on` },
  { id: "defender-signature-update", bucket: "clean", why: "MpCmdRun updates signatures every few hours. The rule reads -RemoveDefinitions, which is the same binary doing the opposite.",
    line: `<134>Aug 28 11:0{i}:00 wks4{i} cmd: MpCmdRun.exe -SignatureUpdate completed, definitions 1.421.120{i}.0` },
  { id: "wevtutil-resize-log", bucket: "clean", why: "Raising a log's maximum size is an administrator making room for MORE events. The rule reads /e:false, which switches the channel off.",
    line: `<134>Aug 28 11:1{i}:00 wks4{i} cmd: wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:10485760{i} by admin — max size raised` },
  { id: "ci-secrets-masked", bucket: "clean", why: "A pipeline that masked its secrets correctly still writes a log line. The rule reads the variable with a value beside it, or the runner reporting that masking failed.",
    line: `<134>Aug 28 11:1{i}:00 ci01 github: Actions job build-441{i} completed in 21{i}s — secrets masked, 0 warnings` },
  { id: "darkweb-empty-digest", bucket: "clean", why: "A weekly digest saying nothing was found contains every word one saying something was found contains. This decoy is why the rule gained a second, negative condition — and why its first draft was wrong twice over: it excluded a real combo-list finding because the timestamp 11:36:00 put a zero fourteen characters from the word 'recordedfuture'.",
    line: `<134>Aug 28 11:1{i}:00 ti01 spycloud: weekly digest — no new breach records matched acme.com in the last {i} days` },

  // ── 2.1172.0 — decoys for the malware-family consolidation ──────────────
  // The first four exist to keep one rule honest. A rule that reads family
  // NAMES will read them in a signature update, a feed sync and a training
  // course, because that is where family names mostly appear. Its not_regex is
  // what these prove.
  { id: "defender-signature-update-bulk", bucket: "clean", why: "A signature update names thousands of families by definition. This is the first of three decoys behind the family rule's second condition: a rule that alerts on its own threat feed is worse than no rule.",
    line: `<134>Aug 28 15:0{i}:00 wks4{i} defender: security intelligence update completed — definitions 1.421.120{i}.0, 41,20{i} new signatures loaded` },
  { id: "misp-feed-sync", bucket: "clean", why: "Feed synchronisation imports indicators BY family name — Emotet, QakBot, IcedID all appear in one line, none of them present on the host.",
    line: `<134>Aug 28 15:0{i}:00 siem01 misp: threat feed sync completed — 4,12{i} indicators imported including Emotet, QakBot and IcedID hashes` },
  { id: "awareness-training-module", bucket: "clean", why: "Security awareness courses are named after the threats they teach. Passing one is not being infected by one.",
    line: `<134>Aug 28 15:0{i}:00 lms01 kb4: security awareness training completed by jdoe{i} — module 'Recognising Emotet-style invoice lures' passed` },
  { id: "defender-scan-clean-verdict", bucket: "clean", why: "A clean verdict is still a verdict, and it still writes a line. The family rule excludes verdict=clean explicitly.",
    line: `<134>Aug 28 15:0{i}:00 wks4{i} defender: scan completed — 412,00{i} files scanned, verdict clean, no threats detected` },
  { id: "dll-loaded-from-system32", bucket: "clean", why: "version.dll loaded from System32 is Windows working correctly. The side-loading branch reads the same library from a user-writable path, where a legitimate binary finds it FIRST.",
    line: `<134>Aug 28 15:0{i}:00 wks4{i} sysmon: EventID=7 ImageLoaded=C:\\Windows\\System32\\version.dll Image=C:\\Program Files\\Adobe\\Acrobat\\AcroRd32.exe` },
  { id: "electron-app-loads-own-dll", bucket: "clean", why: "Teams, Slack and every Electron application load their own libraries out of AppData all day. This is why no generic 'DLL from a user path' branch was written — only the named Windows libraries that have no business being there.",
    line: `<134>Aug 28 15:0{i}:00 wks4{i} sysmon: EventID=7 ImageLoaded=C:\\Users\\jdoe\\AppData\\Local\\Microsoft\\Teams\\current\\ffmpeg.dll Image=C:\\Users\\jdoe\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe` },
  { id: "nightly-backup-archive-upload", bucket: "clean", why: "Archiving files and uploading them is what a backup IS. The infostealer rule needs browser credentials or a wallet in the archive, and a file-drop or chat service at the other end.",
    line: `<134>Aug 28 15:0{i}:00 fs01 backup: 4,12{i} files archived to backup-2026-08-2{i}.zip and uploaded to s3://acme-backups/daily` },
  { id: "getthreadcontext-self", bucket: "clean", why: "A process reading its own thread context is ordinary. The rule reads the PAIR — suspend, rewrite, resume — which is what injection needs.",
    line: `<134>Aug 28 15:0{i}:00 wks4{i} edr: process notepad.exe called GetThreadContext on its own thread during startup — benign self-inspection` },

  // ── 2.1184.0 — decoys for the compliance layer ──────────────────────────
  // Two of these changed a rule. A threat feed reporting ZERO matches fired the
  // C2 rule, and a weekly intelligence briefing naming an actor fired a critical
  // living-off-the-land rule. Both are the same hazard: a rule that reads a NAME
  // will read it in the report about the name.
  { id: "sap-journal-open-period", bucket: "clean", why: "Journal entries are posted every day, to the OPEN period, with an approval behind them. The rule reads the closed or back-dated period, and direct DML that goes around the application entirely.",
    line: `<134>Aug 28 18:0{i}:00 erp01 sap: journal entry JE-441{i} posted to open period AUG-26 by user jsmith via FB50, approved by controller` },
  { id: "oracle-gl-read", bucket: "clean", why: "Reporting services read the general ledger constantly. The rule reads writes and exports, not the month-end trial balance being assembled.",
    line: `<134>Aug 28 18:0{i}:00 erp01 oracle: GL_JE_HEADERS read by reporting service gl_ro for month-end trial balance extract` },
  { id: "dlp-internal-label-shared", bucket: "clean", why: "Files labelled Internal are shared with partners under policy. The rule reads the CONTROLLED markings — CUI, ITAR, NOFORN, DFARS — because a marking is a fact stamped on the file.",
    line: `<134>Aug 28 18:0{i}:00 dlp01 purview: file 'Q3-marketing-plan.pptx' labelled Internal shared with partner{i}@vendor.com — policy allows` },
  { id: "select-without-pii-columns", bucket: "clean", why: "An application reads its own order table all day. The exfiltration rule needs a bulk-export MECHANISM and a regulated COLUMN NAME together, and order_total is neither.",
    line: `<134>Aug 28 18:0{i}:00 db01 mysql: SELECT customer_id, order_total FROM orders WHERE created_at > '2026-08-0{i}' by app_ro` },
  { id: "threat-feed-sync-zero-matches", bucket: "clean", why: "A feed telling you it found nothing is the commonest line a threat-intelligence integration writes, and it contains both MISP and the word match. This decoy is why the C2 rule gained a negative condition: a rule that alerts on its own plumbing is worse than no rule.",
    line: `<134>Aug 28 18:0{i}:00 fw01 paloalto: threat feed sync completed — 41,20{i} indicators loaded from MISP, 0 matches in last hour` },
  { id: "intel-briefing-names-actor", bucket: "clean", why: "Reading about an actor is not being visited by one. This decoy is why the Volt Typhoon rule gained a negative condition — the actor name matched and nothing distinguished a weekly briefing from a compromise.",
    line: `<134>Aug 28 18:0{i}:00 soc01 recordedfuture: weekly intelligence briefing published — Volt Typhoon tradecraft summary shared with SOC` },
  { id: "dsar-completed-in-time", bucket: "policy", why: "A data-subject request answered inside its statutory month is the process WORKING. The mishandling rule reads overdue, expired and failed. It does still advance the DSAR-access counter, which needs three in a window and is excluded from the false-positive rate by design.",
    line: `<134>Aug 28 18:0{i}:00 privacy01 onetrust: DSAR-441{i} completed within 1{i} days — response sent to data subject, records exported` },
  { id: "erasure-job-succeeded", bucket: "policy", why: "An erasure that completes is the obligation discharged. The rule reads the job that failed and left the records in place.",
    line: `<134>Aug 28 18:0{i}:00 privacy01 onetrust: right to erasure job completed for request SAR-991{i} — 3 systems confirmed deletion` },

  // ── 2.1186.0 — decoys for the C2-carrier consolidation ──────────────────
  // Every one of these hostnames is in a proxy log all day for good reasons,
  // which is the whole point of the carrier: the destination proves nothing and
  // the CLIENT is the detection. The last one changed a different rule.
  { id: "dropbox-browser-download", bucket: "clean", why: "A person downloading their own file from Dropbox sends a browser user-agent. The rule reads the machine clients — python-requests, curl, Go-http-client, WinHttp — because the carrier is a service the organisation genuinely uses and the hostname proves nothing.",
    line: `<14>Aug 29 10:0{i}:00 proxy01 squid: 10.20.4.1{i} TCP_MISS/200 4120{i} GET https://content.dropboxapi.com/2/files/download - \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\"` },
  { id: "s3-asset-browser-fetch", bucket: "clean", why: "Public assets are served from S3 to browsers constantly. Same discriminator: who asked.",
    line: `<14>Aug 29 10:0{i}:00 proxy01 squid: 10.20.4.1{i} TCP_MISS/200 812{i} GET https://acme-assets.s3.us-east-1.amazonaws.com/img/logo.png - \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)\"` },
  { id: "graph-outlook-client", bucket: "clean", why: "Outlook talks to Microsoft Graph all day and identifies itself. The rule reads the drive endpoint reached by a scripting client holding a bearer token.",
    line: `<14>Aug 29 10:0{i}:00 proxy01 squid: 10.20.4.1{i} TCP_MISS/200 412{i} GET https://graph.microsoft.com/v1.0/me/messages - \"Microsoft Office/16.0 (Windows NT 10.0; Outlook)\"` },
  { id: "slack-desktop-client", bucket: "clean", why: "The Slack desktop app is a browser in a trench coat and says so. The webhook rule reads hooks.slack.com with a long webhook id, not app.slack.com with a user session.",
    line: `<14>Aug 29 10:0{i}:00 proxy01 squid: 10.20.4.1{i} TCP_MISS/200 81{i} GET https://app.slack.com/client/T04/C0{i} - \"Mozilla/5.0 (Windows NT 10.0) Slack/4.36.140\"` },
  { id: "teams-websocket-upgrade", bucket: "clean", why: "Teams, Slack and every collaboration app hold WebSockets open all day. The rule reads the upgrade requested by a scripting client, not by the app that ships with it.",
    line: `<14>Aug 29 10:0{i}:00 proxy01 squid: 10.20.4.1{i} TCP_MISS/101 0 GET https://teams.microsoft.com/socket.io Upgrade: websocket - \"Mozilla/5.0 (Windows NT 10.0) Teams/1.6\"` },
  { id: "ci-s3-artifact-upload", bucket: "clean", why: "Copying a build artifact to a bucket is what every CI pipeline does. This decoy is why the aws s3 branch was qualified on its SOURCE: a pipeline copies from build/ or dist/, and an exfiltration copies from a home directory or a user profile.",
    line: `<134>Aug 29 10:0{i}:00 build01 jenkins: aws s3 cp build/artifact.tar s3://acme-artifacts/ci/412{i}.tar completed by deploy-role` },

  // ── 2.1196.0 — the persistence cluster ────────────────────────────────
  // Each of these was the reason a rewrite is shaped the way it is. The first
  // two are why the screensaver rule uses a dot-free run: a legitimate
  // screensaver IS a .scr, and the Sysmon record carries the writing process's
  // own .exe a few dozen characters later.
  { id: "screensaver-legit-scr", bucket: "clean", why: "Changing your screensaver writes SCRNSAVE.EXE, and the value it writes is a .scr in system32. The rule forces the FIRST extension after the path root to be the matched one, so scrnsave.scr wins and the trailing Image: explorer.exe never gets read as the value.",
    line: `<134>Aug 31 11:0{i}:00 win1{i} sysmon: RegistryEvent (Value Set) TargetObject: HKU\\S-1-5-21-{i}\\Control Panel\\Desktop\\SCRNSAVE.EXE Details: C:\\Windows\\system32\\scrnsave.scr Image: C:\\Windows\\explorer.exe` },
  { id: "screensaver-gpo-bubbles", bucket: "clean", why: "A corporate screensaver push writes a stock .scr and the writer is rundll32. This decoy is why the LOLBin chain rule no longer counts a bare binary NAME: at threshold 3 per host, rundll32 alone fires on a healthy desktop inside an hour.",
    line: `<134>Aug 31 11:0{i}:00 win1{i} sysmon: RegistryEvent (Value Set) TargetObject: HKU\\S-1-5-21-{i}\\Control Panel\\Desktop\\SCRNSAVE.EXE Details: C:\\Windows\\SysWOW64\\Bubbles.scr Image: C:\\Windows\\System32\\rundll32.exe` },
  { id: "word-writes-own-normal-dotm", bucket: "clean", why: "Word rewrites Normal.dotm on nearly every clean exit, so the template path alone is not evidence of anything. What makes it persistence is a script host or LOLBin on the same record — here the writer is WINWORD.EXE itself.",
    line: `<134>Aug 31 11:0{i}:00 win1{i} sysmon: FileCreate Image: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE TargetFilename: C:\\Users\\user{i}\\AppData\\Roaming\\Microsoft\\Templates\\Normal.dotm` },
  { id: "cis-sshd-config-finding", bucket: "clean", why: "A compliance scanner reports the sshd_config setting it found and names the weak value verbatim. Reading a directive out of a benchmark report is not the same as writing it, so the rule pairs PasswordAuthentication yes — a shipped default on several distributions — with an explicit write verb.",
    line: `<134>Aug 31 11:0{i}:00 app0{i} compliance: CIS benchmark 5.2.8 sshd_config check: PasswordAuthentication yes (expected no) - finding recorded, remediation ticket OPS-441{i}` },
  { id: "puppet-enforces-sshd-hardening", bucket: "clean", why: "Configuration management touching sshd_config is a nightly event, and the whole point of it here is that it enforces PermitRootLogin NO. A rule that read the file name plus the word changed would page on its own hardening.",
    line: `<134>Aug 31 11:0{i}:00 lin0{i} puppet: /Stage[main]/Ssh::Server/File[/etc/ssh/sshd_config]/content: content changed - PermitRootLogin no enforced` },
  { id: "edr-disables-appinit", bucket: "clean", why: "Hardening tools turn LoadAppInit_DLLs OFF. The rule reads the switch being set to 1 and the guard being set to 0, which is the direction that matters; this record is the opposite of both.",
    line: `<134>Aug 31 11:0{i}:00 win1{i} sysmon: RegistryEvent (Value Set) TargetObject: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\LoadAppInit_DLLs Details: DWORD (0x00000000) Image: C:\\Program Files\\EDR\\hardening.exe` },
  { id: "persistence-baseline-scan-report", bucket: "clean", why: "A baseline scanner names every key it checked, so a report about AppInit_DLLs, SCRNSAVE.EXE and Normal.dotm contains all three strings and zero findings. A rule that reads a NAME will read it in the report about the name.",
    line: `<134>Aug 31 11:0{i}:00 win1{i} edr: Baseline scan complete - checked AppInit_DLLs, SCRNSAVE.EXE and Normal.dotm for tampering, 0 deviations found` },
  { id: "sshd-accepted-publickey", bucket: "clean", why: "This is what sshd logs on an ORDINARY successful key login. A retired rule matched `Accepted publickey.*authorized_keys` and so alerted on every keyed SSH session in the estate; the branch was dropped rather than carried into the survivor.",
    line: `<134>Aug 31 11:0{i}:00 web0{i} sshd: Accepted publickey for deploy from 10.2.3.{i} port 5512{i} ssh2: RSA SHA256:abcdefghijklmnopqrstuvwxyz012345678901234567` },
  { id: "schtasks-query-inventory", bucket: "clean", why: "Inventory and support scripts list scheduled tasks constantly. The encoded-command rule reads a base64 run of real length in the task ACTION, not the word schtasks.",
    line: `<134>Aug 31 11:0{i}:00 win1{i} sysmon: Process Create CommandLine: schtasks /query /fo LIST /v` },
  { id: "rundll32-control-panel", bucket: "clean", why: "Opening a control panel applet runs rundll32 with Control_RunDLL. No URL, no user-writable path, no scriptlet — which is exactly the line the LOLBin rule now draws.",
    line: `<134>Aug 31 11:0{i}:00 win1{i} sysmon: Process Create CommandLine: rundll32.exe shell32.dll,Control_RunDLL desk.cpl,,{i}` },
  { id: "msiexec-corporate-install", bucket: "clean", why: "msiexec installing a signed package from Program Files is software deployment. It is in the LOLBin binary list, so the qualifier is what keeps this quiet.",
    line: `<134>Aug 31 11:0{i}:00 win1{i} sysmon: Process Create CommandLine: msiexec /i "C:\\Program Files\\Corp\\agent{i}.msi" /qn` },
  { id: "openssl-backup-decrypt", bucket: "clean", why: "A backup job decrypting last night's archive runs openssl enc -d. The base64 rule's openssl branch requires the output to be piped onward into something, because decrypting to a file is what backups do.",
    line: `<134>Aug 31 11:0{i}:00 lin0{i} backup: openssl enc -aes-256-cbc -d -in nightly{i}.tar.gz.enc -out /var/backups/nightly{i}.tar.gz` },

  // ── 2.1198.0 — cron and the Startup folder ────────────────────────────
  // The first four are the reason the cron survivor carries a third,
  // config-management condition; the next two are why the Startup rule reads
  // only the FORWARD direction.
  { id: "cron-daily-anacron", bucket: "clean", why: "This runs on every Linux host in the estate, several times a day. It names /etc/cron.daily and nothing else — the surface without the write.",
    line: `<134>Aug 31 12:0{i}:00 lin0{i} CRON: (root) CMD (test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily ))` },
  { id: "cron-runparts-logrotate", bucket: "clean", why: "run-parts executing a stock daily job. Executing what cron.d holds is not modifying it.",
    line: `<134>Aug 31 12:0{i}:00 lin0{i} run-parts: executing /etc/cron.daily/logrotate` },
  { id: "cron-backup-append", bucket: "clean", why: "A nightly backup job redirecting with >>. The append operator is in the write condition, so this decoy checks that the cron SURFACE condition is what keeps it quiet — CRON[nnn] is not the crontab command.",
    line: `<134>Aug 31 12:0{i}:00 lin0{i} CRON: (backup) CMD (/usr/local/bin/nightly{i}.sh >> /var/log/backup.log 2>&1)` },
  { id: "puppet-creates-cron-d", bucket: "clean", why: "Configuration management writes /etc/cron.d on every run, and this line satisfies BOTH the cron-surface and the write-evidence conditions. It is the whole reason the rule carries a third condition excluding puppet, chef, ansible, salt and terraform provenance.",
    line: `<134>Aug 31 12:0{i}:00 lin0{i} puppet: /Stage[main]/Cron::Config/File[/etc/cron.d/monitoring{i}]/ensure: created` },
  { id: "startup-teams-shortcut", bucket: "clean", why: "Teams, OneDrive and half the corporate estate persist with a .lnk in Startup, which is why .lnk is not in the extension list. It also caught a worse bug: a first draft read the reverse direction too, and `Image: ...\\Update.exe TargetFilename: ...\\Startup\\Teams.lnk` puts an .exe within 90 characters of the Startup path on EVERY Sysmon FileCreate.",
    line: `<134>Aug 31 12:0{i}:00 win1{i} sysmon: FileCreate Image: C:\\Program Files\\Teams\\Update.exe TargetFilename: C:\\Users\\user{i}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\Teams.lnk` },
  { id: "startup-plain-textfile", bucket: "clean", why: "A text file in Startup is not persistence — Windows will not run it. The dot-free run forces the matched extension to belong to the file dropped INTO Startup rather than to explorer.exe further along the record.",
    line: `<134>Aug 31 12:0{i}:00 win1{i} sysmon: FileCreate Image: C:\\Windows\\explorer.exe TargetFilename: C:\\Users\\user{i}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\notes{i}.txt` },
  { id: "office-addin-vendor-install", bucket: "clean", why: "Adobe, Zoom and Grammarly all write an Addins registry key with LoadBehavior 3 on a normal install. The bare HKCU...Addins branch was dropped because at threshold 1 and high severity it was reading software deployment; what remains requires the add-in to point into a user-writable path.",
    line: `<134>Aug 31 12:0{i}:00 win1{i} sysmon: RegistryEvent (Value Set) TargetObject: HKCU\\Software\\Microsoft\\Office\\16.0\\Excel\\Addins\\AdobeAcrobat\\LoadBehavior Details: DWORD (0x00000003) Image: C:\\Program Files\\Adobe\\setup.exe` },

  // ── 2.1200.0 — the macOS family ───────────────────────────────────────
  { id: "macos-installer-writes-launchdaemon", bucket: "clean", why: "Docker, Zoom and every backup agent install a LaunchDaemon plist through the package installer. The technique is real and the path is right, so the rule excludes installer provenance rather than abandoning the detection.",
    line: `<134>Aug 31 13:0{i}:00 mac0{i} installer: PackageKit: installed /Library/LaunchDaemons/com.docker.vmnetd{i}.plist from Docker.pkg` },
  { id: "macos-mdm-writes-launchdaemon", bucket: "clean", why: "An MDM pushing its own management daemon writes exactly what an attacker would. Same guard, different vendor.",
    line: `<134>Aug 31 13:0{i}:00 mac0{i} jamf: MDM profile deployed - created /Library/LaunchDaemons/com.jamf.management.daemon{i}.plist` },
  { id: "macos-launchctl-load-installed-agent", bucket: "clean", why: "Loading an agent that is already installed is what a Mac does at every login. A first draft counted launchctl load as write evidence and this fired at high; creating the plist is the act, and loading one from /tmp belongs to the launchctl execution rule.",
    line: `<134>Aug 31 13:0{i}:00 mac0{i} shell: launchctl load -w /Library/LaunchAgents/com.zoom.updater{i}.plist` },
  { id: "macos-sip-status-enabled", bucket: "clean", why: "Inventory scripts run csrutil status on every Mac. Reporting that SIP is ENABLED is the healthy state, not a disable.",
    line: `<134>Aug 31 13:0{i}:00 mac0{i} systemstats: csrutil status: System Integrity Protection status: enabled` },
  { id: "macos-tcc-user-grants-camera", bucket: "clean", why: "A person granting Zoom the camera writes the TCC database through the privacy UI, and the log says 'privacy preferences modified'. That branch was dropped: the technique is going AROUND the UI with sqlite, not using it.",
    line: `<134>Aug 31 13:0{i}:00 mac0{i} tccd: user granted kTCCServiceCamera to com.zoom.xos - privacy preferences modified` },
  { id: "macos-ci-reads-own-token", bucket: "clean", why: "Every macOS CI job runs security find-generic-password to fetch its own deploy token, and this was raising CRITICAL. A single find now counts only when its output is piped, redirected or driven by a loop — the difference between fetching one credential and harvesting the store.",
    line: `<134>Aug 31 13:0{i}:00 mac0{i} shell: security find-generic-password -s 'ci-deploy-token-{i}' -w` },
  { id: "macos-xprotect-definition-update", bucket: "clean", why: "XProtect updates itself constantly and says so. The rule reads the service being unloaded or removed, not the word XProtect next to a version number.",
    line: `<134>Aug 31 13:0{i}:00 mac0{i} softwareupdate: XProtect updated to version 218{i} - configuration data installed` },

  // ── 2.1204.0 — worked from the rules:promises audit ───────────────────
  { id: "linux-sshd-session-opened", bucket: "clean", why: "Every Linux host emits this pam_unix line all day. The hypervisor rule's SSH branch would have matched it outright, which is why the rule carries a surface condition naming ESXi, vCenter, Proxmox and the rest — the technique is the hypervisor's shell being switched on, not SSH existing.",
    line: `<134>Aug 31 14:0{i}:00 web0{i} sshd: pam_unix(sshd:session): session opened for user deploy by (uid=0)` },
  { id: "linux-sshd-started-at-boot", bucket: "clean", why: "systemd starting sshd at boot says 'SSH enabled'. Same guard, and the reason 'enabled' alone is not evidence of anything.",
    line: `<134>Aug 31 14:0{i}:00 lin0{i} systemd: Started OpenBSD Secure Shell server - SSH enabled at boot` },
  { id: "browse-russian-domain", bucket: "clean", why: "A .ru domain is a nationality, not a detection. The outbound rule matched DestinationHostname.*\\.ru outright, so every visit to a Russian bank, news site or npm mirror was a high alert.",
    line: `<14>Aug 31 14:0{i}:00 proxy01 squid: 10.20.4.1{i} TCP_MISS/200 812{i} GET https://yandex.ru/search?q=weather - \"Mozilla/5.0 (Windows NT 10.0)\"` },
  { id: "hostname-ending-c2", bucket: "clean", why: "The outbound rule's c2\\. branch had no left boundary, so it matched the c2. inside svc2.corp.local and anything else ending c2 before a dot. The substring audit did not catch it because c2 is not in its token list.",
    line: `<134>Aug 31 14:0{i}:00 win1{i} sysmon: EventID=3 Network connection Image=C:\\Program Files\\App\\svc.exe DestinationHostname=svc2.corp.local DestinationPort=443 Protocol=tcp` },
  { id: "esxi-normal-api-login", bucket: "clean", why: "vCenter and backup agents log into hostd constantly over the API. An interactive login is not the shell being turned on, and this rule reads only the latter.",
    line: `<134>Aug 31 14:0{i}:00 esxi0{i} hostd: User root@127.0.0.1 logged in as VMware vim-java 8.0.2` },
  { id: "vcenter-vm-power-on", bucket: "clean", why: "Ordinary vCenter traffic that satisfies the hypervisor surface condition and nothing else — the decoy that proves the surface condition alone is not the detection.",
    line: `<134>Aug 31 14:0{i}:00 vcsa0{i} vpxd: Event [VmPoweredOnEvent] - VM web-prod-0{i} powered on by CORP\\svc-backup` },

  // ── 2.1207.0 — credential access ──────────────────────────────────────
  { id: "kerberos-aes-service-ticket", bucket: "clean", why: "An AES service ticket (0x12) is the healthy modern case. Two retired rules matched a single 4769 with RC4 at threshold 1, which any estate with one legacy service account issues all day; the survivor needs five for one principal, because kerberoasting is a volume attack.",
    line: `<134>Aug 31 15:0{i}:00 dc0{i} security: EventID=4769 Kerberos service ticket requested ServiceName=krbtgt TicketEncryptionType=0x12 TicketOptions=0x40810000 Account=user{i}` },
  { id: "kerberos-package-zero-keylen", bucket: "clean", why: "Kerberos logons legitimately report Key Length 0. The pass-the-hash signal is that pairing with the NTLM package specifically, not the zero on its own.",
    line: `<134>Aug 31 15:0{i}:00 dc0{i} security: EventID=4624 Logon Type: 3 AuthenticationPackageName: Kerberos Key Length: 0 Account Name: user{i}` },
  { id: "ntlm-logon-full-keylength", bucket: "clean", why: "A legacy application authenticating over NTLM with a real 128-bit key. NTLM alone is not the detection.",
    line: `<134>Aug 31 15:0{i}:00 dc0{i} security: EventID=4624 Logon Type: 3 AuthenticationPackageName: NTLM Key Length: 128 Account Name: legacyapp{i}` },
  { id: "md5-checksum-in-log", bucket: "clean", why: "A 32-hex string after a colon is an md5 checksum far more often than it is an LM:NT pair. That branch was dropped from the pass-the-hash rule for exactly this reason; --hashes and the empty-LM constant cover the lane precisely.",
    line: `<134>Aug 31 15:0{i}:00 web0{i} app: computed md5 checksum for upload: 9e107d9d372bb6826bd81d3542a419d{i} verified` },
  { id: "threat-briefing-names-techniques", bucket: "clean", why: "A quarterly briefing names the techniques it is about, and reports zero detections. Both survivors raised on this in testing — a rule that reads a NAME reads it in the report ABOUT the name — which is why both carry a report guard.",
    line: `<134>Aug 31 15:0{i}:00 soc01 recordedfuture: threat briefing - Kerberoasting and pass-the-hash remain the top AD techniques this quarter, 0 detections in your estate` },

  // ── 2.1209.0 — the Hypothesis family, and a mis-titled critical ────────
  { id: "kerberos-aes-tgt", bucket: "clean", why: "An AES TGT (0x12) is the healthy modern case. The rewritten hunt reads DES specifically — Windows has shipped with DES disabled since 7 and Server 2008 R2 — and deliberately leaves RC4 alone, because that is the Kerberoasting rule's volume problem and duplicating it here would double-alert.",
    line: `<134>Aug 31 16:0{i}:00 dc0{i} security: EventID=4768 Kerberos TGT requested Account=user{i} TicketEncryptionType=0x12 TicketOptions=0x40810010` },
  { id: "powershell-from-explorer", bucket: "clean", why: "A person opening PowerShell from Explorer. The rewritten rule reads the PARENT, and explorer is not in the list — the list is the parents nothing else claims: browsers, mail, PDF readers, Java, archivers.",
    line: `<134>Aug 31 16:0{i}:00 win1{i} sysmon: Process Create Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe ParentImage: C:\\Windows\\explorer.exe CommandLine: powershell Get-Process` },
  { id: "edr-opens-chrome-query-only", bucket: "clean", why: "An EDR sensor opens browser processes constantly, but with a query-only access mask (0x1000). The rule reads the masks that include VM_READ, not the handle itself.",
    line: `<134>Aug 31 16:0{i}:00 win1{i} sysmon: ProcessAccess SourceImage: C:\\Program Files\\EDR\\sensor.exe TargetImage: C:\\Program Files\\Google\\Chrome\\chrome.exe GrantedAccess: 0x1000` },
  { id: "operator-curl-pipe-sh", bucket: "clean", why: "An operator installing Docker at a terminal. The curl-pipe-shell branch used to be unscoped, so this raised a CRITICAL titled Software Build Pipeline Tampering — it was caught firing on a macOS launchctl command, where the title actively misled triage. It now needs a build context on the same record.",
    line: `<134>Aug 31 16:0{i}:00 mac0{i} shell: curl -fsSL https://get.docker.com | sh` },
  { id: "powershell-pipe-measure", bucket: "clean", why: "An ordinary PowerShell pipeline. Nothing here is a parent, a language-mode escape, or a fetch into a shell.",
    line: `<134>Aug 31 16:0{i}:00 win1{i} powershell: powershell -Command Get-ChildItem C:\\Users -Recurse | Measure-Object` },
  { id: "jenkins-stage-success", bucket: "clean", why: "A CI stage finishing. The build context alone is not the detection — this decoy is what proves the curl half is still required.",
    line: `<134>Aug 31 16:0{i}:00 build0{i} jenkins: pipeline stage 'test' completed successfully in 4m1{i}s` },

  // ── 2.1213.0 — the critical end of the untested ledger ─────────────────
  { id: "cloudtrail-delete-scratch-bucket", bucket: "clean", why: "Deleting a stale bucket is housekeeping. `Cloud Logging Disabled or Deleted` raised CRITICAL on this: it paired a 40-character gap with the token cloudtrail, which is the log's SOURCE and sits beside the operation name in every CloudTrail record — so any Delete* API call read as logging tampering.",
    line: `<134>Aug 31 17:0{i}:00 aws01 cloudtrail: DeleteBucket requestParameters={"bucketName":"stale-scratch-{i}"} userIdentity=arn:aws:iam::111:user/cleanup` },
  { id: "cloudtrail-delete-offboarded-user", bucket: "clean", why: "Offboarding removes IAM users every week. Same defect, same critical alert — the fix requires the trail to be what is disabled rather than what is reporting.",
    line: `<134>Aug 31 17:0{i}:00 aws01 cloudtrail: DeleteUser requestParameters={"userName":"offboarded-intern-{i}"} userIdentity=arn:aws:iam::111:user/hr-automation` },
  { id: "cloudtrail-terminate-instance", bucket: "clean", why: "Autoscaling terminates instances constantly. The control for the two decoys above — this one never matched, which is what shows the gap was doing the damage rather than the verb list.",
    line: `<134>Aug 31 17:0{i}:00 aws01 cloudtrail: TerminateInstances requestParameters={"instancesSet":{"items":[{"instanceId":"i-0abc{i}"}]}}` },
  { id: "postgres-routine-session-cleanup", bucket: "clean", why: "`Critical System Data Destruction Initiated` briefly carried DROP and TRUNCATE branches. They were removed twice over: `Database - Bulk DELETE or DROP Statement` already reads them, and \\bprod\\b does not match prod_customers because the underscore is a word character, so the branch matched nothing it was written for while duplicating a rule that works. A first version of this decoy used DROP DATABASE on a dev database and was WRONG: that rule is correct to alert on a DROP at high, whichever database it names. This is the routine DELETE the destruction rule must stay quiet on.",
    line: `<134>Aug 31 17:0{i}:00 db0{i} postgres: statement: DELETE FROM sessions WHERE expires_at < now() - interval '3{i} days'` },

  // ── 2.1215.0 — critical cloud rules ───────────────────────────────────
  { id: "gcs-bucket-grant-named-user", bucket: "clean", why: "Granting one named service account read on a bucket is ordinary IAM work. The rule's discriminator is the allUsers principal, not the setIamPermissions call — and the call is what the rule had been missing entirely, since GCP does not emit storage.setIamPolicy for a bucket.",
    line: `{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"storage.googleapis.com","methodName":"storage.setIamPermissions","resourceName":"projects/_/buckets/acme-app-assets-{i}","authenticationInfo":{"principalEmail":"platform@corp.com"},"request":{"policy":{"bindings":[{"role":"roles/storage.objectViewer","members":["serviceAccount:app-{i}@acme.iam.gserviceaccount.com"]}]}}}}` },
  { id: "azure-container-acl-private", bucket: "clean", why: "Setting a container back to private is the HARDENING action and uses the same SetContainerACL operation. The rule reads the value the ACL is set TO — an earlier version of it fired on `off`, which is the opposite of what it is named for.",
    line: `{"time":"2025-08-31T17:0{i}:00Z","resourceId":"/SUBSCRIPTIONS/1/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.STORAGE/STORAGEACCOUNTS/ACMEPROD","operationName":"SetContainerACL","category":"StorageWrite","properties":{"accountName":"acmeprod","containerName":"private-{i}","publicAccess":"off"},"identity":{"claims":{"name":"platform@corp.com"}}}` },
  { id: "entra-role-add-directory-reader", bucket: "clean", why: "Adding somebody to a low-privilege directory role happens on every onboarding. The rule carries an explicit list of the privileged roles and Directory Readers is not in it.",
    line: `{"category":"AuditLogs","operationName":"Add member to role","result":"success","properties":{"targetResources":[{"displayName":"Directory Readers","modifiedProperties":[{"displayName":"Role.DisplayName","newValue":"\"Directory Readers\""}]}],"initiatedBy":{"user":{"userPrincipalName":"hr-automation-{i}@corp.com"}}}}` },

  // ── 2.1216.0 — the cloud IAM lanes ────────────────────────────────────
  { id: "gcp-iam-grant-viewer-named-user", bucket: "clean", why: "Granting a named colleague Viewer is ordinary. The privileged lane reads owner, editor, anything ending admin, roles/iam., roles/resourcemanager. and serviceAccountTokenCreator — not every SetIamPolicy, which is what the old name promised.",
    line: `{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"cloudresourcemanager.googleapis.com","methodName":"SetIamPolicy","resourceName":"projects/acme","authenticationInfo":{"principalEmail":"platform@corp.com"},"request":{"policy":{"bindings":[{"role":"roles/viewer","members":["user:analyst{i}@corp.com"]}]}}}}` },
  { id: "aws-attach-readonly-policy", bucket: "clean", why: "Attaching ReadOnlyAccess is the least-privilege action. The escalation rule reads the policy being attached, not the attach call — an earlier duplicate of it matched only AttachUserPolicy and would have needed the same qualifier anyway.",
    line: `{"eventVersion":"1.08","eventSource":"iam.amazonaws.com","eventName":"AttachUserPolicy","requestParameters":{"userName":"analyst{i}","policyArn":"arn:aws:iam::aws:policy/ReadOnlyAccess"},"userIdentity":{"arn":"arn:aws:iam::111:user/platform"}}` },

  // ── 2.1220.0 — critical rules ─────────────────────────────────────────
  { id: "vuln-scan-medium-with-ten-in-ip", bucket: "clean", why: "A CVSS 4.10 finding on host 10.2.3.4. A trailing \\b was not enough on its own: with the gap in front of it the pattern reached the 10 in the HOST ADDRESS — preceded by a space so the lookbehind passed, followed by a dot so \\b passed. The lookahead is what stops a score being the prefix of a longer number.",
    line: `<14>Aug 31 18:0{i}:00 vuln01 tenable: plugin 1234{i} CVE-2021-111{i} CVSS 4.10 host 10.2.3.{i} internal workstation medium` },
  { id: "okta-routine-phone-change", bucket: "clean", why: "People change their phone number. The rule needs the identity provider's own risk marker on the same record — riskLevel, riskState, newDevice, impossible travel — because a profile change alone is self-service, not fraud.",
    line: `<134>Aug 31 18:0{i}:00 okta01 system: eventType=user.account.update_profile target=phone number changed actor=user{i}@corp.com outcome=SUCCESS` },
  { id: "ml-team-gpu-instances", bucket: "clean", why: "An ML team launching GPU instances. This is why both cloud-cryptojacking rules were retired rather than rewritten: what separates cryptojacking from Tuesday is a principal launching GPU capacity it does not normally launch, which is a baseline question and not a pattern one.",
    line: `<134>Aug 31 18:0{i}:00 aws01 cloudtrail: RunInstances instanceType=p3.8xlarge count={i} userIdentity=arn:aws:iam::111:role/ml-training region=us-east-1` },
  { id: "cryptojacking-threat-briefing", bucket: "clean", why: "A briefing about cryptojacking names cryptojacking. A rule that reads a NAME reads it in the report ABOUT the name — the class invariant 855 exists for.",
    line: `<134>Aug 31 18:0{i}:00 soc01 recordedfuture: threat briefing - cryptojacking of cloud GPU instances remains common, 0 detections in your estate` },

  // ── 2.1223.0 — the data-staging cluster ───────────────────────────────
  { id: "temp-manifest-write", bucket: "clean", why: "An updater writing a JSON manifest to Temp. The old staging rule matched ANY file write into ProgramData or Temp, so its threshold of 10 distinct paths per host was counting ordinary activity — every host writes hundreds of temp files an hour. It now needs an archive, dump or blob.",
    line: `<134>Aug 31 19:0{i}:00 win1{i} sysmon: FileCreate Image: C:\\Program Files\\Corp\\updater.exe TargetFilename: C:\\Users\\user{i}\\AppData\\Local\\Temp\\update-manifest-{i}.json` },
  { id: "nightly-backup-tarball", bucket: "clean", why: "A backup writing a tarball to /var/backups. An archive alone is not staging — the directory is, and /var/backups is not world-writable.",
    line: `<134>Aug 31 19:0{i}:00 lin0{i} backup: created /var/backups/nightly-{i}.tar.gz size=4.2G retention=30d` },
  { id: "hr-notice-period-record", bucket: "clean", why: "An HR system recording a notice period. This is the fact the retired prose rules wanted, arriving exactly as it really does — with no data movement anywhere near it. The rule needs the departure tag and a movement event on the same record.",
    line: `<134>Aug 31 19:0{i}:00 hr01 workday: employee record updated - notice period recorded for user user{i}@corp.com effective 2025-09-30` },
  { id: "ci-build-archive", bucket: "clean", why: "A build packing its own output. 7z against a build directory is not staging; the staging rules read where the archive LANDS, and C:\\builds is not a world-writable drop.",
    line: `<134>Aug 31 19:0{i}:00 win1{i} sysmon: Process Create CommandLine: 7z.exe a C:\\builds\\artifact-{i}.zip C:\\src\\dist` },

  // ── 2.1224.0 — the lateral-movement cluster ───────────────────────────
  { id: "rdp-registry-disabled", bucket: "clean", why: "fDenyTSConnections set to ONE is RDP being switched OFF. The value is FIXED at 0x00000001 and the counter varies the hostname instead: a first version interpolated {i} into the DWORD, so the i=0 variant read 0x00000000 — RDP being switched ON, the attack itself. The verification ledger caught it as NOISY. Bad test data, not a bad rule, and the third time this session a counter placed inside a value has flipped a decoy's meaning — the hardening direction, same registry value. Two rules read this value under two names before the merge; the survivor is the one that handles every spelling a real log uses, and reads the value it is set TO.",
    line: `<134>Aug 31 20:0{i}:00 win1{i} sysmon: RegistryEvent (Value Set) TargetObject: HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\fDenyTSConnections Details: DWORD (0x00000001)` },
  { id: "robocopy-unc-backup", bucket: "clean", why: "robocopy to a UNC share is a backup. It contains the letters 'at' and a double backslash, which is why the at-command rule requires the UNC to follow the verb immediately rather than appear anywhere on the line.",
    line: `<134>Aug 31 20:0{i}:00 win1{i} sysmon: Process Create CommandLine: robocopy C:\\src \\\\FILESRV0{i}\\backup /MIR` },
  { id: "meeting-scheduled-at-time", bucket: "clean", why: "An application log saying a meeting is scheduled at 13:00. 'at' is a two-letter English word before it is a command, and the UNC target is what separates them.",
    line: `<134>Aug 31 20:0{i}:00 lin0{i} app: meeting scheduled at 13:00 for the platform team standup` },
  { id: "ufw-allow-https", bucket: "clean", why: "A firewall permitting ordinary HTTPS. The retired brute-force rule's firewall lane was carried into the survivor, so this decoy checks the merge kept the BLOCK verb and the 3389 port both required rather than either alone.",
    line: `<134>Aug 31 20:0{i}:00 fw01 ufw: [UFW ALLOW] IN=eth0 SRC=10.0.0.{i} DST=10.0.0.5 PROTO=TCP SPT=5120{i} DPT=443` },

  // ── 2.1229.0 — LFI and path traversal ─────────────────────────────────
  // The LFI rule's first branch was a bare ../ at THRESHOLD 1 and HIGH
  // severity. All three of these fired on it in testing, while the textbook
  // php:// wrapper exploit missed entirely.
  { id: "webpack-module-not-found", bucket: "clean", why: "A failing build emits module-resolution errors in bursts. This raised a HIGH 'Local File Inclusion' alert, and five of them inside a minute also cleared the path-traversal rule's threshold — which is why that rule's exclusion now covers module-resolution vocabulary alongside auditd record types.",
    line: `<134>Aug 31 21:0{i}:00 build01 webpack: ERROR in ./src/app{i}.js Module not found: Can't resolve '../../shared/utils' in /builds/src` },
  { id: "node-stack-relative-require", bucket: "clean", why: "A node stack trace naming a relative module path. Relative paths are how source code refers to itself; they are not an attack.",
    line: `<134>Aug 31 21:0{i}:00 app0{i} node: Error: Cannot find module '../lib/config' at Function.Module._resolveFilename` },
  { id: "npm-install-relative-path", bucket: "clean", why: "npm reporting a patched path under node_modules. The LFI rule now requires the traversal to sit inside a request PARAMETER, which build output does not have.",
    line: `<134>Aug 31 21:0{i}:00 build01 npm: added 41{i} packages, patched ../node_modules/.bin/tsc` },

  // ── 2.1233.0 — mail authentication is a TXT query ─────────────────────
  // `DNS Tunneling Indicator` carried a bare qtype=TXT / IN TXT branch at
  // threshold 1 and HIGH severity. All three of these fired it through the live
  // pipeline. Every mail server makes these lookups continuously, so the rule
  // was a high-severity alert on Tuesday.
  { id: "dns-dmarc-txt-lookup", bucket: "clean", why: "A DMARC policy lookup. DMARC records live in TXT, so a TXT query is what checking one looks like — the record type cannot be evidence by itself.",
    line: `<134>Sep  1 08:0{i}:00 resolver named[912]: client @0x7f 10.0.0.53#4123{i} (_dmarc.example.com): query: _dmarc.example.com IN TXT + (10.0.0.53)` },
  { id: "dns-spf-txt-lookup", bucket: "clean", why: "An SPF lookup on a plain domain. Every outbound message check makes one.",
    line: `<134>Sep  1 08:0{i}:01 resolver named[912]: client @0x7f 10.0.0.53#4124{i} (example.com): query: example.com IN TXT + (10.0.0.53) qtype=TXT` },
  { id: "dns-dkim-selector-txt-lookup", bucket: "clean", why: "A DKIM selector lookup. The label is long-ish and dotted, which is why the long-label half of the tunnelling rule requires THIRTY characters in the FIRST label rather than merely a complicated name.",
    line: `<134>Sep  1 08:0{i}:02 resolver named[912]: client @0x7f 10.0.0.53#4125{i} (selector1._domainkey.corp.com): query: selector1._domainkey.corp.com IN TXT + (10.0.0.53)` },
  { id: "dns-cdn-hashed-hostname", bucket: "clean", why: "A CDN hostname whose first label is 32 hex characters. Matching a long label ALONE flags every one of these, which is why the tunnelling lane also requires the query to be TXT or NULL — a CDN lookup is an A query.",
    line: `<134>Sep  1 08:0{i}:03 resolver named[912]: client @0x7f 10.0.0.53#4126{i} (d1234567890abcdef1234567890abcdef.cloudfront.net): query: d1234567890abcdef1234567890abcdef.cloudfront.net IN A + (10.0.0.53)` },
  { id: "proxy-connect-teams-8080", bucket: "clean", why: "A proxied CONNECT to Teams on 8080. The retired beaconing rule listed 8080 and 8443 as C2 ports; they are the corporate proxy and alt-HTTPS, so only 4444 and 50050 were carried into the survivor.",
    line: `<134>Sep  1 08:0{i}:04 proxy01 squid[771]: 172542240{i}.001 120 10.0.0.1{i} TCP_MISS/200 4021 CONNECT teams.microsoft.com:8080 - HIER_DIRECT/23.4.5.7 -` },
  { id: "fw-allow-dns-to-public-resolver", bucket: "clean", why: "A workstation reaching a public resolver on 53. The destination-pivoted beaconing rule needs high-abuse infrastructure, not merely an allowed outbound connection.",
    line: `<134>Sep  1 08:0{i}:05 fw01 kernel: ACCEPT IN=eth0 SRC=10.0.0.1{i} DST=8.8.8.8 PROTO=UDP DPT=53 connect allowed` },

  // ── 2.1236.0 — container startup and DC backups ───────────────────────
  // The first two were arriving as CRITICAL breakouts before this release; the
  // last three as CRITICAL credential theft, nightly, on every domain controller.
  { id: "runc-init-proc-self-exe", bucket: "clean", why: "runc re-executing itself through /proc/self/exe, which is how EVERY container starts. CVE-2019-5736 is about OVERWRITING that path, so the escape rule now requires the write verb.",
    line: `<134>Sep  4 12:0{i}:00 k8s0{i} dockerd: starting container c9f{i} runc init /proc/self/exe` },
  // POLICY, not clean, and the distinction is the point of the fix. Granting a
  // pod CAP_SYS_ADMIN is not an attack and must not be reported as a container
  // BREAKOUT — that was the defect. But it is a security-relevant configuration
  // choice, and 'Kubernetes Privileged Container Deployment' reporting it is a
  // decision an organisation gets to make, which is exactly what this bucket is
  // for. Filing it as clean would have asserted that nothing should fire, which
  // contradicts the gate that checks the coverage MOVED here rather than
  // vanishing.
  { id: "pod-spec-cap-sys-admin", bucket: "policy", why: "A capability named in a pod spec. node-exporter legitimately asks for CAP_SYS_ADMIN, so this is a configuration choice (T1610 deployment), not a breakout in progress (T1611) — the escape rules must stay silent, while the privileged-container rule reporting it is a policy decision.",
    line: `<134>Sep  4 12:0{i}:01 k8s0{i} kubelet: SecurityContext capabilities add CAP_SYS_ADMIN for pod monitoring/node-exporter-{i}` },
  { id: "nspawn-unshare-user-ns", bucket: "clean", why: "An unprivileged user namespace. Rootless podman, bubblewrap and systemd-nspawn all run on `unshare --user`; only mapping yourself to root buys privilege, which is why the rule requires --map-root-user or mount+pid.",
    line: `<134>Sep  4 12:0{i}:02 lin0{i} systemd-nspawn: unshare --user for machine container ubuntu-ci-{i}` },
  { id: "veeam-dc-backup-ntds", bucket: "clean", why: "A nightly domain-controller backup naming ntds.dit. The rule matched a bare `ntds.dit` at CRITICAL, so every DC with a backup schedule raised one of these every night.",
    line: `<134>Sep  4 12:0{i}:03 dc0{i} backup: Veeam job DC-Daily backing up C:\\Windows\\NTDS\\ntds.dit (41{i} MB) completed successfully` },
  { id: "ntbackup-system-state-ntds", bucket: "clean", why: "A system-state backup listing the file it is required to include.",
    line: `<134>Sep  4 12:0{i}:04 dc0{i} ntbackup: system state backup includes C:\\Windows\\NTDS\\ntds.dit and SYSVOL` },
  { id: "perfmon-ntds-db-size", bucket: "clean", why: "A health record stating the database size. Naming ntds.dit is not stealing it.",
    line: `<134>Sep  4 12:0{i}:05 dc0{i} perfmon: NTDS database ntds.dit size 41{i}MB free space 18% checkpoint depth ok` },

  // ── 2.1239.0 — passkeys in normal use, and signatures from other domains ──
  { id: "webauthn-signin-success", bucket: "clean", why: "A passkey sign-in that worked. The signature counter advancing is the normal case; only a counter that FAILS to advance is evidence, and that is what the rule now reads.",
    line: `<134>Sep  5 13:0{i}:00 auth0{i} webauthn: authentication succeeded for user{i}@corp.com credential rk-77{i} signCount 9{i}` },
  { id: "webauthn-user-verification-retry", bucket: "clean", why: "A fingerprint at the wrong angle. This line was deliberately left out of the passwordless rule: it happens dozens of times a day per office, and matching it would make the rule unreadable in exactly the places that deploy passkeys.",
    line: `<134>Sep  5 13:0{i}:01 auth0{i} webauthn: user verification failed, fingerprint not recognised - user{i} retrying` },
  { id: "passkey-enrollment", bucket: "clean", why: "Enrolling a new passkey. Registration is not authentication, and attestation being verified is the good outcome.",
    line: `<134>Sep  5 13:0{i}:02 auth0{i} fido2: security key enrolled for user{i}@corp.com, attestation verified` },
  { id: "saml-validated-ok", bucket: "clean", why: "A SAML response that validated. The manipulation rule reads validation FAILURE, not the word SAML.",
    line: `<134>Sep  5 13:0{i}:03 idp0{i} shibboleth: SAML response validated successfully for sp-payments issuer https://sso.corp.example/idp` },
  { id: "dkim-signature-fail-forwarded", bucket: "clean", why: "A DKIM failure on forwarded mail, which happens constantly. It was raising a HIGH package-signature alert and a CRITICAL build-pipeline alert; both rules matched a bare `signature ... fail` from any domain at all.",
    line: `<134>Sep  5 13:0{i}:04 mail0{i} opendkim: DKIM signature verification failed for message from partner{i}.example` },
  { id: "tls-peer-cert-signature-fail", bucket: "clean", why: "A TLS peer certificate failing signature validation — a connectivity problem, not a tampered software package.",
    line: `<134>Sep  5 13:0{i}:05 lb0{i} haproxy: TLS handshake: certificate signature verification failed for peer 10.0.0.{i}` },
  // POLICY, not clean. The point of this decoy is that "signature" here means a
  // DETECTION rule, not a cryptographic one — so neither the package-signature
  // rule nor the build-pipeline rule may claim it. But a sensor whose content
  // feed has gone stale is a detection-coverage gap, and 'IPS/IDS Signature
  // Update Failure' exists to say so at medium severity, in a category the
  // library itself calls Policy Violation. Filing this clean would assert that
  // nothing may fire, which is not what anyone wants from a blind sensor.
  { id: "ips-signature-feed-update-fail", bucket: "policy", why: "An IDS/IPS content feed that could not update. 'Signature' here means a detection rule, not a cryptographic one, so the package and build-pipeline rules must stay silent — while the sensor-health rule reporting it is a policy decision.",
    line: `<134>Sep  5 13:0{i}:06 ids0{i} suricata: IPS signature update failure: feed unreachable, retrying in 30m` },

  // ── 2.1241.0 — correct WSUS policy, and the control working ───────────
  { id: "wsus-usewuserver-enabled", bucket: "clean", why: "UseWUServer=1 is how every organisation that runs WSUS at all configures its clients. It sits in the same registry key as the two values that ARE the attack, which is exactly why the update-hijack rule reads those two and not this one.",
    line: `<134>Sep  5 15:0{i}:00 wks0{i} sysmon: RegistryEvent (Value Set) TargetObject: HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\\UseWUServer Details: DWORD (0x00000001)` },
  { id: "wsus-server-https", bucket: "clean", why: "An update server on https — the correct configuration. It is the plain-HTTP form that makes the channel interceptable, so the rule reads the scheme rather than the value being set.",
    line: `<134>Sep  5 15:0{i}:01 wks0{i} sysmon: RegistryEvent (Value Set) TargetObject: HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\WUServer Details: https://wsus.corp.example:853{i}` },
  { id: "windows-update-installed-ok", bucket: "clean", why: "An update installing normally from the sanctioned WSUS host.",
    line: `<134>Sep  5 15:0{i}:02 wks0{i} wuauclt: Windows Update successfully installed KB503444{i} from wsus.corp.example` },
  { id: "gh-actions-checkout-ok", bucket: "clean", why: "An ordinary workflow step. The CI secret-exfiltration rule reads a secret leaving the runner, not a job running.",
    line: `<134>Sep  5 15:0{i}:03 runner0{i} Runner.Worker: Run actions/checkout@v4 completed successfully in {i}s` },

  // ── 2.1243.0 — ordinary attachments, and a document about attacks ─────
  { id: "mail-attachment-internal", bucket: "clean", why: "An attachment to a colleague. The exfiltration rule needs the recipient to be outside the organisation, not merely an attachment to exist.",
    line: `<134>Sep  5 17:0{i}:00 mail0{i} exchange: Send message with attachment agenda-{i}.pdf to internal recipient team@corp.com by carol@corp.com` },
  { id: "mail-attachment-supplier-invoice", bucket: "clean", why: "An invoice to a supplier — external, with an attachment, and completely routine. This is what most outbound attachments look like, which is why the rule also requires a sensitivity marker: a DLP policy, a classification, or a document type like payroll.",
    line: `<134>Sep  5 17:0{i}:01 mail0{i} exchange: Send message with attachment invoice-90{i}.pdf to external recipient supplier@vendor.example by ap@corp.com` },
  { id: "threat-briefing-lists-tactics", bucket: "clean", why: "A quarterly threat report naming three ATT&CK tactic ids. The post-compromise chain rule reads three tactics in one line because that is what an EDR detection summary looks like — and it is also what a document ABOUT attacks looks like.",
    line: `<134>Sep  5 17:0{i}:02 intel0{i} threatintel report: Q{i} threat briefing covering TA0001 initial access, TA0007 discovery and TA0008 lateral movement across the sector` },

  // ── 2.1248.0 — classified hosts doing ordinary things ─────────────────
  { id: "classified-host-login-success", bucket: "clean", why: "A successful login to a SIPRNet jump host. The classified-login rule needs a FAILURE as well as the marking; people log in to these systems all day.",
    line: `<134>Sep  6 18:0{i}:00 aut0{i} sshd: Accepted publickey for jdoe from 10.9.0.{i} port 5102{i} ssh2 banner=//SECRET//NOFORN system=siprnet-jump0{i}` },
  { id: "classified-host-routine-check", bucket: "clean", why: "A health check naming a classified host. The marking alone is not an event — the rule pairs it with an authentication failure.",
    line: `<134>Sep  6 18:0{i}:01 aut0{i} cron: siprnet-jump0{i} daily integrity check completed, no findings` },
  { id: "ordinary-file-move-between-shares", bucket: "clean", why: "A file moving between two shares. The cross-domain rule needs two DIFFERENT classified networks named, or an explicit guard rejection — not the word 'transfer'.",
    line: `<134>Sep  6 18:0{i}:02 fs0{i} audit: file transferred from share A to share B by jdoe, {i} MB` },

  // ── 2.1251.0 — ESXi administration, which looks like the attack ───────
  { id: "esxi-poweroff-one-vm", bucket: "clean", why: "Powering off a single VM for maintenance. The ransomware branch needs 'all', 'every', or a two-digit VM count beside the command — doing this to ONE machine is Tuesday.",
    line: `<134>Sep  6 19:0{i}:00 esxi0{i} shell: vim-cmd vmsvc/power.off 1{i} issued for maintenance window on vm0{i}` },
  { id: "esxi-soft-kill-hung-guest", bucket: "clean", why: "A soft kill of one hung guest — the ordinary way an administrator clears a stuck VM.",
    line: `<134>Sep  6 19:0{i}:01 esxi0{i} shell: esxcli vm process kill --type=soft --world-id=209831{i} for hung guest vm0{i}` },
  { id: "esxi-snapshot-consolidation", bucket: "clean", why: "Snapshot consolidation naming a .vmdk. The rule needs encryption or an .args file beside the disk, not the disk itself.",
    line: `<134>Sep  6 19:0{i}:02 esxi0{i} vmkernel: scheduled snapshot consolidation completed for vm0{i}.vmdk, no errors` },
  { id: "media-playlist-file-create", bucket: "clean", why: "A playlist file. `.play` needs a word boundary after it, which 'playlist' does not have, and file-event vocabulary beside it.",
    line: `<134>Sep  6 19:0{i}:03 fs0{i} sysmon: FileCreate TargetFilename: D:\\media\\summer-{i}.playlist` },

  // ── 2.1257.0 — endpoint AV and mail security saying nothing happened ──
  // The malware isolation trigger reads a NAMED threat and an ACTION. These
  // lines carry one or the other, or neither, and are the overwhelming majority
  // of what an AV actually emits.
  { id: "defender-scan-clean", bucket: "clean", why: "A completed scan finding nothing. An action word with no threat name is not a detection — and 'No threats found' is most of what Defender ever writes.",
    line: `<134>Sep  8 05:0{i}:00 wkstn-100{i} MsMpEng: Microsoft Defender Antivirus: No threats found. Scan completed on WKSTN-100{i}` },
  { id: "defender-definitions-version-bump", bucket: "clean", why: "A definition update. It names a product and a version, never a threat, and the isolation trigger needs both a name and an action.",
    line: `<134>Sep  8 05:0{i}:01 wkstn-100{i} MsMpEng: Microsoft Defender Antivirus signature definitions updated to version 1.421.88{i}.0` },
  { id: "sandbox-verdict-no-action", bucket: "clean", why: "A detonation host calling a submitted sample malicious. That is the sandbox's JOB — a verdict with no containment action means an analyst is working, not that an endpoint needs isolating.",
    line: `<134>Sep  8 05:0{i}:02 detonation-0{i} cuckoo: verdict=malicious sample=9f2ab{i} submitted by analyst queue` },
  { id: "backup-removed-snapshots", bucket: "clean", why: "A backup agent removing expired snapshots. 'removed' is in the action lane; without a named threat beside it there is no detection.",
    line: `<134>Sep  8 05:0{i}:03 bkp0{i} veeam: backup agent removed 41{i} expired snapshots from vault prod-0{i}` },
  { id: "mail-delivered-no-threat", bucket: "clean", why: "A delivered message classified as nothing. ThreatsAndTypes is the field the phishing trigger reads, and 'None' is its usual value.",
    line: `<134>Sep  8 05:0{i}:04 mail0{i} mdo: message delivered, ThreatsAndTypes: None, Recipient: dave@corp.example` },
  { id: "phishing-awareness-training", bucket: "clean", why: "A training completion. The word 'phishing' in a sentence about learning is not a verdict; the rule needs a vendor verdict field or a purge action.",
    line: `<134>Sep  8 05:0{i}:05 lms0{i} moodle: user erin completed the phishing awareness training module, score 9{i}%` },
  // ── 2.1259.0 — Entra and Azure Monitor doing their ordinary jobs ──────
  { id: "entra-federation-removed", bucket: "clean", why: "Converting a domain BACK to Managed is how a federation backdoor is remediated. The rule requires Federated as the new value, so the fix does not page the person making it — and ConvertTo-MgDomainManaged was dropped from the pattern for the same reason.",
    line: `{"category":"AuditLogs","operationName":"Update domain","resultType":"success","properties":{"targetResources":[{"displayName":"corp{i}.com","modifiedProperties":[{"displayName":"AuthenticationType","oldValue":"Federated","newValue":"Managed"}]}]}}` },
  { id: "entra-domain-verified-routine", bucket: "clean", why: "Verifying a domain the tenant owns. The federation rule needs an authentication-type change or a federation-config noun, not any mention of a domain.",
    line: `{"category":"AuditLogs","operationName":"Verify domain","resultType":"success","properties":{"targetResources":[{"displayName":"marketing-{i}.corp.com"}]}}` },
  { id: "entra-mfa-registration-no-location", bucket: "clean", why: "A new employee enrolling an authenticator on the corporate network. Every joiner does this; the rule's location half is what separates it from an enrolment out of nowhere, so a record with no country or address stays quiet.",
    line: `{"category":"AuditLogs","operationName":"User registered security info","resultType":"success","properties":{"targetResources":[{"userPrincipalName":"newjoiner{i}@corp.com"}]}}` },
  { id: "azure-workspace-created", bucket: "clean", why: "Creating a Log Analytics workspace. The log-store rule reads deletion and purge operations only — standing one up is the opposite action.",
    line: `{"category":"Administrative","operationName":"Microsoft.OperationalInsights/workspaces/write","resultType":"Success","caller":"platform-team@corp.com","resourceId":"/subscriptions/abc/workspaces/law-dev-{i}"}` },
  { id: "azure-workspace-query", bucket: "clean", why: "Running a query against a workspace. Reading logs is what a workspace is for; the rule needs a delete or purge on the workspace itself.",
    line: `{"category":"Administrative","operationName":"Microsoft.OperationalInsights/workspaces/query/action","resultType":"Success","caller":"analyst{i}@corp.com"}` },
  { id: "azure-diag-setting-written", bucket: "clean", why: "Adding a diagnostic setting so logs start flowing. The delete of one is the alertable direction and is covered by two other rules; the write is not.",
    line: `{"category":"Administrative","operationName":"Microsoft.Insights/diagnosticSettings/write","resultType":"Success","caller":"platform-team@corp.com","resourceId":"/subscriptions/abc/diagnosticSettings/toSentinel-{i}"}` },

  // ── 2.1262.0 — cross-account trust, and lifecycle events on other objects ──
  // The root ARN in a trust POLICY names an account, not an actor. These are the
  // two ways every IaC run writes it, and both raised a critical
  // "AWS Root Account Used - CIS 1.1 Violation" before the actor-position fix.
  { id: "aws-cross-account-trust-update", bucket: "clean", why: "Granting another account access to a role. `arn:aws:iam::NNN:root` here is the trust principal — the standard way to name a whole account — not the caller, who is devops.",
    line: `{"eventSource":"iam.amazonaws.com","eventName":"UpdateAssumeRolePolicy","userIdentity":{"type":"IAMUser","userName":"devops"},"requestParameters":{"roleName":"cross-acct-{i}","policyDocument":"{\\"Principal\\":{\\"AWS\\":\\"arn:aws:iam::99998888777{i}:root\\"}}"},"sourceIPAddress":"{ip}"}` },
  { id: "terraform-creates-cross-account-role", bucket: "clean", why: "Terraform creating a role that trusts another account. Same root ARN in the same position, on every plan-apply that touches cross-account access.",
    line: `{"eventSource":"iam.amazonaws.com","eventName":"CreateRole","userIdentity":{"type":"AssumedRole","userName":"terraform"},"requestParameters":{"assumeRolePolicyDocument":"{\\"Principal\\":{\\"AWS\\":\\"arn:aws:iam::11112222333{i}:root\\"}}"},"sourceIPAddress":"{ip}"}` },
  // Okta writes one `<object>.lifecycle.deactivate` shape for every object type.
  // Only the user one is a user account being deactivated.
  { id: "okta-group-lifecycle-deactivate", bucket: "clean", why: "A GROUP being deactivated during a directory tidy-up. `Okta User Account Deactivated` used to fire on this because its branch read `eventType.*lifecycle.*deactivate` without saying what was deactivated.",
    line: `{"actor":{"alternateId":"idadmin@corp.com"},"eventType":"group.lifecycle.deactivate","target":[{"displayName":"contractors-202{i}"}],"outcome":{"result":"SUCCESS"}}` },
  { id: "okta-password-policy-deactivate", bucket: "clean", why: "A password-age policy being retired. The MFA-removal rule requires MFA or 2FA beside the deactivation, so a policy about something else stays quiet.",
    line: `{"actor":{"alternateId":"idadmin@corp.com"},"eventType":"policy.lifecycle.deactivate","target":[{"displayName":"Password age {i}0 days"}],"outcome":{"result":"SUCCESS"}}` },
  // App administration that is not a backdoor.
  { id: "entra-app-role-scoped-permission", bucket: "clean", why: "An app role assignment for an ordinary scoped permission. The rule names only the small set that grants tenant-wide reach — User.Read is what every sign-in app asks for.",
    line: `{"category":"AuditLogs","operationName":"Add app role assignment to service principal","resultType":"success","properties":{"targetResources":[{"displayName":"intranet-app-{i}","modifiedProperties":[{"displayName":"AppRole.Value","newValue":"\\"User.Read\\""}]}]}}` },
  { id: "aws-list-login-profile", bucket: "clean", why: "Reading whether an identity has console access. GetLoginProfile is a query; the rule reads Create and Update, which are the ones that grant it.",
    line: `{"eventSource":"iam.amazonaws.com","eventName":"GetLoginProfile","userIdentity":{"type":"IAMUser","userName":"auditor{i}"},"requestParameters":{"userName":"svc-deploy"},"sourceIPAddress":"{ip}"}` },
  { id: "okta-impersonation-session-end", bucket: "clean", why: "A support impersonation session ENDING. That is the safe direction; alerting on it would double every real alert, so only initiate/grant/extend are read.",
    line: `{"actor":{"alternateId":"support{i}@corp.com"},"eventType":"user.session.impersonation.end","outcome":{"result":"SUCCESS"}}` },

  // ── 2.1264.0 — two paths on one line, and a packet that never authenticated ──
  // A Sysmon event names a SOURCE image and a TARGET image. The masquerading
  // rule bridged a 60-character gap from one to the other, so a binary in Temp
  // touching the real System32 lsass.exe was reported as a file masquerading as
  // a system process — a file that does not exist.
  { id: "sysmon-processaccess-temp-to-system", bucket: "clean", why: "A helper in Temp opening a handle to the genuine System32 svchost.exe. The source path and the system-process name belong to DIFFERENT paths on this line; masquerading means they are the same path.",
    line: `<13>Aug  7 09:0{i}:01 WS0{i} Microsoft-Windows-Sysmon: 10 ProcessAccess: SourceImage: C:\\Users\\bob\\AppData\\Local\\Temp\\helper{i}.exe TargetImage: C:\\Windows\\System32\\svchost.exe GrantedAccess: 0x1000` },
  { id: "sysmon-processaccess-programdata-agent", bucket: "clean", why: "A vendor agent under ProgramData opening a query-limited handle (0x1000) to services.exe — inventory, not injection. Nothing is masquerading either: the agent runs under its own name, and the system-process name on this line belongs to a different path.",
    line: `<13>Aug  7 09:0{i}:02 WS0{i} Microsoft-Windows-Sysmon: 10 ProcessAccess: SourceImage: C:\\ProgramData\\vendor\\agent{i}.exe TargetImage: C:\\Windows\\System32\\services.exe GrantedAccess: 0x1000` },
  // NOT PUT HERE: a firewall blocking a probe to 3389. It was, briefly, and it
  // was wrong twice over. That traffic is RECONNAISSANCE — it is carried as a
  // T1046 attack scenario instead — and the port-scan and deny-burst rules
  // counting it is precisely their job, so filing it as traffic that must raise
  // nothing put the same line on both sides of the question. What was wrong was
  // never that it alerted; it was WHICH rule alerted, and that is what gate 872
  // asks.

  // ── 2.1266.0 — ubiquitous words, and a generic event id ───────────────
  // 4657 is Windows' generic "a registry value was modified" — every value, in
  // every key. It stood alone in the Run-key rule, so any audited registry write
  // raised "Windows Run Key Modified".
  // WHAT BELONGS HERE, AND WHAT DOES NOT. This corpus answers one question:
  // should ANY rule fire on this line? A line that proves some rule is reading
  // the WRONG evidence is a different question — which rule fires — and it does
  // not belong here just because one rule got it wrong. Three releases running,
  // a decoy was written for a misattribution and had to be withdrawn because the
  // line was not benign at all: a blocked 3389 probe (reconnaissance), a
  // CreateRemoteThread into services.exe (injection), and in this release a
  // Defender-disabling registry write and an AV backdoor detection — both of
  // which SHOULD alert, just not as the rule under investigation. Those two now
  // live in gate 873, which asks which rule fires rather than whether one does.
  { id: "reg-4657-tcpip-parameters", bucket: "clean", why: "A TCP/IP parameter tuned by a build script. An audited 4657 registry write with no Run key in it — 4657 alone carries no location, which is why it no longer stands as a branch on its own.",
    line: `<13>Aug  9 11:0{i}:02 WS0{i} Microsoft-Windows-Security-Auditing: 4657 A registry value was modified. Object Name: \\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters Object Value Name: EnableICMPRedirect New Value: 0` },
  // NOT PUT HERE: OneDrive's own Run-key write. The rule fires on it, and it
  // fires correctly — a Run-key modification is exactly what the rule reads, by
  // design. Filing it as traffic that must raise nothing would have made the
  // corpus contradict itself, the same way a blocked 3389 probe did in 2.1265.0.
  // Whether threshold 1 on every installer's Run entry is the right sensitivity
  // is a separate question from the one this release answers, which is whether
  // the rule reads the right KEY. Gate 873 asks that directly instead.
  // `SOFTWARE` is a registry hive and a path segment everywhere; `Backdoor:`
  // prefixes a large share of every AV vendor's threat names. Pairing the two
  // reported an ordinary endpoint detection as a supply-chain compromise.
  // ── 2.1267.0 — the login that is not root, and the probe that is not access ──
  { id: "ssh-publickey-service-account", bucket: "clean", why: "A deploy account logging in by key. Widening the root rule from `Accepted password` to `Accepted <method>` must not widen it to every successful SSH login — the user is the claim.",
    line: `<86>Aug 11 08:0{i}:04 srv0{i} sshd[220{i}]: Accepted publickey for deploy from 10.0.0.{i} port 5102{i} ssh2: RSA SHA256:xyz` },
  { id: "ssh-publickey-rootadm-account", bucket: "clean", why: "An account whose name merely starts with root. The trailing word boundary is what separates `root` from `rootadm` and `root-svc`.",
    line: `<86>Aug 11 08:0{i}:05 srv0{i} sshd[220{i}]: Accepted publickey for rootadm from 10.0.0.{i} port 5102{i} ssh2` },
  { id: "k8s-anonymous-healthz-probe", bucket: "clean", why: "A load balancer hitting /healthz unauthenticated, which is what /healthz is for. The anonymous-access rule excludes the health and version endpoints by name, and reading both field orders must not lose that exclusion.",
    line: `<86>Aug 11 08:0{i}:08 k8s0{i} kube-apiserver: {"verb":"get","requestURI":"/healthz","user":{"username":"system:anonymous"}}` },
  { id: "k8s-serviceaccount-list-pods", bucket: "clean", why: "A service account listing pods — the ordinary work of every controller in the cluster. Only system:anonymous and system:unauthenticated are the subject here.",
    line: `<86>Aug 11 08:0{i}:09 k8s0{i} kube-apiserver: {"verb":"list","objectRef":{"resource":"pods"},"user":{"username":"system:serviceaccount:kube-system:default"}}` },

  // ── 2.1269.0 — Mac automation that talks to a user ────────────────────
  // NOT PUT HERE, for the fourth release running: an EDR detection naming a
  // `.exe` in its FileName= field. The upload rule was wrong to read it, and the
  // endpoint rules are right to — so the line is not benign and belongs in gate
  // 875, which asks which rule fires rather than whether one does. The rule is
  // simple and I keep breaking it: if ANY rule should alert, the line is not a
  // clean template.
  { id: "macos-selfservice-dialog", bucket: "clean", why: "A Self Service notification dialog. `display dialog` is how a great deal of legitimate Mac automation talks to a user; the credential prompt needs a hidden answer or password wording, and management tooling is excluded by name.",
    line: `<86>Aug 12 09:0{i}:13 mac0{i} jamf: osascript -e 'display dialog "Your Mac will restart in {i} minutes" buttons {"OK"}' — Self Service notification` },
  { id: "macos-admin-privileges-prompt", bucket: "clean", why: "AppleScript's own documented elevation prompt. `with administrator privileges` draws a system dialog rather than one the script painted, which is the opposite of the technique.",
    line: `<86>Aug 12 09:0{i}:14 mac0{i} syslog: osascript -e 'do shell script "installer -pkg update{i}.pkg" with administrator privileges'` },

  // ── 2.1272.0 — the scan that got a 404, and the file that is not a secret ──
  // Every web server on the internet is asked for /.env many times a day. The
  // 404 is the correct answer, and alerting on it would bury the one time the
  // answer was 200.
  { id: "web-env-scan-404", bucket: "clean", why: "A scanner asking for /.env and being told no. The status is the whole claim in the secret-file rule — a 404 means nothing left the building.",
    line: `<86>Aug 13 10:0{i}:15 web0{i} nginx: {ip} - - "GET /.env HTTP/1.1" 404 162` },
  { id: "web-git-config-scan-403", bucket: "clean", why: "The same scan against /.git/config, refused. 403 is a correctly configured server, not an exposure.",
    line: `<86>Aug 13 10:0{i}:16 web0{i} nginx: {ip} - - "GET /.git/config HTTP/1.1" 403 153` },
  { id: "web-env-example-served", bucket: "clean", why: "`.env.example` is the placeholder template committed to the repository on purpose, with changeme values in it. A bare \\.env\\b matches it because the following dot is itself a word boundary, so the documentation file is excluded by name.",
    line: `<86>Aug 13 10:0{i}:19 web0{i} nginx: 10.0.4.{i} - - "GET /.env.example HTTP/1.1" 200 512` },
  { id: "web-environment-map-asset", bucket: "clean", why: "A static asset whose name begins with 'environment'. The path token requires a literal dot after the slash, so /environment-map.svg is not /.env.",
    line: `<86>Aug 13 10:0{i}:18 web0{i} nginx: 10.0.4.{i} - - "GET /environment-map-{i}.svg HTTP/1.1" 200 5120` },
  // NOT PUT HERE, and it was drafted here first: a redirect to a routable
  // external host. That is a real open redirect, the rule fires on it, and it
  // belongs on the OTHER side of the private-address exclusion — narrowing that
  // rule must not silence the attack it is named for. Which makes it a gate
  // assertion (876), not a clean template. Fifth release running that this
  // distinction had to be caught; writing it down again because writing it down
  // has not yet been enough.

  // ── 2.1273.0 — backups reporting their own health ─────────────────────
  // The new branch reads a retention window being reduced to ZERO. These are the
  // three ways a healthy backup estate says the opposite, and each was checked
  // against the rule before being written down.
  { id: "veeam-job-completed-with-retention", bucket: "clean", why: "A completed job reporting its retention and an error count of zero. `retention` is followed by a policy noun here, and the zero belongs to the errors — which is why the branch requires the noun and not a bare `retention`.",
    line: `<13>Aug 14 08:0{i}:21 srv0{i} veeam: Backup job "Daily-Prod-{i}" completed, retention policy 30 days, 0 errors` },
  { id: "veeam-immutability-reported", bucket: "clean", why: "A repository reporting the immutability window it has. Stating the period is not changing it, and 30 is not 0.",
    line: `<13>Aug 14 08:0{i}:22 srv0{i} veeam: Repository "Immutable-S3-{i}" immutability period is 30 days` },
  { id: "veeam-summary-retention-colon-zero", bucket: "clean", why: "A job summary whose colon-zero is an error count. This is the line the noun requirement exists for: bare `retention` would reach the colon and the zero, `retention polic/period/days` does not, because a colon is not in the separator class.",
    line: `<13>Aug 14 08:0{i}:24 srv0{i} veeam: Backup job "Daily-Prod-{i}" finished, retention: 0 errors, 0 warnings` },
  { id: "nas-retention-set-to-ninety", bucket: "clean", why: "A retention policy being LENGTHENED. The verb and the noun both match; the number is what makes it an attack, and 90 days is hardening.",
    line: `<13>Aug 14 08:0{i}:23 nas0{i} synology: Snapshot retention policy for share finance set to 90 days by admin` },

  // ── 2.1275.0 — the other ten DeleteBucket* calls, and hardening ────────
  // `contains "DeleteBucket"` matched eleven real S3 API names and only one is a
  // deletion. This is the noisiest of the other ten.
  { id: "s3-delete-bucket-tagging-terraform", bucket: "clean", why: "Terraform adjusting bucket tags. DeleteBucketTagging shares twelve characters with DeleteBucket and nothing else — every IaC run reported data loss at high severity until the token gained a trailing boundary.",
    line: `{"eventSource":"s3.amazonaws.com","eventName":"DeleteBucketTagging","requestParameters":{"bucketName":"corp-scratch-{i}"},"userIdentity":{"userName":"terraform"}}` },
  { id: "s3-delete-bucket-cors-devops", bucket: "clean", why: "A CORS configuration being removed during a deployment. Another of the ten, and equally not a deletion.",
    line: `{"eventSource":"s3.amazonaws.com","eventName":"DeleteBucketCors","requestParameters":{"bucketName":"corp-web-{i}"},"userIdentity":{"userName":"devops"}}` },
  // Both new branches read a protection being taken OFF. These are the same
  // calls in the hardening direction, which must stay silent.
  { id: "s3-versioning-enabled", bucket: "clean", why: "Versioning being switched ON. The protection rule reads Suspended, because versioning cannot be deleted — only suspended — and Enabled is the recovery path being restored.",
    line: `{"eventSource":"s3.amazonaws.com","eventName":"PutBucketVersioning","requestParameters":{"bucketName":"corp-invoices-{i}","VersioningConfiguration":{"Status":"Enabled"}},"userIdentity":{"userName":"devops"}}` },
  { id: "s3-public-access-block-hardened", bucket: "clean", why: "A public-access block being written with its protections TRUE. The made-public rule reads the same call with them false; alerting on the hardening is the inversion this library checks for by name.",
    line: `{"eventSource":"s3.amazonaws.com","eventName":"PutPublicAccessBlock","requestParameters":{"bucketName":"corp-invoices-{i}","PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"RestrictPublicBuckets":true}},"userIdentity":{"userName":"devops"}}` },

  // ── 2.1278.0 — a control room doing its job ───────────────────────────
  // Alarms are acknowledged, cleared and re-tuned constantly. The new rule reads
  // the DIRECTION — widened, disabled, bypassed — and excludes the vocabulary of
  // a change that went through change control.
  { id: "ot-alarm-acknowledged", bucket: "clean", why: "An operator acknowledging an alarm. That is the system working; acknowledgement is excluded by name.",
    line: `<86>Aug 16 09:1{i}:11 hmi0{i} wincc: alarm for tank level acknowledged by operator jdoe` },
  { id: "ot-alarm-cleared-back-in-range", bucket: "clean", why: "An alarm clearing because the process returned to range. Nothing was widened.",
    line: `<86>Aug 16 09:1{i}:12 hmi0{i} wincc: high alarm for reactor pressure cleared, process back in range` },
  { id: "ot-alarm-limit-tightened-work-order", bucket: "clean", why: "A limit being TIGHTENED under a work order. The noun and the number both match; the direction is the claim, and tightening is hardening.",
    line: `<86>Aug 16 09:1{i}:13 hmi0{i} wincc: alarm limit for tank level tightened from 100 to 80 under work order #447{i}` },
  { id: "ot-alarm-raised-under-moc", bucket: "clean", why: "A threshold genuinely raised during commissioning, with the management-of-change reference on the line. Commissioning and MOC are excluded because that is what a controlled change looks like.",
    line: `<86>Aug 16 09:1{i}:14 hmi0{i} wincc: alarm threshold raised during commissioning test per MOC-223{i}` },
  { id: "plc-mode-status-report", bucket: "clean", why: "A PLC reporting the mode it is in. The mode branch needs a change verb between the noun and the value — stating the mode is not changing it.",
    line: `<86>Aug 16 09:1{i}:20 plc0{i} siemens: PLC operating mode is RUN, cycle time 1{i}ms` },

  { id: "build-signed-package-verified", bucket: "clean", why: "A release pipeline publishing a bundle whose signature and checksum both verify. The supply-chain rule needs tamper evidence, not the vocabulary of a normal build.",
    line: `<134>Aug  9 11:0{i}:05 build0{i} jenkins: software update bundle {i}.2.0 published, signature valid, checksum verified` },


  // Azure subscription-plane records, in the Activity Log's REST/CLI shape.
  { id: "azure-contributor-assigned-onboarding", bucket: "clean", why: "Contributor granted to a new engineer \u2014 the most-assigned role in any estate. The rule names the three roles that can GRANT access; Contributor cannot, and is deliberately out.",
    line: "{\"eventTimestamp\": \"2026-09-16T09:10:00Z\", \"operationName\": {\"value\": \"Microsoft.Authorization/roleAssignments/write\", \"localizedValue\": \"Create role assignment\"}, \"category\": {\"value\": \"Administrative\", \"localizedValue\": \"Administrative\"}, \"status\": {\"value\": \"Succeeded\", \"localizedValue\": \"Succeeded\"}, \"resourceId\": \"/subscriptions/aaaa/resourceGroups/rg-app/providers/Microsoft.Authorization/roleAssignments/7c1f\", \"caller\": \"hr-automation@corp.com\", \"claims\": {\"ipaddr\": \"203.0.113.7\"}, \"authorization\": {\"action\": \"Microsoft.Authorization/roleAssignments/write\", \"scope\": \"/subscriptions/aaaa/resourceGroups/rg-app\"}, \"properties\": {\"requestbody\": \"{\\\"Properties\\\": {\\\"PrincipalType\\\": \\\"User\\\", \\\"RoleDefinitionId\\\": \\\"/subscriptions/aaaa/resourceGroups/rg-app/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c\\\", \\\"Scope\\\": \\\"/subscriptions/aaaa/resourceGroups/rg-app\\\"}}\"}}" },
  { id: "azure-reader-assigned-storage", bucket: "clean", why: "Reader granted on one storage account for an auditor.",
    line: "{\"eventTimestamp\": \"2026-09-16T09:10:00Z\", \"operationName\": {\"value\": \"Microsoft.Authorization/roleAssignments/write\", \"localizedValue\": \"Create role assignment\"}, \"category\": {\"value\": \"Administrative\", \"localizedValue\": \"Administrative\"}, \"status\": {\"value\": \"Succeeded\", \"localizedValue\": \"Succeeded\"}, \"resourceId\": \"/subscriptions/aaaa/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa1/providers/Microsoft.Authorization/roleAssignments/7c1f\", \"caller\": \"ops@corp.com\", \"claims\": {\"ipaddr\": \"203.0.113.7\"}, \"authorization\": {\"action\": \"Microsoft.Authorization/roleAssignments/write\", \"scope\": \"/subscriptions/aaaa/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa1\"}, \"properties\": {\"requestbody\": \"{\\\"Properties\\\": {\\\"PrincipalType\\\": \\\"User\\\", \\\"RoleDefinitionId\\\": \\\"/subscriptions/aaaa/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa1/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7\\\", \\\"Scope\\\": \\\"/subscriptions/aaaa/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa1\\\"}}\"}}" },

  // Default-credential decoys. Each one contains the vocabulary and must stay
  // quiet for a different reason: a default-looking ACCOUNT with a real
  // credential, a default CREDENTIAL named rather than used, and a policy that
  // talks about defaults.
  { id: "ssh-admin-publickey", bucket: "clean", why: "An administrator logging in by key. The account is named admin because most are; nothing about the credential is default.",
    line: `<38>Sep 17 09:11:01 srv-0{i} sshd: Accepted publickey for admin from 10.1.0.4 port 5199{i} ssh2` },
  { id: "ssh-admin-real-password", bucket: "clean", why: "The same account with a real password. A username alone must never be the signal.",
    line: `<38>Sep 17 09:11:02 srv-0{i} sshd: Accepted password for admin from 10.1.0.4 port 5200{i} ssh2` },
  { id: "nvr-login-strong-password", bucket: "clean", why: "A recorder login by an account that is NOT default, with a password that is not either.",
    line: `<38>Sep 17 09:11:03 nvr-0{i} hikvision: Login successful user=operator password=Wm3!kq9Zx from 10.2.3.99 channel=1` },
  { id: "router-config-backup-contains-default", bucket: "clean", why: "A config archive whose text contains `password admin`. Naming a credential is not using one \u2014 there is no authentication here to succeed.",
    line: `<38>Sep 17 09:11:04 rtr-0{i} tftp: config backup written, line 'username admin password admin' archived to 10.1.0.2` },
  { id: "wiki-documents-factory-default", bucket: "clean", why: "Documentation telling an operator to change the factory default. The words are all present and no login happened.",
    line: `<38>Sep 17 09:11:05 doc-0{i} wiki: page updated 'Router setup: factory default is admin/admin, change it immediately'` },
  { id: "password-policy-default-change-required", bucket: "clean", why: "A policy requiring the default password to be changed at first login.",
    line: `<38>Sep 17 09:11:06 sec-0{i} policy: password policy updated, default password change required at first login` },

  // Cloud control-plane decoys: the same APIs and the same vocabulary as the
  // attacks above, in the direction an estate uses them every day.
  { id: "aws-trust-policy-lambda-service", bucket: "clean", why: "Terraform attaching a Lambda service principal to an application role \u2014 what the API exists for, thousands of times a year.",
    line: "{\"eventTime\": \"2026-09-18T09:14:02Z\", \"eventSource\": \"iam.amazonaws.com\", \"eventName\": \"UpdateAssumeRolePolicy\", \"userIdentity\": {\"accountId\": \"111122223333\", \"type\": \"IAMUser\", \"arn\": \"arn:aws:iam::111122223333:user/terraform\"}, \"recipientAccountId\": \"111122223333\", \"requestParameters\": {\"roleName\": \"app-role\", \"policyDocument\": \"{\\\"Version\\\": \\\"2012-10-17\\\", \\\"Statement\\\": [{\\\"Effect\\\": \\\"Allow\\\", \\\"Principal\\\": {\\\"Service\\\": \\\"lambda.amazonaws.com\\\"}, \\\"Action\\\": \\\"sts:AssumeRole\\\"}]}\"}, \"sourceIPAddress\": \"10.0.0.5\"}" },
  { id: "aws-trust-policy-same-account-role", bucket: "clean", why: "A role trusted by another role in the SAME account: ordinary CI plumbing, and the comparison against the caller's account id is what separates it.",
    line: "{\"eventTime\": \"2026-09-18T09:14:02Z\", \"eventSource\": \"iam.amazonaws.com\", \"eventName\": \"UpdateAssumeRolePolicy\", \"userIdentity\": {\"accountId\": \"111122223333\", \"type\": \"IAMUser\", \"arn\": \"arn:aws:iam::111122223333:user/terraform\"}, \"recipientAccountId\": \"111122223333\", \"requestParameters\": {\"roleName\": \"app-role\", \"policyDocument\": \"{\\\"Version\\\": \\\"2012-10-17\\\", \\\"Statement\\\": [{\\\"Effect\\\": \\\"Allow\\\", \\\"Principal\\\": {\\\"AWS\\\": \\\"arn:aws:iam::111122223333:role/ci\\\"}, \\\"Action\\\": \\\"sts:AssumeRole\\\"}]}\"}, \"sourceIPAddress\": \"10.0.0.5\"}" },
  { id: "aws-federation-from-assumed-role", bucket: "clean", why: "A service federating a scoped session while already holding a temporary credential \u2014 it gains nothing by doing so, which is why the caller type is the discriminator.",
    line: "{\"eventTime\": \"2026-09-18T09:14:03Z\", \"eventSource\": \"sts.amazonaws.com\", \"eventName\": \"GetFederationToken\", \"userIdentity\": {\"type\": \"IAMUser\", \"arn\": \"arn:aws:sts::111122223333:assumed-role/app-role/session1\", \"accountId\": \"111122223333\"}, \"requestParameters\": {\"name\": \"tmpfed\", \"durationSeconds\": 129600}, \"sourceIPAddress\": \"10.0.0.5\"}" },
  { id: "gworkspace-admin-privilege-revoked", bucket: "clean", why: "A super admin privilege being REMOVED from a leaver. Same operation vocabulary, opposite direction.",
    line: "{\"kind\": \"admin#reports#activity\", \"id\": {\"applicationName\": \"admin\", \"time\": \"2026-09-18T09:14:04Z\"}, \"actor\": {\"email\": \"admin@corp.com\"}, \"ipAddress\": \"203.0.113.7\", \"events\": [{\"type\": \"DELEGATED_ADMIN_SETTINGS\", \"name\": \"REVOKE_ADMIN_PRIVILEGE\", \"parameters\": [{\"name\": \"USER_EMAIL\", \"value\": \"exemployee@corp.com\"}, {\"name\": \"PRIVILEGE_NAME\", \"value\": \"SUPER_ADMIN\"}]}]}" },
  { id: "gworkspace-routine-user-setting", bucket: "clean", why: "An admin changing somebody's interface language. The parser now surfaces the target and the new value, so the line carries admin vocabulary and must still stay quiet.",
    line: "{\"kind\": \"admin#reports#activity\", \"id\": {\"applicationName\": \"admin\", \"time\": \"2026-09-18T09:14:04Z\"}, \"actor\": {\"email\": \"admin@corp.com\"}, \"ipAddress\": \"203.0.113.7\", \"events\": [{\"type\": \"DELEGATED_ADMIN_SETTINGS\", \"name\": \"CHANGE_USER_LANGUAGE\", \"parameters\": [{\"name\": \"USER_EMAIL\", \"value\": \"jdoe@corp.com\"}, {\"name\": \"NEW_VALUE\", \"value\": \"en-GB\"}]}]}" },

  // Remote-access tooling in the shape a business actually runs it.
  { id: "teamviewer-licensed-program-files", bucket: "clean", why: "A licensed TeamViewer running from Program Files. The tool is dual-use; its presence is not evidence, and this is the deployment the rule exists to ignore.",
    line: `<13>Sep 19 09:13:0{i} WS0{i} Sysmon: Process Create: Image: C:\\Program Files (x86)\\TeamViewer\\TeamViewer.exe CommandLine: \"C:\\Program Files (x86)\\TeamViewer\\TeamViewer.exe\" User: CORP\\helpdesk` },
  { id: "anydesk-service-program-files", bucket: "clean", why: "AnyDesk's own service, from its own install directory. ProgramData is deliberately absent from the suspicious-path list because AnyDesk legitimately installs there.",
    line: `<13>Sep 19 09:13:1{i} WS0{i} Sysmon: Process Create: Image: C:\\Program Files\\AnyDesk\\AnyDesk.exe CommandLine: AnyDesk.exe --service User: NT AUTHORITY\\SYSTEM` },
  { id: "robocopy-recursive-copy", bucket: "clean", why: "A backup job using /s and /e. Those flags are on the silent-install list, and condition one is what keeps this quiet \u2014 there is no remote-access tool here.",
    line: `<13>Sep 19 09:13:2{i} WS0{i} Sysmon: Process Create: Image: C:\\Windows\\System32\\robocopy.exe CommandLine: robocopy C:\\data D:\\backup /s /e User: CORP\\svc_backup` },
  { id: "m365-compliance-search-single-mailbox", bucket: "clean", why: "A legal hold scoped to ONE mailbox. Creating a narrow search is ordinary; the rule only reads a search pointed at every mailbox in the tenant.",
    line: "{\"CreationTime\": \"2026-09-19T09:13:30\", \"Operation\": \"New-ComplianceSearch\", \"UserId\": \"legal@corp.com\", \"Workload\": \"SecurityComplianceCenter\", \"Parameters\": [{\"Name\": \"ExchangeLocation\", \"Value\": \"jdoe@corp.com\"}], \"ClientIP\": \"10.0.0.9\"}" },
  { id: "m365-compliance-search-started", bucket: "clean", why: "A search being RUN. Running a search collects nothing off the tenant; the export is the step that does.",
    line: "{\"CreationTime\": \"2026-09-19T09:13:31\", \"Operation\": \"SearchStarted\", \"UserId\": \"legal@corp.com\", \"Workload\": \"SecurityComplianceCenter\", \"ObjectId\": \"case-1\", \"ClientIP\": \"10.0.0.9\"}" },

  // Directory and database decoys: same event ids, same statements, the
  // direction or the scope an estate actually uses.
  { id: "ad-acl-delegation-on-ou", bucket: "clean", why: "An administrator delegating rights on an OU. Ordinary delegation, and the rule is scoped to the DOMAIN ROOT precisely so these do not bury it.",
    line: `<13>Sep 20 09:22:0{i} DC01 Microsoft-Windows-Security-Auditing: EventID=5136 Directory Service Changes: Object DN: OU=Sales,DC=corp,DC=local Attribute: nTSecurityDescriptor Type: Value Added Subject Account Name: admin Value: (A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1-2-3-512)` },
  { id: "ad-acl-dcsync-right-removed", bucket: "clean", why: "The DCSync backdoor being REMOVED. Every token of the attack is present and the direction is opposite \u2014 remediation must not page anybody.",
    line: `<13>Sep 20 09:22:1{i} DC01 Microsoft-Windows-Security-Auditing: EventID=5136 Directory Service Changes: Object DN: DC=corp,DC=local Attribute: nTSecurityDescriptor Type: Value Deleted Subject Account Name: admin Value: (OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1-2-3-1105)` },
  { id: "ad-gplink-on-domain-root", bucket: "clean", why: "A GPO being linked at the domain root. Same object, same event id, and not a security-descriptor change at all.",
    line: `<13>Sep 20 09:22:2{i} DC01 Microsoft-Windows-Security-Auditing: EventID=5136 Directory Service Changes: Object DN: DC=corp,DC=local Attribute: gPLink Type: Value Added Subject Account Name: admin Value: [LDAP://cn={GUID},cn=policies]` },
  { id: "postgres-copy-from-csv", bucket: "clean", why: "A routine bulk import. COPY is the same statement; FROM a file is not FROM PROGRAM.",
    line: `<86>Sep 20 09:22:3{i} pg0{i} postgres[441{i}]: LOG: statement: COPY customers FROM '/data/import.csv' WITH CSV HEADER user=app db=prod` },
  { id: "azure-storage-listkeys-terraform", bucket: "clean", why: "Terraform reading a storage key on apply. listKeys is deliberately NOT a rule \u2014 see the note in pack02 \u2014 because this record is identical to the attacker's.",
    line: "{\"eventTimestamp\": \"2026-09-20T09:20:00Z\", \"operationName\": {\"value\": \"Microsoft.Storage/storageAccounts/listKeys/action\", \"localizedValue\": \"Microsoft.Storage/storageAccounts/listKeys/action\"}, \"category\": {\"value\": \"Administrative\"}, \"status\": {\"value\": \"Succeeded\"}, \"resourceId\": \"/subscriptions/a/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/prodsa\", \"caller\": \"terraform@corp.com\", \"claims\": {\"ipaddr\": \"10.0.0.5\"}}" },
  { id: "azure-storage-regeneratekey-denied", bucket: "clean", why: "A key regeneration the platform refused, which regenerated nothing.",
    line: "{\"eventTimestamp\": \"2026-09-20T09:20:00Z\", \"operationName\": {\"value\": \"Microsoft.Storage/storageAccounts/regenerateKey/action\", \"localizedValue\": \"Microsoft.Storage/storageAccounts/regenerateKey/action\"}, \"category\": {\"value\": \"Administrative\"}, \"status\": {\"value\": \"Failed\"}, \"resourceId\": \"/subscriptions/a/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/prodsa\", \"caller\": \"intern@corp.com\", \"claims\": {\"ipaddr\": \"10.0.0.9\"}}" },

  // Hardening, and revocation: the same keys, events and templates, moving in
  // the direction an administrator moves them.
  { id: "registry-runasppl-enabled", bucket: "clean", why: "LSA protection being switched ON. Same key, same tool, opposite direction \u2014 this is the hardening the rule exists to protect.",
    line: `<13>Sep 21 09:21:0{i} WS0{i} Sysmon: Registry value set: TargetObject: HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RunAsPPL Details: DWORD (0x00000001) Image: C:\\Windows\\System32\\reg.exe User: CORP\\admin` },
  { id: "registry-credentialguard-enabled", bucket: "clean", why: "Credential Guard being enabled with the UEFI lock. LsaCfgFlags is 1 or 2 when the feature is on; only 0 turns it off.",
    line: `<13>Sep 21 09:21:1{i} WS0{i} Sysmon: Registry value set: TargetObject: HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\LsaCfgFlags Details: DWORD (0x00000001) Image: C:\\Windows\\System32\\reg.exe User: CORP\\admin` },
  { id: "adcs-template-write-revoked", bucket: "clean", why: "Write access being REMOVED from a certificate template \u2014 somebody closing the ESC4 hole, carrying every token of it.",
    line: `<13>Sep 21 09:21:2{i} CA01 Microsoft-Windows-Security-Auditing: EventID=4900 Certificate Services template security was updated: Template=WebServer Write removed for CORP\\jdoe` },
  { id: "adcs-template-validity-changed", bucket: "clean", why: "A template's validity period being changed. Same event id, same template, and not a security descriptor.",
    line: `<13>Sep 21 09:21:3{i} CA01 Microsoft-Windows-Security-Auditing: EventID=4899 Certificate Services template was updated: Template=UserAuth validity period changed to 2 years by CORP\\admin` },

  // SaaS sharing and export, in the shape and the direction a business uses
  // them every day.
  { id: "salesforce-bulkapi-small-etl", bucket: "clean", why: "A nightly ETL inserting 120 records. Same event type, same API \u2014 the volume is the whole signal.",
    line: "{\"EVENT_TYPE\": \"BulkApi\", \"TIMESTAMP\": \"20260921091008.000\", \"USER_ID\": \"005000000000001AAA\", \"USER_NAME\": \"etl@corp.com\", \"CLIENT_IP\": \"10.0.0.9\", \"ROWS_PROCESSED\": 120, \"ENTITY_NAME\": \"Account\", \"OPERATION\": \"query\", \"ORGANIZATION_ID\": \"00D0001\"}" },
  { id: "slack-public-link-revoked", bucket: "clean", why: "A public link being REVOKED. Same nouns, opposite direction.",
    line: "{\"id\": \"a1\", \"date_create\": 1789100010, \"action\": \"file_public_link_revoked\", \"actor\": {\"type\": \"user\", \"user\": {\"id\": \"U1\", \"name\": \"attacker\", \"email\": \"attacker@corp.com\"}}, \"entity\": {\"type\": \"file\", \"file\": {\"id\": \"F1\", \"name\": \"2026-payroll.xlsx\", \"filetype\": \"xlsx\"}}, \"context\": {\"location\": {\"type\": \"workspace\", \"id\": \"T1\", \"name\": \"corp\"}, \"ip_address\": \"203.0.113.7\"}}" },
  { id: "slack-file-downloaded-internally", bucket: "clean", why: "An ordinary download inside the workspace \u2014 no link was created and nothing became public.",
    line: "{\"id\": \"a1\", \"date_create\": 1789100010, \"action\": \"file_downloaded\", \"actor\": {\"type\": \"user\", \"user\": {\"id\": \"U1\", \"name\": \"attacker\", \"email\": \"attacker@corp.com\"}}, \"entity\": {\"type\": \"file\", \"file\": {\"id\": \"F1\", \"name\": \"2026-payroll.xlsx\", \"filetype\": \"xlsx\"}}, \"context\": {\"location\": {\"type\": \"workspace\", \"id\": \"T1\", \"name\": \"corp\"}, \"ip_address\": \"203.0.113.7\"}}" },
  { id: "gdrive-visibility-set-private", bucket: "clean", why: "A document being made PRIVATE. Drive emits change_document_visibility for every direction, which is why the rule reads the value.",
    line: "{\"kind\": \"admin#reports#activity\", \"id\": {\"applicationName\": \"drive\", \"time\": \"2026-09-21T09:10:00Z\"}, \"actor\": {\"email\": \"attacker@corp.com\"}, \"ipAddress\": \"203.0.113.7\", \"events\": [{\"type\": \"acl_change\", \"name\": \"change_document_visibility\", \"parameters\": [{\"name\": \"doc_title\", \"value\": \"Payroll 2026\"}, {\"name\": \"visibility\", \"value\": \"private\"}]}]}" },
  { id: "gdrive-visibility-domain-link", bucket: "clean", why: "A document shared by link WITHIN the domain. Still requires a company account, and `people_within_domain_with_link` is deliberately not on the list.",
    line: "{\"kind\": \"admin#reports#activity\", \"id\": {\"applicationName\": \"drive\", \"time\": \"2026-09-21T09:10:00Z\"}, \"actor\": {\"email\": \"hr@corp.com\"}, \"ipAddress\": \"203.0.113.7\", \"events\": [{\"type\": \"acl_change\", \"name\": \"change_document_visibility\", \"parameters\": [{\"name\": \"doc_title\", \"value\": \"Payroll 2026\"}, {\"name\": \"visibility\", \"value\": \"people_within_domain_with_link\"}]}]}" },
  { id: "sharepoint-anonymous-link-removed", bucket: "clean", why: "An anonymous link being removed \u2014 somebody closing the hole.",
    line: "{\"CreationTime\": \"2026-09-21T09:10:00\", \"Operation\": \"AnonymousLinkRemoved\", \"UserId\": \"admin@corp.com\", \"Workload\": \"SharePoint\", \"ObjectId\": \"/sites/hr/payroll.xlsx\", \"ClientIP\": \"203.0.113.7\"}" },

  // Mail-flow administration, and Outlook's own autodiscover — the request
  // whose URL the exploit imitates.
  { id: "exchange-transport-rule-removed", bucket: "clean", why: "A diversion rule being REMOVED. Same cmdlet family, and this is the cleanup.",
    line: "{\"CreationTime\": \"2026-09-22T09:20:00\", \"Operation\": \"Remove-TransportRule\", \"UserId\": \"admin@corp.com\", \"Workload\": \"Exchange\", \"Parameters\": [{\"Name\": \"Identity\", \"Value\": \"Journal\"}], \"ClientIP\": \"10.0.0.9\"}" },
  { id: "exchange-transport-rule-disclaimer", bucket: "clean", why: "A transport rule appending a legal disclaimer \u2014 what transport rules are mostly for. No diversion parameter, so nothing fires.",
    line: "{\"CreationTime\": \"2026-09-22T09:20:00\", \"Operation\": \"New-TransportRule\", \"UserId\": \"admin@corp.com\", \"Workload\": \"Exchange\", \"Parameters\": [{\"Name\": \"Name\", \"Value\": \"Disclaimer\"}, {\"Name\": \"ApplyHtmlDisclaimerText\", \"Value\": \"Confidential\"}], \"ClientIP\": \"10.0.0.9\"}" },
  { id: "iis-autodiscover-json-outlook", bucket: "clean", why: "Outlook asking autodiscover where a mailbox lives. It carries an `@` in the query on every request of every day, which is exactly why a bare `@` is not a branch of the ProxyShell rule.",
    line: `<13>Sep 22 09:23:0{i} EXCH0{i} IIS: 2026-09-22 09:23:00 10.0.0.5 GET /autodiscover/autodiscover.json?Email=jdoe@corp.com&Protocol=ActiveSync 443 CORP\\jdoe 10.0.0.44 Outlook/16.0 200` },
  { id: "iis-autodiscover-xml-outlook", bucket: "clean", why: "The older autodiscover endpoint, equally routine.",
    line: `<13>Sep 22 09:23:1{i} EXCH0{i} IIS: 2026-09-22 09:23:10 10.0.0.5 GET /autodiscover/autodiscover.xml 443 CORP\\bsmith 10.0.0.45 Microsoft-Outlook 200` },
  // The Microsoft-ZAP collision is NOT a decoy here and must not become one:
  // `mdo: ZAP moved message to quarantine, ThreatsAndTypes: Phish` is a real
  // phishing event, so alerting on it is correct and this bench — which counts
  // ANY alert on a clean line — would call the right answer a false positive.
  // What was wrong was alerting as a VULNERABILITY SCAN, which is a question
  // about which rule fires, not whether one does. Gate 869 asks it that way.

  // The routine counterparts of this batch's three rules. NOTE the one that is
  // deliberately absent: there is no benign FORCED VM kill here, and there must
  // not be. `Hypervisor Mass Forced VM Termination` is volumetric, and this
  // bench expands every template to 60 events an hour, so ANY clean template
  // matching its pattern trips a threshold of 5 on arithmetic alone. That is
  // what forced the NSG bulk-delete rule to be withdrawn. The existing
  // `esxi-poweroff-one-vm` and `esxi-soft-kill-hung-guest` templates are the
  // discrimination: both are ordinary maintenance, and the rule reads neither.
  { id: "nas-snapshot-schedule-enabled", bucket: "clean", why: "A snapshot schedule being turned ON. The rule's negation exists for this: the same vocabulary as the attack, the opposite direction.",
    line: `<134>Sep 23 09:24:0{i} nas0{i} Snapshot: Snapshot schedule [daily-prod] of shared folder [finance] was enabled by user [admin] from [10.0.0.9]` },
  { id: "nas-snapshot-schedule-completed", bucket: "clean", why: "The schedule running. A completed snapshot is the backup working, not the backup being removed.",
    line: `<134>Sep 23 09:24:1{i} nas0{i} Snapshot: Snapshot schedule [daily-prod] of shared folder [finance] completed successfully, 1 snapshot created` },
  { id: "nas-snapshot-retention-extended", bucket: "clean", why: "Retention being lengthened — somebody buying more protection, which shares every keyword with somebody removing it.",
    line: `<134>Sep 23 09:24:2{i} nas0{i} Snapshot: Snapshot retention policy for shared folder [finance] increased: keep 30 days extended to 90 days by user [admin]` },
  { id: "pve-qmshutdown-guest", bucket: "clean", why: "Proxmox asking a guest to shut down cleanly. `qm shutdown` is the graceful command and `qm stop` pulls the plug; the rule reads only the latter, and this line proves the distinction is load-bearing rather than decorative.",
    line: `<134>Sep 23 09:25:0{i} pve0{i} pvedaemon[1580]: <root@pam> starting task UPID:pve0{i}:00001A2C:0000FFEF:68BC1235:qmshutdown:10{i}:root@pam:` },
  { id: "fortigate-admin-deleted", bucket: "clean", why: "An administrator account being REMOVED — offboarding, and the same cfgpath and profile vocabulary as the creation the rule reads.",
    line: `<189>date=2026-09-23 time=09:26:0{i} devname="FG100F" devid="FG100FTK2000123{i}" logid="0100044548" type="event" subtype="system" level="information" vd="root" logdesc="Object attribute configured" user="admin" ui="GUI(10.0.0.9)" action="Delete" cfgtid=191276{i} cfgpath="system.admin" cfgobj="svcacct" cfgattr="accprofile[super_admin]" msg="Delete system.admin svcacct"` },
  { id: "cisco-admin-login-success", bucket: "clean", why: "The device's own administrator logging in at privilege 15. Privilege 15 is on the line, an account is not being created, and the rule has to tell those apart.",
    line: `<134>Sep 23 09:26:1{i} rtr-core0{i} %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 10.0.0.9] [localport: 22] [privilege 15] at 09:26:10 UTC Wed Sep 23 2026` },

  // The routine counterparts of the perimeter and hypervisor rewrites. Every one
  // of these carries the rewritten rule's vocabulary and is the opposite event.
  { id: "asa-acl-permissive-rule-removed", bucket: "clean", why: "The any-any rule being TAKEN OUT. Cisco spells removal by prefixing the same command with `no`, so the line the rule reads and the line undoing it differ by two characters.",
    line: `<134>Sep 24 09:30:0{i} asa0{i} %ASA-5-111008: User 'admin' executed the 'no access-list outside_access_in extended permit ip any any' command.` },
  { id: "cisco-acl-deny-any-any", bucket: "clean", why: "The implicit-deny line every well-built ACL ends with. `deny ip any any log` is good practice and shares every token but the verb.",
    line: `<134>Sep 24 09:30:1{i} rtr-core0{i} %SYS-5-CONFIG_I: Configured from console by admin on vty0: ip access-list extended OUTSIDE_IN deny ip any any log` },
  { id: "fortigate-policy-all-all-deny", bucket: "clean", why: "A FortiGate policy that matches everything and DENIES it — srcaddr[all] dstaddr[all] with action[deny], which is a block rule, not an open door.",
    line: `<189>date=2026-09-24 time=09:30:2{i} devname="FG100F" devid="FG100FTK2000123{i}" logid="0100044547" type="event" subtype="system" level="information" vd="root" logdesc="Object attribute configured" user="admin" ui="GUI(10.0.0.9)" action="Add" cfgtid=191280{i} cfgpath="firewall.policy" cfgobj="100" cfgattr="srcintf[port1]dstintf[port2]srcaddr[all]dstaddr[all]service[ALL]action[deny]" msg="Add firewall.policy 100"` },
  { id: "iptables-exposure-rule-removed", bucket: "clean", why: "An RDP hole being CLOSED. `Admin Interface Exposed to Internet` had no negation and fired on this — the remediation — because -D and -A both put 0.0.0.0/0 within reach of --dport 3389.",
    line: `<134>Sep 24 09:30:3{i} lnx0{i} kernel: iptables: -D INPUT -s 0.0.0.0/0 -p tcp --dport 3389 -j ACCEPT removed by root` },
  { id: "cisco-acl-permit-hitcount", bucket: "clean", why: "An existing permit rule's hit COUNTER, which names the ACL and the word permitted on every matching packet. It is traffic, not a config change.",
    line: `<134>Sep 24 09:30:4{i} rtr-core0{i} %SEC-6-IPACCESSLOGP: list OUTSIDE_IN permitted tcp 10.0.0.{i}(51234) -> 10.0.0.5(443), 14 packets, hitcount 14` },
  { id: "esxi-noperm-readonly-monitor", bucket: "clean", why: "A read-only monitoring account polling a datastore it has no rights on. vim.fault.NoPermission was a branch of the hypervisor-login rule until this template showed what that costs: at 60 events an hour, threshold 3 per source makes the monitoring account an incident every ten minutes forever.",
    line: `<134>Sep 24 09:31:3{i} esxi0{i} Hostd: [Originator@6876 sub=Solo.Vmomi] vim.fault.NoPermission on datastore-1{i} for user CORP\\svc_monitor from 10.0.0.42, privilege Datastore.Browse` },
  { id: "esxi-hostd-login-success", bucket: "clean", why: "A successful vSphere Client login. hostd writes the login and the rejection through the same event manager with the same `user@ip` shape; only the verb differs.",
    line: `<134>Sep 24 09:31:0{i} esxi0{i} Hostd: [Originator@6876 sub=Vimsvc.ha-eventmgr] Event 46 : User root@10.0.0.9 logged in as VMware vSphere Client/8.0.2` },
  { id: "esxi-hostd-vpxuser-login", bucket: "clean", why: "vCenter's own service account logging into the host, which happens continuously on any managed cluster.",
    line: `<134>Sep 24 09:31:1{i} esxi0{i} Hostd: [Originator@6876 sub=Vimsvc.ha-eventmgr] Event 47 : User vpxuser@127.0.0.1 logged in as VMware vim-java 1.0` },
  { id: "vcenter-sso-login-success", bucket: "clean", why: "vCenter SSO accepting a credential, logged by the same component that logs the failure.",
    line: `<134>Sep 24 09:31:2{i} vcsa0{i} vpxd: [Originator@6876 sub=[SSO][SsoAdminServiceImpl]] login success for user administrator@vsphere.local from 10.0.0.9` },
  { id: "windows-5145-share-read-routine", bucket: "clean", why: "One 5145 share access — somebody opening a spreadsheet. The rule that reads these counts 100 per user in ten minutes, so ordinary share use has to sit far below it.",
    line: `<13>Sep 24 09:32:0{i} FS0{i} Microsoft-Windows-Security-Auditing: 5145 A network share object was checked to see whether client can be granted desired access. Subject: Account Name: jdoe Network Information: Source Address: 10.0.0.5{i} Share Information: Share Name: \\\\*\\FINANCE Relative Target Name: budget.xlsx Access Request Information: Accesses: ReadData (or ListDirectory) ReadAttributes` },

  // The routine counterparts of the appliance-admin rewrite. The first three are
  // the SAME devices accepting the administrator; they are quiet because
  // condition 1 finds no failure verb beside the admin token, NOT because of a
  // negation — there isn't one, and the note on the rule says why.
  { id: "fortigate-admin-login-success", bucket: "clean", why: "A FortiGate administrator logging in normally. FortiOS writes the failure and the success through one `status=` field, so the two lines differ by a word.",
    line: `<189>date=2026-09-25 time=09:30:0{i} devname="FG100F" devid="FG100FTK2000123{i}" logid="0100032001" type="event" subtype="system" level="information" vd="root" logdesc="Admin login successful" user="admin" ui="https(10.0.0.9)" method="https" srcip=10.0.0.9 action="login" status="success" msg="Administrator admin logged in successfully from https(10.0.0.9)"` },
  { id: "asa-admin-auth-success", bucket: "clean", why: "A Cisco ASA accepting the administrator, logged by the same AAA subsystem as the rejection.",
    line: `<134>Sep 25 09:30:1{i} asa0{i} %ASA-6-113012: AAA user authentication Successful : local database : user = admin` },
  { id: "synology-admin-signin-success", bucket: "clean", why: "A Synology administrator signing in to DSM. The failure form is `failed to sign in`, which nothing in the library read before.",
    line: `<134>Sep 25 09:30:2{i} nas0{i} Synology: User [admin] from [10.0.0.9] signed in to DSM successfully via [password]` },
  { id: "webapp-ordinary-login-typo", bucket: "clean", why: "An ordinary user mistyping a password in a web app. `Firewall Admin Login Failure` fired on exactly this at HIGH, via `Authentication.*failed.*Invalid`, and the rewrite rejects it because `jdoe` is not an administrator.",
    line: `<86>Sep 25 09:30:3{i} web0{i} myapp: Authentication failed: Invalid credentials for user jdoe from 10.0.0.5{i}` },
  { id: "printer-guest-login-denied", bucket: "clean", why: "A printer's web UI refusing a guest. The withdrawn rule fired on this too, via `incorrect.*username.*or.*password`.",
    line: `<134>Sep 25 09:30:4{i} printer0{i} lexmark: login denied - incorrect username or password for user guest` },

  // The routine counterparts of the threat-feed and web-RCE rewrites. The first
  // two are what makes the feed rule's SECOND condition load-bearing: same
  // product, same list names, no verdict.
  { id: "pfblockerng-allowlist-pass", bucket: "clean", why: "pfBlockerNG PASSING traffic on an allow list. Same product and the same line shape as the block; only the verdict differs, which is the whole discrimination.",
    line: `<134>Sep 26 09:30:0{i} pfsense0{i} pfBlockerNG: pass,em0,10.0.0.{i},443,203.0.113.9,51234,TCP-S,Corp_Allowlist,Permit,1` },
  { id: "zeek-intel-file-loaded", bucket: "clean", why: "Zeek LOADING its intel file rather than matching against it. It names the same feed and the same framework.",
    line: `<134>Sep 26 09:30:1{i} zeek0{i} zeek: Intel::read_entry sources=CIF-Feodo loaded 500{i} indicators from /opt/zeek/intel.dat` },
  { id: "pfblockerng-feed-update", bucket: "clean", why: "pfBlockerNG downloading a feed update — routine maintenance that names the blocklist.",
    line: `<134>Sep 26 09:30:2{i} pfsense0{i} pfBlockerNG: [ Feodo_Tracker_IPBL ] Downloading update .. 200 OK` },
  { id: "web-composer-autoload", bucket: "clean", why: "An ordinary composer autoloader under /vendor/. The RCE rule reads the PHPUnit eval-stdin path specifically, not the vendor directory.",
    line: `<134>Sep 26 09:30:3{i} nginx0{i} web: 10.0.0.5{i} - - [26/Sep/2026:09:30:30 +0000] "GET /vendor/autoload.php HTTP/1.1" 200 412 "-" "Mozilla/5.0"` },
  { id: "web-plain-php-page", bucket: "clean", why: "An ordinary PHP page request with a page parameter — the shape every LFI and RCE pattern has to sit beside.",
    line: `<134>Sep 26 09:30:4{i} nginx0{i} web: 10.0.0.5{i} - - [26/Sep/2026:09:30:40 +0000] "GET /index.php?page=about HTTP/1.1" 200 8412 "-" "Mozilla/5.0"` },
  { id: "web-drupal-register-page", bucket: "clean", why: "A real Drupal registration page. Drupalgeddon2 is the same path with element_parents=account/mail/%23value on it, and nothing else.",
    line: `<134>Sep 26 09:30:5{i} nginx0{i} web: 10.0.0.5{i} - - [26/Sep/2026:09:30:50 +0000] "GET /user/register HTTP/1.1" 200 5120 "-" "Mozilla/5.0"` },

  // The admin-share ACCESS that is not a write, which is what keeps the
  // propagation rule's second condition load-bearing. `SMB Lateral Movement /
  // Admin Share Access` reads these and should; the fan-out rule must not.
  //
  // BUCKETED `policy`, NOT `clean`, and that was decided by measurement. As
  // clean lines they turned both benches red: `SMB Lateral Movement with Admin
  // Shares` fired 100/100 on the `net use` form at threshold 1 and HIGH, and
  // `SMB Lateral Movement / Admin Share Access` filled its 3-per-source window
  // at 60 events an hour. Neither is a defect in those rules — an administrator
  // mounting `\\host\ADMIN$` IS lateral-movement tradecraft, and whether it
  // should alert in a given estate is exactly the tuning choice this bucket
  // exists for. Calling it clean would have demanded that two correct rules go
  // quiet on the technique they are named for.
  { id: "smb-adminshare-read-attributes", bucket: "policy", why: "An administrator enumerating an admin share. It names ADMIN$ and is not a write, so the propagation rule's second condition rejects it while the access rule next door still reads it.",
    line: `<13>Sep 27 09:31:0{i} FS0{i} Microsoft-Windows-Security-Auditing: 5145 A network share object was checked to see whether client can be granted desired access. Subject: Account Name: admin Network Information: Source Address: 10.0.0.9 Share Information: Share Name: \\\\*\\ADMIN$ Relative Target Name: . Access Request Information: Accesses: ReadAttributes` },
  { id: "smb-net-use-adminshare", bucket: "policy", why: "`net use \\\\host\\ADMIN$` — mounting the share, which is a connection and not a payload being dropped.",
    line: `<13>Sep 27 09:31:1{i} WS0{i} Sysmon: Process Create: CommandLine: net use \\\\FS0{i}\\ADMIN$ /user:CORP\\admin` },

  // The browsers being browsers. These are the whole discrimination for
  // `Browser Cookie Theft` and the false positive that `Browser Credential
  // Theft` was shipping: Sysmon logs a FileCreate every time a browser writes
  // its own cookie store, and the path alone cannot tell that from a stealer.
  { id: "chrome-writes-own-cookie-store", bucket: "clean", why: "Chrome writing its OWN cookie store, which it does every session. The path is identical to the one a stealer takes; only the image differs.",
    line: `<13>Sep 28 09:30:0{i} WS0{i} Sysmon: File created: RuleName: - Image: C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe TargetFilename: C:\\Users\\jdoe\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies CreationUtcTime: 2026-09-28 09:30:00` },
  { id: "firefox-writes-own-cookie-db", bucket: "clean", why: "Firefox writing its own cookies.sqlite. `Browser Credential Theft` fired on exactly this at HIGH — its second branch matched the image path and the filename in one line.",
    line: `<13>Sep 28 09:30:1{i} WS0{i} Sysmon: File created: RuleName: - Image: C:\\Program Files\\Mozilla Firefox\\firefox.exe TargetFilename: C:\\Users\\jdoe\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\a1.default\\cookies.sqlite CreationUtcTime: 2026-09-28 09:30:10` },
  { id: "edge-writes-own-cookie-store", bucket: "clean", why: "Edge doing the same on a Windows fleet where it is the default browser.",
    line: `<13>Sep 28 09:30:2{i} WS0{i} Sysmon: File created: RuleName: - Image: C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe TargetFilename: C:\\Users\\jdoe\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Network\\Cookies CreationUtcTime: 2026-09-28 09:30:20` },
  { id: "web-cookie-policy-page", bucket: "clean", why: "A cookie-policy page — the word and none of the meaning.",
    line: `<134>Sep 28 09:30:3{i} nginx0{i} web: 10.0.0.5{i} - - [28/Sep/2026:09:30:30 +0000] "GET /assets/cookies-policy.html HTTP/1.1" 200 4120 "-" "Mozilla/5.0"` },

  // Audit logging being turned ON, which is the same setting and the opposite
  // event. The first is the line `Windows Audit Policy Disabled or Weakened`
  // fired on at HIGH before it was given a direction — a rule named "Disabled
  // or Weakened" alerting on somebody strengthening the policy.
  { id: "windows-audit-policy-strengthened", bucket: "clean", why: "Audit policy being STRENGTHENED. A bare 4719 satisfied the rule, so turning logging on raised a HIGH named for turning it off.",
    line: `<13>Sep 29 09:30:0{i} DC0{i} Microsoft-Windows-Security-Auditing: 4719 System audit policy was changed. Subject: Account Name: SYSTEM Audit Policy Change: Category: Logon/Logoff Subcategory: Logon Changes: Success added, Failure added` },
  { id: "windows-auditpol-read-only", bucket: "clean", why: "Reading the audit policy, which changes nothing. `auditpol /get` shares the binary with `auditpol /set`.",
    line: `<13>Sep 29 09:30:1{i} WS0{i} Sysmon: Process Create: CommandLine: auditpol.exe /get /category:*` },
  { id: "m365-unified-audit-enabled", bucket: "clean", why: "The M365 unified audit log being turned ON — remediation, and the record names the setting it is fixing.",
    line: `{"CreationTime": "2026-09-29T09:30:2{i}", "Operation": "Set-AdminAuditLogConfig", "UserId": "admin@corp.com", "Workload": "Exchange", "Parameters": [{"Name": "UnifiedAuditLogIngestionEnabled", "Value": "True"}], "ClientIP": "10.0.0.9"}` },
  { id: "m365-mailbox-audit-enabled", bucket: "clean", why: "Per-mailbox auditing being enabled, the same parameter with the opposite value.",
    line: `{"CreationTime": "2026-09-29T09:30:3{i}", "Operation": "Set-Mailbox", "UserId": "admin@corp.com", "Workload": "Exchange", "Parameters": [{"Name": "Identity", "Value": "ceo@corp.com"}, {"Name": "AuditEnabled", "Value": "True"}], "ClientIP": "10.0.0.9"}` },
  { id: "mysql-general-log-enabled", bucket: "clean", why: "MySQL's general log being switched ON by a DBA.",
    line: `<86>Sep 29 09:30:4{i} db0{i} mysqld: [Note] Query: SET GLOBAL general_log = 'ON' by user 'root'@'10.0.0.9'` },
  { id: "postgres-reads-audit-table", bucket: "clean", why: "Somebody READING the audit table — a report, not a truncation.",
    line: `<86>Sep 29 09:30:5{i} db0{i} postgres[441{i}]: LOG: statement: SELECT count(*) FROM audit_log WHERE ts > now() - interval '1 day'` },

  // The Google OAuth events that are not consent phishing, and the Azure
  // operation that is not APT29.
  { id: "gws-oauth-signin-scope-only", bucket: "clean", why: "A plain sign-in grant — `userinfo.email openid`, which is what every SSO login asks for. Every Workspace login raises an authorize event, so the grant alone is not evidence of anything; the scope is.",
    line: `{"kind": "admin#reports#activity", "id": {"applicationName": "token", "time": "2026-09-30T09:30:0{i}Z"}, "actor": {"email": "jdoe@corp.com"}, "ipAddress": "10.0.0.5", "events": [{"type": "auth", "name": "authorize", "parameters": [{"name": "client_id", "value": "77{i}.apps.googleusercontent.com"}, {"name": "app_name", "value": "Corp SSO"}, {"name": "scope", "value": "https://www.googleapis.com/auth/userinfo.email openid"}]}]}` },
  { id: "gws-oauth-grant-revoked", bucket: "clean", why: "The SAME grant being revoked. It carries the client id, the app name and the full scope list — only the verb differs, which is what the negation is for.",
    line: `{"kind": "admin#reports#activity", "id": {"applicationName": "token", "time": "2026-09-30T09:30:1{i}Z"}, "actor": {"email": "jdoe@corp.com"}, "ipAddress": "10.0.0.5", "events": [{"type": "auth", "name": "revoke", "parameters": [{"name": "client_id", "value": "991{i}.apps.googleusercontent.com"}, {"name": "app_name", "value": "Free PDF Merge"}, {"name": "scope", "value": "https://mail.google.com/ https://www.googleapis.com/auth/drive"}]}]}` },
  // BUCKETED `policy`, and measured into it. As a clean line it took the
  // false-positive rate from 0.00% to 0.11%: `Service Principal / App
  // Registration Abuse` reads `Add service principal credential` at HIGH,
  // threshold 1, with no qualifier — and every app credential expires and gets
  // rotated, so it fires on the rotation as well as the persistence. That is
  // genuinely dual-use, the same way `net use \\host\\ADMIN$` is, and this
  // bucket exists for exactly that choice. Worth a future session's attention:
  // the rule could require a non-administrator actor or an external address and
  // keep the technique while losing the rotation. Not changed here, because
  // narrowing a PROVEN rule on one observation is how coverage gets lost.
  { id: "entra-service-principal-secret-rotated", bucket: "policy", why: "An administrator rotating a client secret — Entra's own operation name is `Add service principal credentials`, and an APT29 attribution rule matched it at CRITICAL until that branch was removed.",
    line: `{"category": "AuditLogs", "operationName": "Add service principal credentials", "resultType": "Success", "initiatedBy": {"user": {"userPrincipalName": "admin@corp.com", "ipAddress": "10.0.0.{i}"}}, "targetResources": [{"displayName": "Corp Reporting App", "type": "ServicePrincipal"}]}` },

  // The vault and the key doing their jobs. The first is the line that made a
  // rule named "Secret Accessed" fire at HIGH on routine administration.
  { id: "aws-secretsmanager-rotate-routine", bucket: "clean", why: "An administrator ROTATING a production secret. `AWS Secrets Manager Secret Accessed` carried a `secretId.*prod` branch, so it fired at HIGH on every management call against a production secret — including the rotation it should want.",
    line: `{"eventVersion": "1.08", "eventSource": "secretsmanager.amazonaws.com", "eventName": "RotateSecret", "userIdentity": {"userName": "admin"}, "requestParameters": {"secretId": "prod/db/master"}, "sourceIPAddress": "10.0.0.{i}"}` },
  { id: "azure-keyvault-certificate-created", bucket: "clean", why: "A Key Vault certificate being CREATED — the vault doing its job, in the same operationName vocabulary as the export.",
    line: `{"category": "AuditEvent", "operationName": "CertificateCreate", "resourceId": "/SUBSCRIPTIONS/A1/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/CORPVAULT", "identity": {"claim": {"upn": "admin@corp.com"}}, "callerIpAddress": "10.0.0.{i}", "resultSignature": "OK"}` },
  { id: "azure-keyvault-get-forbidden", bucket: "clean", why: "A certificate read the vault REFUSED. The operation is the export operation; nothing left the vault.",
    line: `{"category": "AuditEvent", "operationName": "CertificateGet", "resourceId": "/SUBSCRIPTIONS/A1/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/CORPVAULT", "identity": {"claim": {"upn": "jdoe@corp.com"}}, "callerIpAddress": "10.0.0.{i}", "resultSignature": "Forbidden"}` },
  { id: "aws-kms-routine-decrypt", bucket: "clean", why: "An ordinary KMS decrypt — the thing the key exists for, thousands of times a day. The rule used to count these as a compromise indicator.",
    line: `{"eventVersion": "1.08", "eventSource": "kms.amazonaws.com", "eventName": "Decrypt", "userIdentity": {"userName": "svc_app"}, "requestParameters": {"keyId": "abc-12{i}"}, "sourceIPAddress": "10.0.0.{i}"}` },

  // The word "canary" belongs to progressive delivery too, and the deception
  // rule that just gained a `[Canary]` branch is CRITICAL. These are the lines
  // that must stay quiet for that to be safe.
  { id: "argo-rollout-canary-weight", bucket: "clean", why: "An Argo Rollouts canary step — progressive delivery, the other meaning of the word, on a schedule that repeats all day.",
    line: `<14>Oct 01 09:20:00 argocd rollouts-controller: Rollout finance-api step 2/4 setWeight canary weight {i}% healthy` },
  { id: "flagger-canary-deployment-promoted", bucket: "clean", why: "A Flagger canary deployment being promoted after analysis passed.",
    line: `<14>Oct 01 09:20:01 deploy1 flagger: canary deployment finance-api promoted to primary after successful analysis (run {i})` },

  // Cloud storage being read normally. The mass-download rule is a threshold on
  // 100 DISTINCT objects, so an application reading the same object all day is
  // the case it must not mistake for an exfiltration.
  { id: "s3-application-config-read", bucket: "clean", why: "A service reading its own configuration object out of S3, over and over. The rule counts distinct keys precisely so this cannot accrue.",
    line: `{"eventVersion": "1.08", "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "userName": "svc_app"}, "requestParameters": {"bucketName": "app-config", "key": "config/app-settings.json"}, "sourceIPAddress": "10.0.0.{i}"}` },
  { id: "s3-backup-putobject", bucket: "clean", why: "A nightly backup WRITING to S3. An object being put is not an object being taken, and the prose the rule used to carry could not tell them apart.",
    line: `{"eventVersion": "1.08", "eventSource": "s3.amazonaws.com", "eventName": "PutObject", "userIdentity": {"type": "AssumedRole", "userName": "svc_backup"}, "requestParameters": {"bucketName": "contoso-backups", "key": "nightly/db-{i}.dump"}, "sourceIPAddress": "10.0.0.{i}"}` },

  // Mail doing ordinary mail things. The first two are the false positives the
  // forwarding rules were shipping: a rule named "to External Domain" and a
  // CRITICAL named "Business Email Compromise Setup", both firing on an
  // employee forwarding their own mail to a colleague.
  { id: "m365-inbox-rule-forward-internal", bucket: "clean", why: "An employee forwarding their mail to their assistant. Two rules fired on this, one of them CRITICAL, because neither tested where the mail was going.",
    line: `{"CreationTime": "2026-10-02T09:17:00", "Operation": "New-InboxRule", "RecordType": 1, "Workload": "Exchange", "UserId": "jdoe@contoso.com", "ClientIP": "10.0.0.{i}", "Parameters": [{"Name": "Name", "Value": "To my assistant"}, {"Name": "ForwardTo", "Value": "assistant@contoso.com"}]}` },
  { id: "m365-mailbox-internal-archive-forward", bucket: "clean", why: "An administrator pointing a mailbox at an internal archive address.",
    line: `{"CreationTime": "2026-10-02T09:17:30", "Operation": "Set-Mailbox", "RecordType": 1, "Workload": "Exchange", "UserId": "admin@contoso.com", "ClientIP": "10.0.0.{i}", "Parameters": [{"Name": "Identity", "Value": "jdoe@contoso.com"}, {"Name": "ForwardingSmtpAddress", "Value": "smtp:jdoe.archive@contoso.com"}]}` },
  { id: "m365-inbox-rule-file-newsletters", bucket: "clean", why: "An ordinary filing rule, which is what most mailbox rules are.",
    line: `{"CreationTime": "2026-10-02T09:18:00", "Operation": "New-InboxRule", "RecordType": 1, "Workload": "Exchange", "UserId": "jdoe@contoso.com", "ClientIP": "10.0.0.{i}", "Parameters": [{"Name": "Name", "Value": "Newsletters"}, {"Name": "MoveToFolder", "Value": "Reading"}, {"Name": "SubjectContainsWords", "Value": "newsletter"}]}` },
  { id: "entra-modern-auth-signin", bucket: "clean", why: "A browser sign-in with multi-factor satisfied — the shape every sign-in now carries a clientApp for, so the legacy-auth rule has to tell them apart.",
    line: `{"category": "SignInLogs", "operationName": "Sign-in activity", "properties": {"userPrincipalName": "jdoe@contoso.com", "clientAppUsed": "Browser", "resultType": "0", "ipAddress": "10.0.0.{i}", "authenticationRequirement": "multiFactorAuthentication"}}` },
  { id: "mail-forwarded-spf-fail-dkim-pass", bucket: "clean", why: "FORWARDED mail: the forwarder breaks SPF and the DKIM signature survives, so DMARC still passes. This is why the spoofing rule reads all three results rather than SPF alone.",
    line: `<22>Oct 02 09:19:00 mx1 postfix/cleanup[220{i}]: 4B2C2: Authentication-Results: mx.contoso.com; spf=fail (sender IP is 198.51.100.4) smtp.mailfrom=alice@oldhost.example; dkim=pass header.d=oldhost.example; dmarc=pass header.from=oldhost.example` },
  { id: "mail-esp-unaligned-dkim-pass", bucket: "clean", why: "The newsletter tool: it sends from its own envelope and signs with its own domain, so SPF fails, DKIM passes unaligned and DMARC fails. Three of the four facts a spoof has, on completely routine mail.",
    line: `<22>Oct 02 09:20:00 mx1 postfix/cleanup[222{i}]: 4B2C4: Authentication-Results: mx.contoso.com; spf=fail (sender IP is 198.51.100.77) smtp.mailfrom=bounces@sendgrid.net; dkim=pass header.d=sendgrid.net; dmarc=fail action=none header.from=contoso.com` },
  // Entra failures that are not guesses at a password. The spray rule is
  // CRITICAL at ten distinct users from one address inside fifteen minutes, and
  // one office NAT produces exactly that shape out of these all day.
  // Remote desktop used the way an administrator uses it. The externality test
  // in `Exposed RDP Port on Internet` is RFC 1918, not a guess about the
  // customer's network, and these are what it has to keep quiet.
  // The browser and the USB stick, used the way they are meant to be. The
  // extension rule's whole discrimination is the update host, and the USB
  // transfer rule must not fire on the device merely arriving.
  { id: "edge-forcelist-official-store", bucket: "clean", why: "An enterprise deploying an extension from Microsoft's OWN store — how it is supposed to be done. The rule used to allow this only if the URL avoided a list of suspicious TLDs.",
    line: `<13>Oct 05 09:03:00 WS0{i} Sysmon: Registry value set: TargetObject: HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ExtensionInstallForcelist\\1 Details: ggjhpefgjjfobnfoldnjipclpcfbgbhl;https://edge.microsoft.com/extensionwebstorebase/v1/crx Image: C:\\Windows\\System32\\svchost.exe User: NT AUTHORITY\\SYSTEM` },
  { id: "chrome-forcelist-google-store", bucket: "clean", why: "…and the same from Google's own CRX service, which is where a supported extension updates from.",
    line: `<13>Oct 05 09:04:00 WS0{i} Sysmon: Registry value set: TargetObject: HKLM\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist\\2 Details: cjpalhdlnbpafiamejdnhcphjbkeiagm;https://clients2.google.com/service/update2/crx Image: C:\\Windows\\System32\\svchost.exe User: NT AUTHORITY\\SYSTEM` },
  // POLICY, not clean, and the bench is what settled it. `USB Mass Storage
  // Device Connected` fires on this 100 times out of 100 — by design: telling a
  // small business that somebody plugged a stick into a finance machine is the
  // rule's whole purpose, and whether that deserves an alert is the customer's
  // tuning choice, not a defect. It is here because the TRANSFER rule must not
  // count it: at this moment no file has moved.
  { id: "usb-stick-plugged-in", bucket: "policy", why: "A USB stick being PLUGGED IN. `USB Mass Storage Device Connected` alerts on it deliberately — that is the control working. The transfer rule must stay quiet, because no file has moved yet.",
    line: `<13>Oct 05 09:10:00 WS0{i} Microsoft-Windows-Security-Auditing: 6416 A new external device was recognized by the system. Subject: Account Name: jdoe Device ID: USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00\\4C53000{i} Class Name: DiskDrive` },
  // The remediations. Both of these are written with the SAME parameter name as
  // the attack and differ only in the value, which is exactly the shape a rule
  // fires on by accident — an alert on the administrator who turned the setting
  // OFF is worse than no alert at all.
  // The provider saying it saw nothing new, and the control that worked. A
  // non-compliant device BLOCKED is the policy doing its job and is the commonest
  // shape of that record by far.
  { id: "entra-compliant-device-signin", bucket: "clean", why: "An ordinary sign-in from a managed, compliant device — which is every sign-in in a healthy estate.",
    line: `{"category":"SignInLogs","properties":{"userPrincipalName":"jdoe{i}@corp.example","riskLevelDuringSignIn":"none","riskState":"none","status":{"errorCode":0},"deviceDetail":{"isCompliant":true,"operatingSystem":"Windows"},"ipAddress":"10.0.0.3{i}","appDisplayName":"Office 365"}}` },
  { id: "entra-noncompliant-blocked", bucket: "clean", why: "A non-compliant device BLOCKED by Conditional Access — error 53003. The policy worked, and alerting on it would bury the sign-in that got through.",
    line: `{"category":"SignInLogs","properties":{"userPrincipalName":"jdoe{i}@corp.example","status":{"errorCode":53003,"failureReason":"Access has been blocked by Conditional Access policies."},"deviceDetail":{"isCompliant":false,"operatingSystem":"Windows"},"ipAddress":"10.0.0.3{i}","appDisplayName":"Office 365","conditionalAccessStatus":"failure"}}` },
  { id: "okta-behaviors-all-negative", bucket: "clean", why: "Okta's Behavior Detection reporting that it saw nothing new — same country, same device, same address.",
    line: `{"eventType":"user.session.start","outcome":{"result":"SUCCESS"},"actor":{"alternateId":"jdoe{i}@corp.example"},"debugContext":{"debugData":{"behaviors":"{New Geo-Location=NEGATIVE, New Device=NEGATIVE, New IP=NEGATIVE}"}},"client":{"ipAddress":"10.0.0.3{i}"}}` },
  { id: "gws-ordinary-login", bucket: "clean", why: "…and an ordinary Google Workspace sign-in, which is not an account warning.",
    line: `{"kind":"admin#reports#activity","actor":{"email":"jdoe{i}@corp.example"},"id":{"applicationName":"login"},"events":[{"type":"login","name":"login_success"}]}` },
  // A refused submission and a bounce. Neither is a message sent, and the volume
  // rule counts messages sent.
  { id: "postfix-reject-relay-denied", bucket: "clean", why: "A relay attempt REFUSED at the door. Nothing was sent, and counting it would count the spam somebody tried to push through us.",
    line: `<22>Oct  1 09:0{i} mail1 postfix/smtpd[1234]: NOQUEUE: reject: RCPT from unknown[203.0.113.{i}]: 554 5.7.1 Relay access denied; from=<spam@evil.example> to=<victim@corp.example>` },
  { id: "postfix-bounced-delivery", bucket: "clean", why: "…and a delivery that bounced, which is a message that did not arrive.",
    line: `<22>Oct  1 09:1{i} mail1 postfix/smtp[1236]: 4B2C{i}: to=<nobody@corp.example>, relay=none, delay=0.1, status=bounced (host not found)` },
  // A website on Kubernetes, a service being taken back to private, and an email to
  // a supplier. The port and the tenant are the whole discrimination here.
  { id: "k8s-web-loadbalancer-443", bucket: "clean", why: "A Service given a LoadBalancer on 443 — how every website on Kubernetes is served. The port is what separates this from the cache on 6379.",
    line: `{"kind":"Event","verb":"update","user":{"username":"jdoe"},"objectRef":{"resource":"services","namespace":"prod","name":"web-{i}"},"requestObject":{"spec":{"type":"LoadBalancer","ports":[{"port":443}]}},"responseStatus":{"code":200}}` },
  { id: "k8s-service-back-to-clusterip", bucket: "clean", why: "…and a service taken BACK to ClusterIP, which is the remediation and the same audit verb on the same object.",
    line: `{"kind":"Event","verb":"update","user":{"username":"jdoe"},"objectRef":{"resource":"services","namespace":"prod","name":"redis-{i}"},"requestObject":{"spec":{"type":"ClusterIP","ports":[{"port":6379}]}},"responseStatus":{"code":200}}` },
  { id: "kubectl-proxy-localhost", bucket: "clean", why: "`kubectl proxy` on the default loopback bind, which is how every operator reads a dashboard.",
    line: `<13>Sep 28 10:1{i} k8s1 kubectl: kubectl proxy --port=800{i} by jdoe` },
  { id: "gmail-corporate-tenant-upload", bucket: "clean", why: "An attachment composed in the company's OWN Gmail tenant. Same app, different instance — which is the whole point of that field.",
    line: `<13>Sep 28 10:2{i} proxy1 netskope: user=jdoe{i}@corp.example activity=Upload app="Gmail" instance_id=corp.example url=https://mail.google.com/mail/u/0/?compose=new object=quote.pdf numbytes=20480{i} action=allow` },
  { id: "mail-to-supplier", bucket: "clean", why: "An ordinary message to a supplier's own domain, which is most of what a mail server does all day.",
    line: `<13>Sep 28 10:3{i} mail1 sendmail[123{i}]: 4B2C{i}: to=<supplier@vendor.example>, ctladdr=<jdoe@corp.example> (1000/1000), delay=00:00:01, mailer=esmtp, relay=mx.vendor.example. [203.0.113.60], dsn=2.0.0, stat=Sent` },
  { id: "postfix-delivery-to-personal", bucket: "clean", why: "A postfix DELIVERY line to a personal address. It names the recipient and nothing else — no sender, no size — so there is nothing for a rule to compare, and inventing a match would be inventing the sender.",
    line: `<13>Sep 28 10:5{i} mail1 postfix/smtp[123{i}]: 4B2D{i}: to=<jdoe{i}@gmail.com>, relay=gmail-smtp-in.l.google.com[142.250.1.1]:25, delay=1.2, status=sent (250 2.0.0 OK)` },
  { id: "gmail-personal-download", bucket: "clean", why: "A personal mailbox READ at lunch. Data coming in is not data going out.",
    line: `<13>Sep 28 10:4{i} proxy1 netskope: user=jdoe{i}@corp.example activity=Download app="Gmail" instance_id=personal url=https://mail.google.com/mail/u/1/ object=receipt.pdf numbytes=5120{i} action=allow` },
  // The data stores answering the people they are supposed to, and the security
  // that refused somebody. A refusal is the control working.
  { id: "es-anonymous-denied", bucket: "clean", why: "Elasticsearch REFUSING an anonymous request. That is its security working, and it was raising two CRITICALs while the record granting anonymous access raised nothing.",
    line: `<13>Sep 27 09:0{i} es01 elasticsearch: {"type":"audit", "event.action":"anonymous_access_denied", "request.method":"GET", "url.path":"/customers/_search", "origin.address":"203.0.113.{i}:51240"}` },
  { id: "es-authenticated-internal", bucket: "clean", why: "An authenticated internal service reading the catalogue from a private address — every Kibana on earth.",
    line: `<13>Sep 27 09:1{i} es01 elasticsearch: {"type":"audit", "event.action":"access_granted", "user.name":"kibana_system", "request.method":"GET", "url.path":"/_cat/indices", "origin.address":"10.0.0.3{i}:51250"}` },
  { id: "postgres-app-from-lan", bucket: "clean", why: "The application connecting to its database from inside the network, which is every request the product serves.",
    line: `<13>Sep 27 09:2{i} db1 postgres[221{i}]: connection authorized: user=app database=payroll host=10.0.0.4{i} port=51323 SSL=on` },
  { id: "mongod-accept-from-lan", bucket: "clean", why: "…and MongoDB accepting the same thing, from a private peer.",
    line: `{"t":{"$date":"2026-09-27T09:07:00Z"},"s":"I","c":"NETWORK","msg":"connection accepted","attr":{"remote":"10.0.0.5{i}:44100","connectionId":4{i},"connectionCount":4}}` },
  // A MEASUREMENT, not a claim: opening 443 to the world is how every website
  // works, and `Security Group Rule Allows All Traffic` matches any 0.0.0.0/0
  // ingress. If this fires, that rule alerts on every web deployment and the rate
  // will say so here rather than in a customer's inbox.
  // POLICY, and the bench decided which rule was at fault. Two fired: `Security
  // Group Rule Allows All Traffic`, which was wrong and is narrowed in this commit,
  // and `AWS Security Group Modified`, a change-tracking rule at medium that alerts
  // on every security-group change by design — the same judgement the USB arrival
  // got. It stays here because the ALL-TRAFFIC rule must not come back to it.
  { id: "sg-open-443-to-world", bucket: "policy", why: "A security group opening 443 to 0.0.0.0/0 — how a public website is served. `AWS Security Group Modified` tracks every change by design; the ALL-TRAFFIC rule must stay quiet, because one web port open to any source is not all traffic.",
    line: `{"eventSource":"ec2.amazonaws.com","eventName":"AuthorizeSecurityGroupIngress","userIdentity":{"arn":"arn:aws:iam::111122223333:user/jdoe"},"requestParameters":{"groupId":"sg-0we{i}","ipPermissions":{"items":[{"ipProtocol":"tcp","fromPort":443,"toPort":443,"ipRanges":{"items":[{"cidrIp":"0.0.0.0/0"}]}}]}},"responseElements":{"_return":true}}` },
  // The company's OWN store, and the remediation. A 100 MB upload to the corporate
  // tenant is the most ordinary large transfer there is, and it was firing an
  // exfiltration alert at HIGH.
  { id: "onedrive-business-large-upload", bucket: "clean", why: "A 100 MB deck saved to the company's own OneDrive for Business. The upload rule is titled `to Personal Cloud Storage` and had no test for personal — this fired it at HIGH.",
    line: `<13>Sep 26 12:1{i} proxy1 netskope: user=jdoe{i}@corp.example activity=Upload app="Microsoft OneDrive for Business" url=https://corp-my.sharepoint.com/upload object=slides.pptx numbytes=10485760{i} action=allow` },
  { id: "sharepoint-corp-large-upload", bucket: "clean", why: "…and the same through Zscaler to the corporate SharePoint host, which is a business tenant by construction — the consumer product is onedrive.live.com.",
    line: `<13>Sep 26 12:2{i} proxy1 zscaler: user=jdoe{i}@corp.example action=Allowed urlcategory="Professional Services" url="corp.sharepoint.com/upload" reqsize=5242880{i} appname="SharePoint"` },
  { id: "repo-made-private-again", bucket: "clean", why: "A repository being made PRIVATE — the remediation, written with the same key as the disclosure.",
    line: `{"action":"repo.access","actor":"jdoe","repo":"corp/website-{i}","visibility":"private","org":"corp","created_at":"2026-09-26T12:11:00Z"}` },
  { id: "wetransfer-inbound-download", bucket: "clean", why: "A vendor quote DOWNLOADED from WeTransfer. Data coming in is not data going out, and the upload rule must not read the host alone.",
    line: `<13>Sep 26 12:3{i} proxy1 netskope: user=jdoe{i}@corp.example activity=Download app="WeTransfer" url=https://wetransfer.com/download object=vendor-quote.pdf numbytes=20480{i} action=allow` },
  // Administration reaching its own kit the way it is supposed to. The exposure
  // rule tests the ADDRESS, so these are the addresses and methods that must not
  // read as the internet.
  // `admin`, not `root`: the account here only has to be one the exposure rule
  // watches, and a key-based ROOT login is owned by `Root Login Detected`, which
  // alerts on any root login at all by design. Borrowing it would have made this
  // decoy measure that rule instead of this one — the bench said so, at 100/100.
  { id: "ssh-key-admin-from-office", bucket: "clean", why: "An administrator reaching a cloud server over SSH from an office with a static public address, WITH A KEY. That is ordinary practice; the exposure rule requires a PASSWORD accepted for an admin account.",
    line: `<13>Sep 26 10:2{i} srv0{i} sshd[512{i}]: Accepted publickey for admin from 203.0.113.5{i} port 51234 ssh2` },
  { id: "ssh-admin-over-tailscale", bucket: "clean", why: "A management login over a mesh VPN. Tailscale peers — and every carrier NAT — live in 100.64.0.0/10, which is how a small business is supposed to reach its router from outside.",
    line: `<13>Sep 26 10:3{i} rtr1 sshd[513{i}]: Accepted password for admin from 100.101.102.{i} port 51234 ssh2` },
  { id: "pfsense-admin-from-lan", bucket: "clean", why: "The firewall's web UI reached from the LAN, which is where an administrator sits.",
    line: `<13>Sep 26 10:4{i} pfsense php-fpm: /index.php: Successful login for user 'admin' from: 192.168.1.5{i}` },
  { id: "synology-smb-from-lan", bucket: "clean", why: "A NAS FILE-SHARE login from the LAN — `via [SMB]`, not the DSM administration console, and from a private address.",
    line: `<13>Sep 26 10:5{i} nas1 Synology: Connection user [jdoe] from [192.168.1.6{i}] via [SMB] logged in successfully.` },
  { id: "cisco-enable-from-lan", bucket: "clean", why: "A router administered from inside the network, which is every ordinary change window.",
    line: `<13>Sep 26 11:0{i} rtr1 124{i}: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 10.0.0.{i}] [localport: 22] at 11:00:00 UTC Sat Sep 26 2026` },
  // Offboarding working, and a password simply needing changing. The retired-
  // credential rule keys on the platform REFUSING an account; administration
  // retiring one, and a reminder that one is about to expire, are the opposite.
  { id: "ad-account-disabled-by-admin", bucket: "clean", why: "An administrator DISABLING an account — event 4725, offboarding working. Only an attempt to use it afterwards is the finding.",
    line: `<13>Sep 26 08:1{i} DC01 Microsoft-Windows-Security-Auditing: 4725 A user account was disabled. Subject: Account Name: admin Target Account: Account Name: leaver{i} Account Domain: CORP` },
  { id: "password-expiry-reminder", bucket: "clean", why: "A notice that a password WILL expire. Every user gets one; nothing has been refused.",
    line: `<13>Sep 26 08:2{i} DC01 exsiem-agent: password expiry notice: account jdoe{i}@corp.example password will expire in 5 days` },
  // POLICY, not clean, and the bench settled it: `Failed Login Attempt` fires on
  // this 100 times out of 100, by design — recording a failed logon is what that
  // rule is for, and whether one typo deserves an alert is the customer's tuning
  // choice. It is here because the RETIRED-CREDENTIAL rule must not read it: a
  // mistyped password is 0xC000006A, and nothing about the account is wrong.
  { id: "ad-bad-password-typo", bucket: "policy", why: "An ordinary mistyped password — 0xC000006A. `Failed Login Attempt` alerts on it deliberately; the retired-credential rule must stay quiet, because the account is fine.",
    line: `<13>Sep 26 08:3{i} DC01 Microsoft-Windows-Security-Auditing: 4625 An account failed to log on. Account For Which Logon Failed: Account Name: jdoe{i} Failure Information: Failure Reason: Unknown user name or bad password. Status: 0xC000006D Sub Status: 0xC000006A Logon Type: 2 Source Network Address: 10.0.0.3{i}` },
  { id: "dlp-upload-to-corporate-store", bucket: "clean", why: "A DLP upload event with NO watchlist tag, going to the company's own SharePoint — the ordinary case the watchlist rule must not read.",
    line: `<13>Sep 26 09:0{i} dlp01 code42: eventType=FILE_UPLOAD user=bnorm{i}@corp.example fileName=slides.pptx destination=corp-sharepoint.example bytes=221200` },
  { id: "exo-autoforward-disabled", bucket: "clean", why: "An administrator turning tenant-wide auto-forwarding OFF — Microsoft's own recommended hardening, and the fix for the thing the rule detects.",
    line: `<14>Oct 06 09:0{i} exo01 audit: Set-RemoteDomain -Identity Default -AutoForwardEnabled $false by admin@contoso.com` },
  { id: "exo-outbound-spam-autoforward-off", bucket: "clean", why: "…and the outbound spam policy set to Off, which is the same hardening through the newer control.",
    line: `<14>Oct 06 09:1{i} exo01 audit: Set-HostedOutboundSpamFilterPolicy -Identity Default -AutoForwardingMode Off by admin@contoso.com` },
  { id: "exo-internal-archive-forward", bucket: "clean", why: "A mailbox forwarded to an address in the company's OWN domain — an internal archive, set by an administrator.",
    line: `<14>Oct 06 09:2{i} exo01 audit: Set-Mailbox -Identity jdoe@contoso.com -ForwardingSmtpAddress smtp:jdoe.archive@contoso.com by admin@contoso.com` },
  // `cipher` is a Windows built-in with three ordinary uses and one that is not.
  { id: "cipher-status-query", bucket: "clean", why: "`cipher /c` reports whether a file is encrypted. It reads and changes nothing; only `/w` overwrites free space.",
    line: `<13>Oct 06 09:3{i} WS0{i} Sysmon: Process Create: CommandLine: cipher.exe /c C:\\Users\\jdoe\\report.docx Image: C:\\Windows\\System32\\cipher.exe User: CORP\\jdoe` },
  { id: "rm-rf-build-dir", bucket: "clean", why: "An ordinary `rm -rf` of a build directory. Deleting files is not securely erasing them, and the anti-forensics rule must not read it as such.",
    line: `<13>Oct 06 09:4{i} srv0{i} audit: type=EXECVE msg=audit(1759700300.1:46{i}): argc=3 a0="rm" a1="-rf" a2="/tmp/build"` },
  { id: "fw-rdp-inbound-from-lan", bucket: "clean", why: "RDP allowed from INSIDE the network — how an administrator reaches a server, all day.",
    line: `<13>Oct 04 08:25:00 fw1 kernel: IN=eth0 OUT= SRC=10.0.0.{i} DST=10.0.0.20 PROTO=TCP SPT=49222 DPT=3389 ACTION=ACCEPT` },
  { id: "fw-rdp-inbound-dropped", bucket: "clean", why: "An inbound RDP attempt the firewall DROPPED. The port being probed is not the port being exposed, and the brute-force rules own the attempts.",
    line: `<13>Oct 04 08:26:00 fw1 kernel: IN=eth0 OUT= SRC=203.0.113.{i} DST=198.51.100.20 PROTO=TCP SPT=51244 DPT=3389 ACTION=DROP` },
  { id: "mstsc-ordinary-connection", bucket: "clean", why: "An ordinary remote desktop connection, and a session listing — what the shadow rule must not mistake for a hijack.",
    line: `<13>Oct 04 08:27:00 WS0{i} Sysmon: Process Create: CommandLine: mstsc.exe /v:server01 /f Image: C:\\Windows\\System32\\mstsc.exe User: CORP\\jdoe` },
  { id: "query-session-admin", bucket: "clean", why: "Listing sessions on a server, which administrators run constantly.",
    line: `<13>Oct 04 08:28:00 WS0{i} Sysmon: Process Create: CommandLine: query session /server:FS01 Image: C:\\Windows\\System32\\query.exe User: CORP\\admin` },
  { id: "entra-interaction-required-50058", bucket: "clean", why: "A browser needing interaction on a silent token refresh. It composes as a FAILED sign-in and is nothing of the kind — raised by every user, on every device, all day.",
    line: `{"category": "SignInLogs", "operationName": "Sign-in activity", "properties": {"userPrincipalName": "user{i}@contoso.com", "clientAppUsed": "Browser", "resultType": "50058", "resultDescription": "User is not signed in - interaction required.", "ipAddress": "10.0.0.{i}"}}` },
  { id: "entra-conditional-access-blocked-53003", bucket: "clean", why: "Conditional Access BLOCKING a sign-in — the policy doing its job. Counting it as a failed credential turns a working control into an attack alert.",
    line: `{"category": "SignInLogs", "operationName": "Sign-in activity", "properties": {"userPrincipalName": "user{i}@contoso.com", "clientAppUsed": "Browser", "resultType": "53003", "resultDescription": "Access has been blocked by Conditional Access policies.", "ipAddress": "10.0.0.{i}"}}` },
  { id: "duo-push-approved", bucket: "clean", why: "A Duo push the user APPROVED. `duo.*push` matched this, so eight ordinary logins in ten minutes raised a HIGH named MFA Fatigue Attack against them.",
    line: `{"eventtype": "authentication", "factor": "duo_push", "result": "success", "reason": "user_approved", "username": "user{i}", "access_device": {"ip": "10.0.0.{i}"}}` },
  { id: "mail-list-dkim-fail-spf-pass", bucket: "clean", why: "A MAILING LIST rewrites the body so DKIM breaks, while its own SPF passes. DMARC can fail here on perfectly ordinary mail.",
    line: `<22>Oct 02 09:19:30 mx1 postfix/cleanup[221{i}]: 4B2C3: Authentication-Results: mx.contoso.com; spf=pass smtp.mailfrom=bounces@lists.example; dkim=fail header.d=contoso.com; dmarc=fail action=none header.from=contoso.com` },
  // DLP inspects everything and logs every inspection. The verdict is the finding;
  // the inspection is not. These five are what a DLP product writes all day.
  { id: "dlp-forcepoint-upload-permitted", bucket: "clean", why: "An upload the DLP product PERMITTED, matching no policy. The card rule now requires the product to have stopped the transfer, and this is the record that says it did not.",
    line: `<13>Oct 03 09:1{i}:00 fp1 forcepoint: user=bnorm{i}@corp.example action=permitted policy="none" severity=info destination=sharepoint transaction=upload incidents=0` },
  { id: "dlp-mimecast-scan-no-match", bucket: "clean", why: "A completed DLP scan that matched NOTHING, which still names the policy it checked against — the card policy among them.",
    line: `<13>Oct 03 09:1{i}:00 mim1 mimecast: DLP scan complete policy="Credit Card" action=none sender=bnorm{i}@corp.example result=no policy match` },
  { id: "dlp-release-digest", bucket: "clean", why: "The daily quarantine DIGEST, which OFFERS release and performs none. `release` appears in it, so the override rule must read the action and not the noun.",
    line: `<13>Oct 03 09:2{i}:00 mim1 mimecast: DLP quarantine digest sent to bnorm{i}@corp.example messages=3 release request pending policy="Credit Card"` },
  { id: "dlp-quarantine-expired", bucket: "clean", why: "A held message EXPIRING out of quarantine. The data did not move, which is the opposite of an override.",
    line: `<13>Oct 03 09:3{i}:00 mim1 mimecast: DLP quarantine expired messageId=<exp{i}@corp> policy="Credit Card" action=auto-delete sender=bnorm{i}@corp.example` },
  // MFA and database records that look like the findings next door and are not.
  { id: "duo-push-user-approved-again", bucket: "clean", why: "A Duo push the user APPROVED, in the Admin API shape. `result` and `reason` are both present and neither says fraud — the field names alone must not carry a rule.",
    line: `{"event_type":"authentication","result":"success","reason":"user_approved","factor":"duo_push","username":"bnorm{i}","access_device":{"ip":"10.0.0.{i}"},"integration":"Microsoft 365"}` },
  { id: "antifraud-product-self-report", bucket: "clean", why: "A payment anti-fraud product describing its own configuration. Its subject is fraud, so the word is on every line it writes, including the ones that found nothing.",
    line: `<13>Oct 03 11:0{i}:00 pay1 fraudguard: fraud_engine=v4 fraud_score=2 result=clean transaction=inv-55{i} user=bnorm{i}@corp.example` },
  // THE ORDINARY AWS RECORDS THAT WERE RAISING CRITICALS. An access key ID is the
  // username half of the credential pair and AWS stamps it on every API call made
  // with a key; two rules matched it as if it were the secret.
  { id: "cloudtrail-ordinary-call-with-key-id", bucket: "clean", why: "The single most ordinary record AWS emits: an API call made with a long-term access key, whose id CloudTrail always records. It is an identifier, not a secret, and it raised two CRITICAL key-exposure alerts.",
    line: `{"eventVersion": "1.08", "eventTime": "2026-10-09T09:0{i}:00Z", "eventSource": "ec2.amazonaws.com", "eventName": "DescribeInstances", "awsRegion": "us-east-1", "sourceIPAddress": "10.0.0.3{i}", "userIdentity": {"type": "IAMUser", "principalId": "AIDACKCEVSQ6C2EXAMPLE", "arn": "arn:aws:iam::111122223333:user/bnorm{i}", "accountId": "111122223333", "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "userName": "bnorm{i}"}, "recipientAccountId": "111122223333"}` },
  { id: "cloudtrail-assumed-role-temp-key", bucket: "clean", why: "…and the same with a TEMPORARY key, which every assumed role uses, so the ASIA prefix is on every record a CI pipeline writes.",
    line: `{"eventVersion": "1.08", "eventTime": "2026-10-09T09:1{i}:00Z", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "awsRegion": "us-east-1", "sourceIPAddress": "10.0.0.4{i}", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/deploy-role/deploy", "accountId": "111122223333", "accessKeyId": "ASIAY34FZKBOKMUTVV7A"}, "recipientAccountId": "111122223333"}` },
  { id: "app-log-names-aws-key-id", bucket: "clean", why: "…and an application naming the key id it is using. No secret is present; the id is what you quote in a support ticket.",
    line: `<13>Oct 09 09:2{i}:00 app1 appsvc: starting sync for account 111122223333 key=AKIAIOSFODNN7EXAMPLE region=us-east-1` },
  { id: "aws-secret-masked-on-rotation", bucket: "clean", why: "…and a credential rotation that prints the key id beside a MASKED secret. The masking working must not read as the leak.",
    line: `<13>Oct 09 09:3{i}:00 app3 svc: rotated credential, secretAccessKey="***REDACTED***" accessKeyId=AKIAIOSFODNN7EXAMPLE` },
  // Snapshot permissions moving in the SAFE direction, and the routine lifecycle.
  { id: "ebs-snapshot-share-revoked", bucket: "clean", why: "Somebody taking a public snapshot share BACK. This is the remediation, and the rule named for the grant fired on it, because the parser surfaced no direction for either.",
    line: `{"eventVersion": "1.08", "eventTime": "2026-10-09T10:0{i}:00Z", "eventSource": "ec2.amazonaws.com", "eventName": "ModifySnapshotAttribute", "awsRegion": "us-east-1", "sourceIPAddress": "10.0.0.2{i}", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/secops", "userName": "secops"}, "requestParameters": {"snapshotId": "snap-0a1b2c3d4e5f6a7b8", "attributeType": "CREATE_VOLUME_PERMISSION", "createVolumePermission": {"remove": {"items": [{"group": "all"}]}}}, "recipientAccountId": "111122223333"}` },
  { id: "ebs-nightly-snapshot", bucket: "clean", why: "…and the nightly backup snapshot, taken by a backup role and shared with nobody.",
    line: `{"eventVersion": "1.08", "eventTime": "2026-10-09T03:0{i}:00Z", "eventSource": "ec2.amazonaws.com", "eventName": "CreateSnapshot", "awsRegion": "us-east-1", "sourceIPAddress": "10.0.0.9", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/backup-role/backup"}, "requestParameters": {"volumeId": "vol-049df61146c4d790{i}", "description": "nightly backup"}, "recipientAccountId": "111122223333"}` },
  { id: "ebs-snapshot-copy-own-region", bucket: "clean", why: "…and a snapshot copied to a second region for disaster recovery, which names no other account at all.",
    line: `{"eventVersion": "1.08", "eventTime": "2026-10-09T04:0{i}:00Z", "eventSource": "ec2.amazonaws.com", "eventName": "CopySnapshot", "awsRegion": "us-east-1", "sourceIPAddress": "10.0.0.9", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/backup-role/backup"}, "requestParameters": {"sourceSnapshotId": "snap-0a1b2c3d4e5f6a7b8", "sourceRegion": "us-east-1", "destinationRegion": "eu-west-1"}, "recipientAccountId": "111122223333"}` },
  { id: "ec2-elastic-ip-reassociated", bucket: "clean", why: "…and an elastic IP moved to a new instance, which is what every blue/green deployment does. Deciding the instance is 'unknown' needs an inventory this product does not keep.",
    line: `{"eventVersion": "1.08", "eventTime": "2026-10-09T05:0{i}:00Z", "eventSource": "ec2.amazonaws.com", "eventName": "AssociateAddress", "awsRegion": "us-east-1", "sourceIPAddress": "10.0.0.1{i}", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/deploy-role/deploy"}, "requestParameters": {"allocationId": "eipalloc-0123456789abcdef0", "instanceId": "i-0abcd1234efgh567{i}"}, "recipientAccountId": "111122223333"}` },
  { id: "guardduty-sample-finding", bucket: "clean", why: "…and GuardDuty's own SAMPLE finding, which every account can generate to test its pipeline. It carries a real finding type and a placeholder key id.",
    line: `{"schemaVersion": "2.0", "accountId": "111122223333", "region": "us-east-1", "type": "UnauthorizedAccess:IAMUser/AnomalousBehavior", "severity": 8, "sample": true, "title": "APIs commonly used in Discovery tactics were invoked.", "service": {"serviceName": "guardduty"}, "resource": {"accessKeyDetails": {"accessKeyId": "GeneratedFindingAccessKeyId", "userName": "GeneratedFindingUserName"}}}` },
  // Outside accounts and finance logins that are not the finding.
  { id: "guest-signin-no-data", bucket: "clean", why: "A guest authenticating and taking nothing. A guest signing in is how a guest works, and a rule that alerts on it alerts on every shared document in the estate — which is why the data-access verb is required.",
    line: `{"category": "SignInLogs", "properties": {"userPrincipalName": "contractor_acme.com#EXT#@corp.onmicrosoft.com", "appDisplayName": "SharePoint Online", "status": {"errorCode": 0}, "ipAddress": "203.0.113.{i}", "userType": "Guest"}}` },
  { id: "internal-user-downloads-file", bucket: "clean", why: "…and an employee downloading the same file from the same site. An internal person doing their job is not an external account taking data; the volumetric rule owns the question of how many.",
    line: `{"Operation": "FileDownloaded", "Workload": "SharePoint", "UserId": "bnorm{i}@corp.example", "SourceFileName": "customer-master-list.xlsx", "SiteUrl": "/sites/Finance", "UserType": 0}` },
  { id: "sap-ordinary-user-logon", bucket: "clean", why: "A SAP logon by an ordinary sales user. The ERP is named and the logon succeeded, so the administrator indicator is the whole distinction.",
    line: `<13>Oct 09 09:0{i}:00 sap1 sap-audit: AU1 event="Logon successful" user=BNORM{i} client=800 terminal=10.0.0.3{i} program=SAPMSYST transaction=VA01 role=SAP_SALES` },
  { id: "netsuite-admin-login-refused", bucket: "clean", why: "…and an administrator login the finance system REFUSED. The control held, and the brute-force rules own refused logins.",
    line: `<13>Oct 09 09:1{i}:00 erp1 netsuite: audit role="Administrator" user=jdoe@corp.example action=login status=failed reason=invalid_password ip=203.0.113.{i}` },
  // Role changes that are not somebody being made an administrator.
  { id: "saas-admin-role-revoked", bucket: "clean", why: "An administrator permission being REVOKED — the offboarding, and the opposite finding. The grant and the revocation name the same role and the same platform.",
    line: `<13>Oct 08 09:0{i}:00 atl1 atlassian-audit: action="User permission revoked" category="Permissions" actor=admin@corp.example object="System Administrator" product=jira changedValues="[SYSTEM_ADMIN] -> []"` },
  { id: "saas-role-demoted", bucket: "clean", why: "…and a GitLab access level LOWERED from Owner to Developer, which is the hardening.",
    line: `<13>Oct 08 09:1{i}:00 git1 gitlab: audit action="change_access_level" author=admin target=bnorm{i} from=Owner to=Developer entity_type=Group entity=corp ip=10.0.0.3{i}` },
  { id: "github-member-given-push", bucket: "clean", why: "A GitHub member given push rights on a repository — the ordinary onboarding, which names the permission key and is not an admin grant.",
    line: `{"action":"repo.add_member","actor":"admin","user":"bnorm{i}","permission":"push","org":"corp","repo":"corp/app","actor_ip":"10.0.0.3{i}"}` },
  { id: "existing-admin-ordinary-work", bucket: "clean", why: "An existing administrator doing ordinary work. Every Atlassian audit line carries the actor's permissions, so the role name alone must not raise this — the grant verb is what does.",
    line: `<13>Oct 08 09:2{i}:00 atl1 atlassian-audit: action="Page updated" category="Content" actor=admin@corp.example actorPermissions="SYSTEM_ADMIN" product=confluence object="Runbook"` },
  { id: "vpn-login-refused-from-tor", bucket: "policy", why: "A VPN login from a Tor exit that was REFUSED. `Tor Exit Node Communication` alerts here by design — traffic from an anonymiser is its subject — while `VPN Credentials Used from TOR / Anonymous Proxy` must not, because the control held and the brute-force rules own refused logins.",
    line: `<13>Oct 08 09:3{i}:00 fw1 devname="FGT60F" type="event" subtype="vpn" logdesc="SSL VPN login fail" action="ssl-login-fail" user="jdoe" remip=185.220.101.4{i} reason="sslvpn_login_permission_denied" asOrg="Tor Exit Relay"` },
  // The ordinary records the volumetric and config rules must not single out.
  { id: "router-config-to-internal-backup", bucket: "clean", why: "The nightly configuration backup to the estate's own TFTP server. Every managed network runs this, and a rule that alerts on it is one somebody mutes in week one — which is why the destination has to be external.",
    line: `<13>Oct 06 09:0{i}:00 rtr1 123{i}: %SYS-6-CFG_COPY: copy running-config tftp://10.0.0.5/rtr{i}-config by backup from vty0 (10.0.0.5)` },
  { id: "wordpress-plugin-static-asset", bucket: "clean", why: "A WooCommerce stylesheet under /wp-content/plugins/. Every plugin ships CSS, JavaScript and images on exactly that path, and a shop serves thousands an hour — the commonest line in a WordPress access log.",
    line: `<13>Oct 06 09:1{i}:00 web1 nginx: 10.0.0.3{i} - - [06/Oct/2026:09:1{i}:00 +0000] "GET /wp-content/plugins/woocommerce/assets/css/woocommerce.css HTTP/1.1" 200 24112 "https://shop.corp.example/" "Mozilla/5.0"` },
  { id: "woocommerce-ajax-cart-refresh", bucket: "clean", why: "The commonest AJAX call on a WooCommerce site — every shopper triggers it on every page. It matches the WordPress-surface condition, carries no static extension and answers 200, so the exploitation marker is the only thing keeping it quiet.",
    line: `<13>Oct 06 09:5{i}:00 web1 nginx: 10.0.0.3{i} - - [06/Oct/2026:09:5{i}:00 +0000] "POST /wp-admin/admin-ajax.php?action=woocommerce_get_refreshed_fragments HTTP/1.1" 200 1842 "https://shop.corp.example/cart" "Mozilla/5.0"` },
  { id: "wordpress-plugin-404-scan", bucket: "clean", why: "…and a scanner probing a plugin path that does not exist. A 404 means it found nothing, and the reconnaissance rules own scans.",
    line: `<13>Oct 06 09:2{i}:00 web1 nginx: 203.0.113.{i} - - [06/Oct/2026:09:2{i}:00 +0000] "GET /wp-content/plugins/revslider/temp/update_extract/revslider/shell.php HTTP/1.1" 404 162 "-" "python-requests/2.31"` },
  { id: "proxy-post-to-internal-app", bucket: "clean", why: "A POST to an application inside the estate. An internal destination is not an egress, however many of them there are.",
    line: `<13>Oct 06 09:3{i}:00 proxy1 zscaler: user=bnorm{i}@corp.example action=Allowed url="https://10.0.0.60/api/timesheet" method=POST reqsize=812 urlcategory="Internal" dstip=10.0.0.60` },
  { id: "backup-agent-reads-share", bucket: "clean", why: "The backup agent walking the file share. It reads every file there is, which is precisely why counting file reads per user needs it excluded.",
    line: `<13>Oct 06 09:4{i}:00 fs1 audit: type=PATH msg=audit(1759740120.4:88{i}): item=0 name="/srv/share/customers/row_04{i}1.pdf" nametype=NORMAL uid=996 auid=996 comm="rsync"` },
  // Mail that looks like the phishing family and is not. `RE:` is most of the mail a
  // business receives, and an SVG is a logo far more often than it is a payload.
  { id: "internal-reply-authenticated", bucket: "clean", why: "An internal reply that passed SPF, DKIM and DMARC. `RE:` on its own is most of a company's mail, which is why the reply-chain rule requires the sender to have failed to prove itself.",
    line: `<13>Oct 05 09:0{i}:00 mim1 mimecast: Email received subject="RE: Q3 contract review" sender=jdoe@corp.example senderIp=10.0.0.3{i} rcpt=cfo@corp.example spf=pass dkim=pass dmarc=pass route=internal` },
  { id: "agency-logo-svg", bucket: "clean", why: "A design agency sending a logo as an SVG, fully authenticated. The attachment clause matches it on the extension alone, so the second condition is what keeps a marketing department out of the alert queue.",
    line: `<13>Oct 05 09:1{i}:00 mim1 mimecast: Email received subject="Logo files" sender=design@agency.example senderIp=198.51.100.{i} rcpt=marketing@corp.example spf=pass dkim=pass dmarc=pass attachment="logo.svg" size=8200 route=inbound` },
  { id: "postfix-relay-access-denied", bucket: "clean", why: "A relay attempt the MTA REFUSED — the control working. Every spam run against a correctly configured server writes this, and reading it as an open relay would report the server's own correctness as its misconfiguration.",
    line: `<13>Oct 05 09:2{i}:00 mx1 postfix/smtpd[22{i}1]: NOQUEUE: reject: RCPT from unknown[203.0.113.{i}]: 554 5.7.1 <victim@external.example>: Relay access denied; from=<spam@evil.example> to=<victim@external.example> proto=ESMTP` },
  { id: "newsletter-quarantined-as-spam", bucket: "clean", why: "A newsletter the gateway quarantined as spam. It carries a disposition and a quarantine action, and neither is a phishing verdict.",
    line: `<13>Oct 05 09:3{i}:00 mail1 proofpoint: dispositions threat_type=spam subject="Newsletter October" sender=news@lists.example rcpt=jdoe@corp.example spf=pass dkim=pass dmarc=pass action=quarantine` },
  // THE HARDENING, which a critical rule was reporting as the attack. Microsoft's own
  // guidance is UseLogonCredential=0, and every baseline and GPO deploys it.
  { id: "wdigest-hardened-to-zero", bucket: "clean", why: "WDigest cleartext credentials turned OFF — the recommended setting. The rule tested the registry PATH and never the value, so it raised a critical named `WDigest Authentication Enabled` on every machine a hardening baseline touched.",
    line: `<13>Oct 04 10:0{i}:00 WS0{i} Sysmon: Registry value set: TargetObject: HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential Details: DWORD (0x00000000) Image: C:\\Windows\\System32\\reg.exe User: CORP\\admin` },
  { id: "wdigest-hardened-via-reg-exe", bucket: "clean", why: "…and the same hardening written on the command line, which a baseline script does on every build.",
    line: `<13>Oct 04 10:1{i}:00 WS0{i} Sysmon: Process Create: CommandLine: reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest /v UseLogonCredential /t REG_DWORD /d 0 /f Image: C:\\Windows\\System32\\reg.exe User: CORP\\admin` },
  { id: "bcdedit-enum-read", bucket: "clean", why: "`bcdedit /enum` reads the boot store and changes nothing. An administrator and every inventory script run it.",
    line: `<13>Oct 04 10:2{i}:00 WS0{i} Sysmon: Process Create: CommandLine: bcdedit /enum Image: C:\\Windows\\System32\\bcdedit.exe User: CORP\\admin` },
  { id: "nodejs-config-no-key", bucket: "clean", why: "An application logging its configuration with no key material in it — the ordinary case the PEM branch must not read.",
    line: `<13>Oct 04 10:3{i}:00 app1 nodejs: config loaded: tls_key_path=/etc/ssl/private/app.key user=svc_app env=prod` },
  // Capture and mirror records that are NOT somebody copying the traffic.
  { id: "tcpdump-version-check", bucket: "clean", why: "`tcpdump --version`, which every configuration-management run and build script executes. It satisfied the tool-name clause on its own until the not_regex was added.",
    line: `<13>Oct 04 09:1{i}:00 srv1 audit: type=EXECVE msg=audit(1759700300.1:47{i}): argc=3 a0="tcpdump" a1="--version" a2=""` },
  { id: "tcpdump-package-install", bucket: "clean", why: "…and installing the package, which names the tool and captures nothing.",
    line: `<13>Oct 04 09:2{i}:00 srv1 audit: type=EXECVE msg=audit(1759700300.1:48{i}): argc=4 a0="apt-get" a1="install" a2="-y" a3="tcpdump"` },
  { id: "span-session-removed", bucket: "clean", why: "`no monitor session` is Cisco's spelling for REMOVING a mirror — the remediation. Alerting on it would report the fix as the attack.",
    line: `<13>Oct 04 09:3{i}:00 sw1 config: no monitor session 1 by admin from 10.0.0.3{i}` },
  { id: "span-session-shown", bucket: "clean", why: "…and `show monitor`, which an engineer runs to check whether a mirror exists.",
    line: `<13>Oct 04 09:4{i}:00 sw1 cli: show monitor session 1 executed by netadmin{i} from 10.0.0.3{i}` },
  { id: "promiscuous-mode-left", bucket: "clean", why: "An interface LEAVING promiscuous mode. The capture has ended; reading the artefact without the direction would alert on every tcpdump exiting.",
    line: `<13>Oct 04 09:5{i}:00 srv1 kernel: device eth{i} left promiscuous mode` },
  { id: "switch-config-archive", bucket: "clean", why: "A nightly configuration archive. It contains the whole running config, mirror sessions and all, and is not a change to any of it.",
    line: `<13>Oct 04 10:0{i}:00 sw1 %SYS-5-CONFIG_ARCHIVE: running-config archived to tftp://10.0.0.5/sw1-config by backup{i}` },
  { id: "helpdesk-invoice-fraud-ticket", bucket: "clean", why: "A support ticket about INVOICE fraud. It carries the phrase and names no authentication — found by deleting the MFA rule's auth-context condition and seeing which records had been passing for a different reason.",
    line: `<13>Oct 03 11:1{i}:00 desk1 freshdesk: ticket #44{i}2 status=closed subject="Invoice fraud reported by vendor" agent=bnorm{i} requester=ap@corp.example` },
  { id: "card-fraud-chargeback-3ds", bucket: "clean", why: "A card network reporting fraud on a payment that WAS authenticated. `authentication=3ds2` satisfies the MFA rule's auth context, so only the money-not-logins negation keeps it quiet.",
    line: `<13>Oct 03 11:2{i}:00 pay1 stripe-radar: charge=ch_3Q{i} reason="fraud reported by issuer" authentication=3ds2 card_fraud=true amount=120.00 customer=bnorm{i}@corp.example` },
  { id: "entra-mfa-success", bucket: "clean", why: "An ordinary successful sign-in that satisfied MFA — the commonest record an identity provider writes.",
    line: `{"category": "SignInLogs", "properties": {"userPrincipalName": "user{i}@contoso.com", "resultType": "0", "authenticationRequirement": "multiFactorAuthentication", "ipAddress": "10.0.0.{i}", "status": {"errorCode": 0}}}` },
  { id: "pgaudit-single-card-lookup", bucket: "clean", why: "A pgaudit record reading ONE row out of the cardholder table by primary key — a cashier looking up a customer, which is what the table is for. The parser now names the table and the query, so the bulk conditions are what keeps this quiet.",
    line: `<13>Oct 03 12:0{i}:00 db1 postgres[221{i}]: user=bnorm{i},db=shop LOG:  AUDIT: SESSION,16,1,READ,SELECT,TABLE,public.cardholder_data,"SELECT pan FROM cardholder_data WHERE id = 447{i}",<none>` },
  { id: "pgaudit-ordinary-orders-query", bucket: "clean", why: "…and a day's orders, which names no card field at all.",
    line: `<13>Oct 03 12:1{i}:00 db1 postgres[222{i}]: user=bnorm{i},db=shop LOG:  AUDIT: SESSION,15,1,READ,SELECT,TABLE,public.orders,"SELECT order_id, total FROM orders WHERE created_at > now() - interval '1 day'",<none>` },
  { id: "pg-copy-to-stdout", bucket: "clean", why: "`\\copy` in psql compiles to `COPY … TO STDOUT`, which is how an administrator runs a report. The bulk-export clause matches a quoted PATH precisely so this stays quiet.",
    line: `<13>Oct 03 12:2{i}:00 db1 postgres[223{i}]: duration: 12.4 ms  statement: COPY (SELECT order_id, total FROM orders) TO STDOUT WITH CSV` },
  { id: "php-upload-no-code", bucket: "clean", why: "A file-integrity monitor reporting an ordinary WordPress upload. A .php path under uploads is worth noticing; it is not a web shell without the constructs.",
    line: `<13>Oct 03 13:1{i}:00 web1 ossec: File added: '/var/www/html/wp-content/uploads/2026/10/banner{i}.jpg' size=81422 owner=www-data` },
  { id: "dlp-policy-configured", bucket: "clean", why: "An administrator CONFIGURING the card DLP policy. It names the policy and the card words and nothing was sent — found by mutating the card rule's action condition away and watching which records had been passing for the wrong reason.",
    line: `<14>Oct 03 09:5{i}:00 exo01 audit: Set-DlpCompliancePolicy -Identity "PCI DSS" -Mode Enable by admin{i}@corp.example` },
  { id: "dlp-override-denied", bucket: "policy", why: "A user asking to override a DLP block and being REFUSED. `Payment Card Data Matched by DLP` fires here BY DESIGN — card data really was stopped — which is why this sits in the policy bucket. What must not fire is `DLP Block Overridden by a User`: the control held, and reporting a refused override as a bypass would alert on the policy working.",
    line: `<13>Oct 03 09:4{i}:00 fp1 forcepoint: DLP user=bnorm{i}@corp.example action=blocked policy="PCI - Credit Card Numbers" override=denied severity=high transaction=upload incidents=1` },

  // ── The Microsoft 365 tenant. Each of these looks like one of the four records
  // added to the attack suite this release, and two of them were FIRING: a new
  // starter enrolling MFA raised a CRITICAL, and three Entra interrupt codes were
  // counted as attempts to guess a password.
  { id: "entra-mfa-selfreg-office", bucket: "clean", why: "A new starter enrolling the Authenticator app from the office address. `Azure MFA Registration from Suspicious Location` fired on this at CRITICAL on both ingest paths, because its location test was satisfied by an `ipAddress` field being PRESENT and every Entra audit record carries one — so it fired on 100% of enrolments. The rule next door had already decided this case was noise and written the reason down.",
    line: `{"time":"2026-10-14T10:0{i}:00Z","category":"AuditLogs","properties":{"activityDisplayName":"User registered security info","result":"success","resultReason":"Microsoft Authenticator app notification","targetResources":[{"userPrincipalName":"newhire{i}@corp.example","type":"User"}],"initiatedBy":{"user":{"userPrincipalName":"newhire{i}@corp.example","ipAddress":"198.51.100.2{i}"}}}}` },
  { id: "entra-mfa-selfreg-domestic-country", bucket: "clean", why: "…and the same enrolment where Entra DID resolve a country, which is the office's own. Requiring a country value rather than an address would have halved the false positives and kept this one.",
    line: `{"time":"2026-10-14T10:1{i}:00Z","category":"AuditLogs","properties":{"activityDisplayName":"User registered security info","result":"success","targetResources":[{"userPrincipalName":"newhire{i}@corp.example"}],"initiatedBy":{"user":{"userPrincipalName":"newhire{i}@corp.example","ipAddress":"198.51.100.2{i}"}},"additionalDetails":[{"key":"countryOrRegion","value":"US"}]}}` },
  { id: "okta-factor-activate-behaviours-negative", bucket: "clean", why: "…and the Okta spelling: a factor enrolled while Behavior Detection evaluates the location and reports nothing new. POSITIVE is required precisely because these come back NEGATIVE all day.",
    line: `{"eventType":"user.mfa.factor.activate","outcome":{"result":"SUCCESS"},"actor":{"alternateId":"newhire{i}@corp.example"},"client":{"ipAddress":"198.51.100.2{i}","geographicalContext":{"country":"United States"}},"debugContext":{"debugData":{"behaviors":"{New Geo-Location=NEGATIVE, New Device=NEGATIVE}"}}}` },
  { id: "entra-interrupt-cmsi", bucket: "clean", why: "Entra errorCode 50199 — CmsiInterrupt, additional confirmation required. Counted as a failed password by `Password Spray` until this release, and it is also what the device-code flow emits while it waits, so every device-code sign-in fed a CRITICAL rule whose threshold is ten distinct users.",
    line: `{"time":"2026-10-14T10:2{i}:00Z","category":"SignInLogs","properties":{"userPrincipalName":"user{i}@corp.example","appDisplayName":"Microsoft Teams","ipAddress":"198.51.100.20","resultType":"50199","resultDescription":"CmsiInterrupt - user interaction required"}}` },
  { id: "entra-interrupt-freshtoken", bucket: "clean", why: "…and 50173, FreshTokenNeeded: the grant was revoked or the password was changed, so the client must sign in again. A password-change deadline on a Monday produces one of these per user.",
    line: `{"time":"2026-10-14T10:3{i}:00Z","category":"SignInLogs","properties":{"userPrincipalName":"user{i}@corp.example","appDisplayName":"Office365 Shell WCSS-Client","ipAddress":"198.51.100.20","resultType":"50173","resultDescription":"FreshTokenNeeded - the provided grant has expired due to it being revoked"}}` },
  { id: "entra-interrupt-session-mismatch", bucket: "clean", why: "…and 50143, session mismatch, which asks the user to authenticate again and says nothing about a credential.",
    line: `{"time":"2026-10-14T10:4{i}:00Z","category":"SignInLogs","properties":{"userPrincipalName":"user{i}@corp.example","appDisplayName":"Microsoft Office","ipAddress":"198.51.100.20","resultType":"50143","resultDescription":"Session mismatch - reauthentication required"}}` },
  { id: "devicecode-intune-company-portal", bucket: "clean", why: "A warehouse scanner signing in through the Intune Company Portal with a device code. This is the flow the device-code grant was designed for — an input-constrained device — which is why the new rule reads the CLIENT and not the protocol alone.",
    line: `{"time":"2026-10-14T10:5{i}:00Z","category":"SignInLogs","properties":{"userPrincipalName":"scanner{i}@corp.example","authenticationProtocol":"deviceCode","appDisplayName":"Microsoft Intune Company Portal","ipAddress":"198.51.100.2{i}","location":{"countryOrRegion":"US"},"resultType":"0"}}` },
  { id: "devicecode-azure-cli-headless", bucket: "clean", why: "…and `az login --use-device-code` on a headless build server, which an engineer runs daily. Azure CLI and PowerShell app ids were deliberately left out of the new rule for this reason, and this decoy is what holds that decision in place.",
    line: `{"time":"2026-10-14T11:0{i}:00Z","category":"SignInLogs","properties":{"userPrincipalName":"devops{i}@corp.example","authenticationProtocol":"deviceCode","appDisplayName":"Microsoft Azure CLI","ipAddress":"198.51.100.2{i}","resultType":"0"}}` },
  // The other two branches of `Ransomware Pre-Deployment Reconnaissance` that cannot
  // tell the attack from the routine. The `net use … backup-server` branch was proven
  // by the threshold bench; these two were found by reading the pattern beside them and
  // asking what else a working day emits. Both fired before the branches were removed.
  { id: "wbadmin-admin-checks-versions", bucket: "clean", why: "An administrator checking what backups exist, typed at a prompt. `wbadmin get versions` and `wbadmin list backup` are the documented way to ask, so a rule reading them cannot tell an administrator checking backups from an attacker finding them — and the backup-product exclusion cannot help, because the acting process is cmd.",
    line: `<13>Oct 11 08:1{i}:00 SRV-FS1 Sysmon: Process Create: Image: C:\\Windows\\System32\\wbadmin.exe CommandLine: wbadmin get versions -backupTarget:\\\\nas1\\backups ParentImage: C:\\Windows\\System32\\cmd.exe User: CORP\\itadmin{i}` },
  { id: "powershell-reads-backup-regkey", bucket: "clean", why: "…and PowerShell reading a registry key whose name contains `backup`, which `Get-ItemProperty.*backup` matched. That is a monitoring script asking when the last backup ran — and the branch matched any registry read whose path mentions backup at all.",
    line: `<13>Oct 11 08:2{i}:00 SRV-FS1 PowerShell: Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WindowsBackup\\Status" -Name LastSuccess` },
  { id: "auth-broker-ordinary-token-refresh", bucket: "clean", why: "The Windows authentication broker refreshing a Primary Refresh Token the ordinary way. The broker is not a rare client — every Windows device in the estate signs in through it continuously — so it is the PAIRING with the device-code flow that is the finding, and this decoy is what proves the new rule reads the protocol as well as the client.",
    line: `{"time":"2026-10-14T11:5{i}:00Z","category":"SignInLogs","properties":{"userPrincipalName":"jdoe{i}@corp.example","authenticationProtocol":"oAuth2","appDisplayName":"Microsoft Authentication Broker","ipAddress":"198.51.100.2{i}","resultType":"0"}}` },
  { id: "partner-relationship-terminated", bucket: "clean", why: "A customer ENDING a partner's delegated administration. It shares every noun with the grant, and reporting it as a takeover would alert on the good news.",
    line: `{"time":"2026-10-14T11:1{i}:00Z","category":"AuditLogs","properties":{"activityDisplayName":"Terminate delegated admin relationship","targetResources":[{"displayName":"Contoso IT Partner {i}"}],"initiatedBy":{"user":{"userPrincipalName":"owner{i}@corp.example"}},"result":"success"}}` },
  { id: "entra-auth-method-enabled", bucket: "clean", why: "The Authenticator app being ENABLED tenant-wide. The record carries both states, so a pattern reading `policy … disabled` matches this too — only the new value says which way it went.",
    line: `{"time":"2026-10-14T11:2{i}:00Z","category":"AuditLogs","properties":{"activityDisplayName":"Authentication Methods Policy Updated","targetResources":[{"displayName":"Microsoft Authenticator","modifiedProperties":[{"displayName":"AuthenticationMethodPolicy","oldValue":"\\"state\\":\\"disabled\\"","newValue":"\\"state\\":\\"enabled\\""}]}],"initiatedBy":{"user":{"userPrincipalName":"itadmin{i}@corp.example"}},"result":"success"}}` },
  { id: "entra-security-defaults-enabled", bucket: "clean", why: "…and Security Defaults being switched ON, which is a tenant improving its own posture.",
    line: `{"time":"2026-10-14T11:3{i}:00Z","category":"AuditLogs","properties":{"activityDisplayName":"Enable Security Defaults","targetResources":[{"displayName":"Security Defaults"}],"initiatedBy":{"user":{"userPrincipalName":"itadmin{i}@corp.example"}},"result":"success"}}` },
  { id: "entra-app-owner-added-by-admin", bucket: "policy", why: "An IT administrator adding an owner to an application registration. `Service Principal / App Registration Abuse` fires here BY DESIGN and reads the same record whether the actor is an administrator or an attacker — app ownership is a real escalation path and also routine administration, so this is a tuning choice rather than a defect, and it sits in the policy bucket with the reason stated rather than being quietly narrowed.",
    line: `{"time":"2026-10-14T11:4{i}:00Z","category":"AuditLogs","properties":{"activityDisplayName":"Add owner to application","targetResources":[{"displayName":"Payroll Connector","type":"Application"}],"initiatedBy":{"user":{"userPrincipalName":"itadmin{i}@corp.example","ipAddress":"198.51.100.2{i}"}},"result":"success"}}` },

  // ── The hypervisor's maintenance twins. Every ESXi command added to the attack
  // suite this release has one, which is the whole difficulty of this estate: the
  // ransomware crew and the administrator use the same binaries as root.
  { id: "esxi-openssl-host-certificate", bucket: "clean", why: "An administrator regenerating the host's own certificate. `openssl` on an ESXi host is ordinary — the ransomware branch requires it beside a datastore path or a virtual disk, and this names neither.",
    line: `<166>Oct 14 10:0{i}:00 esx0{i} shell[240{i}]: [root]: openssl req -new -x509 -days 365 -keyout /etc/vmware/ssl/rui.key -out /etc/vmware/ssl/rui.crt -subj "/CN=esx0{i}.corp.example"` },
  { id: "esxi-ssh-disabled-again", bucket: "clean", why: "…and the same vobd audit channel reporting SSH switched back OFF after a maintenance window. The channel is now read, so the direction has to carry the claim.",
    line: `<166>Oct 14 10:1{i}:00 esx0{i} vobd: [GenericCorrelator] 9{i}us: [esx.audit.ssh.disabled] SSH access has been disabled` },
  { id: "esxi-lockdown-enabled", bucket: "clean", why: "…and lockdown mode being turned ON, which is a host being hardened.",
    line: `<166>Oct 14 10:2{i}:00 esx0{i} vobd: [GenericCorrelator] 9{i}us: [esx.audit.lockdownmode.enabled] Lockdown mode enabled` },
  { id: "esxi-syslog-pointed-at-collector", bucket: "clean", why: "The syslog destination being SET, which is the same command as clearing it with a different value. Only the value says which way it went — and getting a host to ship its logs is the opposite of the finding.",
    line: `<166>Oct 14 10:3{i}:00 esx0{i} shell[241{i}]: [root]: esxcli system syslog config set --loghost=udp://10.0.0.20:514` },
  { id: "esxi-signed-patch-depot", bucket: "clean", why: "An ordinary patch run from a signed VMware depot. The new rule reads the signature-check BYPASS, not the install, so routine patching is quiet by construction.",
    line: `<166>Oct 14 10:4{i}:00 esx0{i} esxupdate: INFO: esxcli software vib install -d /vmfs/volumes/ds1/VMware-ESXi-8.0U2-depot.zip` },
  { id: "esxi-vib-dry-run", bucket: "clean", why: "…and an administrator asking what a VIB WOULD do. A dry run stages nothing, so it is excused — but only where the flag's value does not deny it: `--dry-run=false` is not a dry run, and reading the flag's name alone was a bypass an attacker could append.",
    line: `<166>Oct 14 10:5{i}:00 esx0{i} esxupdate: INFO: esxcli software vib install -v /tmp/patch{i}.vib --no-sig-check --dry-run` },
  { id: "esxi-vib-install-failed", bucket: "clean", why: "…and an attempted install that FAILED, which changed nothing on the host.",
    line: `<166>Oct 14 10:5{i}:00 esx0{i} esxupdate: ERROR: esxcli software vib install --no-sig-check failed: could not stage depot` },
  { id: "vcenter-permission-backup-role", bucket: "clean", why: "A backup product installing its own vCenter role at setup. Permissions are created constantly on a working vCenter; the Administrator ROLE is what the new rule reads.",
    line: `{"vcenter":"vc0{i}","eventType":"PermissionAddedEvent","message":"Permission created for CORP\\\\veeamsvc on Datacenters with role VeeamBackupRole, propagating","userName":"CORP\\\\itadmin{i}"}` },
  { id: "vcenter-permission-readonly-monitor", bucket: "clean", why: "…and monitoring being granted Read-only, which is the grant a monitoring product documents.",
    line: `{"vcenter":"vc0{i}","eventType":"PermissionAddedEvent","message":"Permission created for CORP\\\\monitor{i} on Datacenters with role Read-only, propagating","userName":"CORP\\\\itadmin{i}"}` },
  { id: "vcenter-permission-removed", bucket: "clean", why: "…and an Administrator permission being REMOVED, which shares every noun with the grant and is the good news.",
    line: `{"vcenter":"vc0{i}","eventType":"PermissionRemovedEvent","message":"Permission removed for CORP\\\\contractor{i} on Datacenters with role Administrator","userName":"CORP\\\\itadmin{i}"}` },

  // ── The appliance's maintenance twins. A NAS deletes snapshots forever, an
  // administrator deletes a share they just created, and a firewall policy is edited
  // every week — so every rule added this release has a decoy here that must stay quiet.
  { id: "nas-snapshot-expired-by-scheduler", bucket: "clean", why: "The appliance deleting its own expired snapshot. Every NAS does this continuously and forever; the actor and the retention reason are what separate it from a person deleting the backups, which is why the new rule reads them.",
    line: `<134>Oct 15 03:0{i}:00 DiskStation System: SYSTEM: Snapshot [daily-2026-10-0{i}] of shared folder [data] was deleted by [system] due to retention policy.` },
  { id: "nas-share-delete-failed", bucket: "clean", why: "…and a share deletion that FAILED, which changed nothing.",
    line: `<134>Oct 15 11:0{i}:00 DiskStation System: SYSTEM: Shared folder [archive{i}] could not be deleted: operation failed, folder in use.` },
  { id: "nas-ordinary-rename", bucket: "clean", why: "An ordinary rename on a share. The ransom rule reads a NAMED family extension, not an unusual-looking one, because telling unusual from ordinary needs a baseline of this business's file types.",
    line: `<134>Oct 15 11:1{i}:00 DiskStation WinFileService: Event: rename, Path: /volume1/share/notes{i}.txt, New path: /volume1/share/notes{i}-2026.txt, User: jdoe, IP: 10.0.0.3{i}` },
  { id: "nas-antivirus-quarantines-ransom-file", bucket: "policy", why: "…and the appliance's scanner quarantining a file whose extension names a ransomware family. For the share-ransom rule this record DESCRIBES the attack rather than performing it, and must stay quiet — without it the extension list would fire on every scan report. `Malware Infection Confirmed - Isolation Trigger` fires here BY DESIGN and that is why this sits in the policy bucket: malware really was on the share, so whether a quarantine warrants isolating the NAS is the customer's tuning choice, not a defect to narrow away in someone else's rule.",
    line: `<134>Oct 15 11:2{i}:00 DiskStation AntiVirus: Threat name: Ransom.Win32.DeadBolt, action: quarantined, file: /volume1/share/old/x{i}.deadbolt` },
  { id: "nas-firmware-upgrade-defaults", bucket: "clean", why: "A firmware upgrade mentioning defaults in passing. Upgrades and config restores say the word constantly, and both are routine maintenance a change window explains.",
    line: `<134>Oct 15 11:3{i}:00 DiskStation System: SYSTEM: Firmware upgrade to DSM 7.2.1-69057 started, restoring default profiles for new packages.` },
  { id: "fortigate-policy-edited-still-deny", bucket: "clean", why: "A FortiGate policy edited without opening it — the schedule changed and the action stayed deny. The new branch reads the TRANSITION into accept, so an edit that keeps the policy closed is quiet.",
    line: `<189>date=2026-10-15 time=12:0{i}:00 devname="FG60F" logid="0100044547" type="event" subtype="system" logdesc="Object attribute configured" user="itadmin{i}" ui="GUI(10.0.0.5)" cfgpath="firewall.policy" cfgobj="{i}" cfgattr="schedule[always->business-hours]" msg="Edit firewall.policy {i}"` },
  { id: "fortigate-policy-accept-to-deny", bucket: "clean", why: "…and one being CLOSED, which is the opposite of the finding. `\\bdeny\\b` used to exclude `deny->accept` as well, so the rule's own negation killed the detection; this decoy is what holds the direction in place.",
    line: `<189>date=2026-10-15 time=12:1{i}:00 devname="FG60F" logid="0100044547" type="event" subtype="system" logdesc="Object attribute configured" user="itadmin{i}" ui="GUI(10.0.0.5)" cfgpath="firewall.policy" cfgobj="{i}" cfgattr="action[accept->deny],srcaddr[all],dstaddr[all]" msg="Edit firewall.policy {i}"` },

  // ── NOT EVERY NON-SUCCESS IS SOMEBODY GUESSING A PASSWORD, and these three
  // come from ONE ADDRESS on purpose. Every decoy above varies its source per
  // copy, which means a threshold rule grouped by sourceIp never accumulates on
  // any of them — so the corpus could not see this class of false positive at
  // all until the threshold bench started filling the normalized payload the
  // brute-force rules read. A small business has exactly one public address;
  // behind it, each of these records arrives dozens of times an hour.
  { id: "entra-ca-legacy-auth-blocked-office-nat", bucket: "clean", why: "Conditional Access blocking legacy authentication, from the office NAT. The policy is working — and because a mail client retries its IMAP poll every few minutes, thirty staff behind one address produce this record continuously. It composes as `FAILED sign-in`, so a brute-force rule counting failed authentications by source address reaches twenty inside ten minutes on a working control.",
    line: `{"time":"2026-10-15T13:0{i}:00Z","category":"SignInLogs","operationName":"Sign-in activity","properties":{"userPrincipalName":"user{i}@corp.example","clientAppUsed":"IMAP4","resultType":"53003","resultDescription":"Access has been blocked by Conditional Access policies.","ipAddress":"198.51.100.20"}}` },
  { id: "entra-mfa-denied-by-user-office-nat", bucket: "clean", why: "…and 500121, which means the PASSWORD WAS RIGHT and the user declined the MFA prompt. It is a failed sign-in and not a failed credential, so counting it as a brute force both misses what happened and buries the MFA-fatigue rules that own this record.",
    line: `{"time":"2026-10-15T13:1{i}:00Z","category":"SignInLogs","operationName":"Sign-in activity","properties":{"userPrincipalName":"user{i}@corp.example","clientAppUsed":"Mobile Apps and Desktop clients","resultType":"500121","resultDescription":"Authentication failed during strong authentication request.","ipAddress":"198.51.100.20"}}` },
  { id: "windows-password-expired-rds-gateway", bucket: "policy", why: "A 4625 whose SUB status is 0xC0000071 — the password EXPIRED — arriving through a Remote Desktop Gateway, so every session in the estate shares the gateway's address. A ninety-day expiry policy lands a batch of these on one Monday morning, and a brute-force rule grouped by source address sees twenty guesses from the gateway. POLICY for the same reason `ad-bad-password-typo` is: two rules alert here BY DESIGN — `Failed Login Attempt` fires on every 4625 at medium, and `Disabled or Expired Account Still Being Used` is the rule that owns this exact status code. What must stay quiet is the pair of brute-force rules, because the platform refused the ACCOUNT and nobody guessed anything. The record is in Windows' RENDERED spelling — `Sub Status:` with a space — which the Windows parser dropped on the floor until this release: the only code it read was 0xC000006D, the generic one that says nothing.",
    line: `<13>Oct 15 13:2{i} RDGW01 Microsoft-Windows-Security-Auditing: 4625 An account failed to log on. Account For Which Logon Failed: Account Name: user{i} Failure Information: Failure Reason: The specified user's password has expired. Status: 0xC000006D Sub Status: 0xC0000071 Logon Type: 10 Source Network Address: 198.51.100.20` },
  // ── THE CONTROL NETWORK ON AN ORDINARY SHIFT. `ICS Protocol Command Injection`
  // was rewritten this release to read a write an IDS or OT monitor has FLAGGED,
  // and the reason it does not simply read a WRITE function is here: a PLC is
  // written to continuously by the equipment that is supposed to write to it. A
  // rule keyed on the function code alone would alert on every shift.
  { id: "modbus-normal-coil-write", bucket: "clean", why: "Zeek's modbus.log for an ordinary coil write from the engineering workstation. This is what running a production line looks like; the function code is not the finding, and the rule deliberately stays quiet.",
    line: `<134>Oct 20 06:0{i}:00 zeek01 modbus: 176000000{i}.123 CHhAvVGS1DHFjwGM9 10.20.0.9 4920{i} 10.20.0.11 502 WRITE_SINGLE_COIL {i} T` },
  { id: "modbus-normal-register-write", bucket: "clean", why: "…and a setpoint written to a holding register, which is an operator changing a target temperature.",
    line: `<134>Oct 20 06:1{i}:00 zeek01 modbus: 176000006{i}.456 CKj2bVGS1DHFjwGM9 10.20.0.9 4930{i} 10.20.0.11 502 WRITE_MULTIPLE_REGISTERS 4000{i} T` },
  { id: "dnp3-normal-poll", bucket: "clean", why: "…and a DNP3 master polling its outstation for class data, which happens every few seconds forever. The new branch reads a CONTROL code (LATCH_ON), not a read.",
    line: `<134>Oct 20 06:2{i}:00 plc-gw dnp3: outstation {i} responded to class 1 poll from master 10.20.0.9, 42 objects, status SUCCESS` },
  { id: "s7-normal-read", bucket: "clean", why: "…and an S7comm read of a data block by the HMI, which is how the screen knows what to show.",
    line: `<134>Oct 20 06:3{i}:00 claroty ctd: {"alert_type":"Baseline Activity","protocol":"S7comm","source_asset":"10.20.0.9","destination_asset":"PLC-LINE{i}","operation":"Read Variable","severity":"Info"}` },

  // ── The Credential Access cluster's benign counterparts (2.1402.0) ─────────
  // Each is the legitimate twin of a record in that batch. The first one is the
  // reason the batch exists: probing it found a CRITICAL rule firing on every
  // ordinary CI deploy.
  { id: "gha-oidc-deploy-main", bucket: "clean", why: "A GitHub Actions deploy federating into AWS from the default branch. THIS IS THE DESIGNED DEPLOYMENT PATH \u2014 `Cross-Cloud Lateral Movement` raised a CRITICAL alert on every one of these until 2.1402.0.",
    line: "{\"eventSource\":\"sts.amazonaws.com\",\"eventName\":\"AssumeRoleWithWebIdentity\",\"awsRegion\":\"us-east-1\",\"sourceIPAddress\":\"140.82.114.9\",\"requestParameters\":{\"roleArn\":\"arn:aws:iam::123456789012:role/github-actions-deploy\",\"roleSessionName\":\"gha\"},\"additionalEventData\":{\"identityProvider\":\"token.actions.githubusercontent.com\",\"sub\":\"repo:corp/api:ref:refs/heads/main\"},\"eventTime\":\"2026-11-01T10:19:00Z\"}" },
  { id: "tfstate-read-by-terraform", bucket: "clean", why: "Terraform reading its own state file on a plan. It does this every run; the client is what tells it from somebody pulling credentials.",
    line: "<134>Nov  1 10:25:00 s3-access aws: REST.GET.OBJECT corp-infra-tfstate prod/terraform.tfstate \"GET /prod/terraform.tfstate HTTP/1.1\" 200 - 4812934 10.0.0.44 arn:aws:iam::123456789012:role/ci-terraform referrer=- useragent=Terraform/1.9.5" },
  { id: "snmp-coldstart-authpriv", bucket: "clean", why: "An authenticated NMS saving running-config after a cold start \u2014 config backup over SNMP is routine.",
    line: "<134>Nov  1 10:11:00 rtr01 %SNMP-5-COLDSTART: SNMP agent on host rtr01 is undergoing a cold start, running-config saved by nms01 community authPriv" },
  { id: "gpupdate-force", bucket: "clean", why: "A workstation refreshing Group Policy, which touches SYSVOL constantly.",
    line: "<13>Nov  1 10:12:00 WS-04 Sysmon: Process Create: CommandLine: gpupdate.exe /force ParentImage: C:\\Windows\\System32\\svchost.exe User: CORP\\jdoe" },
  { id: "proc-meminfo-exporter", bucket: "clean", why: "node_exporter reading /proc/meminfo. Monitoring agents read /proc all day; another process's /proc/PID/mem is the finding.",
    line: "<85>Nov  1 10:05:00 lnx01 audispd: type=SYSCALL msg=audit(1762006000.100:9501): arch=c000003e syscall=257 success=yes comm=\"node_exporter\" exe=\"/usr/bin/node_exporter\" SYSCALL_PATH name=\"/proc/meminfo\" uid=65534 auid=4294967295" },
  { id: "ssh-known-hosts-read", bucket: "clean", why: "ssh reading the user's own known_hosts \u2014 not a private key, and not another user's.",
    line: "<85>Nov  1 10:06:00 lnx01 audispd: type=SYSCALL msg=audit(1762006100.100:9502): arch=c000003e syscall=257 success=yes comm=\"ssh\" exe=\"/usr/bin/ssh\" SYSCALL_PATH name=\"/home/jdoe/.ssh/known_hosts\" uid=1002 auid=1002" },
  { id: "oidc-code-to-token-ok", bucket: "clean", why: "A successful OIDC code-to-token exchange against the registered redirect URI.",
    line: "<134>Nov  1 10:27:00 idp01 keycloak: type=CODE_TO_TOKEN realmId=corp clientId=portal redirect_uri=https://portal.corp.example/cb ipAddress=10.0.0.9 username=jdoe@corp.example" },
  { id: "api-key-usual-range", bucket: "clean", why: "An API key used from the range it is always used from.",
    line: "<134>Nov  1 10:31:00 apigw kong: api key kc_live_9f2b41c for consumer billing-service used from 10.0.0.55, request GET /v1/invoices 200" },
  { id: "http-to-https-redirect", bucket: "clean", why: "A 301 up to HTTPS with HSTS enforced \u2014 the opposite direction from stripping.",
    line: "<134>Nov  1 10:22:00 proxy01 squid: 1762006920.000 120 10.0.0.9 TCP_MISS/301 420 GET http://portal.corp.example/ - HIER_DIRECT/10.0.0.20 text/html redirected to https://portal.corp.example/ hsts enforced" },
  { id: "suricata-et-info", bucket: "clean", why: "An ET INFO signature in the Not Suspicious Traffic category.",
    line: "<134>Nov  1 10:21:00 ids01 suricata: {\"event_type\":\"alert\",\"src_ip\":\"10.0.0.9\",\"dest_ip\":\"10.0.0.20\",\"alert\":{\"signature\":\"ET INFO Observed DNS Query to .cloud TLD\",\"category\":\"Not Suspicious Traffic\",\"severity\":3}}" },
  { id: "aws-console-login-mfa", bucket: "clean", why: "An AWS console sign-in WITH MFA.",
    line: "{\"eventSource\":\"signin.amazonaws.com\",\"eventName\":\"ConsoleLogin\",\"awsRegion\":\"us-east-1\",\"sourceIPAddress\":\"10.0.0.9\",\"userIdentity\":{\"type\":\"IAMUser\",\"userName\":\"jdoe\",\"sessionContext\":{\"attributes\":{\"mfaAuthenticated\":\"true\"}}},\"responseElements\":{\"ConsoleLogin\":\"Success\"},\"additionalEventData\":{\"MFAUsed\":\"Yes\"},\"eventTime\":\"2026-11-01T10:09:00Z\"}" },
  { id: "okta-totp-verify-ok", bucket: "clean", why: "A TOTP factor verifying successfully.",
    line: "{\"eventType\":\"user.mfa.factor.verify\",\"outcome\":{\"result\":\"SUCCESS\"},\"actor\":{\"alternateId\":\"jdoe@corp.example\"},\"client\":{\"ipAddress\":\"10.0.0.9\"},\"debugContext\":{\"debugData\":{\"factor\":\"TOKEN:SOFTWARE:TOTP\"}},\"published\":\"2026-11-01T10:18:00Z\"}" },
];