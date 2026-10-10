/**
 * Parser field-completeness audit
 *
 * For each canonical security event source, asserts the parser captures
 * the fields a detection engineer needs to write rules. The test deliberately
 * picks a realistic input shape for each vendor (matches what their docs
 * publish or what real shippers emit) and checks:
 *
 *   - the correct parser claims it (not raw / not generic json)
 *   - source / category / level are correctly classified
 *   - sourceIp + destinationIp + port + protocol surface when present
 *   - user / hostname / application surface when present
 *   - action carries the canonical event verb (logon_success, block, etc.)
 *   - IOCs (hashes, URLs, CVEs) are surfaced into the iocs[] field
 *
 * Run:  npx tsx tests/parser-completeness.test.ts
 */

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0;
let failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string): void {
  if (cond) { passed++; }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
function section(name: string): void { console.log(`\n── ${name} ──`); }

interface Expect {
  parserUsed?:    RegExp | string;
  source?:        RegExp | string;
  level?:         RegExp | string;
  category?:      RegExp | string;
  user?:          string;
  sourceIp?:      string;
  destinationIp?: string;
  port?:          number;
  protocol?:      RegExp | string;
  action?:        RegExp | string;
  hostname?:      string;
  /** A value that must NOT be in `hostname` — see the CloudTrail case (EXSIEM-106-007). */
  hostnameNot?:   RegExp | string;
  application?:   RegExp | string;
  messageHas?:    string[];
  iocsHave?:      string[];
  fieldsHave?:    Record<string, string | number | RegExp>;
}

async function check(label: string, line: string, expect: Expect, parseLogLine: any) {
  const r = parseLogLine(line) ?? {};
  const matchVal = (actual: any, expected: any) => {
    if (expected === undefined) return true;
    if (expected instanceof RegExp) return expected.test(String(actual ?? ""));
    return String(actual ?? "") === String(expected);
  };
  // Concise pass mark on success; explicit failures get printed via `ok()`.
  let allOk = true;
  const want = (field: keyof Expect, val: any): boolean => {
    const exp = expect[field];
    if (exp === undefined) return true;
    const passed = matchVal(val, exp);
    ok(passed, `[${label}] ${String(field)} → ${JSON.stringify(val)} expected ${exp instanceof RegExp ? exp.source : exp}`);
    if (!passed) allOk = false;
    return passed;
  };
  want("parserUsed",    r.parserUsed);
  want("source",        r.source);
  want("level",         r.level);
  want("category",      r.category);
  want("user",          r.user);
  want("sourceIp",      r.sourceIp);
  want("destinationIp", r.destinationIp);
  want("port",          r.port);
  want("protocol",      r.protocol);
  want("action",        r.action);
  want("hostname",      r.hostname);
  if (expect.hostnameNot !== undefined) {
    const h = String(r.hostname ?? "");
    const bad = expect.hostnameNot instanceof RegExp ? expect.hostnameNot.test(h) : h === String(expect.hostnameNot);
    ok(!bad, `[${label}] hostname must NOT be ${expect.hostnameNot instanceof RegExp ? expect.hostnameNot.source : expect.hostnameNot} (got ${JSON.stringify(r.hostname)})`);
    if (bad) allOk = false;
  }
  want("application",   r.application);
  if (expect.messageHas) {
    for (const sub of expect.messageHas) {
      const present = String(r.message ?? "").includes(sub);
      ok(present, `[${label}] message has "${sub}" (got "${(r.message ?? "").slice(0, 60)}")`);
      if (!present) allOk = false;
    }
  }
  if (expect.iocsHave) {
    for (const tag of expect.iocsHave) {
      const present = Array.isArray(r.iocs) && r.iocs.some((i: string) => i.includes(tag));
      ok(present, `[${label}] iocs has "${tag}" (got ${JSON.stringify(r.iocs)})`);
      if (!present) allOk = false;
    }
  }
  if (expect.fieldsHave) {
    for (const [k, v] of Object.entries(expect.fieldsHave)) {
      const actual = r.fields?.[k];
      const passed = v instanceof RegExp ? v.test(String(actual ?? "")) : String(actual ?? "") === String(v);
      ok(passed, `[${label}] fields.${k} → ${JSON.stringify(actual)} expected ${v instanceof RegExp ? v.source : v}`);
      if (!passed) allOk = false;
    }
  }
  if (allOk) console.log(`  ✅ ${label}  (${r.parserUsed})`);
}

async function main(): Promise<void> {
  const { parseLogLine } = await import("../server/logParsers");

  console.log("\n═══════════════════════════════════════════════════");
  console.log("  Parser field-completeness audit");
  console.log("═══════════════════════════════════════════════════");

  // ── Authentication ────────────────────────────────────────────────────────
  section("Authentication");

  await check("Linux sshd password fail",
    "Jun  8 12:00:00 web01 sshd[1234]: Failed password for root from 203.0.113.42 port 22 ssh2",
    {
      parserUsed: /authlog|sshd|syslog/,
      level: /warn|error/,
      category: /auth/,
      user: "root",
      sourceIp: "203.0.113.42",
      hostname: "web01",
      // The documented value (README, ExQL `action:login_failed`), exactly —
      // not the looser /login_failed|failed/ this once was, and not the `fail`
      // a9a63e19 folded it into, which broke the documented query.
      action: /^login_failed$/,
    }, parseLogLine);

  await check("Linux sshd password success",
    "Jun  8 12:00:00 web01 sshd[1234]: Accepted password for alice from 10.0.0.5 port 22 ssh2",
    {
      parserUsed: /authlog|sshd|syslog/,
      level: "info",
      category: /auth/,
      user: "alice",
      sourceIp: "10.0.0.5",
      action: /login_success|success/,
    }, parseLogLine);

  await check("Linux sudo",
    "Jun  8 12:00:00 host1 sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
    {
      parserUsed: /authlog|sudo|syslog/,
      user: "alice",
      action: /sudo/,
      messageHas: ["shadow"],
    }, parseLogLine);

  await check("Windows 4625 (failed logon)",
    "Event ID 4625 An account failed to log on. TargetUserName: alice IpAddress: 203.0.113.80 LogonType: 3",
    {
      parserUsed: /windows/,
      user: "alice",
      sourceIp: "203.0.113.80",
      level: /warn|error/,
    }, parseLogLine);

  // ── Web ──────────────────────────────────────────────────────────────────
  section("Web servers");

  await check("Apache combined log",
    '10.0.0.1 - alice [08/Jun/2026:12:00:00 +0000] "POST /login HTTP/1.1" 401 567 "https://example.com" "Mozilla/5.0"',
    {
      parserUsed: /webaccess|apache|combined/,
      sourceIp: "10.0.0.1",
      user: "alice",
      // The method says what was REQUESTED, not whether it was allowed: since
      // 2.1370.0 it lives in fields.httpMethod and the verdict column stays
      // empty for a web access line that states no verdict.
      fieldsHave: { httpMethod: "POST" },
      level: /warn/,
      category: /web|auth/,
      messageHas: ["/login"],
    }, parseLogLine);

  await check("IIS W3C extended",
    "2024-06-04 10:00:00 10.0.0.5 GET /admin - 443 alice 203.0.113.90 Mozilla/5.0 401 0 0 245",
    {
      parserUsed: "iis",
      level: "warn",
      sourceIp: "203.0.113.90",
      user: "alice",
      messageHas: ["/admin"],
    }, parseLogLine);

  await check("HAProxy http",
    'Jun  8 12:00:00 lb1 haproxy[1234]: 10.0.0.1:54321 [08/Jun/2026:12:00:00.123] frontend backend/srv1 0/0/0/15/15 200 1234 - - ---- 10/5/3/2/0 0/0 "GET /h HTTP/1.1"',
    {
      parserUsed: /haproxy/,
      sourceIp: "10.0.0.1",
      level: "info",
    }, parseLogLine);

  await check("Nginx error log",
    "2024/06/08 12:00:00 [error] 1234#0: *1 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.10, server: api.test, request: \"GET /v1/users HTTP/1.1\", upstream: \"http://10.0.0.10:8080\"",
    {
      parserUsed: /nginx/,
      level: /error/,
      sourceIp: "203.0.113.10",
    }, parseLogLine);

  // ── Firewall / Network ────────────────────────────────────────────────────
  section("Firewall / Network");

  await check("Fortinet FortiGate kv",
    'date=2024-06-08 time=12:00:00 devname="FW01" devid="FGT1" srcip=10.1.1.1 dstip=8.8.8.8 srcport=12345 dstport=53 proto=17 action=accept',
    {
      parserUsed: /fortinet|fortigate/,
      sourceIp: "10.1.1.1",
      destinationIp: "8.8.8.8",
      // FortiGate "accept" is normalized to "allow" by normalizeAction —
      // matches the unified action vocabulary (allow | block | detect …).
      action: /accept|allow/i,
    }, parseLogLine);

  await check("Cisco ASA 302013 (built TCP connection)",
    "%ASA-6-302013: Built outbound TCP connection 1234 for outside:1.2.3.4/80 to inside:5.6.7.8/12345",
    {
      // Round 281: connection-shaped %ASA- lines now route to the DEDICATED
      // parseCiscoASASyslog (correct src AND dst) instead of the generic
      // facility parser — case-insensitive so the new parserUsed matches.
      parserUsed: /cisco|asa/i,
      sourceIp: /5\.6\.7\.8|1\.2\.3\.4/,
      level: /info|warn/,
    }, parseLogLine);

  await check("iptables denied",
    "Jun  8 12:00:00 fw1 kernel: [12345.67] iptables-DROP: IN=eth0 OUT= MAC=... SRC=203.0.113.5 DST=10.0.0.5 PROTO=TCP SPT=12345 DPT=443",
    {
      parserUsed: /iptables|kernel|netfilter/,
      sourceIp: "203.0.113.5",
      destinationIp: "10.0.0.5",
    }, parseLogLine);

  await check("CEF — Palo Alto threat with hash",
    "CEF:0|Palo Alto Networks|PAN-OS|10.1|threat|wildfire-virus|9|src=10.0.0.1 dst=8.8.8.8 act=blocked suser=alice fileHash=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 request=https://malware.test/x.exe",
    {
      parserUsed: "cef",
      sourceIp: "10.0.0.1",
      destinationIp: "8.8.8.8",
      action: /block/i,
      user: "alice",
      iocsHave: ["sha256:e3b0c44", "url:https://malware.test"],
    }, parseLogLine);

  await check("LEEF — McAfee virus event",
    "LEEF:1.0|McAfee|VirusScan|1.0.0|7654|src=1.2.3.4\tdst=5.6.7.8\tusrName=alice\tsrcPort=12345",
    {
      parserUsed: "leef",
      sourceIp: "1.2.3.4",
      destinationIp: "5.6.7.8",
      user: "alice",
    }, parseLogLine);

  // ── IDS / IPS ─────────────────────────────────────────────────────────────
  section("IDS / IPS");

  await check("Suricata EVE alert",
    JSON.stringify({
      timestamp: "2024-06-08T12:00:00.000Z",
      event_type: "alert",
      src_ip: "10.0.0.1", dest_ip: "192.168.1.1", dest_port: 443, proto: "TCP",
      alert: { signature: "ET MALWARE Trojan", signature_id: 2025001, gid: 1, rev: 3, severity: 1, action: "allowed" },
    }),
    {
      parserUsed: "suricata",
      sourceIp: "10.0.0.1",
      destinationIp: "192.168.1.1",
      port: 443,
      protocol: /TCP/i,
      level: /error|warn/,
      category: "ids",
      application: /sid-/,
      action: /allow/,
    }, parseLogLine);

  await check("Snort syslog (new format, no [**])",
    "Jun  8 12:00:00 ids1 snort[1234]: [1:2025001:3] ET POLICY suspicious user-agent {TCP} 10.0.0.1:54321 -> 8.8.8.8:443",
    {
      parserUsed: "snort",
      sourceIp: "10.0.0.1",
      destinationIp: "8.8.8.8",
      protocol: /tcp/i,
      category: "ids",
      application: /sid-1:2025001/,
    }, parseLogLine);

  // ── Cloud ─────────────────────────────────────────────────────────────────
  section("Cloud — AWS / GCP / Azure / Okta");

  await check("AWS CloudTrail — failed IAM",
    JSON.stringify({
      eventVersion: "1.08", eventTime: "2024-06-08T12:00:00Z",
      eventSource: "iam.amazonaws.com", eventName: "AttachUserPolicy",
      userIdentity: { userName: "evil", arn: "arn:aws:iam::123:user/evil" },
      sourceIPAddress: "203.0.113.42", recipientAccountId: "123456789012",
      errorCode: "AccessDenied",
    }),
    {
      parserUsed: "cloudtrail",
      sourceIp: "203.0.113.42",
      user: /evil/,
      // `action` is the VERDICT field. This case is an AccessDenied, so it must
      // report the denial — reporting "AttachUserPolicy" made a blocked
      // privilege escalation byte-identical to a successful one on the field
      // 225 rule predicates read. The API name is not lost: it stays in
      // `message` and in `fields.operation`.
      action: "block",
      messageHas: ["AttachUserPolicy"],
      // EXSIEM-106-007. This used to read `hostname: "123456789012"` — the gate was
      // pinning a DEFECT. recipientAccountId is an AWS account number, not a machine:
      // promoting it to `hostname` put a twelve-digit account where the asset column,
      // host grouping and every rule that groups by host expect an emitter. The parser
      // was corrected to carry it as fields.accountId and leave hostname empty, and this
      // gate kept failing the corrected behaviour. It asserts the account id where it
      // actually belongs now, and keeps the no-account-as-host regression explicitly, so
      // a future parser cannot quietly put it back.
      fieldsHave: { accountId: "123456789012" },
      hostnameNot: "123456789012",
      level: /warn|error/,
    }, parseLogLine);

  await check("AWS GuardDuty finding",
    JSON.stringify({
      schemaVersion: "2.0",
      detectorId: "x",
      arn: "arn:aws:guardduty:us-east-1:123:detector/x/finding/y",
      severity: 7.5,
      type: "Recon:EC2/Portscan",
      service: { serviceName: "guardduty" },
      resource: { resourceType: "Instance", instanceDetails: { instanceId: "i-x" } },
    }),
    {
      parserUsed: /guardduty/,
      level: /warn|error/,
    }, parseLogLine);

  await check("GCP audit log (IAM)",
    JSON.stringify({
      timestamp: "2024-06-08T12:00:00Z",
      severity: "ERROR",
      logName: "projects/p/logs/cloudaudit.googleapis.com%2Factivity",
      protoPayload: {
        methodName: "google.iam.SetIamPolicy",
        authenticationInfo: { principalEmail: "alice@corp.com" },
        requestMetadata: { callerIp: "203.0.113.50" },
      },
    }),
    {
      parserUsed: /gcp/,
      level: "error",
      user: "alice@corp.com",
      sourceIp: "203.0.113.50",
      // `action` is the VERDICT, not the operation. This used to assert
      // /SetIamPolicy/, pinning a behaviour the parser deliberately dropped: an
      // operation in the verdict column meant grouping by action over a GCP
      // project returned thousands of distinct method names instead of
      // allow/deny, and — worse — an IAM change that was DENIED read identically
      // to one that succeeded. The operation moved to a typed field, which is
      // strictly more pivotable than it ever was as free text.
      action: /^(allow|permit)$/,
      fieldsHave: { operation: /SetIamPolicy/ },
    }, parseLogLine);

  // The other half of that redesign, which nothing covered: a REFUSED call must
  // not look like a successful one. Same record, `authorizationInfo.granted:
  // false` — the verdict flips and the outcome says so, while the operation
  // stays put. Without this the field could quietly go back to being a constant.
  await check("GCP audit log (IAM) — permission denied",
    JSON.stringify({
      timestamp: "2024-06-08T12:00:00Z",
      severity: "ERROR",
      logName: "projects/p/logs/cloudaudit.googleapis.com%2Factivity",
      protoPayload: {
        methodName: "google.iam.SetIamPolicy",
        authorizationInfo: [{ granted: false }],
        authenticationInfo: { principalEmail: "mallory@corp.com" },
        requestMetadata: { callerIp: "203.0.113.99" },
      },
    }),
    {
      parserUsed: /gcp/,
      user: "mallory@corp.com",
      sourceIp: "203.0.113.99",
      action: /^(deny|block)$/,
      fieldsHave: { operation: /SetIamPolicy/, outcome: "failure" },
    }, parseLogLine);

  await check("Okta system log — failed admin access",
    JSON.stringify({
      published: "2024-06-08T12:00:00Z",
      eventType: "user.session.access_admin_app",
      actor: { alternateId: "alice@corp.com" },
      outcome: { result: "FAILURE", reason: "Denied by policy" },
      displayMessage: "Admin access denied",
      client: { ipAddress: "203.0.113.21" },
      target: [{ type: "AppInstance", displayName: "Salesforce" }],
    }),
    {
      parserUsed: "okta",
      user: "alice@corp.com",
      sourceIp: "203.0.113.21",
      // Okta states the verdict in outcome.result; this case is a FAILURE.
      action: "fail",
      messageHas: ["user.session"],
      application: /Salesforce/,
      level: "warn",
    }, parseLogLine);

  await check("Azure AD sign-in (properties wrapper)",
    JSON.stringify({
      time: "2024-06-08T12:00:00Z",
      properties: {
        userPrincipalName: "bob@corp.com",
        appDisplayName: "Office 365",
        clientAppUsed: "Browser",
        status: { errorCode: 50158 },
        ipAddress: "203.0.113.55",
      },
    }),
    {
      parserUsed: "azure-ad",
      user: "bob@corp.com",
      sourceIp: "203.0.113.55",
      level: /warn|error/,
    }, parseLogLine);

  // ── EDR ───────────────────────────────────────────────────────────────────
  section("EDR / Endpoint");

  await check("Sysmon EventID 1 (process create)",
    `<Event><EventID>1</EventID><Provider Name="Microsoft-Windows-Sysmon"/><TimeCreated SystemTime="2024-06-08T12:00:00Z"/><Computer>WS01</Computer><Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data><Data Name="CommandLine">cmd /c whoami</Data><Data Name="User">CORP\\alice</Data><Data Name="Hashes">SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</Data></Event>`,
    {
      parserUsed: "sysmon",
      action: "process_create",
      application: /cmd\.exe/,
      hostname: "WS01",
      iocsHave: ["sha256:e3b0c44"],
    }, parseLogLine);

  await check("SentinelOne threat",
    JSON.stringify({
      threatInfo: { createdAt: "2024-06-08T12:00:00Z", threatName: "TrojanX", confidenceLevel: "malicious" },
      agentDetectedAt: "2024-06-08T12:00:00Z",
      agentComputerName: "ws01",
      agentLastLoggedInUserName: "alice",
      agentIpAddress: "10.0.0.5",
    }),
    {
      parserUsed: /sentinelone/,
      level: /error|warn/,
      hostname: "ws01",
    }, parseLogLine);

  // ── Database ──────────────────────────────────────────────────────────────
  section("Database audit");

  await check("MSSQL login_failed",
    "2024-06-08 12:00:00 LOGIN_FAILED \\\\SQL01 alice 203.0.113.110 Login failed for user 'alice'. Reason: Password did not match",
    {
      parserUsed: /mssql/,
      level: /warn|error/,
    }, parseLogLine);

  await check("MySQL error log (auth failure)",
    "2024-06-08T12:00:00.000000Z 1234 [Warning] [MY-013360] [Server] Access denied for user 'evil'@'203.0.113.42' (using password: YES)",
    {
      parserUsed: /mysql|mariadb/,
      level: /warn|error/,
    }, parseLogLine);

  await check("MongoDB 4.4+ structured log",
    JSON.stringify({
      t: { $date: "2024-06-08T12:00:00Z" }, s: "I", c: "ACCESS", msg: "Authentication failed",
      attr: { client: "203.0.113.50:54321", user: "alice", reason: "AuthenticationFailed" },
    }),
    {
      parserUsed: "mongodb",
      sourceIp: "203.0.113.50",
    }, parseLogLine);

  // ── Container ─────────────────────────────────────────────────────────────
  section("Container / Kubernetes");

  await check("Kubernetes audit",
    JSON.stringify({
      kind: "Event",
      apiVersion: "audit.k8s.io/v1",
      level: "Metadata",
      stage: "ResponseComplete",
      requestURI: "/api/v1/namespaces/default/pods",
      verb: "create",
      user: { username: "system:serviceaccount:default:test" },
      sourceIPs: ["10.0.0.1"],
      objectRef: { resource: "pods", name: "evil-pod" },
      responseStatus: { code: 201 },
      requestReceivedTimestamp: "2024-06-08T12:00:00Z",
    }),
    {
      parserUsed: /k8s|kubernetes|kubeaudit/,
      sourceIp: "10.0.0.1",
    }, parseLogLine);

  // ── DNS ───────────────────────────────────────────────────────────────────
  section("DNS");

  await check("Cisco Umbrella DNS — blocked",
    JSON.stringify({
      timestamp: "2024-06-08T12:00:00Z",
      action: "BLOCKED",
      domain: "malware.test",
      internalIp: "10.0.0.5",
      identities: [{ label: "alice", type: "user" }],
    }),
    {
      parserUsed: /umbrella/,
      action: /block/i,
      level: /warn/,
    }, parseLogLine);

  // ── Email ─────────────────────────────────────────────────────────────────
  section("Email");

  await check("Proofpoint SIEM API",
    JSON.stringify({
      spamScore: 90, phishScore: 100,
      subject: "Urgent wire transfer", sender: "attacker@evil.com",
      senderIP: "203.0.113.1",
      recipient: ["victim@company.com"],
      messageTime: "2024-06-08T12:00:00Z",
    }),
    {
      parserUsed: "proofpoint",
      sourceIp: "203.0.113.1",
      level: /warn/,
    }, parseLogLine);

  // ── Generic JSON / IOC sweep ─────────────────────────────────────────────
  section("IOC sweep on free-text events");

  await check("Free-text alert with CVE + hash + URL + email",
    "CVE-2024-12345 exploit detected: malware downloaded from https://evil.example.com/payload.exe (sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855) — phishing email from attacker@evil.test",
    {
      iocsHave: ["sha256:e3b0c44", "url:https://evil.example.com", "cve:CVE-2024-12345", "email:attacker@evil.test"],
    }, parseLogLine);

  // ── More cloud / SaaS audit ───────────────────────────────────────────────
  section("Cloud / SaaS audit (round 2)");

  await check("CrowdStrike Falcon detection",
    JSON.stringify({
      metadata: { eventType: "DetectionSummaryEvent", eventCreationTime: 1717459200000 },
      event: {
        Name: "Suspicious PowerShell command",
        Severity: 5,
        SeverityName: "High",
        ComputerName: "WS01",
        UserName: "alice",
        DetectName: "Malicious PowerShell",
        FileName: "powershell.exe",
        SHA256String: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        Tactic: "ExecutionWindowsManagement",
        Technique: "T1059",
        FalconHostLink: "https://falcon.crowdstrike.com/...",
      },
    }),
    {
      parserUsed: /crowdstrike/i,
      level: /error|warn/,
      hostname: "WS01",
      iocsHave: ["sha256:e3b0c44"],
    }, parseLogLine);

  await check("Carbon Black Cloud alert",
    JSON.stringify({
      type: "CB_ANALYTICS",
      org_key: "ORG123",
      severity: 8,
      reason: "Malware found",
      device_external_ip: "203.0.113.70",
      device_username: "alice",
      threat_id: "thr-1",
      create_time: "2024-06-08T12:00:00Z",
    }),
    {
      parserUsed: /carbon|cb/i,
      level: /error|warn/,
    }, parseLogLine);

  await check("Cloudflare WAF event (NDJSON line)",
    JSON.stringify({
      EdgeStartTimestamp: "2024-06-08T12:00:00Z",
      ClientIP: "203.0.113.99",
      ClientRequestHTTPMethodName: "POST",
      ClientRequestPath: "/wp-login.php",
      ClientCountry: "RU",
      EdgeResponseStatus: 403,
      WAFRuleID: "100000",
      WAFAction: "block",
    }),
    {
      sourceIp: "203.0.113.99",
      level: /warn|info/,
    }, parseLogLine);

  await check("GitHub audit log entry",
    JSON.stringify({
      "@timestamp": 1717459200000,
      action: "team.add_member",
      actor: "alice",
      actor_ip: "203.0.113.30",
      org: "acme",
      user: "bob",
      repo: "acme/secrets-repo",
    }),
    {
      parserUsed: /github/i,
      sourceIp: "203.0.113.30",
      user: "alice",
      messageHas: ["team.add_member"],
    }, parseLogLine);

  await check("Slack audit log entry",
    JSON.stringify({
      id: "0123abc",
      date_create: 1717459200,
      action: "user_login_failed",
      actor: { type: "user", user: { name: "alice", email: "alice@corp.com" } },
      entity: { type: "workspace", workspace: { id: "T123", name: "acme" } },
      context: { ip_address: "203.0.113.30", user_agent: "Mozilla/5.0" },
    }),
    {
      parserUsed: /slack/i,
      sourceIp: "203.0.113.30",
      level: /warn/,
    }, parseLogLine);

  await check("Atlassian Jira Cloud audit",
    JSON.stringify({
      id: "audit-1",
      authorAccountId: "acc-1",
      authorKey: "alice",
      created: "2024-06-08T12:00:00Z",
      summary: "User permissions changed",
      category: "permissions",
      eventSource: "USER",
      remoteAddress: "203.0.113.30",
    }),
    {
      sourceIp: "203.0.113.30",
    }, parseLogLine);

  // ── VPN ──────────────────────────────────────────────────────────────────
  section("VPN");

  await check("OpenVPN connect",
    "Mon Jun  8 12:00:00 2024 alice/203.0.113.40:54321 TLS: Initial packet from [AF_INET]203.0.113.40:54321, sid=abcd1234",
    {
      parserUsed: /openvpn/,
      sourceIp: "203.0.113.40",
    }, parseLogLine);

  await check("WireGuard handshake",
    "Jun  8 12:00:00 wg-host wireguard: peer abcd1234... handshake completed for peer 10.10.10.5:51820",
    {
      parserUsed: /wireguard/,
    }, parseLogLine);

  // ── Mail security ───────────────────────────────────────────────────────
  section("Mail security");

  await check("Mimecast Awareness log",
    JSON.stringify({
      aCode: "abc123",
      acCode: "ac-1",
      heldReason: "TooManyAttachments",
      senderAddress: "attacker@evil.com",
      recipientAddress: "victim@corp.com",
      subject: "Urgent invoice",
      route: "internal-to-external",
      datetime: "2024-06-08T12:00:00Z",
    }),
    {
      parserUsed: "mimecast",
    }, parseLogLine);

  await check("Postfix delivery reject",
    "Jun  8 12:00:00 mail1 postfix/smtpd[1234]: NOQUEUE: reject: RCPT from unknown[203.0.113.42]: 550 5.1.1 <nope@corp.com>: Recipient address rejected: User unknown",
    {
      parserUsed: /postfix/,
      sourceIp: "203.0.113.42",
    }, parseLogLine);

  // ── PAM / Privileged access management ─────────────────────────────────
  section("PAM / Privileged Access");

  await check("Linux auditd execve",
    'type=EXECVE msg=audit(1717459200.123:456): argc=3 a0="cat" a1="/etc/shadow" a2="-n"',
    {
      parserUsed: /auditd|execve/,
      messageHas: ["shadow"],
    }, parseLogLine);

  await check("Linux PAM session opened",
    "Jun  8 12:00:00 host1 sshd[1234]: pam_unix(sshd:session): session opened for user alice by (uid=0)",
    {
      parserUsed: /authlog|pam|sshd|syslog/,
      user: "alice",
    }, parseLogLine);

  // ── Web proxy ───────────────────────────────────────────────────────────
  section("Web Proxy / DLP / WAF");

  await check("Squid access log",
    "1717459200.123 215 10.0.0.5 TCP_DENIED/403 1234 GET http://malware.test/x.exe alice DIRECT/203.0.113.40 text/html",
    {
      parserUsed: /squid/,
      sourceIp: "10.0.0.5",
      level: /warn/,
    }, parseLogLine);

  await check("Zscaler ZIA access log (JSON)",
    JSON.stringify({
      datetime: "2024-06-08T12:00:00Z",
      ClientIP: "10.0.0.5",
      ServerIP: "203.0.113.50",
      User: "alice@corp.com",
      URL: "https://malware.test/x.exe",
      Action: "Blocked",
      Reason: "MalwareDetected",
      vendor: "zscaler",
    }),
    {
      parserUsed: /zscaler/i,
      sourceIp: "10.0.0.5",
    }, parseLogLine);

  await check("ModSecurity WAF alert in Apache error log",
    `[Sat Jun 08 12:00:00.123 2024] [security2:error] [pid 1234] [client 203.0.113.42] ModSecurity: Access denied with code 403 (phase 2). Pattern match "(?i)select.*from.*information_schema" at REQUEST_URI. [file "/etc/modsecurity/rules.conf"] [line "10"] [id "200001"] [msg "SQL Injection Attempt"] [data "select * from information_schema.tables"]`,
    {
      level: /warn|error/,
      sourceIp: "203.0.113.42",
    }, parseLogLine);

  // ── NetFlow / Flow ─────────────────────────────────────────────────────
  section("Flow records");

  await check("Elastic ECS network flow",
    JSON.stringify({
      "@timestamp": "2024-06-08T12:00:00Z",
      event: { category: "network", outcome: "success" },
      source: { ip: "10.0.0.1", port: 12345, bytes: 5000 },
      destination: { ip: "8.8.8.8", port: 53, bytes: 100 },
      network: { transport: "udp", direction: "outbound" },
      message: "flow",
    }),
    {
      parserUsed: /elastic|ecs/i,
      sourceIp: "10.0.0.1",
      destinationIp: "8.8.8.8",
    }, parseLogLine);

  // ── Container runtime ──────────────────────────────────────────────────
  section("Container runtime");

  await check("Docker daemon log",
    "Jun  8 12:00:00 docker-host dockerd[1234]: time=\"2024-06-08T12:00:00Z\" level=warning msg=\"container starting with insecure options\" container=abc123 image=alpine:latest",
    {
      level: /warn|info/,
    }, parseLogLine);

  await check("Falco runtime alert",
    JSON.stringify({
      output: "12:00:00.123456789: Notice Privileged container started (user=root container=cont-1 image=alpine:latest)",
      priority: "Notice",
      rule: "Privileged container started",
      time: "2024-06-08T12:00:00Z",
      output_fields: { "user.name": "root", "container.id": "cont-1", "container.image.repository": "alpine" },
    }),
    {
      parserUsed: /falco/i,
    }, parseLogLine);

  // ── Generic JSON shapes (regression guards) ────────────────────────────
  section("Regression guards");

  await check("Empty line",
    "",
    {
      parserUsed: "empty",
    }, parseLogLine);

  await check("RFC 5424 syslog (no payload)",
    "<134>1 2024-06-08T12:00:00Z host1 sshd 1234 - - User login from 1.2.3.4",
    {
      parserUsed: /sshd|authlog|syslog/,
    }, parseLogLine);

  // ── Detection-engineering field surface (`fields` map) ─────────────────
  // Verifies the centralized post-parse extractor surfaces eventId /
  // processName / commandLine / parentProcess / httpStatus / httpMethod /
  // requestUrl / userAgent / fileName / filePath / targetUser /
  // mitreTechniqueId uniformly across vendor families. Correlation rules
  // and BLADE can pivot on these without each parser plumbing them.
  section("Detection-engineering fields surface");

  await check("Windows 4624 surfaces EventID + LogonType + TargetUser",
    "MSWinEventLog 1 Security 12345 Mon Jun 08 12:00:00 2024 4624 Microsoft-Windows-Security-Auditing N/A Success Audit web01.corp Logon EventID=4624 LogonType=3 TargetUserName=alice TargetDomainName=CORP SubjectUserName=SYSTEM",
    {
      fieldsHave: { eventId: 4624, logonType: 3, targetUser: "alice" },
    }, parseLogLine);

  await check("Sysmon EventID 1 surfaces processName + commandLine + parentProcess + mitreTechniqueId",
    'EventID=1 Image=C:\\Windows\\System32\\powershell.exe CommandLine="powershell.exe -enc JABzAD0A" ParentImage=C:\\Windows\\System32\\cmd.exe Technique=T1059.001',
    {
      fieldsHave: {
        eventId: 1,
        processName: /powershell\.exe/,
        commandLine: /-enc/,
        parentProcess: /cmd\.exe/,
        mitreTechniqueId: "T1059.001",
      },
    }, parseLogLine);

  await check("Apache combined-log surfaces httpMethod + httpStatus + userAgent",
    '10.0.0.5 - alice [08/Jun/2024:12:00:00 +0000] "GET /admin/users HTTP/1.1" 401 234 "https://corp.com/" "Mozilla/5.0 (Windows NT 10.0)"',
    {
      fieldsHave: {
        httpMethod: "GET",
        httpStatus: 401,
        userAgent: /Mozilla/,
      },
    }, parseLogLine);

  await check("CrowdStrike Falcon surfaces fileName + processName via fields",
    JSON.stringify({
      metadata: { eventType: "DetectionSummaryEvent" },
      event: { ComputerName: "WS01", FileName: "evil.exe", CommandLine: "evil.exe --c2 attacker.com", Technique: "T1059" },
    }),
    {
      fieldsHave: { fileName: /evil\.exe/, commandLine: /--c2/, mitreTechniqueId: "T1059" },
    }, parseLogLine);

  await check("Cloudflare WAF surfaces httpMethod + httpStatus + requestUrl",
    JSON.stringify({
      EdgeStartTimestamp: "2024-06-08T12:00:00Z",
      ClientIP: "203.0.113.99",
      ClientRequestHTTPMethodName: "POST",
      ClientRequestPath: "/wp-login.php",
      EdgeResponseStatus: 403,
    }),
    {
      fieldsHave: {
        httpMethod: "POST",
        httpStatus: 403,
        requestUrl: /wp-login/,
      },
    }, parseLogLine);

  await check("IIS W3C log surfaces httpMethod + httpStatus + userAgent",
    '2024-06-08 12:00:00 10.0.0.5 GET /admin/users - 443 alice 203.0.113.40 Mozilla/5.0+(Windows+NT+10.0) - 401 0 0 250',
    {
      fieldsHave: { httpMethod: "GET", httpStatus: 401 },
    }, parseLogLine);

  await check("Sysmon ProcessAccess (EventID 10) surfaces processName + targetUser",
    'EventID=10 SourceImage=C:\\Windows\\System32\\lsass.exe TargetImage=C:\\evil.exe GrantedAccess=0x1410 TargetUserName=SYSTEM Technique=T1003.001',
    {
      fieldsHave: { eventId: 10, targetUser: "SYSTEM", mitreTechniqueId: "T1003.001" },
    }, parseLogLine);

  await check("Linux auditd EXECVE surfaces commandLine",
    'type=EXECVE msg=audit(1717459200.123:456): argc=3 a0="cat" a1="/etc/shadow" a2="-n" CommandLine="cat /etc/shadow -n"',
    {
      fieldsHave: { commandLine: /cat \/etc\/shadow/ },
    }, parseLogLine);

  await check("Nginx access-log surfaces httpMethod + httpStatus",
    '203.0.113.10 - - [08/Jun/2024:12:00:00 +0000] "POST /api/login HTTP/1.1" 401 23 "-" "curl/7.79.1"',
    {
      fieldsHave: { httpMethod: "POST", httpStatus: 401, userAgent: /curl/ },
    }, parseLogLine);

  await check("Vendor JSON with outcome field surfaces outcome",
    JSON.stringify({
      vendor: "okta",
      eventType: "user.authentication.auth_via_mfa",
      actor: { alternateId: "alice@corp.com" },
      outcome: { result: "FAILURE" },
      client: { ipAddress: "203.0.113.30" },
    }),
    {
      fieldsHave: { outcome: "failure" },
    }, parseLogLine);

  // ── ReDoS / parse-cost guard ───────────────────────────────────────────────
  // A single log line with a huge delimiter-free token used to drive the vendor
  // key=value extractors quadratic (~3 s/line on the single-threaded ingest
  // loop). The guard must route such lines to raw quickly instead of parsing.
  section("DoS guard (oversized unbroken token)");
  {
    const evil = "primaryUsername=x " + "a".repeat(64000); // pulse-secure detector then a 64k run
    const t0 = process.hrtime.bigint();
    const r = parseLogLine(evil) ?? {};
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    ok(ms < 250, `oversized-token line parses in <250ms (was ~3000ms) — took ${ms.toFixed(0)}ms`);
    ok(r.parserUsed === "raw-oversized-token", `oversized-token line routed to raw guard (got ${r.parserUsed})`);
    ok(!!r.message && r.message.length > 1000, "oversized-token line message preserved (not dropped)");
    const legit = parseLogLine("cert=" + "A".repeat(1500) + " user=svc host=web01") ?? {};
    ok(legit.parserUsed !== "raw-oversized-token", "legit line with a 1.5k field is NOT mis-routed to the guard");
  }

  // ── Summary ──────────────────────────────────────────────────────────────
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failures.length > 0) {
    console.log("\nFailures (each is a real field-capture gap):");
    failures.forEach(f => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ All parsers capture the canonical security fields");
}

main().catch(err => { console.error("crash:", err); process.exit(2); });
