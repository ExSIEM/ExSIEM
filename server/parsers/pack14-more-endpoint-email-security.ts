// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack14-more-endpoint-email-security).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { _kvqLoose, NormalizedLog, _hashIocs, _isJsonDoc, _lokiEmbeddedPeers, extractHashIocs, hostOnly, safeIp, safePort, safeProto, safeUser, vendorTime } from "./common";


// ── Batch 27 — More Endpoint & Email Security (Harfanglab, Cynet, Blackpoint, CP Harmony, Sublime, Cofense, Ironscales, Sekoia) ──

// Harfanglab EDR agent syslog event
//   harfanglab: agent_id=... hostname=... rule_name=... process_name=... threat_score=...
export function parseHarfanglab(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/harfanglab|HarfangLab|harfang/i.test(line)) return null;
  if (!/agent_id=|rule_name=|threat_score=|process_name=/i.test(line)) return null;
  const ruleName = _kvqLoose(line, "rule_name");
  const hostname = line.match(/\bhostname[=:\s]+([^\s,;]+)/i)?.[1];
  const processName = line.match(/\bprocess_name[=:\s]+([^\s,;]+)/i)?.[1];
  const score = line.match(/\bthreat_score[=:\s]+([\d.]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;]+)/i)?.[1] ?? "detected";
  const user = line.match(/\b(?:username|user_name|user)[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src_ip|source_ip|local_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const level = /blocked|killed/i.test(status) ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "harfanglab",
    level,
    category: "endpoint",
    message: `HarfangLab EDR: ${ruleName ?? "unknown rule"} on ${hostname ?? "unknown host"} [${processName ?? ""}] score=${score ?? "?"}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    hostname,
    action: status,
    rawLine: line,
    parserUsed: "harfanglab",
  };
}

// Cynet 360 autonomous breach protection syslog alert
//   cynet: alert_type=... host=... threat_name=... status=... severity=...
export function parseCynet360(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cynet|Cynet/i.test(line)) return null;
  if (!/alert_type=|threat_name=|cynet_id=|endpoint_name=/i.test(line)) return null;
  const alertType = line.match(/\balert_type[=:\s]+([^\s,;]+)/i)?.[1];
  const threatName = line.match(/\bthreat_name[=:\s]+([^\s,;]+)/i)?.[1];
  const endpoint = line.match(/\b(?:endpoint_name|host|hostname)[=:\s]+([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src_ip|source_ip|ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const user = line.match(/\b(?:username|user)[=:\s]+([^\s,;]+)/i)?.[1];
  const level = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "cynet-360",
    level,
    category: "endpoint",
    message: `Cynet 360: ${alertType ?? "alert"} — ${threatName ?? "unknown threat"} on ${endpoint ?? "unknown"}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    hostname: endpoint,
    action: status,
    rawLine: line,
    parserUsed: "cynet-360",
  };
}

// Blackpoint Cyber MDR syslog alert
//   blackpoint: incident_id=... threat_type=... endpoint=... status=... severity=...
export function parseBlackpointCyber(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/blackpoint|Blackpoint/i.test(line)) return null;
  if (!/incident_id=|threat_type=|endpoint=|blackpoint_id=/i.test(line)) return null;
  const incidentId = line.match(/\b(?:incident_id|blackpoint_id)[=:\s]+([^\s,;]+)/i)?.[1];
  const threatType = line.match(/\bthreat_type[=:\s]+([^\s,;]+)/i)?.[1];
  const endpoint = line.match(/\bendpoint[=:\s]+([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src_ip|ip_address|host_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const level = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "blackpoint-cyber",
    level,
    category: "endpoint",
    message: `Blackpoint Cyber MDR: ${threatType ?? "incident"} [${incidentId ?? "?"}] on ${endpoint ?? "unknown"}`,
    sourceIp: safeIp(srcIp),
    hostname: endpoint,
    action: status,
    rawLine: line,
    parserUsed: "blackpoint-cyber",
  };
}

// Check Point Harmony Endpoint (SandBlast Agent) syslog alert
//   cp_harmony: blade=ThreatEmulation|AntiBot|AntiVirus severity=... protection_name=... host=...
export function parseCheckPointHarmony(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/harmony.*endpoint|Harmony.*Endpoint|SandBlast.*Agent|check.*point.*harmony|checkpoint.*harmony/i.test(line)) return null;
  if (!/blade=|protection_name=|confidence_level=|malware_action=/i.test(line)) return null;
  const blade = line.match(/\bblade[=:\s]+([^\s,;]+)/i)?.[1];
  const protection = line.match(/\bprotection_name[=:\s]+([^\s,;"]+)/i)?.[1];
  const host = line.match(/\b(?:host|hostname|endpoint)[=:\s]+([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\b(?:action|malware_action)[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:src|src_ip|source_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const user = line.match(/\b(?:user|username|src_user)[=:\s]+([^\s,;]+)/i)?.[1];
  const level = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "checkpoint-harmony-endpoint",
    level,
    category: "endpoint",
    message: `CP Harmony Endpoint [${blade ?? "unknown blade"}]: ${protection ?? "unknown"} on ${host ?? "unknown"}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    hostname: host,
    action,
    rawLine: line,
    parserUsed: "checkpoint-harmony-endpoint",
  };
}

// Sublime Security email platform syslog alert
//   sublime: message_id=... rule=... action=... from=... to=...
export function parseSublimeSecurity(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/sublime.*security|Sublime.*Security|sublimesecurity/i.test(line)) return null;
  if (!/message_id=|rule=|from_address=|sublime_score=/i.test(line)) return null;
  const rule = _kvqLoose(line, "rule");
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const from = line.match(/\b(?:from_address|from|sender)[=:\s]+([^\s,;]+)/i)?.[1];
  const to = line.match(/\b(?:to_address|to|recipient)[=:\s]+([^\s,;]+)/i)?.[1];
  const score = line.match(/\bsublime_score[=:\s]+([\d.]+)/i)?.[1];
  const msgId = _kvqLoose(line, "message_id");
  const level = /block|quarantine/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "sublime-security",
    level,
    category: "email",
    message: `Sublime Security: rule=${rule ?? "?"} action=${action ?? "?"} from=${from ?? "?"} to=${to ?? "?"} score=${score ?? "?"}`,
    // The RECIPIENT is the party inside the organisation. This is a verdict on a
    // message the product judged malicious, so its sender is the adversary — one
    // corpus record is `from_address=alerts@paypa1.com`, a PayPal lookalike, on a
    // Credential_Phishing rule. `to` was already being extracted and printed and
    // then dropped, so every groupBy-user rule counted the attacker as a
    // principal of the tenant and the mailbox that was actually targeted
    // appeared nowhere.
    user: safeUser(to),
    ...(from ? { fields: { senderAddress: String(from).slice(0, 320) } } : {}),
    action,
    rawLine: line,
    parserUsed: "sublime-security",
  };
}

// Cofense Phishing Intelligence / Triage syslog report
//   cofense: report_id=... category=... reporter=... subject=... threat_type=...
export function parseCofense(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cofense|Cofense|PhishMe/i.test(line)) return null;
  if (!/report_id=|threat_type=|reporter=|phish_score=/i.test(line)) return null;
  const reportId = line.match(/\breport_id[=:\s]+([^\s,;]+)/i)?.[1];
  const threatType = line.match(/\bthreat_type[=:\s]+([^\s,;]+)/i)?.[1];
  const category = line.match(/\bcategory[=:\s]+([^\s,;]+)/i)?.[1];
  const reporter = line.match(/\breporter[=:\s]+([^\s,;]+)/i)?.[1];
  const subject = line.match(/\bsubject[=:\s]+"?([^";,]+)"?/i)?.[1];
  const score = line.match(/\bphish_score[=:\s]+([\d.]+)/i)?.[1];
  const level = /malicious|phishing/i.test(category ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "cofense",
    level,
    category: "email",
    // The guard admits a line carrying any ONE of report_id/threat_type/
    // reporter/phish_score, so the other three routinely rendered as `?` —
    // `subject="?"` in particular reads as a phishing report whose subject
    // line is literally a question mark.
    message: [
      `Cofense: ${threatType ?? "report"}`,
      reportId ? `[${reportId}]` : "",
      reporter ? `reporter=${reporter}` : "",
      subject ? `subject="${subject}"` : "",
      score !== undefined ? `score=${score}` : "",
    ].filter(Boolean).join(" "),
    user: safeUser(reporter),
    action: category,
    rawLine: line,
    parserUsed: "cofense",
  };
}

// Ironscales anti-phishing platform syslog incident
//   ironscales: incident_id=... threat_type=... mailbox=... status=... severity=...
export function parseIronscales(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ironscales|IRONSCALES/i.test(line)) return null;
  if (!/incident_id=|threat_type=|mailbox=|ironscales_id=/i.test(line)) return null;
  const incidentId = line.match(/\b(?:incident_id|ironscales_id)[=:\s]+([^\s,;]+)/i)?.[1];
  const threatType = line.match(/\bthreat_type[=:\s]+([^\s,;]+)/i)?.[1];
  const mailbox = line.match(/\b(?:mailbox|recipient)[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+([^\s,;]+)/i)?.[1];
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "ironscales",
    level,
    category: "email",
    message: `Ironscales: ${threatType ?? "incident"} [${incidentId ?? "?"}] mailbox=${mailbox ?? "?"}`,
    user: safeUser(mailbox),
    action: status,
    rawLine: line,
    parserUsed: "ironscales",
  };
}

// Sekoia.io XDR/SIEM intelligence center syslog alert
//   sekoia: rule_uuid=... severity=... name=... source_ip=... intake_key=...
export function parseSekoiaIO(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/sekoia|Sekoia/i.test(line)) return null;
  if (!/rule_uuid=|intake_key=|sekoiaio|sekoia\.io/i.test(line)) return null;
  const ruleName = _kvqLoose(line, "rule_name", "name");
  const severity = line.match(/\bseverity[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\b(?:source_ip|src_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const dstIp = line.match(/\b(?:destination_ip|dst_ip)[=:\s]+([\d.a-fA-F:]+)/i)?.[1];
  const user = line.match(/\b(?:user|username)[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const level = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "sekoia-io",
    level,
    category: "siem",
    message: `Sekoia.io XDR: ${ruleName ?? "alert"} severity=${severity ?? "?"}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    user: safeUser(user),
    action,
    rawLine: line,
    parserUsed: "sekoia-io",
  };
}

// ── Batch 25 text parsers ─────────────────────────────────────────────────────

// GCP Cloud Armor WAF syslog (httpRequest + securityPolicy in Cloud Logging text export)
//   GCP Cloud Armor: securityPolicy=... outcomeReason=DENY|ALLOW adaptiveProtection=...
export function parseGCPCloudArmor(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cloud.*armor|CloudArmor|securityPolicy.*DENY|securityPolicy.*ALLOW/i.test(line)) return null;
  if (!/securityPolicy=|outcomeReason=|previewAction=|enforcedEdgeSecurityPolicy/i.test(line)) return null;
  const policy = _kvqLoose(line, "securityPolicy");
  const reason = line.match(/\boutcomeReason[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bcallerIp[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bsrcIp[=:\s]+([\d.]+)/i)?.[1];
  const isDeny = /DENY|block/i.test(reason || line);
  return {
    timestamp: new Date(),
    source: "gcp-cloud-armor",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[GCP Cloud Armor] policy=${policy || ""} reason=${reason || ""} src=${srcIp || ""}`,
    sourceIp: safeIp(srcIp),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "gcp-cloud-armor",
  };
}

// GCP Cloud Load Balancer access log (text export)
//   GCP LB: statusCode=200 method=GET url=... latency=... remoteIp=... userAgent=...
export function parseGCPLoadBalancer(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/gcp.*loadbalanc|gcp.*lb|cloud.*load.*balanc|httpRequest.*statusCode|forwarding.*rule/i.test(line)) return null;
  if (!/statusCode=|remoteIp=|method=|urlPath=|latency=/i.test(line)) return null;
  const status = line.match(/\bstatusCode[=:\s]+(\d+)/i)?.[1];
  const method = line.match(/\bmethod[=:\s]+([A-Z]+)/i)?.[1];
  const srcIp = line.match(/\bremoteIp[=:\s]+([\d.]+)/i)?.[1];
  const url = _kvqLoose(line, "urlPath");
  const statusNum = parseInt(status || "0");
  const isError = statusNum >= 400;
  return {
    timestamp: new Date(),
    source: "gcp-load-balancer",
    level: statusNum >= 500 ? "error" : isError ? "warn" : "info",
    category: "network",
    message: `[GCP LB] ${method || ""} ${url || ""} status=${status || ""} src=${srcIp || ""}`,
    sourceIp: safeIp(srcIp),
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "gcp-load-balancer",
  };
}

// MongoDB audit log syslog (mongod audit log text format)
//   mongod: atype=authenticate result=0 param={"user":"...","db":"admin","mechanism":"SCRAM-SHA-256"}
export function parseMongoDBSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/mongod|MongoDB|mongos/i.test(line)) return null;
  if (!/atype=|"atype":|authenticate|createCollection|dropDatabase|find|update|delete.*"db":/i.test(line)) return null;
  const atype = line.match(/\batype[=:\s]+"?([^"\s,;]+)"?/i)?.[1];
  const user = line.match(/"user"[:\s]+"([^"]+)"/i)?.[1];
  const db = line.match(/"db"[:\s]+"([^"]+)"/i)?.[1];
  const result = line.match(/\bresult[=:\s]+(\d+)/i)?.[1];
  const isFailure = result !== "0" && result !== undefined;
  return {
    timestamp: new Date(),
    source: "mongodb",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: `[MongoDB] atype=${atype || ""} user=${user || ""} db=${db || ""} result=${result || "0"}`,
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "mongodb-syslog",
  };
}

// MySQL Enterprise Audit syslog (mysql-audit.log text format)
//   mysql: [Audit] user@host querytext="..." status=0|1 timestamp=...
//   mysqld: 2024-01-01T12:00:00Z ... [Note] [MY-011292] [Server] ... Execution of event ...
export function parseMySQLAudit(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // MariaDB's server_audit plugin (also shipped for MySQL) — one CSV row per event:
  //   20260702 11:00:00,db01,root,203.0.113.7,4411,0,FAILED_CONNECT,,,1045
  //   time, server, user, client, connection id, query id, operation, database, object, return code
  // The scan below looks for `user=` / `@host`, neither of which a CSV row has,
  // so a failed root login from an outside address had no account and no source.
  const sa = line.match(/(\d{4})(\d{2})(\d{2}) (\d{2}):(\d{2}):(\d{2}),([^,]*),([^,]*),([^,]*),(\d+),(\d+),(FAILED_CONNECT|PROXY_CONNECT|CONNECT|DISCONNECT|QUERY|READ|WRITE|CREATE|ALTER|RENAME|DROP),([^,]*),(.*),(\d+)\s*$/);
  if (sa) {
    const [, y, mo, d, h, mi, se, server, user, host, , , op, db, object, rc] = sa;
    const failed = op === "FAILED_CONNECT" || rc !== "0";
    const isConn = /CONNECT/.test(op);
    const obj = object.replace(/^'|'$/g, "");
    return {
      // No zone on the row; read as UTC like every other zoneless vendor time.
      timestamp: new Date(Date.UTC(+y, +mo - 1, +d, +h, +mi, +se)),
      source: "mysql",
      level: op === "FAILED_CONNECT" ? "warn" : failed ? "warn" : /^(DROP|ALTER|RENAME)$/.test(op) ? "warn" : "info",
      category: isConn ? "authentication" : "database",
      message: [`[MySQL Audit] ${op}`, user || host ? `user=${user || ""}@${host || ""}` : "", db ? `db=${db}` : "", obj ? `object="${obj.slice(0, 200)}"` : "", `rc=${rc}`].filter(Boolean).join(" "),
      user: safeUser(user),
      sourceIp: safeIp(host),
      hostname: server || undefined,
      action: op === "FAILED_CONNECT" ? "login_failed" : op === "CONNECT" || op === "PROXY_CONNECT" ? "login" : op === "DISCONNECT" ? "logout" : op.toLowerCase(),
      fields: {
        returnCode: Number(rc),
        ...(op !== "DISCONNECT" ? { outcome: failed ? "failure" : "success" } : {}),
        ...(db ? { database: db.slice(0, 128) } : {}),
        ...(obj && !isConn ? { statement: obj.slice(0, 400) } : {}),
        ...(host && !safeIp(host) ? { clientHost: host.slice(0, 253) } : {}),
      },
      rawLine: line,
      parserUsed: "mysql-audit",
    };
  }
  if (!/mysql|MySQL/i.test(line)) return null;
  if (!/\[Audit\]|\[Note\]|\[Warning\]|\[Error\]|audit_log|querytext=|CONNECT|QUERY|TABLE|FAILED CONNECTION/i.test(line)) return null;
  const user = line.match(/user[=@:\s]+([^\s@\[\],;]+)/i)?.[1];
  // Both spellings. The `@host` form covers `'root'@'203.0.113.9'`, but MySQL
  // writes its aborted-connection records as `user: 'appuser' host:
  // '203.0.113.9'` with no `@` at all, so the client on a dropped session was
  // read as nothing. Quotes are stripped because the server writes them.
  const host = (line.match(/@'?([^\s'\[\],;]+)/)?.[1]
    ?? line.match(/\bhost:?\s*'([^']+)'/i)?.[1]
    ?? line.match(/\bhost[=:]\s*([^\s'\[\],;]+)/i)?.[1])?.replace(/^'|'$/g, "");
  const query = line.match(/querytext="([^"]{0,200})"/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(\d+)/i)?.[1];
  const isFailure = /\[Error\]|\[Warning\]|FAILED|status=1/i.test(line) || (status && status !== "0");
  return {
    timestamp: new Date(),
    source: "mysql",
    level: /\[Error\]|FAILED/i.test(line) ? "error" : isFailure ? "warn" : "info",
    category: "database",
    // `user=@` was being composed on every record that names neither — MySQL's
    // general query log carries the account on the CONNECT line only, not on each
    // query — and an empty identity asserted in the message is worse than none: it
    // reads as a field that was collected and found blank. Named only when a half of
    // it actually exists.
    message: [`[MySQL Audit]`,
              user || host ? `user=${user || ""}@${host || ""}` : "",
              query ? `query="${query}"` : line.substring(0, 200)]
             .filter(Boolean).join(" "),
    user: safeUser(user),
    // The client was already being read and then rendered into the message
    // ONLY, so a connection from an outside address reached no typed column:
    // nothing could group by source, match it against intel, or answer "which
    // hosts are talking to this database".
    sourceIp: safeIp(host),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "mysql-audit",
  };
}

// PostgreSQL audit log syslog (pgAudit extension / postgresql.log)
//   2024-01-01 12:00:00 UTC [1234] user@db LOG: AUDIT: SESSION,1,1,DDL,CREATE TABLE,...
//   postgres: user db host statement: SELECT ...
// PostgreSQL csvlog is CSV, not the `SEVERITY: message` stderr format, so the
// gate below (which requires a COLON after the severity) never matched it and every
// csvlog line fell through to the raw parser — including the FATAL authentication
// failures, which are the whole reason to collect the log. The columns are fixed
// (PG 13+): 1 log_time, 2 user_name, 3 database_name, 4 pid, 5 connection_from,
// … 12 error_severity, 13 sql_state, 14 message, … 23 application_name.
// Values are RFC-4180 quoted with "" escaping, and the statement column routinely
// contains commas and doubled quotes — splitting on "," corrupts it.
export function _pgCsvSplit(line: string): string[] | null {
  const out: string[] = [];
  let cur = "", i = 0, quoted = false, sawQuote = false;
  while (i < line.length) {
    const c = line[i];
    if (quoted) {
      if (c === '"') {
        if (line[i + 1] === '"') { cur += '"'; i += 2; continue; }
        quoted = false; i++; continue;
      }
      cur += c; i++; continue;
    }
    if (c === '"') { quoted = true; sawQuote = true; i++; continue; }
    if (c === ",") { out.push(cur); cur = ""; i++; continue; }
    cur += c; i++;
  }
  out.push(cur);
  // A csvlog row has ~23 columns and at least one quoted field; anything else is
  // not csvlog and must fall through rather than be mis-split.
  return out.length >= 12 && sawQuote ? out : null;
}

export const _PG_CSV_SEVERITY = /^(?:DEBUG[1-5]|INFO|NOTICE|WARNING|ERROR|LOG|FATAL|PANIC)$/;

export function parsePostgreSQLCsvlog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/.test(line)) return null;
  const f = _pgCsvSplit(line);
  if (!f) return null;
  const severity = (f[11] ?? "").trim();
  if (!_PG_CSV_SEVERITY.test(severity)) return null;
  const user = f[1] || undefined;
  const db = f[2] || undefined;
  const connFrom = f[4] || "";                       // "host:port" or "[local]"
  const ip = connFrom.includes(":") ? connFrom.slice(0, connFrom.lastIndexOf(":")) : undefined;
  const port = connFrom.includes(":") ? connFrom.slice(connFrom.lastIndexOf(":") + 1) : undefined;
  const sqlState = f[12] || undefined;
  const msg = f[13] || "";
  const stmt = f[19] || "";                          // the `query` column
  const isFatal = severity === "FATAL" || severity === "PANIC";
  const isError = severity === "ERROR";
  // 28P01 invalid_password / 28000 invalid_authorization_specification are the
  // authentication failures a brute-force rule counts.
  const isAuthFail = sqlState === "28P01" || sqlState === "28000";
  return {
    timestamp: vendorTime(line.slice(0, 23).replace(" ", "T") + "Z"),
    source: "postgresql",
    level: isFatal ? "error" : isError ? "warn" : /WARNING/.test(severity) ? "warn" : "info",
    category: isAuthFail ? "authentication" : "database",
    message: [`[PostgreSQL] ${severity}`, msg, stmt ? `query=${stmt}` : "",
              db ? `db=${db}` : "", sqlState ? `sqlstate=${sqlState}` : ""]
             .filter(Boolean).join(" ").substring(0, 600),
    sourceIp: safeIp(ip),
    port: safePort(port),
    user: safeUser(user),
    action: isAuthFail ? "deny" : isFatal || isError ? "failed" : "allow",
    rawLine: line,
    parserUsed: "postgresql-csvlog",
  };
}

// pgaudit writes its record as nine CSV fields after `AUDIT: `:
//   AUDIT_TYPE,STATEMENT_ID,SUBSTATEMENT_ID,CLASS,COMMAND,OBJECT_TYPE,OBJECT_NAME,
//   STATEMENT,PARAMETER
// and the last two routinely contain commas and doubled quotes, so splitting on ","
// corrupts exactly the field worth reading. This is `_pgCsvSplit`'s quoting rule with
// csvlog's column count replaced by pgaudit's; the two are deliberately separate
// functions, because loosening the csvlog guard would let pgaudit lines be mis-read
// as csvlog rows.
export function _pgAuditSplit(tail: string): string[] | null {
  const out: string[] = [];
  let cur = "", i = 0, quoted = false;
  while (i < tail.length) {
    const c = tail[i];
    if (quoted) {
      if (c === '"') {
        if (tail[i + 1] === '"') { cur += '"'; i += 2; continue; }
        quoted = false; i++; continue;
      }
      cur += c; i++; continue;
    }
    if (c === '"') { quoted = true; i++; continue; }
    if (c === ",") { out.push(cur); cur = ""; i++; continue; }
    cur += c; i++;
  }
  out.push(cur);
  // Seven is AUDIT_TYPE through OBJECT_NAME: enough to name what was touched. A
  // shorter split is not a pgaudit record and must fall through to the old path
  // rather than be read with the fields off by one.
  return out.length >= 7 ? out : null;
}

export function parsePostgreSQLAudit(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const csv = parsePostgreSQLCsvlog(line);
  if (csv) return csv;
  if (!/postgres|PostgreSQL|psql/i.test(line) && !/AUDIT:\s+(SESSION|OBJECT|STATEMENT|RELATION)/i.test(line)) return null;
  if (!/AUDIT:|LOG:|STATEMENT:|FATAL:|ERROR:/i.test(line)) return null;
  const auditM = line.match(/AUDIT:\s+(\w+),\d+,\d+,(\w+),([^,]+)/i);
  // The usual log_line_prefix (`%m [%p] %q%u@%d %h `) writes the role as
  // `role@database` followed by the client — `app_rw@orders 10.20.4.7(51234)`
  // or `postgres@postgres [local]`. Neither `user=` pattern below sees that,
  // so a pgaudit record named nobody and its message ended "user=".
  const prefixed = line.match(/\]\s+([a-z_][\w.-]{0,62})@([\w.-]{1,63})\s+(?:\[local\]|(\d{1,3}(?:\.\d{1,3}){3})\(\d{1,5}\))\s/i);
  const user = line.match(/\buser[=:\s]+([^\s@,;]+)/i)?.[1] || line.match(/session_user\s*=\s*([^\s,;]+)/i)?.[1] || prefixed?.[1];
  const db = line.match(/\bdatabase[=:\s]+([^\s,;]+)/i)?.[1] || prefixed?.[2];
  const stmt = line.match(/STATEMENT:\s+(.{0,200})/i)?.[1];
  // THE TWO FIELDS THAT SAY WHAT WAS READ were both being thrown away. The old
  // message was composed as `audit=SESSION type=READ object=SELECT`, where `object`
  // held pgaudit's COMMAND — so the OBJECT_NAME (`public.cardholder_data`) and the
  // STATEMENT (the SQL itself) never reached the record. Measured on a real pgaudit
  // line reading twenty thousand rows out of a cardholder table, the composed message
  // named no table and no query: two rules fired, both off the raw line, and the alert
  // a responder opened said a SELECT had happened somewhere. `STATEMENT:` is a
  // different postgres log line entirely, which is why the old `stmt` read found
  // nothing here.
  const auditFields = auditM ? _pgAuditSplit(line.slice(line.toUpperCase().indexOf("AUDIT:") + 6).trim()) : null;
  const auditClass = auditFields?.[3]?.trim() || undefined;
  const auditCommand = auditFields?.[4]?.trim() || undefined;
  const auditObject = auditFields?.[6]?.trim() || auditFields?.[5]?.trim() || undefined;
  const auditStatement = auditFields?.[7]?.trim() || undefined;
  const isError = /FATAL|ERROR|FAILED|authentication failed/i.test(line);
  return {
    timestamp: new Date(),
    source: "postgresql",
    level: isError ? "error" : /WARNING/i.test(line) ? "warn" : "info",
    category: "database",
    message: `[PostgreSQL] ${auditM
      ? [`audit=${auditM[1]}`, `type=${auditClass || auditM[2]}`,
         `command=${auditCommand || auditM[3]}`,
         auditObject ? `object=${auditObject}` : "",
         auditStatement ? `query=${auditStatement.substring(0, 300)}` : ""].filter(Boolean).join(" ")
      : stmt || line.substring(0, 200)}${user ? ` user=${user}` : ""}${db && prefixed ? ` db=${db}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(prefixed?.[3]),
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "postgresql-audit",
  };
}

// MSSQL Server Extended Events / Audit syslog (from Windows Event Log or XEL text export)
//   sqlserver: event_name=sql_statement_completed|login|logout statement=... username=... result=...
export function parseMSSQLExtEvents(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/sqlserver|mssql|SQLServer|SQL Server/i.test(line)) return null;
  if (!/event_name=|sql_statement_|audit_login|audit_logout|login_failed|object_permission/i.test(line)) return null;
  const eventName = line.match(/\bevent_name[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\busername[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bserver_principal_name[=:\s]+([^\s,;]+)/i)?.[1];
  const stmt = line.match(/\bstatement[=:\s]+"?([^",;]{0,200})"?/i)?.[1];
  const result = line.match(/\bresult[=:\s]+(\w+)/i)?.[1];
  const srcIp = line.match(/\bclient_app_name[=:\s]+([^\s,;]+)/i)?.[1];
  const isFailure = /fail|denied|error/i.test(result || line);
  return {
    timestamp: new Date(),
    source: "mssql",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: `[MSSQL] event=${eventName || ""} user=${user || ""} ${stmt ? 'stmt="' + stmt + '"' : ""} result=${result || ""}`,
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "mssql-extended-events",
  };
}

// Grafana Loki structured log (LogQL push / query result text line)
//   {job="nginx", instance="server1"} 2024-01-01T12:00:00Z level=error msg="..."
export function parseGrafanaLoki(line: string): NormalizedLog | null {
  // A Loki line legitimately STARTS with '{': the label set ({job="…"}) is
  // brace-delimited but is not JSON. The blanket _isJsonDoc guard used by
  // other text parsers made this one decline its own documented format —
  // every label-set line fell through to the kv-generic fallback. Refine the
  // guard: a JSON document quotes its FIRST KEY (`{"…`); a LogQL label set
  // never does (`{job=`), so only the quoted-first-key shape is declined.
  if (_isJsonDoc(line) && /^\{\s*"/.test(line)) return null;
  if (!/\{[^}]*job="[^"]*"[^}]*\}|\{[^}]*service_name="[^"]*"[^}]*\}/i.test(line)) return null;
  const labelsM = line.match(/^\{([^}]+)\}/);
  if (!labelsM) return null;
  const labels: Record<string, string> = {};
  labelsM[1].replace(/(\w+)="([^"]*)"/g, (_, k, v) => { labels[k] = v; return ""; });
  const message = line.replace(/^\{[^}]+\}\s+\S+\s*/, "").substring(0, 400);
  const level = labels.level || labels.severity || (message.match(/\blevel[=:\s]+(\w+)/i)?.[1] || "info");
  const isError = /error|critical/i.test(level);
  // The token after the label set is the entry's own timestamp — honor it.
  const lokiTs = line.match(/^\{[^}]+\}\s+(\d{4}-\d{2}-\d{2}T[\d:.]+Z?)/)?.[1];
  const lokiTsD = lokiTs ? new Date(lokiTs) : null;
  return {
    timestamp: lokiTsD && !isNaN(lokiTsD.getTime()) ? lokiTsD : new Date(),
    source: "loki",
    level: isError ? "error" : /warn/i.test(level) ? "warn" : "info",
    category: "application",
    message: `[Loki] job=${labels.job || labels.service_name || ""} instance=${labels.instance || ""} ${message}`,
    // `instance` is the scrape target, `<host>:<port>` — the port names an
    // exporter, not a machine. The full label stays in `message`.
    hostname: hostOnly(labels.instance),
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    // Same as the JSON push form: the peers are in the entry text, not the
    // labels. Stump Industries, LLC
    ..._lokiEmbeddedPeers(message),
    application: labels.job || labels.service_name || undefined,
    rawLine: line,
    parserUsed: "grafana-loki",
  };
}

// OpenTelemetry trace span syslog (OTLP text export / collector log)
//   otelcol: traceId=... spanId=... parentSpanId=... name=... status=OK|ERROR duration=...
export function parseOpenTelemetry(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/opentelemetry|otelcol|otlp|OTLP|otel\./i.test(line)) return null;
  if (!/traceId=|spanId=|trace_id|span_id|service\.name/i.test(line)) return null;
  const traceId = line.match(/\btraceId[=:\s]+([a-f0-9]{32})/i)?.[1] || line.match(/\btrace_id[=:\s]+([a-f0-9]{32})/i)?.[1];
  const spanName = line.match(/\bname[=:\s]+"?([^"\s,;]+)"?/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(\w+)/i)?.[1];
  const service = line.match(/\bservice\.name[=:\s]+"?([^"\s,;]+)"?/i)?.[1];
  const isError = /ERROR|UNSET/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "opentelemetry",
    level: isError ? "error" : "info",
    category: "application",
    message: `[OpenTelemetry] service=${service || ""} span=${spanName || ""} traceId=${traceId || ""} status=${status || ""}`,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "opentelemetry",
  };
}

// ── Batch 24 text parsers ─────────────────────────────────────────────────────

// Kaspersky Security Center (KSC) / Kaspersky Endpoint Security syslog
//   KES: host=... event=... severity=... threat=... result=Blocked|Allowed|Cleaned
//   KSC: Computer=... Event=... TaskName=... Description=...
export function parseKaspersky(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/kaspersky|Kaspersky|KES\d*|KSC\d*|KLMS|KATA/i.test(line)) return null;
  if (!/event=|threat=|result=|TaskName=|Computer=|malware|detection/i.test(line)) return null;
  const computer = line.match(/\bComputer[=:\s]+([^\s,;]+)/i)?.[1]
    || line.match(/\bHostname[=:\s]+([^\s,;]+)/i)?.[1]
    || line.match(/\bhost[=:\s]+([^\s,;]+)/i)?.[1];
  const event = line.match(/\bEvent[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bevent[=:\s]+([^\s,;]+)/i)?.[1];
  const threat = line.match(/\bthreat[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bmalware[=:\s]+([^\s,;]+)/i)?.[1];
  const result = line.match(/\bresult[=:\s]+(\w+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const isBlocked = /blocked|quarantine|cleaned|denied/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "kaspersky",
    level: /critical|high/i.test(severity || "") || /malware|ransomware|trojan/i.test(threat || "") ? "error" : "warn",
    category: "threat",
    message: ["[Kaspersky]",
              event ? `event=${event}` : "",
              threat ? `threat="${threat}"` : "",
              computer ? `computer=${computer}` : "",
              result ? `result=${result}` : ""].filter(Boolean).join(" "),
    hostname: computer,
    user: safeUser(line.match(/\bUser[=:\s]+([^\s,;]+)/i)?.[1]),
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "kaspersky",
  };
}

// AWS Macie security finding syslog (CloudWatch Logs text export)
//   AWS Macie: accountId=... region=... type=SensitiveData:S3Object/Multiple severity=HIGH bucket=...
export function parseAWSMacieSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/macie|Macie|SensitiveData.*S3|AWS.*data.*classification/i.test(line)) return null;
  if (!/accountId=|severity=|bucket=|SensitiveData|policyType|classificationJobId/i.test(line)) return null;
  const account = line.match(/\baccountId[=:\s]+([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const bucket = line.match(/\bbucket[=:\s]+([^\s,;]+)/i)?.[1];
  const findingType = line.match(/\btype[=:\s]+([^\s,;]+)/i)?.[1];
  const region = line.match(/\bregion[=:\s]+([^\s,;]+)/i)?.[1];
  const isHigh = /HIGH|CRITICAL/i.test(severity || "");
  return {
    timestamp: new Date(),
    source: "aws-macie",
    level: isHigh ? "error" : "warn",
    category: "cloud",
    message: `[AWS Macie] type=${findingType || ""} severity=${severity || ""} bucket=${bucket || ""} account=${account || ""} region=${region || ""}`,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: line,
    parserUsed: "aws-macie-syslog",
  };
}

// AWS Inspector v2 finding syslog (EventBridge / CloudWatch Logs text)
//   AWSInspector: findingArn=... packageVulnerabilityDetails.cvss=... severity=CRITICAL|HIGH|MEDIUM
export function parseAWSInspectorSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/inspector|Inspector|aws.*inspector/i.test(line)) return null;
  if (!/findingArn=|packageVulnerabilityDetails|cvss|severity=|cve.*inspector/i.test(line)) return null;
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const cvss = line.match(/\bcvssScore[=:\s]+([\d.]+)/i)?.[1];
  const cve = line.match(/\b(CVE-\d{4}-\d+)/i)?.[1];
  const resource = line.match(/\bresourceId[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\binstanceId[=:\s]+([^\s,;]+)/i)?.[1];
  const isHigh = /CRITICAL|HIGH/i.test(severity || "");
  return {
    timestamp: new Date(),
    source: "aws-inspector",
    level: isHigh ? "error" : "warn",
    category: "vulnerability",
    message: `[AWS Inspector] ${cve ? cve + " " : ""}severity=${severity || ""} cvss=${cvss || ""} resource=${resource || ""}`,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: line,
    parserUsed: "aws-inspector-syslog",
  };
}

// AWS Network Firewall stateful/stateless rule action syslog
//   AWSNetworkFirewall: firewall-name=... type=alert|drop src=... dst=... action=PASS|DROP|ALERT
export function parseAWSNetworkFirewallSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/aws.*network.*firewall|AWSNetworkFirewall|Network Firewall/i.test(line)) return null;
  if (!/firewall.name=|type=alert|type=drop|action=PASS|action=DROP/i.test(line)) return null;
  const srcIp = line.match(/\bsrc[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bsrcaddr[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdst[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bdestaddr[=:\s]+([\d.]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const protocol = line.match(/\bproto[=:\s]+(\w+)/i)?.[1];
  const isDeny = /DROP|REJECT|ALERT/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "aws-network-firewall",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[AWS Network Firewall] action=${action || ""} src=${srcIp || ""} dst=${dstIp || ""} proto=${protocol || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "aws-network-firewall-syslog",
  };
}

// Azure Key Vault audit log (diagnostic log text export)
//   AzureKeyVault: operationName=VaultGet|SecretGet|CertificateGet resultType=Success|Failed
//   callerIpAddress=... userId=... resourceId=...
export function parseAzureKeyVault(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/azure.*key.*vault|AzureKeyVault|vaults\/[^/]+\//i.test(line)) return null;
  if (!/operationName=|resultType=|SecretGet|CertificateGet|KeyGet|VaultGet/i.test(line)) return null;
  const operation = line.match(/\boperationName[=:\s]+([^\s,;]+)/i)?.[1];
  const result = line.match(/\bresultType[=:\s]+(\w+)/i)?.[1];
  const srcIp = line.match(/\bcallerIpAddress[=:\s]+([\d.]+)/i)?.[1];
  const user = line.match(/\buserId[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bidentity\.[^\s]*?=([^\s,;]+)/i)?.[1];
  const isFailure = /Failed|Unauthorized|Forbidden/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "azure-key-vault",
    level: isFailure ? "warn" : "info",
    category: "cloud",
    message: `[Azure Key Vault] operation=${operation || ""} result=${result || ""} src=${srcIp || ""} user=${user || ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "azure-key-vault",
  };
}

// Azure Front Door WAF policy syslog
//   AzureFrontDoor-WAF: clientIP=... requestUri=... action=Block|Detect|Allow ruleName=... ruleGroupName=...
export function parseAzureFrontDoor(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/azure.*front.*door|AzureFrontDoor|FrontDoor.*WAF/i.test(line)) return null;
  if (!/action=(Block|Detect|Allow)|clientIP=|ruleName=|trackingReference=/i.test(line)) return null;
  const srcIp = line.match(/\bclientIP[=:\s]+([\d.]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const rule = _kvqLoose(line, "ruleName");
  const uri = line.match(/\brequestUri[=:\s]+([^\s,;]+)/i)?.[1];
  const isBlocked = /block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "azure-front-door",
    level: isBlocked ? "warn" : "info",
    category: "firewall",
    message: `[Azure Front Door WAF] action=${action || ""} src=${srcIp || ""} rule=${rule || ""} uri=${uri || ""}`,
    sourceIp: safeIp(srcIp),
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "azure-front-door",
  };
}

// Cisco Firepower Management Center (FMC) event syslog
//   FMC: Priority=<N> DeviceUUID=... EventType=... Classification=... SrcIP=... DstIP=...
export function parseCiscoFMC(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cisco.*fmc|FirepowerManagement|FMC\b/i.test(line)) return null;
  if (!/DeviceUUID=|EventType=|Classification=|Priority=|SrcIP=|DstIP=/i.test(line)) return null;
  const srcIp = line.match(/\bSrcIP[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bDstIP[=:\s]+([\d.]+)/i)?.[1];
  const eventType = line.match(/\bEventType[=:\s]+([^\s,;]+)/i)?.[1];
  const classification = line.match(/\bClassification[=:\s]+([^\s,;]+)/i)?.[1];
  const priority = line.match(/\bPriority[=:\s]+(\d+)/i)?.[1];
  const action = line.match(/\bAction[=:\s]+([^\s,;]+)/i)?.[1];
  const isThreat = /intrusion|malware|threat|block/i.test(eventType || classification || "");
  return {
    timestamp: new Date(),
    source: "cisco-fmc",
    level: isThreat ? "error" : priority && parseInt(priority) <= 2 ? "warn" : "info",
    category: isThreat ? "threat" : "firewall",
    message: `[Cisco FMC] type=${eventType || ""} classification=${classification || ""} src=${srcIp || ""} dst=${dstIp || ""} action=${action || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: /block|deny|drop/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cisco-fmc",
  };
}

// Amazon CloudFront access log (standard W3C format)
//   date time x-edge-location sc-bytes c-ip cs-method cs-host cs-uri-stem sc-status
//   cs-referer cs-ua cs-query-string x-edge-result-type x-edge-request-id
export function parseCloudFrontAccessLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (/^#/.test(line.trim())) return null;
  const parts = line.split(/\t/);
  if (parts.length < 12) return null;
  const [date, time, edgeLoc, scBytes, clientIp, csMethod, csHost, csUri, scStatus] = parts;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date || "") || !/^\d{2}:\d{2}:\d{2}$/.test(time || "")) return null;
  const status = parseInt(scStatus || "0");
  if (!csHost || !clientIp || !csMethod) return null;
  if (!/^[A-Z]{3,8}$/.test(csMethod)) return null;
  const isError = status >= 400;
  return {
    timestamp: vendorTime(`${date}T${time}Z`),
    source: "cloudfront",
    level: status >= 500 ? "error" : isError ? "warn" : "info",
    category: "network",
    message: `[CloudFront] ${csMethod} ${csHost}${csUri || ""} status=${scStatus || ""} bytes=${scBytes || ""} edge=${edgeLoc || ""}`,
    sourceIp: safeIp(/^\d+\.\d+\.\d+\.\d+$/.test(clientIp || "") ? clientIp : undefined),
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cloudfront",
  };
}

// ── Batch 23 text parsers ─────────────────────────────────────────────────────

// OPNsense (FreeBSD-based open-source firewall/router) filterlog
//   <priority>timestamp hostname filterlog[...]: rule,subrule,anchor,tracker,int,dir,proto,src,dst,sport,dport,flags
export function parseOPNsense(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/opnsense|OPNsense|filterlog/i.test(line)) return null;
  if (!/\bfilterlog\b|ruleset=|in\b.*\bout\b|\bpass\b|\bblock\b/i.test(line)) return null;
  const parts = line.split(",");
  const action = /block/i.test(parts[0] || line) ? "deny" : "allow";
  const protocol = parts[7] || "";
  const srcIp = parts[8] || "";
  const dstIp = parts[9] || "";
  const srcPort = parts[10] || "";
  const dstPort = parts[11] || "";
  const iface = parts[4] || "";
  const isDeny = action === "deny";
  return {
    timestamp: new Date(),
    source: "opnsense",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[OPNsense] action=${action} proto=${protocol} src=${srcIp}:${srcPort} dst=${dstIp}:${dstPort} iface=${iface}`,
    sourceIp: safeIp(/^\d+\.\d+\.\d+\.\d+$/.test(srcIp) ? srcIp : undefined),
    destinationIp: safeIp(/^\d+\.\d+\.\d+\.\d+$/.test(dstIp) ? dstIp : undefined),
    port: safePort(/^\d+$/.test(dstPort) ? parseInt(dstPort) : undefined),
    protocol: safeProto(protocol || undefined),
    action,
    rawLine: line,
    parserUsed: "opnsense",
  };
}

// Stormshield Network Security (NETASQ) syslog
//   id=... time=... fw=... pri=... src=... dst=... srcport=... dstport=... proto=... action=pass|block
export function parseStormshield(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/stormshield|Stormshield|NETASQ|netasq/i.test(line)) return null;
  const kv: Record<string, string> = {};
  line.replace(/(\w+)="([^"]*?)"/g, (_, k, v) => { kv[k] = v; return ""; });
  line.replace(/(\w+)=([^\s"]+)/g, (_, k, v) => { kv[k] = kv[k] || v; return ""; });
  const srcIp = kv.src || kv.srcip;
  const dstIp = kv.dst || kv.dstip;
  const action = kv.action || kv.op || "";
  const isDeny = /block|deny|drop/i.test(action);
  return {
    timestamp: kv.time ? vendorTime(kv.time) : new Date(),
    source: "stormshield",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[Stormshield] action=${action} src=${srcIp || ""} dst=${dstIp || ""} proto=${kv.proto || ""} srcport=${kv.srcport || ""} dstport=${kv.dstport || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(kv.dstport ? parseInt(kv.dstport) : undefined),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "stormshield",
  };
}

// Tufin SecureTrack / SecureChange firewall policy management syslog
//   Tufin: policy_name=... rule_change=... device=... user=... action=approve|deny|create|delete
export function parseTufin(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/tufin|Tufin|SecureTrack|SecureChange/i.test(line)) return null;
  if (!/policy|rule_change=|device=|change_request|ticket/i.test(line)) return null;
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const device = line.match(/\bdevice[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const policy = _kvqLoose(line, "policy_name", "policyname");
  const ticket = line.match(/\bticket[=:\s]+([^\s,;]+)/i)?.[1];
  const isDenied = /deny|reject|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "tufin",
    level: isDenied ? "warn" : "info",
    category: "application",
    message: `[Tufin] action=${action || ""} policy="${policy || ""}" device=${device || ""} user=${user || ""} ticket=${ticket || ""}`,
    user: safeUser(user),
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "tufin",
  };
}

// OpenStack Keystone identity service auth log
//   keystone: User <user> authenticated successfully from <ip>
//   keystone.common.wsgi ERROR ... Unauthorized ...
export function parseOpenStackKeystone(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/keystone|Keystone/i.test(line)) return null;
  if (!/authenticated|Unauthorized|token|user_id|project_id|ERROR|WARNING|audit/i.test(line)) return null;
  const user = line.match(/\buser(?:_id)?\s*[=:]\s*([^\s,;]+)/i)?.[1] || line.match(/User\s+([^\s]+)\s+authenticated/i)?.[1];
  const srcIp = line.match(/from\s+([\d.]+)/i)?.[1] || line.match(/\bclient_ip[=:\s]+([\d.]+)/i)?.[1];
  const isError = /Unauthorized|ERROR|CRITICAL|authentication fail/i.test(line);
  return {
    timestamp: new Date(),
    source: "openstack-keystone",
    level: isError ? "warn" : "info",
    category: "authentication",
    message: `[Keystone] ${line.replace(/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}.*?\s+/, "").substring(0, 300)}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "openstack-keystone",
  };
}

// Proxmox VE (Virtual Environment) cluster syslog
//   pve: cluster: corosync|pveproxy|pvedaemon|pvenetcommit log entries
//   pvedaemon[pid]: user <user>@pve: authentication failure
export function parseProxmoxVE(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/proxmox|Proxmox|pveproxy|pvedaemon|pvenetcommit|pve-manager|corosync.*proxmox/i.test(line)) return null;
  if (!/authentication|task|backup|migration|create|delete|start|stop|shutdown|qemu|lxc/i.test(line)) return null;
  const user = line.match(/user\s+([^\s@]+@\w+)/i)?.[1] || line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1]
    // pvedaemon frames the actor as "<amcguire@pam> starting task ..."
    || line.match(/<([^<>\s]+@[a-z0-9]+)>/i)?.[1];
  const vmId = line.match(/\bvmid[=:\s]+(\d+)/i)?.[1] || line.match(/\bVM\s+(\d+)/i)?.[1];
  const action = line.match(/\btask[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\boperation[=:\s]+([^\s,;]+)/i)?.[1];
  const isError = /authentication failure|error|fail|denied/i.test(line);
  return {
    timestamp: new Date(),
    source: "proxmox",
    level: isError ? "warn" : "info",
    category: "system",
    message: `[Proxmox VE] ${line.substring(0, 300)}`,
    user: safeUser(user),
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "proxmox",
  };
}

// VMware ESXi / vSphere hostd/vpxa syslog
//   hostd: Hostd: verbose ... or vpxa: VpxaHalVmPowerOpHandler ...
//   esxi: <pid> <sev> <daemon>: <message>
export function parseVMwareESXi(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/vmware|esxi|ESXi|hostd|vpxa|vmkernel|vobd|vpxd|vmx\[/i.test(line)) return null;
  if (!/hostd|vpxa|vmkernel|vobd|vpxd|vmx\[|esxcfg|esxcli|esxi/i.test(line)) return null;
  const vm = line.match(/\bvm[:\s]+"([^"]+)"/i)?.[1] || line.match(/\bvmx[=:\s]+([^\s,;]+)/i)?.[1];
  const isError = /error|fail|critical|panic|warning/i.test(line);
  return {
    timestamp: new Date(),
    source: "vmware-esxi",
    level: /error|critical|panic/i.test(line) ? "error" : isError ? "warn" : "info",
    category: "system",
    message: `[VMware ESXi] ${line.substring(0, 300)}`,
    hostname: vm,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "vmware-esxi",
  };
}

// Microsoft Hyper-V / Windows Server virtualization event (from Windows Event Log text export)
//   Hyper-V-Worker event id=... VirtualMachineName=... GuestOSType=... Result=...
export function parseHyperV(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/hyper.?v|Hyper-V|VMMS|VirtualMachine/i.test(line)) return null;
  if (!/VirtualMachineName=|EventID=|vmid=|GuestOS|checkpoint|snapshot|migration|start|stop|fail/i.test(line)) return null;
  const vmName = line.match(/\bVirtualMachineName[=:\s]+([^\s,;]+)/i)?.[1];
  const eventId = line.match(/\bEventID[=:\s]+(\d+)/i)?.[1];
  const result = line.match(/\bResult[=:\s]+(\w+)/i)?.[1];
  const isError = /fail|error|denied/i.test(result || line);
  return {
    timestamp: new Date(),
    source: "hyper-v",
    level: isError ? "error" : "info",
    category: "system",
    message: `[Hyper-V] eventId=${eventId || ""} vm="${vmName || ""}" result=${result || ""} ${line.substring(0, 200)}`,
    hostname: vmName,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "hyper-v",
  };
}

// Cohesity DataProtect backup/recovery platform syslog
//   cohesity: cluster=... policy=... job_name=... status=Success|Failed|Canceled bytes_transferred=...
export function parseCohesity(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cohesity|Cohesity/i.test(line)) return null;
  if (!/job_name=|policy=|backup|recovery|cluster=|status=|protection/i.test(line)) return null;
  const cluster = line.match(/\bcluster[=:\s]+([^\s,;]+)/i)?.[1];
  const job = line.match(/\bjob_?name[=:\s]+([^\s,;]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(\w+)/i)?.[1];
  const policy = _kvqLoose(line, "policy");
  const bytes = line.match(/\bbytes_?transferred[=:\s]+(\d+)/i)?.[1];
  const isFailure = /fail|error|cancel/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "cohesity",
    level: isFailure ? "error" : "info",
    category: "application",
    message: `[Cohesity] job="${job || ""}" status=${status || ""} cluster=${cluster || ""} policy=${policy || ""} bytes=${bytes || ""}`,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cohesity",
  };
}

// ── Batch 22 text parsers ─────────────────────────────────────────────────────

// SELinux AVC denial (audit.log / /var/log/audit/audit.log)
//   type=AVC msg=audit(1704067200.123:456): avc: denied { read } for pid=1234 comm="bash"
//   path="/etc/shadow" dev="sda1" ino=12345 scontext=... tcontext=...
export function parseSELinuxAVC(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/type=AVC/i.test(line) || !/avc:\s+(denied|granted)/i.test(line)) return null;
  const action = line.match(/avc:\s+(denied|granted)/i)?.[1];
  const pid = line.match(/\bpid=(\d+)/)?.[1];
  const comm = line.match(/\bcomm="([^"]+)"/)?.[1] || line.match(/\bcomm=([^\s]+)/)?.[1];
  const path = line.match(/\bpath="([^"]+)"/)?.[1];
  const perm = line.match(/\{\s+([^}]+)\s+\}/)?.[1]?.trim();
  const ts = line.match(/audit\((\d+)\.\d+:\d+\)/)?.[1];
  const isDenied = /denied/i.test(action || "");
  // The confining domain and the target type are the two fields every SELinux
  // denial rule keys on ("httpd_t reading shadow_t"), and neither was emitted —
  // nor was the object class, nor whether the policy was actually enforcing.
  // Without them the message named the process but not what it was denied
  // access TO, so an httpd escape and a routine label mismatch read alike.
  const scontext = line.match(/\bscontext=(\S+)/)?.[1];
  const tcontext = line.match(/\btcontext=(\S+)/)?.[1];
  const tclass = line.match(/\btclass=(\S+)/)?.[1];
  const name = line.match(/\bname="([^"]+)"/)?.[1];
  const permissive = line.match(/\bpermissive=(\d)/)?.[1];
  return {
    timestamp: ts ? vendorTime(parseInt(ts) * 1000) : new Date(),
    source: "selinux",
    level: isDenied ? "warn" : "info",
    category: "system",
    message: [`[SELinux AVC] ${action || "denied"} { ${perm || ""} } comm="${comm || ""}"`,
              path ? `path="${path}"` : name ? `name="${name}"` : "",
              `pid=${pid || ""}`,
              scontext ? `scontext=${scontext}` : "",
              tcontext ? `tcontext=${tcontext}` : "",
              tclass ? `tclass=${tclass}` : "",
              // permissive=1 means the policy LOGGED the denial but allowed it —
              // the opposite operational meaning of an enforced denial.
              permissive === "1" ? "permissive=1 (not enforced)" : ""].filter(Boolean).join(" "),
    action: isDenied ? "deny" : "allow",
    fields: {
      ...(comm ? { processName: comm } : {}),
      ...(path || name ? { filePath: (path || name)!.slice(0, 400) } : {}),
      ...(scontext ? { sourceContext: scontext } : {}),
      ...(tcontext ? { targetContext: tcontext } : {}),
      ...(tclass ? { targetClass: tclass } : {}),
      outcome: isDenied ? "failure" : "success",
    },
    rawLine: line,
    parserUsed: "selinux-avc",
  };
}

// AppArmor syslog denial / audit record
//   kernel: apparmor="DENIED" operation="open" profile="/usr/sbin/apache2" name="/etc/shadow"
//   pid=1234 comm="apache2" requested_mask="r" denied_mask="r" fsuid=33 ouid=0
export function parseAppArmor(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/apparmor=/i.test(line)) return null;
  if (!/"(?:DENIED|AUDIT|ALLOWED)"/i.test(line)) return null;
  const verdict = line.match(/apparmor="(\w+)"/i)?.[1];
  const operation = line.match(/operation="([^"]+)"/i)?.[1];
  const profile = line.match(/profile="([^"]+)"/i)?.[1];
  const name = line.match(/\bname="([^"]+)"/i)?.[1];
  const pid = line.match(/\bpid=(\d+)/)?.[1];
  const isDenied = /DENIED/i.test(verdict || "");
  return {
    timestamp: new Date(),
    source: "apparmor",
    level: isDenied ? "warn" : "info",
    category: "system",
    message: `[AppArmor] ${verdict || "DENIED"} operation="${operation || ""}" profile="${profile || ""}" name="${name || ""}" pid=${pid || ""}`,
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "apparmor",
  };
}

// Microsoft Windows DNS Server debug/analytical log (text export)
//   DNS Server log: PACKET client=<ip> query=<name> type=A result=NOERROR|NXDOMAIN|SERVFAIL
export function parseMicrosoftDNS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bDNS\b.*\bServer\b|W-DNS|microsoft.*dns/i.test(line)) return null;
  if (!/PACKET|query=|QNAME|NXDOMAIN|SERVFAIL|NOERROR|QueryLogging/i.test(line)) return null;
  const clientIp = line.match(/client[=:\s]+([\d.]+)/i)?.[1] || line.match(/ClientIP[=:\s]+([\d.]+)/i)?.[1];
  const query = line.match(/\bquery[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bQNAME[=:\s]+([^\s,;]+)/i)?.[1];
  const result = line.match(/\bresult[=:\s]+(\w+)/i)?.[1] || line.match(/\b(NXDOMAIN|SERVFAIL|NOERROR|REFUSED)\b/i)?.[1];
  const isError = /NXDOMAIN|SERVFAIL|REFUSED|FORMERR/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "microsoft-dns",
    level: isError ? "warn" : "info",
    category: "dns",
    message: `[MS DNS] client=${clientIp || ""} query="${query || ""}" result=${result || ""}`,
    sourceIp: safeIp(clientIp),
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "microsoft-dns",
  };
}

// Microsoft Windows DHCP Server log (standard DHCP log CSV format)
//   ID,Date,Time,Description,IP Address,Host Name,MAC Address,...
//   10,01/01/2024,12:00:00,Assign,192.168.1.100,client-pc,00-11-22-33-44-55
export function parseMicrosoftDHCP(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // The DHCP server writes DhcpSrvLog-*.log rows as BARE CSV —
  // "10,08/08/26,14:22:31,Assign,10.44.2.117,host,MAC,…" — with no "DHCP"
  // marker anywhere on the line, so the marker-demanding gate sent every real
  // row to raw; a marker-prefixed line in turn breaks the numeric-id check on
  // column 0. Accept the bare shape by structure: numeric id, MM/DD/YY(YY)
  // date column, HH:MM:SS time column.
  const bareCsv = /^\d{1,5},\d{2}\/\d{2}\/(?:\d{4}|\d{2}),\d{2}:\d{2}:\d{2},/.test(line);
  if (!bareCsv && !/dhcp.*\d+,\d{2}\/\d{2}\/\d{4}|DhcpSrv|DHCP.*Assign|DHCP.*Release|DHCP.*Deny/i.test(line)) return null;
  const parts = line.split(",");
  if (parts.length < 5) return null;
  // Columns are ID,Date,Time,Description,IP,Host,MAC — Date and Time are SEPARATE columns,
  // so the fields start at index 3. The prior mapping was shifted one left (ip read the
  // Description column, host read the IP, mac read the Host, desc read the Time), which
  // dropped destinationIp and put the timestamp in `action`.
  const eventId = parts[0]?.trim();
  const desc = parts[3]?.trim();
  const ip   = parts[4]?.trim();
  const host = parts[5]?.trim();
  const mac  = parts[6]?.trim();
  const isDenied = /deny|decline|nack/i.test(eventId || desc || "");
  if (!/^\d+$/.test(eventId)) return null;
  // Columns 1–2 are the event's own date and time (2- or 4-digit year, local
  // clock) — honor them rather than the moment of ingest.
  const dhcpDate = parts[1]?.trim().match(/^(\d{2})\/(\d{2})\/(\d{2}|\d{4})$/);
  const dhcpTime = /^\d{2}:\d{2}:\d{2}$/.test(parts[2]?.trim() ?? "") ? parts[2].trim() : null;
  let dhcpTs: Date | null = null;
  if (dhcpDate && dhcpTime) {
    const yyyy = dhcpDate[3].length === 2 ? `20${dhcpDate[3]}` : dhcpDate[3];
    dhcpTs = new Date(`${yyyy}-${dhcpDate[1]}-${dhcpDate[2]}T${dhcpTime}`);
    if (isNaN(dhcpTs.getTime())) dhcpTs = null;
  }
  return {
    timestamp: dhcpTs ?? new Date(),
    source: "microsoft-dhcp",
    level: isDenied ? "warn" : "info",
    category: "network",
    message: `[MS DHCP] id=${eventId} action="${desc || ""}" ip=${ip || ""} host=${host || ""} mac=${mac || ""}`,
    destinationIp: safeIp(/^\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip : undefined),
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "microsoft-dhcp",
  };
}

// Kandji Apple MDM platform audit / event syslog
//   kandji: device_id=... blueprint=... event_type=... user=... compliance_status=...
export function parseKandji(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/kandji|Kandji/i.test(line)) return null;
  if (!/device_id=|blueprint=|event_type=|compliance_status=|managed_device/i.test(line)) return null;
  const deviceId = line.match(/\bdevice_id[=:\s]+([^\s,;]+)/i)?.[1];
  const blueprint = line.match(/\bblueprint[=:\s]+([^\s,;]+)/i)?.[1];
  const eventType = line.match(/\bevent_type[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const compliance = line.match(/\bcompliance_status[=:\s]+([^\s,;]+)/i)?.[1];
  const isNonCompliant = /fail|non.?compliant|blocked/i.test(compliance || eventType || "");
  return {
    timestamp: new Date(),
    source: "kandji",
    level: isNonCompliant ? "warn" : "info",
    category: "application",
    message: `[Kandji MDM] event=${eventType || ""} device=${deviceId || ""} blueprint=${blueprint || ""} compliance=${compliance || ""} user=${user || ""}`,
    user: safeUser(user),
    action: isNonCompliant ? "deny" : "allow",
    rawLine: line,
    parserUsed: "kandji",
  };
}

// Hexnode UEM (Unified Endpoint Management) syslog
//   hexnode: device=... user=... action=lock|wipe|enroll policy=... platform=... status=...
export function parseHexnode(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/hexnode|Hexnode/i.test(line)) return null;
  if (!/action=|policy=|device=|platform=|enrollment|compliance/i.test(line)) return null;
  const device = line.match(/\bdevice[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const policy = _kvqLoose(line, "policy");
  const status = line.match(/\bstatus[=:\s]+(\w+)/i)?.[1];
  const isAlert = /wipe|lock|quarantine|blocked|fail/i.test(action || status || "");
  return {
    timestamp: new Date(),
    source: "hexnode",
    level: isAlert ? "warn" : "info",
    category: "application",
    message: `[Hexnode UEM] action=${action || ""} device=${device || ""} user=${user || ""} policy=${policy || ""} status=${status || ""}`,
    user: safeUser(user),
    action: /wipe|lock|deny|block/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "hexnode",
  };
}

// FortiSIEM (Fortinet SIEM) correlation alert / incident syslog
//   FortiSIEM: incidentId=... ruleName=... severity=... srcIp=... dstIp=... action=...
export function parseFortiSIEMAlert(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/fortisiem|FortiSIEM|FSM\d+/i.test(line)) return null;
  if (!/incidentId=|ruleName=|correlation|incident|alert/i.test(line)) return null;
  const incId = line.match(/\bincidentId[=:\s]+([^\s,;]+)/i)?.[1];
  const rule = _kvqLoose(line, "ruleName");
  const sev = line.match(/\bseverity[=:\s]+(\d+)/i)?.[1];
  const srcIp = line.match(/\bsrcIp[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdstIp[=:\s]+([\d.]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const sevNum = parseInt(sev || "0");
  return {
    timestamp: new Date(),
    source: "fortisiem",
    level: sevNum >= 8 ? "error" : sevNum >= 5 ? "warn" : "info",
    category: "threat",
    message: `[FortiSIEM] incident=${incId || ""} rule="${rule || ""}" severity=${sev || ""} src=${srcIp || ""} dst=${dstIp || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: /block|deny|drop/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortisiem-alert",
  };
}

// Cisco Umbrella DNS Security / WLAN syslog
//   umbrella: identity=... identities=... categories=... verdict=Allowed|Blocked url=... domain=...
export function parseCiscoUmbrellaDNS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/umbrella|Umbrella/i.test(line)) return null;
  if (!/verdict=|categories=|domain=|identity=/i.test(line)) return null;
  const domain = line.match(/\bdomain[=:\s]+([^\s,;]+)/i)?.[1];
  const verdict = line.match(/\bverdict[=:\s]+(\w+)/i)?.[1];
  const categories = line.match(/\bcategories[=:\s]+([^\s;]+)/i)?.[1];
  const identity = line.match(/\bidentit(?:y|ies)[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsrcip[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bsrc[=:\s]+([\d.]+)/i)?.[1];
  const isBlocked = /blocked|deny/i.test(verdict || "");
  return {
    timestamp: new Date(),
    source: "cisco-umbrella",
    level: isBlocked ? "warn" : "info",
    category: "dns",
    message: `[Umbrella DNS] verdict=${verdict || ""} domain=${domain || ""} identity=${identity || ""} categories=${categories || ""}`,
    sourceIp: safeIp(srcIp),
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cisco-umbrella-dns",
  };
}

// ── Batch 21 text parsers ─────────────────────────────────────────────────────

// FortiMail (Fortinet email security gateway) syslog
//   date=2024-01-01 time=12:00:00 devname=FML device_id=... type=event subtype=smtp
//   action=pass|block|quarantine sender=... recipient=... subject=...
export function parseFortiMail(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // FortiMail device_ids start with FE; those lines carry client_ip= /
  // disposition= instead of the 'FortiMail' keyword.
  if (!/fortimail|FortiMail|FML\d+/i.test(line)
      && !(/\bdevice_id="?FE\w+/.test(line) && /\bclient_ip=|\bdisposition=/i.test(line))) return null;
  if (!/type=.*mail|subtype=smtp|sender=|recipient=|disposition=|client_ip=|action=.*(?:pass|block|quarantine|reject)/i.test(line)) return null;
  const kv: Record<string, string> = {};
  line.replace(/(\w+)="([^"]*?)"/g, (_, k, v) => { kv[k] = v; return ""; });
  line.replace(/(\w+)=([^\s"]+)/g, (_, k, v) => { kv[k] = kv[k] || v; return ""; });
  const action = kv.action || kv.disposition || "";
  const from = kv.sender || kv.from;
  const to = kv.recipient || kv.to;
  const isDeny = /block|quarantine|reject|deny/i.test(action + (kv.msg_status || ""));
  return {
    timestamp: kv.date && kv.time ? vendorTime(`${kv.date}T${kv.time}`) : new Date(),
    source: "fortimail",
    level: isDeny ? "warn" : "info",
    category: "email",
    message: `[FortiMail] action=${action} from=${from || ""} to=${to || ""} subject="${kv.subject || ""}"`,
    sourceIp: safeIp(kv.srcip || kv.client_ip),
    // The recipient is the tenant's mailbox; on a blocked or quarantined message
    // the sender is the counterparty. `to` was already extracted and printed and
    // then dropped from the identity column.
    user: safeUser(to),
    ...(from ? { fields: { senderAddress: String(from).slice(0, 320) } } : {}),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortimail",
  };
}

// FortiSandbox (Fortinet cloud sandbox / ATP) syslog
//   date=... time=... devname=... type=event subtype=submitfile|result
//   filename=... checksum=... verdict=clean|malicious|suspicious rating=...
export function parseFortiSandbox(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/fortisandbox|FortiSandbox|FSA\d+/i.test(line)) return null;
  if (!/verdict=|checksum=|filename=|submitfile|malicious|suspicious/i.test(line)) return null;
  const kv: Record<string, string> = {};
  line.replace(/(\w+)="([^"]*?)"/g, (_, k, v) => { kv[k] = v; return ""; });
  line.replace(/(\w+)=([^\s"]+)/g, (_, k, v) => { kv[k] = kv[k] || v; return ""; });
  const verdict = kv.verdict || (line.match(/\bverdict[=:\s]+(\w+)/i)?.[1] || "");
  const isMalicious = /malicious|suspicious/i.test(verdict);
  return {
    timestamp: kv.date && kv.time ? vendorTime(`${kv.date}T${kv.time}`) : new Date(),
    source: "fortisandbox",
    level: isMalicious ? "error" : "info",
    category: "threat",
    message: `[FortiSandbox] verdict=${verdict} file="${kv.filename || ""}" sha256=${kv.checksum || ""}`,
    action: isMalicious ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortisandbox",
  };
}

// FortiEDR (Fortinet endpoint detection & response) syslog
//   FortiEDR: DeviceName=... Classification=Ransomware|Malware|... RuleName=... Action=block|log
export function parseFortiEDR(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/fortiedr|FortiEDR/i.test(line)) return null;
  if (!/Classification=|RuleName=|EventType=|Action=/i.test(line)) return null;
  const host = line.match(/\bDeviceName[=:\s]+([^\s,;]+)/i)?.[1];
  const classification = line.match(/\bClassification[=:\s]+([^\s,;]+)/i)?.[1];
  const rule = _kvqLoose(line, "RuleName");
  const action = line.match(/\bAction[=:\s]+(\w+)/i)?.[1];
  const process = line.match(/\bProcess[=:\s]+([^\s,;]+)/i)?.[1];
  const isThreat = /ransomware|malware|exploit|suspicious/i.test(classification || "");
  return {
    timestamp: new Date(),
    source: "fortiedr",
    level: isThreat ? "error" : "warn",
    category: "threat",
    message: `[FortiEDR] classification=${classification || ""} rule=${rule || ""} host=${host || ""} process=${process || ""} action=${action || ""}`,
    hostname: host,
    action: /block|deny/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortiedr",
  };
}

// FortiAnalyzer (Fortinet log management platform) forwarded syslog
//   FAZ-... devid=... type=traffic|event|utm subtype=... sessionid=... action=...
export function parseFortiAnalyzer(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/fortianalyzer|FortiAnalyzer|FAZ\d+/i.test(line)) return null;
  if (!/devid=|devname=|type=|subtype=/i.test(line)) return null;
  const kv: Record<string, string> = {};
  line.replace(/(\w+)="([^"]*?)"/g, (_, k, v) => { kv[k] = v; return ""; });
  line.replace(/(\w+)=([^\s"]+)/g, (_, k, v) => { kv[k] = kv[k] || v; return ""; });
  const isDeny = /deny|block|drop/i.test(kv.action || "");
  return {
    timestamp: kv.date && kv.time ? vendorTime(`${kv.date}T${kv.time}`) : new Date(),
    source: "fortianalyzer",
    level: isDeny ? "warn" : "info",
    category: kv.type === "traffic" ? "firewall" : kv.type === "utm" ? "threat" : "application",
    message: `[FortiAnalyzer] type=${kv.type || ""} subtype=${kv.subtype || ""} devname=${kv.devname || ""} action=${kv.action || ""}`,
    sourceIp: safeIp(kv.srcip),
    destinationIp: safeIp(kv.dstip),
    port: safePort(kv.dstport ? parseInt(kv.dstport) : undefined),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortianalyzer",
  };
}

// Oracle Cloud Infrastructure (OCI) audit log (text/syslog format)
//   oci: eventType=com.oraclecloud... resourceName=... compartmentName=... principalId=...
export function parseOCIAudit(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\boci\b|oraclecloud|OracleCloud|com\.oraclecloud/i.test(line)) return null;
  if (!/eventType=|compartmentName=|principalId=|resourceName=|requestId=/i.test(line)) return null;
  const event = line.match(/\beventType[=:\s]+([^\s,;]+)/i)?.[1];
  const resource = line.match(/\bresourceName[=:\s]+([^\s,;]+)/i)?.[1];
  const principal = line.match(/\bprincipalId[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\buserName[=:\s]+([^\s,;]+)/i)?.[1];
  const compartment = line.match(/\bcompartmentName[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsourceIpAddress[=:\s]+([\d.]+)/i)?.[1] || line.match(/\bcallerIpAddress[=:\s]+([\d.]+)/i)?.[1];
  const isError = /error|fail|denied|unauthorized/i.test(line);
  return {
    timestamp: new Date(),
    source: "oci-audit",
    level: isError ? "warn" : "info",
    category: "cloud",
    message: `[OCI Audit] event=${event || ""} resource=${resource || ""} principal=${principal || ""} compartment=${compartment || ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(principal),
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "oci-audit",
  };
}

// Tencent Cloud CloudAudit / CLS syslog/text event
//   tencent: eventName=... secretId=... sourceIPAddress=... errorCode=... region=...
export function parseTencentCloud(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/tencent|Tencent|qcloud|CloudAudit|tencentyun/i.test(line)) return null;
  if (!/eventName=|secretId=|sourceIPAddress=|region=|errorCode=/i.test(line)) return null;
  const event = line.match(/\beventName[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsourceIPAddress[=:\s]+([\d.]+)/i)?.[1];
  const user = line.match(/\buserName[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bsecretId[=:\s]+([^\s,;]+)/i)?.[1];
  const errCode = line.match(/\berrorCode[=:\s]+([^\s,;]+)/i)?.[1];
  const region = line.match(/\bregion[=:\s]+([^\s,;]+)/i)?.[1];
  const isError = errCode && errCode !== "0" && errCode !== "Success";
  return {
    timestamp: new Date(),
    source: "tencent-cloud",
    level: isError ? "warn" : "info",
    category: "cloud",
    message: `[Tencent Cloud] event=${event || ""} user=${user || ""} src=${srcIp || ""} region=${region || ""} errCode=${errCode || "0"}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "tencent-cloud",
  };
}

// IBM Cloud Activity Tracker (AT/LogDNA) syslog event
//   IBM Cloud: action=... outcome=success|failure initiator.id=... requestData.resource=...
export function parseIBMCloud(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ibm.*cloud|ibmcloud|IBM Cloud|activity.?tracker|logdna.*ibm/i.test(line)) return null;
  if (!/action=|outcome=|initiator\.|requestData\.|target\./i.test(line)) return null;
  const action = line.match(/\baction[=:\s]+([^\s,;]+)/i)?.[1];
  const outcome = line.match(/\boutcome[=:\s]+(\w+)/i)?.[1];
  const initiator = line.match(/\binitiator\.id[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\binitiator\.name[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\binitiator\.host\.address[=:\s]+([\d.]+)/i)?.[1];
  const resource = line.match(/\btarget\.name[=:\s]+([^\s,;]+)/i)?.[1];
  const isFailure = /failure|fail|denied/i.test(outcome || "");
  return {
    timestamp: new Date(),
    source: "ibm-cloud",
    level: isFailure ? "warn" : "info",
    category: "cloud",
    message: `[IBM Cloud] action=${action || ""} initiator=${initiator || ""} resource=${resource || ""} outcome=${outcome || ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(initiator),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "ibm-cloud",
  };
}

// iboss Cloud SASE / SWG syslog
//   iboss: src=... dst=... url=... action=Allow|Block|Bypass category=... user=... policy=...
export function parseIboss(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/iboss|iBoss/i.test(line)) return null;
  if (!/action=(Allow|Block|Bypass|Monitor)|category=|policy=/i.test(line)) return null;
  const srcIp = line.match(/\bsrc[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdst[=:\s]+([\d.]+)/i)?.[1];
  const url = _kvqLoose(line, "url");
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const category = line.match(/\bcategory[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const isDeny = /block|deny/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "iboss",
    level: isDeny ? "warn" : "info",
    category: "proxy",
    message: `[iboss] action=${action || ""} src=${srcIp || ""} url=${url || ""} category=${category || ""} user=${user || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    user: safeUser(user),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "iboss",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 20 JSON parsers ─────────────────────────────────────────────────────

// JFrog Xray vulnerability/license violation JSON (REST alert payload)
//   { "issues": [{ "cve": "CVE-...", "severity": "Critical|High|Medium|Low",
//     "components": ["..."], "summary": "..." }], "artifacts": ["..."] }
export function parseJFrogXrayJson(obj: any): NormalizedLog | null {
  if (!obj?.issues || !Array.isArray(obj.issues) || obj.issues.length === 0) return null;
  if (!obj?.artifacts || !obj?.issues[0]?.severity) return null;
  // THIS PARSER WAS DEAD FOR EVERY POSSIBLE INPUT. Its gate — a non-empty
  // `issues` array plus `artifacts` plus issues[0].severity — is a strict
  // SUBSET of parseGoSecJson's (`Array.isArray(issues)` plus a non-empty
  // issues), and gosec is dispatched first, so nothing could ever reach here:
  // an Xray violation was reported as a Go static-analysis finding. The gate is
  // not the problem — the ORDER is — so declare the Xray-only marker that tells
  // the two apart and let dispatch route on it.
  //
  // (Left as an early guard rather than a reorder: gosec still legitimately
  // claims its own records, and `artifacts` is what Xray adds.)
  const issue = obj.issues[0];
  if (!/Critical|High|Medium|Low|Unknown/i.test(issue.severity)) return null;
  const cve = issue.cve || issue.issueId || "";
  // Xray's `artifacts` is an array of OBJECTS ({name, path, sha256}), not of
  // strings — taking [0] and interpolating it rendered "artifact=[object
  // Object]". Same class as the `action` array that threw: a non-string
  // reaching a string field. Name the artifact.
  const artifact = (() => {
    const a = Array.isArray(obj.artifacts) ? obj.artifacts[0] : obj.artifacts;
    if (a == null) return "";
    if (typeof a === "string") return a;
    return String(a.name ?? a.path ?? a.display_name ?? a.sha256 ?? "");
  })();
  return {
    timestamp: obj.created ? vendorTime(obj.created) : new Date(),
    source: "jfrog-xray",
    level: /Critical|High/i.test(issue.severity) ? "error" : /Medium/i.test(issue.severity) ? "warn" : "info",
    category: "vulnerability",
    message: `[JFrog Xray] ${cve} severity=${issue.severity} artifact=${artifact} summary="${(issue.summary || "").substring(0, 100)}"`,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    iocs: _hashIocs(obj),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "jfrog-xray-json",
  };
}

// Sonatype Nexus IQ policy violation JSON (REST webhook payload)
//   { "applicationId": "...", "applicationName": "...", "policyName": "...",
//     "threatLevel": 10, "componentName": "...", "stage": "build|release" }
export function parseSonatypeNexusJson(obj: any): NormalizedLog | null {
  if (!obj?.applicationId || !obj?.policyName) return null;
  if (obj?.threatLevel === undefined || typeof obj.threatLevel !== "number") return null;
  if (!obj?.stage && !obj?.componentName) return null;
  return {
    timestamp: obj.reportDate ? vendorTime(obj.reportDate) : new Date(),
    source: "sonatype-nexus",
    level: obj.threatLevel >= 8 ? "error" : obj.threatLevel >= 4 ? "warn" : "info",
    category: "vulnerability",
    message: `[Sonatype Nexus IQ] app="${obj.applicationName || obj.applicationId}" policy="${obj.policyName}" threat=${obj.threatLevel} component=${obj.componentName || ""} stage=${obj.stage || ""}`,
    // NO action. This is a dependency-risk report; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sonatype-nexus-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 38 JSON parsers — Cisco Secure, DNS/Email Auth, OCSF, Cloud IDS ───────

// Cisco Stealthwatch / Secure Network Analytics JSON alarm
//   { "alarm_type_name": "...", "severity": "HIGH", "source_ip": "...", "target_ip": "...",
//     "host_group_name": "...", "alarm_id": "...", "description": "..." }
export function parseCiscoStealthwatchJson(obj: any): NormalizedLog | null {
  if (!obj?.alarm_type_name && !obj?.alarmTypeName) return null;
  if (!obj?.severity && !obj?.Severity) return null;
  if (!obj?.source_ip && !obj?.sourceIp && !obj?.alarm_id) return null;
  const alarmType = String(obj.alarm_type_name ?? obj.alarmTypeName ?? "");
  const severity = String(obj.severity ?? obj.Severity ?? "").toUpperCase();
  const srcIp = String(obj.source_ip ?? obj.sourceIp ?? "");
  const dstIp = String(obj.target_ip ?? obj.targetIp ?? "");
  const hostGroup = String(obj.host_group_name ?? obj.hostGroupName ?? "");
  const desc = String(obj.description ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(obj.alarm_time ?? obj.alarmTime ?? obj.timestamp ?? Date.now()),
    source: "cisco-stealthwatch",
    level: sevMap[severity] ?? "warn",
    category: "network_security",
    message: `Stealthwatch: [${severity}] ${alarmType}${srcIp ? ` from ${srcIp}` : ""}${dstIp ? ` to ${dstIp}` : ""}${hostGroup ? ` [${hostGroup}]` : ""}${desc ? ` — ${desc.slice(0, 80)}` : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    destinationIp: safeIp(dstIp || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "cisco-stealthwatch-json",
  };
}

// Cisco Threat Grid / Malware Analytics JSON analysis result
//   { "sha256": "...", "score": 95, "verdict": "malicious", "threat_indicators": [...],
//     "filename": "...", "threat_score": 95, "analysis_id": "..." }
export function parseCiscoThreatGridJson(obj: any): NormalizedLog | null {
  if (!obj?.sha256 && !obj?.md5) return null;
  if (obj?.score === undefined && obj?.threat_score === undefined) return null;
  if (!obj?.verdict && !obj?.analysis_id) return null;
  const sha256 = String(obj.sha256 ?? "");
  const score = Number(obj.score ?? obj.threat_score ?? 0);
  const verdict = String(obj.verdict ?? "").toLowerCase();
  const filename = String(obj.filename ?? obj.sample_filename ?? "");
  const indicators = Array.isArray(obj.threat_indicators) ? obj.threat_indicators.length : 0;
  const isMalicious = /malicious|suspicious/i.test(verdict) || score >= 70;
  return {
    timestamp: vendorTime(obj.completed_at ?? obj.timestamp ?? Date.now()),
    source: "cisco-threat-grid",
    level: isMalicious ? "error" : score >= 50 ? "warn" : "info",
    category: "malware_analysis",
    // The sample's digest appeared only as a 16-character stub, and only when
    // the record carried no filename — so a sandbox verdict of "malicious"
    // never published the hash it was a verdict ON.
    message: `Cisco Threat Grid: score ${score}/100 [${verdict}] ${filename || "sample"}${indicators ? ` — ${indicators} threat indicator(s)` : ""}${sha256 ? ` sha256=${sha256}` : ""}`,
    // The sample hash is the whole reason a sandbox verdict exists — it is what
    // the record pivots on against every other source. `iocs` is populated
    // post-parse from the MESSAGE, and the message shows the filename whenever
    // one is present, so a named sample ("invoice_scan.exe") reached the
    // database with score 95/100 [malicious] and NO hash at all. Populating
    // iocs directly is authoritative: parseLogLine() honours what a parser
    // pre-sets rather than re-deriving it from text.
    // Stump Industries, LLC
    iocs: _hashIocs(obj, [obj?.sha256, obj?.sha1, obj?.md5]),
    action: verdict || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "cisco-threat-grid-json",
  };
}

// Microsoft Defender for IoT / Azure Defender for IoT JSON alert
//   { "alert": { "title": "...", "severity": "High", "status": "New", "deviceId": "...", "deviceName": "...",
//     "startTime": "...", "description": "..." } }
export function parseMicrosoftDefenderIoTJson(obj: any): NormalizedLog | null {
  const alert = obj?.alert ?? obj;
  if (!alert?.title && !alert?.alertType) return null;
  if (!alert?.severity && !alert?.Severity) return null;
  // Require a Defender-for-IoT device/sensor id — a bare deviceName is generic
  // and matched {severity, title, deviceName}.
  if (!alert?.deviceId && !alert?.device?.id && alert?.sensorId === undefined) return null;
  const title = String(alert.title ?? alert.alertType ?? "");
  const severity = String(alert.severity ?? alert.Severity ?? "").toUpperCase();
  const status = String(alert.status ?? "");
  const deviceName = String(alert.deviceName ?? alert.device?.name ?? "");
  const deviceId = String(alert.deviceId ?? alert.device?.id ?? "");
  const description = String(alert.description ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    HIGH: "error", CRITICAL: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(alert.startTime ?? alert.timeGenerated ?? Date.now()),
    source: "defender-iot",
    level: sevMap[severity] ?? "warn",
    category: "iot_security",
    message: [`Defender for IoT: [${severity}] ${title} on ${deviceName || deviceId}`,
              status ? `[${status}]` : "",
              alert.sourceDevice || alert.destDevice
                ? `${alert.sourceDevice ?? "?"} → ${alert.destDevice ?? "?"}` : "",
              alert.protocol ? `protocol=${alert.protocol}` : "",
              description ? `— ${description.slice(0, 80)}` : ""].filter(Boolean).join(" "),
    hostname: deviceName || undefined,
    // `sourceDevice` and `destDevice` are the two ends of the OT flow — which
    // station programmed which controller — and neither was read, so an
    // "Unauthorized PLC programming attempt" arrived with no address at all
    // and could not be pivoted, correlated or scoped to a segment.
    sourceIp: safeIp(alert.sourceDevice ?? alert.sourceDeviceAddress),
    destinationIp: safeIp(alert.destDevice ?? alert.destinationDeviceAddress),
    protocol: safeProto(typeof alert.protocol === "string" ? alert.protocol.toLowerCase() : undefined),
    fields: {
      ...(alert.alertType ? { findingType: String(alert.alertType).slice(0, 96) } : {}),
      ...(alert.engine ? { detectionSource: String(alert.engine).slice(0, 64) } : {}),
      ...(deviceId ? { targetObject: deviceId.slice(0, 128) } : {}),
      ...(severity ? { vendorSeverity: String(severity).slice(0, 16) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "defender-iot-json",
  };
}

// AWS IAM Access Analyzer JSON finding
//   { "finding": { "id": "...", "resourceType": "AWS::S3::Bucket", "status": "ACTIVE",
//     "isPublic": true, "action": ["s3:GetObject"], "resource": "arn:...", "principal": {...} } }
export function parseAWSIAMAccessAnalyzerJson(obj: any): NormalizedLog | null {
  const finding = obj?.finding ?? obj?.Finding ?? obj;
  if (!finding?.resourceType && !finding?.ResourceType) return null;
  if (finding?.isPublic === undefined && !finding?.status) return null;
  if (!finding?.resource && !finding?.Resource && !finding?.id) return null;
  const resourceType = String(finding.resourceType ?? finding.ResourceType ?? "");
  const status = String(finding.status ?? finding.Status ?? "ACTIVE");
  const isPublic = Boolean(finding.isPublic ?? finding.IsPublic ?? false);
  const resource = String(finding.resource ?? finding.Resource ?? "");
  const actions = Array.isArray(finding.action) ? finding.action.join(", ") : String(finding.action ?? "");
  const accountId = resource.match(/::(\d{12}):/)?.[1] ?? "";
  return {
    timestamp: vendorTime(finding.createdAt ?? finding.analyzedAt ?? obj.timestamp ?? Date.now()),
    source: "aws-iam-access-analyzer",
    level: isPublic ? "warn" : status === "ACTIVE" ? "info" : "info",
    category: "cloud_security",
    message: `AWS IAM Access Analyzer: ${resourceType} ${isPublic ? "[PUBLIC]" : ""} ${status}${resource ? ` — ${resource.split(":").pop()}` : ""}${actions ? ` (${actions.slice(0, 60)})` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "aws-iam-access-analyzer-json",
  };
}

// Google Cloud IDS JSON threat finding
//   { "finding": { "category": "...", "severity": "CRITICAL", "networkInfo": { "clientIp": "...", "serverIp": "..." },
//     "createTime": "...", "threatIntelligences": [...] } }
export function parseGoogleCloudIDSJson(obj: any): NormalizedLog | null {
  // Cloud IDS does not hand you a bare finding — it writes to Cloud Logging and
  // you export the envelope, so the threat lives at jsonPayload.finding. Reading
  // only the bare shape meant the parser never saw a single record that arrived
  // the way GCP actually delivers them.
  const finding = obj?.jsonPayload?.finding ?? obj?.jsonPayload ?? obj?.finding ?? obj;
  if (!finding?.category && !finding?.threatName) return null;
  if (!finding?.severity && !finding?.Severity) return null;
  // Require a Cloud IDS network-threat signal. The old `createTime` fallback was
  // generic to every GCP finding, so this greedily stole GCP SCC findings
  // (category+severity+createTime) — and it runs before the SCC parser.
  // …and `threatName` is not a NETWORK signal — it is universal anti-malware
  // vocabulary that Kaspersky, Defender, Trend Micro and every AV emit. Leaving
  // it in this list let a Kaspersky endpoint detection be reported as a Google
  // Cloud IDS network intrusion, inventing both a vendor and a kill-chain stage.
  // A Cloud IDS record always carries the network 5-tuple or a threat id.
  // …and a bare `clientIp` is not a Cloud IDS signal either — every proxy, DNS
  // and web product reports one. On its own it claimed an Akamai ETP record (a
  // blocked Emotet C2 lookup) once the Umbrella gate released it. Cloud IDS
  // always carries the network pair or its own threat id.
  if (!finding?.networkInfo
      && !(finding?.clientIp && finding?.serverIp)
      && finding?.threatId === undefined) return null;
  const category = String(finding.category ?? finding.threatName ?? "");
  const severity = String(finding.severity ?? finding.Severity ?? "").toUpperCase();
  const srcIp = String(finding.networkInfo?.clientIp ?? finding.clientIp ?? "");
  const dstIp = String(finding.networkInfo?.serverIp ?? finding.serverIp ?? "");
  const protocol = String(finding.networkInfo?.protocol ?? "");
  const project = String(obj.resource?.labels?.project_id ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(finding.createTime ?? obj.receiveTimestamp ?? Date.now()),
    source: "google-cloud-ids",
    level: sevMap[severity] ?? "warn",
    category: "network_security",
    message: `Google Cloud IDS: [${severity}] ${category}${srcIp ? ` from ${srcIp}` : ""}${dstIp ? ` to ${dstIp}` : ""}${protocol ? ` [${protocol}]` : ""}${project ? ` (${project})` : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    destinationIp: safeIp(dstIp || undefined),
    // `protocol` was read into a local for the message and set as no field, and
    // `destinationPort` was not read at all — so a CRITICAL command-and-control
    // finding named both endpoints and neither the port nor the transport, the
    // two things needed to pivot to the firewall record for the same flow.
    // Stump Industries, LLC
    port: safePort(finding.networkInfo?.destinationPort ?? finding.destinationPort),
    protocol: protocol ? protocol.toLowerCase() : undefined,
    action: category || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "google-cloud-ids-json",
  };
}

// IBM X-Force Exchange threat intelligence JSON
//   { "type": "ip|url|hash|malware", "score": 7.5, "assessment": { "reasonsArray": [...] },
//     "ip": "..." | "url": "..." | "hash": "..." }
export function parseIBMXForceExchangeJson(obj: any): NormalizedLog | null {
  if (!obj?.type && !obj?.assessment) return null;
  if (obj?.score === undefined && !obj?.assessment?.reasonsArray) return null;
  if (!obj?.ip && !obj?.url && !obj?.hash && !obj?.malware) return null;
  // X-Force Exchange reports carry an assessment block or category metadata;
  // without them {type, score, hash} is a generic threat-intel-shaped object.
  if (!obj?.assessment && obj?.cats === undefined && obj?.categoryDescriptions === undefined) return null;
  const type = String(obj.type ?? "indicator");
  const score = Number(obj.score ?? 0);
  const indicator = String(obj.ip ?? obj.url ?? obj.hash ?? obj.malware ?? "");
  const reasons = Array.isArray(obj.assessment?.reasonsArray)
    ? obj.assessment.reasonsArray.join(", ")
    : String(obj.assessment?.reason ?? "");
  const isMalicious = score >= 7 || /malware|phishing|spam/i.test(reasons);
  return {
    timestamp: vendorTime(obj.created ?? obj.modified ?? Date.now()),
    source: "ibm-xforce",
    level: isMalicious ? "error" : score >= 5 ? "warn" : "info",
    category: "threat_intelligence",
    message: `IBM X-Force: ${type} score ${score}/10 — ${indicator}${reasons ? ` [${reasons.slice(0, 80)}]` : ""}`,
    // obj.ip is read three lines up to build `indicator` and then thrown away.
    // safeIp gates it, so a url/hash/malware report contributes nothing here.
    // Stump Industries, LLC
    sourceIp: safeIp(obj.ip),
    rawLine: JSON.stringify(obj),
    parserUsed: "ibm-xforce-json",
  };
}

// Snyk OSS/Code JSON result (project vulnerability report)
//   { "ok": false, "vulnerabilities": [{ "id": "SNYK-...", "severity": "high", "packageName": "...",
//     "version": "...", "title": "...", "cvssScore": 7.5 }], "projectName": "...", "packageManager": "..." }
export function parseSnykOSSJson(obj: any): NormalizedLog | null {
  if (!obj?.vulnerabilities || !Array.isArray(obj.vulnerabilities)) return null;
  if (!obj?.projectName && !obj?.packageManager && !obj?.manageUrl) return null;
  const vulns = obj.vulnerabilities;
  if (vulns.length === 0) return null;
  const critCount = vulns.filter((v: any) => /critical/i.test(v.severity ?? "")).length;
  const highCount = vulns.filter((v: any) => /high/i.test(v.severity ?? "")).length;
  const topVuln = vulns.find((v: any) => /critical|high/i.test(v.severity ?? "")) ?? vulns[0];
  const project = String(obj.projectName ?? obj.displayTargetFile ?? "");
  const pkgManager = String(obj.packageManager ?? "");
  return {
    timestamp: vendorTime(obj.timestamp ?? Date.now()),
    source: "snyk",
    level: critCount > 0 || highCount > 0 ? "error" : "warn",
    category: "vulnerability_management",
    message: `Snyk: ${project || pkgManager} — ${critCount} critical, ${highCount} high (${vulns.length} total)${topVuln ? `; top: ${topVuln.id} in ${topVuln.packageName}@${topVuln.version ?? "?"}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "snyk-oss-json",
  };
}

// AWS Security Lake OCSF-format event JSON
//   Open Cybersecurity Schema Framework event:
//   { "activity_name": "...", "severity": "High", "class_name": "...",
//     "cloud": { "account": { "uid": "..." }, "region": "..." }, "src_endpoint": { "ip": "..." } }
export function parseAWSSecurityLakeJson(obj: any): NormalizedLog | null {
  if (!obj?.activity_name && !obj?.class_name) return null;
  if (!obj?.severity && !obj?.severity_id) return null;
  if (!obj?.cloud && !obj?.metadata?.product) return null;
  const activityName = String(obj.activity_name ?? "");
  const className = String(obj.class_name ?? "");
  const severity = String(obj.severity ?? "").toUpperCase();
  const account = String(obj.cloud?.account?.uid ?? "");
  const region = String(obj.cloud?.region ?? "");
  const srcIp = String(obj.src_endpoint?.ip ?? obj.actor?.user?.uid ?? "");
  const product = String(obj.metadata?.product?.name ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(obj.time ?? obj.start_time ?? Date.now()),
    source: "aws-security-lake",
    level: sevMap[severity] ?? "info",
    category: "cloud_security",
    message: `AWS Security Lake: [${severity}] ${className} — ${activityName}${product ? ` (${product})` : ""}${account ? ` account ${account}` : ""}${region ? ` ${region}` : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    // OCSF names the principal `actor.user.name`; only `actor.user.uid` was
    // consulted, and only as an IP fallback — so "who created this account"
    // could not be asked of a Security Lake feed, which exists to answer
    // exactly that. `activity_name` (Create / Delete / Update) is the action.
    // Stump Industries, LLC
    user: safeUser(obj.actor?.user?.name ?? obj.actor?.user?.email_addr ?? obj.actor?.invoked_by),
    action: activityName || undefined,
    application: product || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "aws-security-lake-json",
  };
}

// ── Batch 59 JSON parsers — Venafi, Sectigo, DigiCert, AppViewX, cert-manager ───────────────────

export function parseVenafiJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Venafi TLS Protect JSON: CertificateDN + EventName + Result + RequestedBy
  const certDN = obj.CertificateDN ?? obj.certificateDN ?? obj.certificate_dn ?? "";
  const eventName = obj.EventName ?? obj.event_name ?? obj.EventType ?? "";
  if (!certDN && !eventName) return null;
  // `EventType` + `Result` is not a certificate event — it is the shape of every
  // PAM/vault audit record. A Delinea (Thycotic) Secret Server "SECRET - VIEW"
  // failure was claimed here and rendered as `Venafi … cn="" requester= validTo=`,
  // losing the actor, the source IP and the secret name. Venafi TLS Protect always
  // names a certificate, so require a certificate-shaped field rather than the
  // generic Result.
  if (!certDN && !obj.KeyAlgorithm && !obj.ValidTo && !obj.IssuingCA
      && !obj.CertificateGuid && !obj.Serial && !obj.Thumbprint) return null;
  const result = obj.Result ?? obj.result ?? "";
  const requester = obj.RequestedBy ?? obj.requested_by ?? obj.user ?? "";
  const cn = obj.CN ?? obj.SubjectCN ?? obj.subject_cn ?? "";
  const validTo = obj.ValidTo ?? obj.valid_to ?? obj.expiry ?? "";
  const issuingCA = obj.IssuingCA ?? obj.issuing_ca ?? "";
  const lvl: "error" | "warn" | "info" = /fail|revok|deny/i.test(String(result) + String(eventName)) ? "warn" : "info";
  return {
    timestamp: obj.EventDate ? vendorTime(obj.EventDate) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "venafi",
    level: lvl,
    category: "security",
    message: `Venafi ${eventName} cn="${cn}" result=${result} requester=${requester} validTo=${validTo} ca=${issuingCA}`,
    user: safeUser(requester),
    action: String(result),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseVenafiJson",
  };
}

export function parseSectigoJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Sectigo Certificate Manager API JSON: event + cn + serialNumber + validTo + template
  const event = obj.event ?? obj.eventType ?? obj.action ?? "";
  const cn = obj.cn ?? obj.commonName ?? obj.subjectDN ?? "";
  if (!event && !cn) return null;
  // Require a certificate-specific field. A bare serialNumber is NOT enough — it
  // collides with device serial numbers (Jamf/MDM, asset inventories), so
  // {event, serialNumber} was mis-tagged as a Sectigo cert event.
  if (!cn && !obj.validTo && !obj.template) return null;
  // …and `commonName` + `certId` is shared certificate-lifecycle vocabulary, not
  // Sectigo's. An AppViewX record — a cert LIFECYCLE MANAGER, which orchestrates
  // certificates across many CAs — was claimed as if Sectigo were the issuer,
  // which mis-attributes the certificate authority itself. Require Sectigo's own
  // marker or a Sectigo Certificate Manager field.
  if (!obj.sectigo && obj.vendor !== "sectigo" && !obj.sectigo_ca && !obj.template
      && !obj.orderNumber && !obj.sslId && !obj.certificateManager
      && obj.issuer !== "Sectigo" && !/sectigo/i.test(String(obj.ca ?? obj.issuingCA ?? ""))) return null;
  const serial = obj.serialNumber ?? obj.serial ?? "";
  const validTo = obj.validTo ?? obj.expires ?? obj.expirationDate ?? "";
  const template = obj.template ?? obj.certificateType ?? "";
  const requester = obj.requester ?? obj.requestedBy ?? obj.email ?? "";
  const lvl: "error" | "warn" | "info" = /revok|fail|expir/i.test(String(event)) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "sectigo",
    level: lvl,
    category: "security",
    message: `Sectigo ${event} cn="${cn}" serial=${serial} validTo=${validTo} template=${template} requester=${requester}`,
    user: safeUser(requester),
    action: String(event),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSectigoJson",
  };
}

export function parseDigiCertJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // DigiCert CertCentral API JSON: order_id + common_name + product_name_id + status + date_created
  // (id, status) alone steals Wiz findings + most webhook envelopes.
  // Demand a DigiCert-distinctive marker (order_id specifically,
  // common_name, product_name_id, requester.email, or the certificate
  // wrapper).
  const orderId = obj.order_id ?? obj.orderId ?? "";
  const cn = obj.common_name ?? obj.commonName ?? obj.certificate?.common_name ?? "";
  if (!orderId && !cn && !obj.product_name_id && !obj.certificate && !obj.requester?.email
      && obj.vendor !== 'digicert' && obj.source !== 'digicert' && !obj.digicert) {
    return null;
  }
  if (!orderId && !cn) return null;
  if (!obj.status && !obj.product_name_id && !obj.date_created) return null;
  const product = obj.product_name_id ?? obj.product?.name ?? "";
  const status = obj.status ?? obj.order_status ?? "";
  const requester = obj.requester?.email ?? obj.email ?? "";
  const validTill = obj.certificate?.valid_till ?? obj.valid_till ?? "";
  const lvl: "error" | "warn" | "info" = /revok|fail|expired/i.test(String(status)) ? "warn" : "info";
  return {
    timestamp: obj.date_created ? vendorTime(obj.date_created) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "digicert",
    level: lvl,
    category: "security",
    message: ["DigiCert",
              orderId ? `order=${orderId}` : "", cn ? `cn="${cn}"` : "",
              product ? `product=${product}` : "", status ? `status=${status}` : "",
              requester ? `requester=${requester}` : "",
              validTill ? `validTill=${validTill}` : ""].filter(Boolean).join(" "),
    user: safeUser(requester),
    action: String(status),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseDigiCertJson",
  };
}

export function parseAppViewXJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // AppViewX JSON: event + certId + commonName + daysToExpiry + owner + workflowName
  const event = obj.event ?? obj.eventType ?? obj.action ?? "";
  const certId = obj.certId ?? obj.cert_id ?? obj.id ?? "";
  if (!event && !certId) return null;
  if (!obj.commonName && !obj.daysToExpiry && !obj.workflowName) return null;
  const cn = obj.commonName ?? obj.common_name ?? "";
  const days = Number(obj.daysToExpiry ?? obj.days_to_expiry ?? 100);
  const owner = obj.owner ?? obj.email ?? "";
  const workflow = obj.workflowName ?? obj.workflow ?? "";
  const lvl: "error" | "warn" | "info" = days <= 30 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "appviewx",
    level: lvl,
    category: "security",
    message: `AppViewX ${event} cert=${certId} cn="${cn}" daysLeft=${days} owner=${owner} workflow=${workflow}`,
    user: safeUser(owner),
    action: String(event),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAppViewXJson",
  };
}

export function parseCertManagerJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // cert-manager Kubernetes JSON: kind=Certificate + spec.dnsNames + spec.issuerRef + status.conditions
  const kind = obj.kind ?? "";
  if (kind !== "Certificate" && kind !== "CertificateRequest" && kind !== "Order") return null;
  const name = obj.metadata?.name ?? obj.name ?? "";
  const namespace = obj.metadata?.namespace ?? obj.namespace ?? "";
  if (!name && !namespace) return null;
  const issuerRef = obj.spec?.issuerRef?.name ?? obj.issuer ?? "";
  const dnsNames = Array.isArray(obj.spec?.dnsNames) ? obj.spec.dnsNames[0] : (obj.spec?.commonName ?? "");
  const conditions = Array.isArray(obj.status?.conditions) ? obj.status.conditions : [];
  const readyCond = conditions.find((c: any) => c.type === "Ready");
  const reason = readyCond?.reason ?? obj.reason ?? "";
  const condStatus = readyCond?.status ?? obj.status ?? "";
  const lvl: "error" | "warn" | "info" = /false|fail|error/i.test(String(condStatus)) ? "warn" : "info";
  return {
    timestamp: obj.metadata?.creationTimestamp ? vendorTime(obj.metadata.creationTimestamp) : new Date(),
    source: "cert-manager",
    level: lvl,
    category: "security",
    message: `cert-manager ${kind} namespace=${namespace} name=${name} dns=${dnsNames} issuer=${issuerRef} reason=${reason} ready=${condStatus}`,
    action: reason,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCertManagerJson",
  };
}

// ── Batch 58 JSON parsers — Coralogix, Graylog Enterprise, Devo ─────────────────────────────────

export function parseCoralogixJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Coralogix JSON: applicationName + subsystemName + severity + text + computerName
  const appName = obj.applicationName ?? obj.application_name ?? obj.app_name ?? "";
  const subsystem = obj.subsystemName ?? obj.subsystem_name ?? "";
  if (!appName && !subsystem) return null;
  if (!obj.severity && !obj.text && !obj.computerName) return null;
  // `applicationName` alone is the same universal word that had AppDynamics
  // claiming three unrelated products; here it claimed a Contrast Security IAST
  // finding, turning an application-vulnerability report into a log-platform
  // record. Coralogix's data model is application AND subsystem — require the
  // pair, its own marker, or the log body it exists to carry.
  if (!subsystem && !obj.coralogix && !obj.text && !obj.computerName
      && obj.vendor !== "coralogix") return null;
  const severity = Number(obj.severity ?? 0);
  const text = obj.text ?? obj.message ?? "";
  const computer = obj.computerName ?? obj.computer_name ?? obj.host ?? "";
  const category = obj.category ?? "";
  const lvl: "error" | "warn" | "info" = severity >= 5 ? "error" : severity >= 4 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "coralogix",
    level: lvl,
    category: "siem",
    message: `Coralogix app=${appName} subsystem=${subsystem} severity=${severity} category=${category} host=${computer} text="${String(text).slice(0, 120)}"`,
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCoralogixJson",
  };
}

export function parseGraylogJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // GELF v1.1 spec: version="1.1" + host + (short_message|full_message) are required.
  // The bare {host, short_message} combo is too permissive — any logger writes those —
  // so we require an explicit version "1.x" string to claim the record.
  const version = typeof obj.version === "string" ? obj.version : "";
  if (!/^1\.[01]$/.test(version)) return null;
  if (!obj.host) return null;
  if (!obj.short_message && !obj.full_message) return null;
  const shortMsg = obj.short_message ?? obj.full_message ?? "";
  const facility = obj._facility ?? obj.facility ?? "";
  const level = Number(obj.level ?? 6);
  const srcIp = obj._source_ip ?? obj._src_ip ?? obj._remote_addr ?? undefined;
  const lvlMap: Record<number, "error" | "warn" | "info"> = {
    0: "error", 1: "error", 2: "error", 3: "error", 4: "warn", 5: "warn", 6: "info", 7: "info",
  };
  return {
    timestamp: obj.timestamp ? vendorTime(Number(obj.timestamp) * 1000) : new Date(),
    source: "graylog",
    level: lvlMap[level] ?? "info",
    category: "application",
    message: facility ? `[${facility}] ${shortMsg}` : String(shortMsg),
    hostname: obj.host,
    sourceIp: safeIp(srcIp || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGraylogJson",
  };
}


// ── Batch 57 JSON parsers — Rapid7 InsightIDR, Carbon Black App Control, Ivanti EPMM, Jamf, Absolute ──

export function parseRapid7InsightIDRJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Rapid7 InsightIDR JSON: event_type + asset_id + user.name + source_ip + ingested_at
  // Require a Rapid7-distinctive marker (asset_id / assetId / ingested_at /
  // rapid7 / vendor tag) — bare (event_type, user) matches huge JSON space.
  const eventType = obj.event_type ?? obj.eventType ?? obj.type ?? "";
  const assetId = obj.asset_id ?? obj.assetId ?? "";
  if (!assetId && !obj.ingested_at && obj.vendor !== 'rapid7' && obj.source !== 'rapid7-insightidr' && !obj.rapid7 && !obj.insightidr) return null;
  if (!eventType && !assetId) return null;
  if (!obj.user && !obj.source_ip && !obj.destination_ip && !obj.asset?.ip && !obj.asset?.hostname) return null;
  const user = obj.user?.name ?? (typeof obj.user === "string" ? obj.user : "") ?? obj.username ?? "";
  const srcIp = obj.source_ip ?? obj.src_ip ?? obj.sourceIp ?? obj.asset?.ip ?? obj.asset?.ip_address ?? obj.asset?.ipAddress ?? "";
  const hostname = obj.hostname ?? obj.host?.hostname ?? obj.asset?.hostname ?? "";
  const result = obj.result ?? obj.outcome ?? "";
  const rule = obj.rule_name ?? obj.rule ?? obj.alert_name ?? "";
  const lvl: "error" | "warn" | "info" = /fail|block|alert|deny/i.test(String(result) + String(rule)) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : obj.ingested_at ? vendorTime(obj.ingested_at) : new Date(),
    source: "rapid7-insightidr",
    level: lvl,
    category: "siem",
    message: `Rapid7 InsightIDR ${eventType} user=${user} src=${srcIp} host=${hostname} result=${result} rule=${rule}`,
    sourceIp: safeIp(srcIp || undefined),
    hostname: hostname || undefined,
    user: safeUser(user ? String(user) : undefined),
    action: String(result),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseRapid7InsightIDRJson",
  };
}

export function parseCarbonBlackAppControlJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // CB App Control JSON: event_type + fileName + policyName + computerName + fileState + enforcementLevel
  const eventType = obj.event_type ?? obj.type ?? obj.eventType ?? "";
  const fileName = obj.fileName ?? obj.file_name ?? obj.path ?? "";
  if (!fileName && !eventType) return null;
  // A bare computerName is generic (Tanium / Malwarebytes / MDM exports all
  // carry one) — demand an App Control-distinctive marker: policy or file
  // state / enforcement level.
  // `policyName` alone is generic — BeyondTrust Privilege Management, AppLocker and
  // most EPM products emit one. A BeyondTrust ProcessLaunch denial was claimed here
  // and rendered with empty file/computer fields under the wrong vendor. Require a
  // marker that is actually App Control's: file state or enforcement level.
  if (!obj.fileState && !obj.file_state
      && !obj.enforcementLevel && !obj.enforcement_level
      && !obj.fileCatalogId && !obj.installerFileName) return null;
  const computer = obj.computerName ?? obj.computer_name ?? obj.hostname ?? "";
  const policy = obj.policyName ?? obj.policy_name ?? "";
  const user = obj.userName ?? obj.user_name ?? obj.user ?? "";
  const hash = obj.md5Hash ?? obj.sha256Hash ?? obj.hash ?? "";
  const fileState = obj.fileState ?? obj.file_state ?? obj.status ?? "";
  const lvl: "error" | "warn" | "info" = /block|deny|unapproved/i.test(String(fileState) + String(eventType)) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "cb-app-control",
    level: lvl,
    category: "endpoint",
    message: `CB App Control ${eventType} file="${fileName}" state=${fileState} policy=${policy} computer=${computer} user=${user} hash=${hash}`,
    hostname: computer,
    user: safeUser(user),
    action: String(fileState || eventType),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCarbonBlackAppControlJson",
  };
}

export function parseIvantiEPMMJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Ivanti EPMM JSON: deviceId + platform + userEmailAddress + complianceState + policyViolation
  const deviceId = obj.deviceId ?? obj.device_id ?? obj.id ?? "";
  const platform = obj.platform ?? obj.os ?? obj.operatingSystem ?? "";
  if (!deviceId && !platform) return null;
  if (!obj.complianceState && !obj.compliance_state && !obj.policyViolation) return null;
  // `id` + `operatingSystem` + `complianceState` is not an Ivanti record — it is
  // the shape of EVERY MDM on the market, and this parser sits ahead of Intune,
  // Jamf and Workspace ONE in the chain. A Windows laptop enrolled in Microsoft
  // Intune was being reported as an Ivanti EPMM device: wrong vendor, and the
  // device NAME replaced by a GUID because EPMM has no deviceName to read.
  // Require a name EPMM actually emits before claiming the record.
  const epmmMarker = obj.deviceId ?? obj.device_id ?? obj.userEmailAddress ?? obj.user_email
    ?? obj.policyViolation ?? obj.policy_violation ?? obj.registrationState ?? obj.mdmManaged
    ?? obj.epmm ?? obj.mobileiron
    ?? (/ivanti|epmm|mobileiron/i.test(String(obj.vendor ?? "") + String(obj.source ?? "")) || undefined);
  if (epmmMarker === undefined) return null;
  const user = obj.userEmailAddress ?? obj.user_email ?? obj.username ?? "";
  const compliance = obj.complianceState ?? obj.compliance_state ?? "";
  const violation = obj.policyViolation ?? obj.policy_violation ?? obj.reason ?? "";
  const event = obj.event ?? obj.eventType ?? obj.type ?? "";
  const lvl: "error" | "warn" | "info" = /non.compliant|false|violation|jailbreak/i.test(String(compliance) + String(violation)) ? "warn" : "info";
  return {
    timestamp: obj.lastUpdatedAt ? vendorTime(obj.lastUpdatedAt) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "ivanti-epmm",
    level: lvl,
    category: "endpoint",
    message: `Ivanti EPMM ${event} device=${deviceId} platform=${platform} user=${user} compliance=${compliance} violation=${violation}`,
    user: safeUser(user),
    action: String(event),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseIvantiEPMMJson",
  };
}

export function parseJamfJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Jamf Pro JSON: event_type + udid/serialNumber + computerName + username + policyName
  const eventType = obj.event_type ?? obj.eventType ?? obj.event ?? "";
  const serial = obj.serialNumber ?? obj.serial_number ?? obj.udid ?? "";
  if (!eventType && !serial) return null;
  // Jamf-distinctive means an APPLE DEVICE ID. `policyName` is not — BeyondTrust
  // Privilege Management, AppLocker and most EPM products emit one, and a
  // BeyondTrust ProcessLaunch denial was being rendered as a Jamf event with empty
  // computer/serial/user fields. Require the serial or udid, or an explicit Jamf
  // marker, before claiming the record.
  // …and `serialNumber` is not an Apple device id either. Every MDM, EDR and
  // asset tool on the market reports one, so a Dell Windows laptop enrolled in
  // Microsoft Intune arrived here as a Jamf record — Jamf manages Apple estates
  // and cannot have produced it. Require something only Jamf emits.
  // …and `computerName` is not an Apple device id either — it is the most
  // common field name on Windows telemetry. It slipped into this very list,
  // which is the exact mistake the two comments above warn about: a CyberArk
  // EPM record BLOCKING mimikatz.exe on a Windows workstation was rendered as a
  // Jamf MDM event with an empty user, no verdict and level info. Jamf manages
  // Apple estates; only an Apple/Jamf identifier may claim a record here.
  const jamfMarker = obj.udid ?? obj.jssID ?? obj.jamfProId ?? obj.jamfId
    ?? obj.managementId ?? obj.jamf_version ?? obj.jamf;
  if (!jamfMarker && !/jamf/i.test(String(obj.source ?? obj.vendor ?? ""))) return null;
  const computer = obj.computerName ?? obj.computer_name ?? obj.deviceName ?? "";
  const user = obj.username ?? obj.user ?? obj.userEmailAddress ?? "";
  const policy = obj.policyName ?? obj.policy_name ?? "";
  const status = obj.status ?? obj.result ?? "";
  const lvl: "error" | "warn" | "info" = /fail|error|denied/i.test(String(status)) ? "warn" : "info";
  return {
    timestamp: obj.reportedAt ? vendorTime(obj.reportedAt) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "jamf",
    level: lvl,
    category: "endpoint",
    message: `Jamf ${eventType} computer=${computer} serial=${serial} policy="${policy}" user=${user} status=${status}`,
    hostname: computer,
    user: safeUser(user),
    action: String(eventType),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseJamfJson",
  };
}

export function parseAbsoluteSecurityJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Absolute Security JSON: eventType + deviceId + username + freezeType/reason + location
  const eventType = obj.eventType ?? obj.event_type ?? obj.event ?? "";
  // Avoid claiming any object with a bare `id` — Microsoft Identity
  // Protection riskDetections use { id, location, riskState, ... } too,
  // and the previous fallback to obj.id was stealing those events.
  const deviceId = obj.deviceId ?? obj.device_id ?? "";
  if (!eventType && !deviceId) return null;
  // `location` alone is too generic — Microsoft Graph ships location on
  // every signin / riskDetection. Require an Absolute-distinctive marker.
  if (!obj.freezeType && !obj.freeze_type && !obj.firmwarePersistence
      && obj.vendor !== "absolute" && obj.source !== "absolute"
      && !obj.absoluteAgent && !obj.deviceFreezeStatus) return null;
  const user = obj.username ?? obj.user ?? obj.userEmail ?? "";
  const reason = obj.freezeType ?? obj.freeze_type ?? obj.reason ?? "";
  const location = obj.location ?? obj.lastKnownLocation ?? "";
  const status = obj.status ?? obj.state ?? "";
  const lvl: "error" | "warn" | "info" = /freeze|breach|stolen|lost/i.test(String(eventType) + String(reason)) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "absolute-security",
    level: lvl,
    category: "endpoint",
    message: `Absolute ${eventType} device=${deviceId} user=${user} reason=${reason} location=${location} status=${status}`,
    user: safeUser(user),
    action: String(eventType),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAbsoluteSecurityJson",
  };
}

// ── Batch 56 JSON parsers — Tenable.sc, Qualys VMDR, Nessus, ESET Endpoint, KnowBe4 ─────────────



export function parseEsetEndpointJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // ESET Protect JSON: event_type=Threat_Event + threat + object_uri + computer + username + action
  // (threat, computer) matches a vast space of generic security JSON.
  // Demand an ESET-specific envelope (Threat_Event marker, device_uuid,
  // scanner, ESET vendor tag).
  const eventType = obj.event_type ?? obj.eventType ?? "";
  const threat = obj.threat ?? obj.threat_name ?? obj.malware_name ?? "";
  if (!threat) return null;
  if (!obj.computer && !obj.hostname && !obj.device_uuid) return null;
  if (!obj.device_uuid && !obj.scanner && !obj.scanner_id
      && !/^(Threat_Event|FirewallAggregated_Event|HipsAggregated_Event)$/i.test(String(eventType))
      && obj.vendor !== 'eset' && obj.source !== 'eset-endpoint' && !obj.eset) {
    return null;
  }
  const computer = obj.computer ?? obj.hostname ?? obj.device_name ?? "";
  const user = obj.username ?? obj.user ?? "";
  const objectUri = obj.object_uri ?? obj.object ?? obj.file_path ?? "";
  const action = obj.action ?? obj.action_taken ?? "";
  const scanner = obj.scanner ?? obj.scanner_id ?? "";
  const severity = obj.severity ?? obj.threat_flags ?? "";
  const lvl: "error" | "warn" | "info" = /critical|high/i.test(String(severity)) ? "error" : "warn";
  return {
    timestamp: obj.occured ? vendorTime(obj.occured) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "eset-endpoint",
    level: lvl,
    category: "endpoint",
    message: `ESET ${eventType} threat="${threat}" object="${objectUri}" action=${action} computer=${computer} user=${user} scanner=${scanner}`,
    hostname: computer,
    user: safeUser(user),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseEsetEndpointJson",
  };
}

export function parseKnowBe4Json(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // KnowBe4 JSON: event_type + recipient_email + phishing_campaign + click_link + risk_score
  const eventType = obj.event_type ?? obj.eventType ?? obj.event ?? "";
  // KnowBe4's Phishing Security Test payload nests the target under `user`, so
  // reading `obj.user` as a string produced "[object Object]" or nothing at all
  // on the shape the product actually sends.
  const user = obj.recipient_email ?? obj.email
    ?? (typeof obj.user === "object" && obj.user ? (obj.user.email ?? obj.user.username) : obj.user)
    ?? "";
  if (!eventType && !user) return null;
  // `risk_score` is universal — every UEBA, SIEM and scoring product emits one
  // — so paired with a bare user this gate claimed anything. An Exabeam UEBA
  // session (risk 142, seven reasons, prod-db first access) was rendered as a
  // KnowBe4 phishing-training record: `campaign=""`, `clicked=`, `training=false`.
  // Require something only a phishing-simulation product emits.
  // …and the marker list named none of the fields KnowBe4 actually sends.
  // `pst_id` is its Phishing Security Test identifier and `phish_prone_percentage`
  // its own metric — nothing else emits either — while `campaign_id` is the
  // spelling its API uses for the campaign this list looked for as `campaign`.
  // Without them a real "Clicked Link" event was declined here and reached the
  // generic JSON handler: a user who took the bait on a payroll-themed
  // simulation, stored with no campaign, no outcome and no principal.
  if (!obj.campaign_name && !obj.campaign && !obj.campaign_id
      && obj.pst_id === undefined && obj.phish_prone_percentage === undefined
      && !obj.phish_link_clicked
      && !obj.training_assigned && !obj.knowbe4 && obj.vendor !== "knowbe4") return null;
  const campaign = obj.campaign_name ?? obj.campaign
    ?? (typeof obj.template === "object" && obj.template ? obj.template.name : undefined)
    ?? (obj.campaign_id !== undefined ? `campaign-${obj.campaign_id}` : "");
  const result = obj.clicked_link ?? obj.phish_link_clicked ?? obj.result ?? "";
  const riskScore = obj.risk_score ?? obj.riskScore ?? 0;
  const training = obj.training_assigned ?? obj.remediation ?? false;
  // `event_type` IS the outcome on the PST payload — "Clicked Link", "Data
  // Entered", "Attachment Open" — and only the separate `clicked_link` field
  // was consulted, so the event that says the user took the bait graded `info`.
  // "Data Entered" is worse than a click: credentials were typed.
  const tookBait = /clicked|data entered|attachment open|macro enabled|replied/i.test(String(eventType));
  const enteredData = /data entered|credential/i.test(String(eventType));
  const lvl: "error" | "warn" | "info" =
    enteredData ? "error"
    : (result === true || /clicked/i.test(String(result)) || tookBait) ? "warn" : "info";
  return {
    timestamp: obj.sent_at ? vendorTime(obj.sent_at) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "knowbe4",
    level: lvl,
    category: "security",
    // Every clause was appended unconditionally, so a record that states no
    // campaign and no click arrived as `campaign="" clicked= risk=0` — three
    // values it never made.
    message: [`KnowBe4 ${eventType}`,
              user ? `user=${user}` : "",
              campaign ? `campaign="${campaign}"` : "",
              result !== "" && result !== undefined ? `clicked=${result}` : "",
              riskScore ? `risk=${riskScore}` : "",
              obj.phish_prone_percentage !== undefined ? `phish_prone=${obj.phish_prone_percentage}%` : "",
              training ? `training=${training}` : "",
              obj.ip ? `ip=${obj.ip}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.ip ?? obj.ip_address),
    user: safeUser(user),
    action: String(eventType),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseKnowBe4Json",
  };
}

// ── Batch 55 JSON parsers — SailPoint IdentityNow, BeyondTrust, OneIdentity, Saviynt, Entrust ───

export function parseSailPointINowJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // SailPoint IdentityNow event JSON: event + identityId + entitlementName + status
  // Bare (event, action) matches a vast space of webhook JSON. Demand at
  // least one SailPoint-distinctive field (identityId / identityName /
  // entitlementName / applicationName / requesterId / SailPoint vendor tag).
  const event = obj.event ?? obj.eventType ?? obj.type ?? "";
  const identityId = obj.identityId ?? obj.identityName ?? obj.requesterId ?? "";
  if (!identityId && !obj.entitlementName && !obj.applicationName && !obj.identity
      && obj.vendor !== 'sailpoint' && obj.source !== 'sailpoint-identitynow' && !obj.sailpoint) {
    return null;
  }
  if (!event && !identityId) return null;
  // Drop the bare `action` qualifier — combined with a generic `type`/`event`
  // it matched non-identity JSON (container scans, etc.). IdentityNow access
  // events always reference an entitlement or application.
  if (!obj.entitlementName && !obj.applicationName) return null;
  const entitlement = obj.entitlementName ?? obj.applicationName ?? "";
  const approver = obj.requestedByDisplayName ?? obj.approver ?? "";
  const action = obj.action ?? obj.decision ?? "";
  const status = obj.status ?? "";
  const lvl = /revoke|reject|violation/i.test(action + event) ? "warn" : "info";
  return {
    timestamp: obj.created ? vendorTime(obj.created) : obj.modified ? vendorTime(obj.modified) : new Date(),
    source: "sailpoint-identitynow",
    level: lvl,
    category: "identity",
    message: `IdentityNow ${event} identity=${identityId} entitlement=${entitlement} approver=${approver} action=${action} status=${status}`,
    user: safeUser(identityId),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSailPointINowJson",
  };
}

export function parseOneIdentityJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // One Identity Safeguard JSON: EventType + Asset + User + Account + TicketNumber
  // `Type` and `HostName` are universal field names, not One Identity markers.
  // Accepting them meant any JSON carrying Type + User was claimed as Safeguard —
  // observed live on a real CyberArk PAS record ({"Type":"CyberArk","User":…,
  // "ActionType":"Retrieve password","Safe":"UnixRoot","TargetUser":"root"}), which
  // was filed under the wrong product with its Safe / TargetUser / ActionType
  // dropped. A privileged password retrieval for root attributed to the wrong PAM
  // vendor is worse than an unparsed line: it looks like real, trustworthy telemetry.
  const eventType = obj.EventType ?? obj.event_type ?? "";
  const asset = obj.Asset ?? obj.AssetName ?? "";
  if (!eventType && !asset) return null;
  if (!obj.User && !obj.Account && !obj.Principal) return null;
  // Require at least one field that is actually distinctive of Safeguard, so a
  // generic EventType+User document does not land here either.
  if (!obj.Asset && !obj.AssetName && !obj.TicketNumber && !obj.Ticket
      && !obj.RequestingUser && !obj.Request && !obj.AccessRequestType) return null;
  const user = obj.User ?? obj.Principal ?? obj.RequestingUser ?? "";
  const account = obj.Account ?? obj.AccountName ?? "";
  const ticket = obj.TicketNumber ?? obj.Ticket ?? obj.Request?.Number ?? "";
  const result = obj.Result ?? obj.Status ?? "";
  const lvl = /denied|rejected|failed/i.test(result) ? "warn" : "info";
  return {
    timestamp: obj.Timestamp ? vendorTime(obj.Timestamp) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "one-identity",
    level: lvl,
    category: "identity",
    message: `OneIdentity ${eventType} user=${user} asset=${asset} account=${account} ticket=${ticket} result=${result}`,
    user: safeUser(user),
    hostname: asset,
    action: eventType,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseOneIdentityJson",
  };
}


export function parseEntrustHSMJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Entrust HSM / nShield JSON: operation + keyId + user + status
  const operation = obj.operation ?? obj.Operation ?? obj.eventType ?? "";
  const keyId = obj.keyId ?? obj.key_id ?? obj.objectLabel ?? "";
  if (!operation && !keyId) return null;
  if (!/hsm|nshield|luna|entrust|pkcs11/i.test(obj.module ?? obj.source ?? obj.device ?? JSON.stringify(obj).slice(0, 100))) return null;
  const user = obj.user ?? obj.operator ?? obj.userName ?? "";
  const module = obj.module ?? obj.device ?? "";
  const status = obj.status ?? obj.result ?? "";
  const lvl = /fail|error|tamper/i.test(status) ? "error" : /KeyDeletion|KeyExport|Destroy/i.test(operation) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "entrust-hsm",
    level: lvl,
    category: "identity",
    message: `Entrust HSM ${operation} module=${module} key=${keyId} user=${user} status=${status}`,
    user: safeUser(user),
    action: operation,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseEntrustHSMJson",
  };
}

// ── Batch 54 JSON parsers — Cisco Meraki, Panorama, Checkpoint, Juniper Mist, New Relic ─────────

export function parsePaloAltoPanoramaJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Palo Alto Panorama JSON: type + subtype + serial + threat_id
  const type = obj.type ?? obj.log_type ?? "";
  const serial = obj.serial ?? obj.device_serial ?? "";
  if (!type || !serial) return null;
  if (!obj.src && !obj.dst && !obj.rule && !obj.threat_id) return null;
  const subtype = obj.subtype ?? "";
  const srcIp = obj.src ?? obj.source_ip ?? "";
  const dstIp = obj.dst ?? obj.destination_ip ?? "";
  const rule = obj.rule ?? obj.rule_name ?? "";
  const severity = obj.severity ?? obj.threat_category ?? "informational";
  const action = obj.action ?? "";
  const lvl = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.receive_time ? vendorTime(obj.receive_time) : obj.time_generated ? vendorTime(obj.time_generated) : new Date(),
    source: "paloalto-panorama",
    level: lvl,
    category: type === "THREAT" ? "threat" : "network",
    message: `Panorama ${type}/${subtype} serial=${serial} src=${srcIp}→${dstIp} rule=${rule} severity=${severity}`,
    // The firewall that reported the event — Panorama names it `device_name`,
    // and it was the one identity in the record with nowhere to go. Without it
    // every rule and dashboard that groups by host puts an entire multi-firewall
    // estate in one bucket.
    hostname: typeof obj?.device_name === "string" && obj.device_name ? obj.device_name : undefined,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    // Panorama's THREAT record names the destination port and the protocol;
    // a vulnerability hit on an inbound web rule could not say WHICH
    // listener it reached. Stump Industries, LLC
    port: safePort(obj.dstport ?? obj.dport ?? obj.dst_port ?? obj.destination_port),
    protocol: safeProto(obj.proto ?? obj.protocol),
    action: action || rule,
    rawLine: JSON.stringify(obj),
    parserUsed: "parsePaloAltoPanoramaJson",
  };
}

export function parseCheckPointInfinityJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Check Point Smart-1 / Infinity JSON: product + action + src + dst
  const product = obj.product ?? obj.Product ?? "";
  if (!/checkpoint|check.point|SmartConsole|blade/i.test(product + (obj.blade ?? "") + (obj.type ?? ""))) return null;
  const action = obj.action ?? obj.Action ?? "";
  const srcIp = obj.src ?? obj.source_ip ?? "";
  const dstIp = obj.dst ?? obj.destination_ip ?? "";
  const dport = obj.dport ?? obj.destination_port ?? "";
  const rule = obj.rule_name ?? obj.rule ?? "";
  const blade = obj.blade ?? obj.Blade ?? "";
  const lvl = /Drop|Reject|Block/i.test(action) ? "warn" : "info";
  return {
    // `time` arrives in more than one shape depending on the export: Log
    // Exporter emits epoch seconds, other Smart-1 / Infinity exports emit an
    // ISO string. `"2026-03-15T12:34:56Z" * 1000` is NaN, so an ISO-configured
    // deployment produced an Invalid Date and was stamped with INGEST time —
    // the same numeric-unit assumption that lost every RFC3339 Cloudflare
    // record. Accept the string form, and treat a 13-digit value as
    // milliseconds rather than multiplying it into the year 58000.
    timestamp: (() => {
      const t = obj.time;
      if (t == null || t === "") return new Date();
      if (typeof t === "string" && !/^\d+(?:\.\d+)?$/.test(t)) {
        const d = vendorTime(t);
        if (!isNaN(d.getTime())) return d;
        return new Date();
      }
      const n = Number(t);
      if (!isFinite(n)) return new Date();
      return vendorTime(n > 1e11 ? n : n * 1000);
    })(),
    source: "checkpoint-infinity",
    level: lvl,
    category: "network",
    message: `Checkpoint ${action} src=${srcIp}→${dstIp}:${dport} rule=${rule} blade=${blade} product=${product}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dport ? parseInt(String(dport), 10) : undefined),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCheckPointInfinityJson",
  };
}

export function parseNewRelicSecurityJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // New Relic alert notification JSON: condition_name + policy_name + current_state
  const conditionName = obj.condition_name ?? obj.alert_name ?? obj.title ?? "";
  const policyName = obj.policy_name ?? obj.policy ?? "";
  if (!conditionName && !policyName) return null;
  // `title` and `policy` are universal alert vocabulary — an AWS Detective
  // finding carries both and was re-sourced to New Relic. New Relic identifies
  // its own alerts by condition/policy id, account and entity GUID; require one.
  if (!obj.condition_name && !obj.alert_name && !obj.newrelic
      && !obj.entity_guid && !obj.entityGuid && !obj.nrql && !obj.policy_url
      && !obj.condition_id && obj.vendor !== "newrelic") return null;
  if (!obj.account_id && !obj.current_state && !obj.condition_id) return null;
  const state = obj.current_state ?? obj.status ?? "open";
  const threshold = obj.condition?.terms?.[0]?.threshold ?? obj.threshold ?? "";
  const currentValue = obj.current_value ?? "";
  const accountId = obj.account_id ?? "";
  // The record STATES its severity — "CRITICAL" — and this read only `state`,
  // so a critical production incident and a warning-level one both graded
  // `warn` and neither could ever reach `error`. `open` is a lifecycle state,
  // not a severity, and it was standing in for one.
  const nrSev = String(obj.severity ?? obj.priority ?? "");
  const lvl: "error" | "warn" | "info" =
    /critical|fatal/i.test(nrSev) ? "error"
    : /warn|high/i.test(nrSev) ? "warn"
    : /open/i.test(state) ? "warn" : "info";
  // `details` is New Relic's own sentence about what breached — "Error
  // percentage > 5.0% for at least 5 minutes on 'checkout-api'" — and the
  // entity it fired on is in targets[0].name. Neither reached anything, so the
  // alert named its condition and never what actually happened or to what.
  const nrTarget = Array.isArray(obj.targets) && typeof obj.targets[0]?.name === "string"
    ? obj.targets[0].name : "";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "newrelic",
    level: lvl,
    category: "threat",
    message: [`NewRelic ${conditionName}`.trim(),
              policyName ? `policy=${policyName}` : "", state ? `state=${state}` : "",
              threshold ? `threshold=${threshold}` : "",
              currentValue ? `value=${currentValue}` : "",
              nrSev ? `severity=${nrSev}` : "",
              nrTarget ? `target=${nrTarget}` : "",
              accountId ? `account=${accountId}` : "",
              obj.account_name ? `account_name=${obj.account_name}` : "",
              typeof obj.details === "string" && obj.details ? `— ${obj.details.slice(0, 300)}` : ""
             ].filter(Boolean).join(" "),
    // NO action. It held the CONDITION NAME — "Checkout API error rate above
    // 5%" — a per-condition sentence in the column that says what was DONE
    // about the event. New Relic alerting enforces nothing, and `current_state`
    // is not a substitute: "open" normalises to "allow", so a firing incident
    // would be filed as permitted. The state goes to a field.
    fields: {
      ...(conditionName ? { findingType: String(conditionName).slice(0, 128) } : {}),
      ...(state ? { findingState: String(state).slice(0, 32) } : {}),
      ...(nrSev ? { vendorSeverity: nrSev.slice(0, 16) } : {}),
      ...(nrTarget ? { targetObject: nrTarget.slice(0, 128) } : {}),
    },
    // `account_name` is the New Relic TENANT — "Acme Production" — not a
    // person, and reading it as the principal put an organisation in the user
    // column on every alert: "who triggered this" answered with the company,
    // and per-user aggregation over New Relic collapsed to one row. The
    // account's identity belongs in the message beside its id.
    user: safeUser(obj.user_name ?? obj.userName ?? obj.user),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseNewRelicSecurityJson",
  };
}

export function parseDynatraceSecurityJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Dynatrace security problem: displayId + title + severityLevel + impactLevel
  const displayId = obj.displayId ?? obj.problemId ?? "";
  const title = obj.title ?? obj.displayName ?? "";
  if (!displayId && !title) return null;
  if (!obj.severityLevel && !obj.impactLevel && !obj.rootCauseEntity) return null;
  const severity = obj.severityLevel ?? obj.impactLevel ?? "PERFORMANCE";
  const status = obj.status ?? "OPEN";
  const rootCause = obj.rootCauseEntity?.displayName ?? obj.rootCauseEntity?.entityId?.id ?? "";
  const lvl = /AVAILABILITY|ERROR/i.test(severity) ? "error" : /PERFORMANCE/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.startTime ? vendorTime(obj.startTime) : new Date(),
    source: "dynatrace",
    level: lvl,
    category: "threat",
    message: `Dynatrace ${displayId} ${title} severity=${severity} status=${status} rootCause=${rootCause}`,
    action: title || displayId,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseDynatraceSecurityJson",
  };
}

// ── Batch 53 JSON parsers — Falco, Trivy, OWASP ZAP, Semgrep, Datadog Security, Orca ───────────

export function parseFalcoRuntimeJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Falco JSON output: rule + priority + output_fields
  const rule = obj.rule ?? "";
  const priority = obj.priority ?? "";
  if (!rule || !priority) return null;
  // Falco alerts always carry output / output_fields; without them {rule,
  // priority} is just generic JSON.
  if (obj.output_fields === undefined && obj.fields === undefined && obj.output === undefined) return null;
  const fields = obj.output_fields ?? obj.fields ?? {};
  const procName = fields["proc.name"] ?? fields.proc_name ?? "";
  const user = fields["user.name"] ?? fields.user ?? "";
  const container = fields["container.id"] ?? fields.container_id ?? "";
  const image = fields["container.image.repository"] ?? fields.container_image ?? "";
  const ns = fields["k8s.ns.name"] ?? fields.namespace ?? "";
  const lvl = /CRITICAL|ERROR/i.test(priority) ? "error" : /WARNING/i.test(priority) ? "warn" : "info";
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "falco",
    level: lvl,
    category: "threat",
    message: `Falco [${priority}] ${rule} proc=${procName} user=${user} container=${container} image=${image} ns=${ns}`,
    user: safeUser(user),
    action: rule,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseFalcoRuntimeJson",
  };
}

export function parseOWASPZAPJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // ZAP JSON report: alert + riskcode + cweid + url + param
  const alert = obj.alert ?? obj.name ?? "";
  const riskCode = obj.riskcode ?? obj.risk_code ?? -1;
  if (!alert || riskCode < 0) return null;
  if (!obj.url && !obj.cweid && !obj.instances) return null;
  const risk = ["Informational", "Low", "Medium", "High", "Critical"][Math.min(riskCode, 4)] ?? "Medium";
  const url = obj.url ?? obj.instances?.[0]?.uri ?? "";
  const param = obj.param ?? obj.instances?.[0]?.param ?? "";
  const cweId = obj.cweid ?? "";
  const evidence = obj.evidence ?? obj.instances?.[0]?.evidence ?? "";
  const lvl = riskCode >= 3 ? "error" : riskCode >= 2 ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "owasp-zap",
    level: lvl,
    category: "vulnerability",
    message: `ZAP [${risk}] ${alert} url=${String(url).slice(0, 80)} param=${param} cwe=${cweId} evidence=${String(evidence).slice(0, 40)}`,
    action: alert,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseOWASPZAPJson",
  };
}

export function parseDatadogSecurityJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Datadog Security Signal: type=signal + attributes.status + attributes.rule.name
  const type = obj.type ?? "";
  const ruleName = obj.attributes?.rule?.name ?? obj.rule_name ?? obj.name ?? "";
  // Require type=='signal' OR a Datadog-distinctive marker (signal_id,
  // attributes wrapper, ddsource, vendor=datadog). Bare 'name'+'severity'
  // matches a vast space of generic alert JSON.
  if (type !== "signal" && !obj.signal_id && !obj.attributes
      && !obj.ddsource && obj.vendor !== 'datadog' && obj.source !== 'datadog-security') {
    return null;
  }
  if (type !== "signal" && !ruleName) return null;
  if (!obj.attributes && !obj.severity && !obj.signal_id) return null;
  const severity = obj.attributes?.status ?? obj.severity ?? "medium";
  const signalId = obj.id ?? obj.signal_id ?? "";
  const service = obj.attributes?.tags?.find((t: string) => t.startsWith("service:"))?.split(":")?.[1] ?? "";
  const host = obj.attributes?.tags?.find((t: string) => t.startsWith("host:"))?.split(":")?.[1] ?? "";
  const lvl = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.attributes?.timestamp ? vendorTime(obj.attributes.timestamp) : new Date(),
    source: "datadog-security",
    level: lvl,
    category: "threat",
    message: `Datadog ${ruleName} severity=${severity} signal=${signalId} service=${service} host=${host}`,
    hostname: host,
    action: ruleName || signalId,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseDatadogSecurityJson",
  };
}

// ── Batch 52 JSON parsers — Juniper, FortiNAC, Varonis, Proofpoint TAP, Mimecast, Exabeam ──────

export function parseJuniperSRXJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Juniper SRX JSON (Security Events): event-tag + source-address + destination-address
  // Don't fall back to generic obj.category — many tools tag firewall logs
  // with category:'firewall' and would be mis-attributed to Juniper.
  const eventTag = obj["event-tag"] ?? obj.eventTag ?? "";
  if (!eventTag) return null;
  if (!/juniper|srx|junos|RT_FLOW|RT_IDS|RT_UTM/i.test(eventTag + (obj.product ?? "") + (obj.vendor ?? ""))) return null;
  const srcIp = obj["source-address"] ?? obj.sourceAddress ?? obj.src_ip ?? "";
  const dstIp = obj["destination-address"] ?? obj.destinationAddress ?? obj.dst_ip ?? "";
  const dstPort = obj["destination-port"] ?? obj.destinationPort ?? "";
  // The SRX security-event schema spells the protocol `protocol-id`, as an IANA
  // NUMBER. Only `protocol` was read, so `proto` was empty on every real record:
  // the protocol column was blank, and the message rendered a doubled space
  // where it should have been — the visible hole that led here.
  const SRX_PROTO: Record<string, string> = { "1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "58": "icmpv6" };
  const protoId = obj["protocol-id"] ?? obj.protocolId;
  const proto = obj.protocol ?? obj.proto
    ?? (protoId != null ? SRX_PROTO[String(protoId)] ?? String(protoId) : "");
  const zone = obj["source-zone-name"] ?? obj.sourceZone ?? "";
  // The POLICY that made the decision, the SERVICE it matched and the SRX's own
  // reason were all dropped. "deny-inbound-smb matched junos-smb, policy deny"
  // is the whole finding on an inbound 445 from an external address — without
  // it the message says only that something was denied. The sibling SRX parser
  // in pack13 already carries the policy name; the same product parsed two ways
  // should not disagree about which facts matter.
  const srxPolicy = obj["policy-name"] ?? obj.policyName;
  const srxService = obj["service-name"] ?? obj.serviceName;
  const srxReason = obj.reason;
  const srxDstZone = obj["destination-zone-name"] ?? obj.destinationZone;
  const action = /DENY|BLOCK|DROP/i.test(eventTag) ? "Deny" : "Allow";
  const lvl = /DENY|BLOCK|DROP/i.test(eventTag) ? "warn" : "info";
  // `username` is "N/A" on flow events that carry no identity — a literal, not
  // a name — so it is filtered rather than filed as a user called "N/A", which
  // would let a groupBy-user rule count unrelated flows as one principal.
  const rawUser = obj.username ?? obj.user ?? "";
  const srxUser = /^(n\/a|unknown|-|)$/i.test(String(rawUser).trim()) ? undefined : String(rawUser);
  return {
    // The SRX names its clock field `event-time`; only `timestamp` was read, so
    // every flow event was stamped with the INGEST time. On a firewall feed
    // that silently destroys ordering, and any rule with a time window on it.
    // Stump Industries, LLC
    timestamp: obj.timestamp ? vendorTime(obj.timestamp)
      : obj["event-time"] ? vendorTime(obj["event-time"]) : new Date(),
    source: "juniper-srx",
    level: lvl,
    category: "network",
    message: [`Juniper ${eventTag}`, proto, `${srcIp}→${dstIp}:${dstPort}`,
              zone ? `zone=${zone}${srxDstZone ? `→${srxDstZone}` : ""}` : "",
              srxService ? `service=${srxService}` : "",
              srxPolicy ? `policy=${srxPolicy}` : "",
              srxReason ? `reason=${srxReason}` : ""].filter(Boolean).join(" ").slice(0, 500),
    // The device that made the decision was in the line under the literal key
    // `hostname` and was dropped, so a multi-firewall estate could not tell
    // which SRX denied the flow.
    hostname: typeof obj.hostname === "string" ? obj.hostname : undefined,
    user: safeUser(srxUser),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(String(dstPort), 10) : undefined),
    protocol: safeProto(proto),
    action,
    fields: (srxPolicy || srxService || srxReason) ? {
      ...(srxPolicy ? { policyName: String(srxPolicy).slice(0, 96) } : {}),
      ...(srxService ? { service: String(srxService).slice(0, 64) } : {}),
      ...(srxReason ? { failureReason: String(srxReason).slice(0, 96) } : {}),
      ...(action === "Deny" ? { outcome: "blocked" } : {}),
    } : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseJuniperSRXJson",
  };
}

export function parseFortiNACJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Fortinet FortiNAC: deviceID + macAddress + vlanId + authResult
  const mac = obj.macAddress ?? obj.mac ?? "";
  const authResult = obj.authResult ?? obj.action ?? obj.status ?? "";
  if (!mac && !authResult) return null;
  if (!/fortinac|forti.*nac/i.test(obj.product ?? obj.vendor ?? obj.source ?? "")) return null;
  const user = obj.username ?? obj.user ?? "";
  const ip = obj.ipAddress ?? obj.ip ?? "";
  const vlan = obj.vlanId ?? obj.vlan ?? "";
  const policy = obj.policy ?? obj.profileName ?? "";
  const event = obj.eventType ?? obj.event ?? "";
  const lvl = /DENY|QUARANTINE|ISOLATE/i.test(authResult) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "fortinet-nac",
    level: lvl,
    category: "authentication",
    message: `FortiNAC ${event} ${authResult} user=${user} mac=${mac} ip=${ip} vlan=${vlan} policy=${policy}`,
    user: safeUser(user),
    sourceIp: safeIp(ip),
    action: authResult,
    // "Host Isolated" is an event ABOUT a host, and FortiNAC names it
    // `hostName` — dropped, so a quarantine action could not be joined to the
    // endpoint's own telemetry. `deviceName` is the controller that enforced
    // it, which is a different thing and stays in the message.
    // Stump Industries, LLC
    hostname: typeof obj.hostName === "string" ? obj.hostName
      : typeof obj.hostname === "string" ? obj.hostname : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseFortiNACJson",
  };
}


// ── Batch 51 JSON parsers — Okta, Ping Identity, SailPoint IIQ, CyberArk PAM, Delinea ─────────

export function parseOktaWorkforceJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Okta System Log JSON: eventType + actor.login + outcome.result
  const eventType = obj.eventType ?? obj.event_type ?? "";
  const actor = obj.actor?.login ?? obj.actor?.alternateId ?? "";
  if (!eventType || !actor) return null;
  if (!obj.outcome && !obj.target && !obj.client) return null;
  const outcome = obj.outcome?.result ?? "";
  const reason = obj.outcome?.reason ?? "";
  const target = obj.target?.[0]?.displayName ?? obj.target?.[0]?.alternateId ?? "";
  const ip = obj.client?.ipAddress ?? obj.request?.ipChain?.[0]?.ip ?? "";
  const geo = obj.client?.geographicalContext?.country ?? "";
  const lvl = /FAILURE|DENIED|LOCKED/i.test(outcome) ? "warn" : "info";
  return {
    timestamp: obj.published ? vendorTime(obj.published) : new Date(),
    source: "okta-workforce",
    level: lvl,
    category: "authentication",
    message: `Okta ${eventType} outcome=${outcome} actor=${actor} target=${target} ip=${ip} geo=${geo} reason=${reason}`,
    user: safeUser(actor),
    sourceIp: safeIp(ip),
    action: eventType,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseOktaWorkforceJson",
  };
}

export function parseSailPointIIQJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // SailPoint IIQ REST API event: taskName + ownerName + completionStatus
  const taskName = obj.taskName ?? obj.task?.name ?? obj.type ?? "";
  const identity = obj.targetName ?? obj.nativeIdentity ?? obj.ownerName ?? "";
  if (!taskName && !identity) return null;
  if (!obj.entitlementChanges && !obj.completionStatus && !obj.policyViolations) return null;
  const status = obj.completionStatus ?? obj.status ?? "";
  const approver = obj.requesterDisplayName ?? obj.approver ?? "";
  const entitlement = obj.entitlementChanges?.[0]?.displayName ?? "";
  const lvl = /Failed|Rejected|Violation/i.test(status + taskName) ? "warn" : "info";
  return {
    timestamp: obj.created ? vendorTime(obj.created) : new Date(),
    source: "sailpoint-iiq",
    level: lvl,
    category: "identity",
    message: `SailPoint ${taskName} identity=${identity} entitlement=${entitlement} approver=${approver} status=${status}`,
    user: safeUser(identity),
    action: taskName,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSailPointIIQJson",
  };
}

export function parseDelineaJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Delinea Secret Server: EventType + SecretId + SecretName + UserDisplayName
  const eventType = obj.EventType ?? obj.event_type ?? obj.Action ?? "";
  const secretId = obj.SecretId ?? obj.secret_id ?? "";
  if (!eventType && !secretId) return null;
  if (!obj.SecretName && !obj.UserDisplayName && !obj.FolderPath) return null;
  const secretName = obj.SecretName ?? obj.secret_name ?? "";
  const user = obj.UserDisplayName ?? obj.UserName ?? obj.user ?? "";
  const folder = obj.FolderPath ?? obj.folder ?? "";
  const ip = obj.IpAddress ?? obj.ip ?? "";
  const result = obj.Result ?? obj.result ?? "";
  const lvl = /fail|deny/i.test(result) ? "warn" : /Delete|Disable|Force/i.test(eventType) ? "warn" : "info";
  return {
    timestamp: obj.DateRecorded ? vendorTime(obj.DateRecorded) : new Date(),
    source: "delinea-secret-server",
    level: lvl,
    category: "identity",
    // Every clause was appended unconditionally, so a record that states no
    // result — which is most of them, since Delinea only writes one on a
    // failure — ended in `result=`, an empty assignment a reader takes as "the
    // result was blank" rather than "there was none". Same for a secret with no
    // folder or an event with no address.
    message: [`Delinea ${eventType}`,
              user ? `user=${user}` : "",
              secretName || secretId ? `secret=${[secretId, secretName].filter(Boolean).join(":")}` : "",
              folder ? `folder=${folder}` : "",
              ip ? `ip=${ip}` : "",
              result ? `result=${result}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    sourceIp: safeIp(ip),
    action: eventType,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseDelineaJson",
  };
}

// ── Batch 50 JSON parsers — HashiCorp Vault, Prisma Cloud, F5 BIG-IP, Cisco Duo, Lacework ─────

export function parseHashiCorpVaultJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Vault audit JSON: type=request|response + auth.display_name + request.path
  const type = obj.type ?? "";
  if (type !== "request" && type !== "response") return null;
  if (!obj.request?.path && !obj.auth?.display_name) return null;
  const path = obj.request?.path ?? "";
  const op = obj.request?.operation ?? "";
  const user = obj.auth?.display_name ?? obj.auth?.entity_alias?.name ?? "";
  const srcIp = obj.request?.remote_address ?? "";
  const authType = obj.auth?.accessor ?? obj.auth?.token_type ?? "";
  const errMsg = obj.error ?? obj.response?.data?.error ?? "";
  const lvl = errMsg ? "warn" : /delete|revoke|unseal/i.test(op) ? "warn" : "info";
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "hashicorp-vault",
    level: lvl,
    category: "identity",
    message: `Vault ${type} ${op} path=${path} user=${user} auth=${authType}${errMsg ? ` error=${String(errMsg).slice(0, 60)}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: op || type,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseHashiCorpVaultJson",
  };
}

export function parsePrismaCloudJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Prisma Cloud alert: policy.name + resource.name + severity + status
  const policyName = obj.policy?.name ?? obj.policyName ?? obj.policy_name ?? "";
  const resourceId = obj.resource?.rrn ?? obj.resource?.id ?? obj.resource_id ?? "";
  if (!policyName && !resourceId) return null;
  // A bare `policyName`/`resource_id` pair is not Prisma — an Azure OpenAI
  // deployment record carries `resourceId` and was reported as a Prisma Cloud
  // posture alert. Prisma names its resources with an RRN and always ships its
  // own alert envelope; require one of those.
  if (!obj.resource?.rrn && !obj.prisma && !obj.alertId && !obj.alertRuleName
      && !obj.cloudType && !obj.policyType && !obj.complianceMetadata
      && !obj.accountName && !obj.policy?.name) return null;
  // A Prisma Cloud alert ALWAYS names a cloud resource. Claiming on
  // policyName + status alone made this cloud-posture parser swallow endpoint
  // records — a Windows ProcessLaunch denial from an EPM product has both, and
  // came out as a Prisma Cloud alert with empty resource/account/cloud fields.
  if (!resourceId && !obj.resource && !obj.cloudType && !obj.accountId
      && !obj.resource_id && !obj.rrn) return null;
  if (!obj.severity && !obj.status && !obj.reason) return null;
  const severity = obj.severity ?? obj.policy?.severity ?? "medium";
  const account = obj.resource?.account ?? obj.accountId ?? "";
  const status = obj.status ?? obj.alertStatus ?? "open";
  const cloud = obj.resource?.cloudType ?? obj.cloudType ?? "";
  // The RRN is an internal address; `resource.name` is what the bucket is
  // actually called, which is the half an analyst and a rule can both read.
  const resourceName = obj.resource?.name ?? obj.resourceName ?? "";
  const resourceType = obj.resource?.resourceType ?? obj.resourceType ?? "";
  const labels = obj.policy?.labels ?? obj.labels;
  const compliance = Array.isArray(labels)
    ? labels.filter((l: any) => typeof l === "string").slice(0, 10).join(",") : "";
  const lvl = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.alertTime ? vendorTime(obj.alertTime) : obj.firstSeen ? vendorTime(obj.firstSeen) : new Date(),
    source: "prisma-cloud",
    level: lvl,
    category: "vulnerability",
    message: [`Prisma Cloud ${policyName}`.trim(),
              `severity=${severity}`,
              resourceName ? `resource=${resourceName}` : resourceId ? `resource=${resourceId}` : "",
              account ? `account=${account}` : "",
              cloud ? `cloud=${cloud}` : "",
              `status=${status}`,
              compliance ? `compliance=${compliance}` : ""].filter(Boolean).join(" "),
    // NO action. It held the POLICY NAME — "AWS S3 bucket publicly accessible"
    // — a per-policy string with no shared prefix that nothing can group,
    // filter or compare, in the one column that says what was DONE about the
    // event. Prisma Cloud reports posture; it permits and refuses nothing, so
    // there is no verdict to state. Its `status` is NOT a substitute: OPEN
    // normalises to "allow" and RESOLVED to "block", which would file a live
    // public bucket as ALLOWED and a fixed one as BLOCKED — exactly backwards,
    // and the same trap already adjudicated in parseTenableCloud. The status
    // goes to a field.
    fields: {
      ...(policyName ? { findingType: String(policyName).slice(0, 128) } : {}),
      ...(status ? { findingState: String(status).slice(0, 32) } : {}),
      ...(severity ? { vendorSeverity: String(severity).slice(0, 16) } : {}),
      ...(resourceName || resourceId
        ? { targetObject: String(resourceName || resourceId).slice(0, 300) } : {}),
      ...(resourceType ? { targetClass: String(resourceType).slice(0, 64) } : {}),
      // The policy's compliance labels — PCI-DSS, CIS-AWS-1.5 — are the whole
      // reason a posture product exists and reached nothing at all, so no
      // finding could be rolled up to the standard it violates.
      ...(compliance ? { complianceLabels: compliance.slice(0, 200) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "parsePrismaCloudJson",
  };
}

export function parseF5BIGIPJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // F5 BIG-IP ASM JSON: unit_hostname + attack_type + request.uri
  const hostname = obj.unit_hostname ?? obj.hostname ?? "";
  const attackType = obj.attack_type ?? obj.sig_name ?? "";
  if (!hostname && !attackType) return null;
  if (!/bigip|f5|asm/i.test(hostname + (obj.management_ip_address ?? "") + (obj.request?.uri ?? ""))) return null;
  const srcIp = obj.ip_client ?? obj.src_ip ?? "";
  const uri = obj.request?.uri ?? obj.uri ?? "";
  const action = obj.action ?? obj.policy_action ?? "block";
  const severity = obj.severity ?? obj.violation_rating ?? "medium";
  const lvl = /critical|high/i.test(severity) || /SQL|XSS|RCE/i.test(attackType) ? "error" : "warn";
  return {
    timestamp: obj.date_time ? vendorTime(obj.date_time) : new Date(),
    source: "f5-bigip",
    level: lvl,
    category: "network",
    message: `F5 BIG-IP ${attackType} ${action} src=${srcIp} uri=${String(uri).slice(0, 60)} severity=${severity}`,
    sourceIp: safeIp(srcIp),
    hostname,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseF5BIGIPJson",
  };
}

export function parseCiscoDuoJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Cisco Duo auth log JSON: result + factor + user.name + access_device.ip
  const result = obj.result ?? obj.auth_result ?? "";
  const factor = obj.factor ?? "";
  const user = obj.user?.name ?? obj.username ?? "";
  if (!result || !user) return null;
  if (!factor && !obj.application?.name && !obj.integration) return null;
  const app = obj.application?.name ?? obj.application ?? "";
  const srcIp = obj.access_device?.ip ?? obj.ip ?? "";
  const reason = obj.reason ?? "";
  const lvl = /FAILURE|FRAUD|DENY/i.test(result) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp * 1000) : new Date(),
    source: "cisco-duo",
    level: lvl,
    category: "authentication",
    message: `Duo MFA ${result} user=${user} factor=${factor} app=${app} ip=${srcIp} reason=${reason}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: result,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCiscoDuoJson",
  };
}

export function parseLaceworkJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Lacework alert: alertId + severity + policyId + entityMap.
  // (alertId|policyId)+severity alone is a GENERIC cloud-alert shape (MCAS and
  // others match it and were stolen here) — require a Lacework-distinctive
  // signal too: entityMap/alertProps/alertType, the LQL upper-case column
  // forms, or an explicit lacework marker.
  // …and `alertType` on its own is NOT that signal: Cisco Meraki's webhook
  // carries `alertType: "IDS alert"`, so a documented Meraki IDS alert was
  // rendered as "Lacework alert=0 policy= severity=medium", with source
  // lacework, category vulnerability and both IPs dropped — a network intrusion
  // filed as a cloud posture finding. Pair it with a Lacework-specific shape.
  const laceworkish = obj.entityMap != null || obj.alertProps != null
    || (obj.alertType != null && (obj.lacework != null || obj.policyId != null
                                  || obj.alertName != null || obj.accountName != null))
    || obj.ALERT_ID != null || obj.POLICY_ID != null || obj.SEVERITY != null
    || /lacework/i.test(String(obj.source ?? obj.vendor ?? ""));
  if (!laceworkish) return null;
  const alertId = obj.alertId ?? obj.ALERT_ID ?? "";
  const policyId = obj.policyId ?? obj.POLICY_ID ?? "";
  if (!alertId && !policyId) return null;
  if (!obj.severity && !obj.SEVERITY && !obj.alertType) return null;
  const severity = obj.severity ?? obj.SEVERITY ?? "medium";
  const alertType = obj.alertType ?? obj.ALERT_TYPE ?? "";
  const status = obj.status ?? obj.STATUS ?? "open";
  const account = obj.account ?? obj.tenantName ?? "";
  const lvl = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.startTime ? vendorTime(obj.startTime) : new Date(),
    source: "lacework",
    level: lvl,
    category: "vulnerability",
    message: ["Lacework",
              alertId ? `alert=${alertId}` : "", policyId ? `policy=${policyId}` : "",
              severity ? `severity=${severity}` : "", alertType ? `type=${alertType}` : "",
              account ? `account=${account}` : "", status ? `status=${status}` : ""].filter(Boolean).join(" "),
    action: policyId || alertType,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseLaceworkJson",
  };
}

export function parseWizJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Wiz cloud security: id + severity + status + resource.type + sourceRules[]
  const id = obj.id ?? "";
  const severity = obj.severity ?? "";
  if (!id || !severity) return null;
  // Wiz severities are strings ("CRITICAL"/"HIGH"). A HackerOne report carries
  // severity as an OBJECT ({rating:"high"}) and this parser claimed it,
  // rendering "severity=[object Object]" — decline non-scalar severities so
  // bug-bounty reports reach their own parser.
  if (typeof severity !== "string" && typeof severity !== "number") return null;
  // `id` + `severity` + `type` are the three most universal keys in security
  // JSON, and `type: "alert"` satisfied the third — so a Nozomi OT alert
  // ("Unauthorized PLC Program Download", severity 9) was relabelled a Wiz
  // cloud issue and rendered "Wiz issue … resource=: cloud=" at level info,
  // because Wiz severities are WORDS and 9 matched neither CRITICAL nor HIGH.
  // Require something Wiz actually emits.
  if (!obj.sourceRules && !obj.resource?.type && !obj.entitySnapshot
      && !obj.wiz && !obj.wiz_issue_id && !obj.vendorSeverity && !obj.control) return null;
  // A numeric severity is not Wiz's scale; a product that grades 1-10 is
  // announcing it is a different product.
  if (typeof severity === "number") return null;
  const issueType = obj.type ?? "";
  // The Issues API puts the affected resource under `entitySnapshot` (type,
  // name, cloudPlatform, subscriptionExternalId) and the control that raised
  // the issue under `sourceRule`; only the older `resource` spelling was read,
  // so a real issue rendered "resource=: cloud=" and never named its control.
  const snap = obj.entitySnapshot && typeof obj.entitySnapshot === "object" ? obj.entitySnapshot : undefined;
  const ruleName = typeof obj.sourceRule?.name === "string" ? obj.sourceRule.name
    : typeof obj.control?.name === "string" ? obj.control.name : "";
  const resourceType = obj.resource?.type ?? snap?.type ?? "";
  const resourceId = obj.resource?.id ?? snap?.name ?? snap?.providerId ?? "";
  const status = obj.status ?? "OPEN";
  const cloud = obj.subscriptionId ?? obj.project?.id
    ?? ([snap?.cloudPlatform, snap?.subscriptionExternalId].filter(Boolean).join(" ") || "");
  const lvl = /CRITICAL/i.test(String(severity)) ? "error" : /HIGH/i.test(String(severity)) ? "warn" : "info";
  return {
    timestamp: obj.createdAt ? vendorTime(obj.createdAt) : new Date(),
    source: "wiz-cloud",
    level: lvl,
    category: "vulnerability",
    message: [`Wiz issue ${id}`, ruleName ? `— ${String(ruleName).slice(0, 240)}` : "",
      issueType ? `type=${issueType}` : "", `severity=${severity}`,
      resourceType || resourceId ? `resource=${[resourceType, resourceId].filter(Boolean).join(":")}` : "",
      cloud ? `cloud=${cloud}` : "", `status=${status}`].filter(Boolean).join(" "),
    fields: {
      ...(ruleName ? { ruleName: String(ruleName).slice(0, 300) } : {}),
      ...(resourceId ? { resourceName: String(resourceId).slice(0, 300) } : {}),
      ...(resourceType ? { resourceType: String(resourceType).slice(0, 80) } : {}),
      ...(snap?.subscriptionExternalId ? { cloudAccount: String(snap.subscriptionExternalId).slice(0, 64) } : {}),
      ...(snap?.region ? { region: String(snap.region).slice(0, 64) } : {}),
    },
    action: issueType,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseWizJson",
  };
}

// ── Batch 49 JSON parsers — Elastic Security, Splunk, QRadar, Imperva, Aruba, LogRhythm ────────

export function parseElasticSecurityJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const ruleName = obj["kibana.alert.rule.name"] ?? obj.rule?.name ?? obj.signal?.rule?.name ?? "";
  const severity = obj["kibana.alert.severity"] ?? obj.signal?.rule?.severity ?? obj.severity ?? "";
  // `ruleName || severity` is every alerting product on the market — a Shodan
  // Monitor exposure alert was filed as Elastic Security and rendered as
  // "Elastic Security  severity=critical host= user=" with every Elastic field
  // empty. Require Elastic's own envelope alongside the generic pair.
  if (!ruleName && !severity) return null;
  if (!obj["kibana.alert.rule.name"] && !obj["kibana.alert.severity"] && !obj.kibana
      && !obj["event.kind"] && !obj.elastic_security && !obj.signal && !obj["rule.id"]
      && !(obj.ruleName && (obj.host || obj.user || obj["@timestamp"]))) return null;
  if (!/elastic|kibana|ecs/i.test(JSON.stringify(obj).slice(0, 200))) return null;
  const host = obj["host.name"] ?? obj.host?.name ?? "";
  const user = obj["user.name"] ?? obj.user?.name ?? "";
  const mitre = obj["kibana.alert.rule.threat"]?.[0]?.technique?.[0]?.id ?? obj.signal?.rule?.threat?.[0]?.technique?.[0]?.id ?? "";
  const status = obj["kibana.alert.workflow_status"] ?? obj.signal?.status ?? "open";
  const lvl = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "elastic-security",
    level: lvl,
    category: "threat",
    message: [`Elastic Security ${ruleName}`.trim(),
              severity ? `severity=${severity}` : "", host ? `host=${host}` : "",
              user ? `user=${user}` : "", mitre ? `mitre=${mitre}` : "",
              status ? `status=${status}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    hostname: host,
    // NO action. It held the DETECTION RULE'S NAME — "Potential Credential
    // Dumping via LSASS" — and a per-rule string in the verdict column can
    // never be grouped: every rule produces its own value, so "what was
    // blocked" was unanswerable. Elastic Security signals a detection and
    // enforces nothing. `workflow_status` is not a substitute either: "open"
    // normalises to "allow", which would file an unhandled LSASS dump as
    // permitted. It goes to a field.
    fields: {
      ...(ruleName ? { findingType: String(ruleName).slice(0, 128) } : {}),
      ...(status ? { findingState: String(status).slice(0, 32) } : {}),
      ...(severity ? { vendorSeverity: String(severity).slice(0, 16) } : {}),
      ...(mitre ? { mitreTechniqueId: String(mitre).slice(0, 16) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseElasticSecurityJson",
  };
}

export function parseSplunkNotableJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // (event_id, severity) matches every alerting JSON. Demand a
  // Splunk-distinctive marker: search_name (Splunk-specific),
  // notable, _time, risk_score, or rule_name (vs the too-generic
  // event_id fallback).
  const searchName = obj.search_name ?? "";
  const ruleId = obj.rule_id ?? "";
  // …but `rule_id` is no more Splunk-distinctive than `event_id` was: CodeQL,
  // GitHub GHAS, Horusec, gosec and Exabeam all emit it, and each was rendered
  // as "Splunk notable  rule=… " — a SAST finding filed as a Splunk ES notable,
  // attributing another product's detection to a SIEM the customer may not even
  // run. Accept it only inside a Splunk-shaped record.
  const splunkCtx = obj._time || obj.splunk || obj.urgency || obj.drilldown_search
    || obj.owner || obj.notable_id || obj.vendor === 'splunk' || obj.source === 'splunk-siem';
  if (!searchName && !obj.notable && !(ruleId && splunkCtx)
      && !obj.risk_score && !splunkCtx) {
    return null;
  }
  if (!searchName && !obj.notable && !(ruleId && splunkCtx)) return null;
  if (!obj.severity && !obj.risk_score && !obj.notable) return null;
  const severity = obj.severity ?? "medium";
  const srcIp = obj.src_ip ?? obj.src ?? "";
  const dstIp = obj.dest_ip ?? obj.dest ?? "";
  const user = obj.user ?? obj.src_user ?? "";
  const riskScore = obj.risk_score ?? "";
  const lvl = /high|critical/i.test(severity) || Number(riskScore) >= 80 ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj._time ? vendorTime(obj._time) : new Date(),
    source: "splunk-siem",
    level: lvl,
    category: "threat",
    message: `Splunk notable ${searchName} rule=${ruleId} severity=${severity} risk=${riskScore} src=${srcIp} dst=${dstIp} user=${user}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: searchName || ruleId,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSplunkNotableJson",
  };
}

export function parseImpervaJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const attackType = obj.attack_type ?? obj.attackType ?? obj.violation_reason ?? "";
  const clientIp = obj.client_ip ?? obj.clientIp ?? obj.src_ip ?? "";
  if (!attackType || !clientIp) return null;
  if (!/imperva|incapsula|distil/i.test(obj.product ?? obj.source ?? obj.vendor ?? "")) return null;
  const url = obj.url ?? obj.request_url ?? "";
  const action = obj.action ?? obj.block_reason ?? "block";
  const severity = obj.severity ?? "medium";
  const country = obj.country ?? obj.client_country ?? "";
  const lvl = /SQLi|XSS|RCE|LFI|critical/i.test(attackType + severity) ? "error" : "warn";
  return {
    timestamp: obj.start_time ? vendorTime(obj.start_time) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "imperva-waf",
    level: lvl,
    category: "network",
    // 60 characters is not a URL budget on a WAF feed: the URL IS the attack,
    // and a SQLi or XSS payload routinely runs past that. Cutting it discards
    // the evidence the record exists to carry.
    message: `Imperva ${attackType} ${action} src=${clientIp}${country ? ` country=${country}` : ""} url=${String(url).slice(0, 400)}`,
    sourceIp: safeIp(clientIp),
    action,
    // This parser emitted NO fields, so the post-parse extractor was left to
    // guess them out of the serialised JSON — and it reads `url=` up to the
    // first space, so `/search?q=1' OR '1'='1` was filed as `/search?q=1'`. The
    // injection payload, which is the entire content of a WAF alert, was cut off
    // at the quote. The parser has the value as a proper JSON string; taking it
    // whole is both correct and stops the guess.
    fields: {
      ...(url ? { requestUrl: String(url).slice(0, 400) } : {}),
      ...(attackType ? { findingType: String(attackType).slice(0, 64) } : {}),
      ...(severity ? { vendorSeverity: String(severity).slice(0, 16) } : {}),
      ...(country ? { country: String(country).slice(0, 32) } : {}),
      ...(/block|deny|drop/i.test(String(action)) ? { outcome: "blocked" } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseImpervaJson",
  };
}

export function parseArubaClearPassJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const mac = obj.mac_address ?? obj.macAddress ?? obj.mac ?? "";
  const authStatus = obj.auth_status ?? obj.authentication_status ?? obj.result ?? "";
  if (!mac && !authStatus) return null;
  if (!obj.enforcement_profile && !obj.role_name && !obj.service_name) return null;
  const user = obj.username ?? obj.user ?? "";
  const role = obj.role_name ?? obj.enforcement_profile ?? "";
  const authMethod = obj.auth_method ?? obj.authentication_method ?? "";
  const srcIp = obj.client_ip ?? obj.ip ?? "";
  const lvl = /Deny|Reject|Fail/i.test(authStatus) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "aruba-clearpass",
    level: lvl,
    category: "authentication",
    message: `ClearPass ${authStatus} user=${user} mac=${mac} role=${role} auth=${authMethod}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: authStatus,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseArubaClearPassJson",
  };
}

export function parseLogRhythmJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const alarmId = obj.alarmId ?? obj.AlarmID ?? "";
  const ruleId = obj.alarmRuleId ?? obj.AlarmRuleID ?? "";
  if (!alarmId && !ruleId) return null;
  if (!obj.riskBasedPriorityMax && !obj.alarmRuleName && !obj.AlarmRuleName) return null;
  const ruleName = obj.alarmRuleName ?? obj.AlarmRuleName ?? "";
  const rbp = obj.riskBasedPriorityMax ?? obj.rbp ?? 0;
  const status = obj.alarmStatus ?? obj.Status ?? "open";
  const entity = obj.entityName ?? obj.EntityName ?? "";
  const lvl = rbp >= 100 ? "error" : rbp >= 50 ? "warn" : "info";
  return {
    timestamp: obj.dateInserted ? vendorTime(obj.dateInserted) : new Date(),
    source: "logrhythm-siem",
    level: lvl,
    category: "threat",
    message: `LogRhythm alarm ${alarmId} rule=${ruleName} rbp=${rbp} status=${status} entity=${entity}`,
    action: ruleName || String(alarmId),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseLogRhythmJson",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 48 JSON parsers — Sentinel, Azure Firewall, MDI, Entra ID, Netskope ────────────────

export function parseMSSentinelJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Microsoft Sentinel SecurityAlert / Incident: AlertName + WorkspaceResourceId
  const alertName = obj.AlertName ?? obj.alertName ?? obj.properties?.alertDisplayName ?? "";
  const workspace = obj.WorkspaceResourceId ?? obj.workspaceResourceId ?? "";
  if (!alertName || (!workspace && !obj.AlertSeverity && !obj.Tactics)) return null;
  if (!/sentinel|SecurityAlert|SecurityIncident/i.test(workspace + (obj.Type ?? "") + (obj.SystemAlertId ?? ""))) return null;
  const severity = obj.AlertSeverity ?? obj.alertSeverity ?? obj.properties?.severity ?? "Medium";
  const tactics = Array.isArray(obj.Tactics) ? obj.Tactics.join(",") : (obj.Tactics ?? "");
  const entities = Array.isArray(obj.Entities) ? obj.Entities.length : 0;
  const status = obj.Status ?? obj.properties?.status ?? "";
  const lvl = /High/i.test(severity) ? "error" : /Medium/i.test(severity) ? "warn" : "info";

  // ── Entities: a JSON STRING in the table this parser is named for ─────────
  // `Entities` is where a Sentinel alert says WHO and WHAT it is about — the
  // account, the host and the address. The Log Analytics `SecurityAlert` table
  // stores it as a JSON *string*; only the REST/incident shape hands back an
  // array. Testing `Array.isArray` alone meant the string form never parsed, so
  // every alert from the table this parser exists to read came out with no
  // user, no hostname and no source IP — and reported `entities=0` in its own
  // message while carrying three. Stump Industries, LLC
  const entityList: any[] = Array.isArray(obj.Entities)
    ? obj.Entities
    : (() => {
        const raw = obj.Entities ?? obj.entities ?? obj.properties?.entities;
        if (typeof raw !== "string" || !raw.trim().startsWith("[")) return [];
        try { const v = JSON.parse(raw); return Array.isArray(v) ? v : []; } catch { return []; }
      })();
  let entUser = "", entHost = "", entIp = "";
  for (const e of entityList) {
    const t = String(e?.Type ?? e?.type ?? "").toLowerCase();
    if (!entUser && t === "account") {
      const n = e.Name ?? e.name ?? e.AadUserId ?? "";
      const suffix = e.UPNSuffix ?? e.upnSuffix ?? "";
      if (n) entUser = suffix ? `${n}@${suffix}` : String(n);
    } else if (!entHost && t === "host") {
      entHost = String(e.HostName ?? e.hostName ?? e.NetBiosName ?? e.DnsDomain ?? "");
    } else if (!entIp && t === "ip") {
      entIp = String(e.Address ?? e.address ?? "");
    }
  }

  // A Sentinel alert that has been triaged and CLOSED arrives byte-identical to
  // a live one unless the disposition is carried, so an analyst re-works a case
  // Sentinel already settled — the same defect already fixed for QRadar
  // offences. It goes in `fields`, not `action`: New/InProgress/Closed is a
  // CASE state, not a verdict on the traffic.
  const extras: Record<string, string> = {};
  if (status) extras.alertStatus = String(status);
  if (obj.Classification) extras.alertClassification = String(obj.Classification);
  if (obj.ClassificationReason) extras.alertClassificationReason = String(obj.ClassificationReason);
  if (tactics) extras.mitreTactic = String(tactics);
  if (obj.ProviderName) extras.alertProvider = String(obj.ProviderName);
  if (obj.SystemAlertId) extras.alertId = String(obj.SystemAlertId);
  // CompromisedEntity is Sentinel's own free-text name for the subject and may
  // be an account OR a host, so it is exposed rather than guessed into a column.
  if (obj.CompromisedEntity) extras.compromisedEntity = String(obj.CompromisedEntity);

  return {
    // TimeGenerated is ingest-side; StartTime is when the activity began. Prefer
    // the record's own event time when it has one.
    timestamp: vendorTime(obj.StartTime ?? obj.TimeGenerated ?? obj.properties?.startTimeUtc ?? Date.now()),
    source: "microsoft-sentinel",
    level: lvl,
    category: "threat",
    // Sentinel's `Description` is the finding; the alert NAME is a category.
    // "Suspicious authentication activity" says nothing a rule can key on, while
    // the description reads "Multiple failed sign-ins followed by a success" —
    // which is the behaviour, and the only place it is stated. `entities=0` was
    // also printed on every record that carries no entity list, which is noise
    // asserting a count nobody supplied.
    message: [`Sentinel ${alertName}`, `severity=${severity}`, `tactics=${tactics}`,
              (entityList.length || entities) ? `entities=${entityList.length || entities}` : "",
              `status=${status}`,
              obj.Description ?? obj.description
                ? `— ${String(obj.Description ?? obj.description).slice(0, 400)}` : "",
             ].filter(Boolean).join(" ").slice(0, 700),
    // Sentinel DETECTS; it does not enforce. The alert's NAME was being filed
    // here, which is neither a verdict nor a bounded vocabulary — an unbounded
    // free-text title in the outcome column means no canonical-verdict rule
    // ever matched a Sentinel alert, and grouping by `action` produced one
    // bucket per alert title.
    action: "detect",
    // …and the title moves to `application`, which is already where a detection
    // feed's signature identity lives (Snort's SID, Suricata's signature).
    application: alertName,
    user: safeUser(entUser || undefined),
    hostname: entHost || undefined,
    sourceIp: safeIp(entIp || undefined),
    fields: Object.keys(extras).length ? extras : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseMSSentinelJson",
  };
}

export function parseAzureFirewallJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Azure Firewall Diagnostic Log: category=AzureFirewallNetworkRule|AzureFirewallApplicationRule
  const category = obj.category ?? obj.Category ?? "";
  if (!/AzureFirewall/i.test(category)) return null;
  const props = obj.properties ?? {};
  const msg = props.msg ?? props.message ?? obj.properties?.msg ?? "";
  const action = /Deny/i.test(msg) ? "Deny" : /Allow/i.test(msg) ? "Allow" : (props.action ?? "");
  // Azure Firewall's diagnostic record does NOT carry structured address
  // fields: the whole 5-tuple is inside the free-text `msg`, e.g.
  // "TCP request from 10.4.0.21:44122 to 203.0.113.90:443. Action: Deny."
  // Reading only props.sourceIp/destinationIp left every firewall event with no
  // source, no destination and no port — the three things the event exists to
  // report.
  const tuple = /from\s+(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?\s+to\s+(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?/i.exec(String(msg));
  const srcIp = props.sourceIp ?? props.srcIp ?? tuple?.[1] ?? "";
  const dstIp = props.destinationIp ?? props.dstIp ?? tuple?.[3] ?? "";
  const port = props.destinationPort ?? props.dstPort ?? tuple?.[4] ?? "";
  // …and the PROTOCOL is stated in that same prose ("TCP request from …"),
  // which the tuple read above already parses around. Only `props.protocol` was
  // consulted, so on the diagnostic shape the protocol column was empty and the
  // message rendered a doubled space where it belonged — the gap that led here.
  const protocol = props.protocol
    ?? /\b(TCP|UDP|ICMP)\b\s+request\s+from/i.exec(String(msg))?.[1]
    ?? "";
  const ruleName = props.ruleName ?? props.rule ?? "";
  const lvl = /Deny/i.test(action) ? "warn" : "info";
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "azure-firewall",
    level: lvl,
    category: "network",
    // Interpolated unconditionally, so a shape carrying no rule name rendered a
    // bare `rule=` — text asserting a key and supplying no value, which a reader
    // cannot tell from a rule whose name is genuinely empty. Compose.
    message: [`AzFW ${action}`.trim(), protocol,
              srcIp && dstIp ? `${srcIp}→${dstIp}${port ? `:${port}` : ""}` : "",
              ruleName ? `rule=${ruleName}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(port ? parseInt(String(port), 10) : undefined),
    protocol: safeProto(protocol),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAzureFirewallJson",
  };
}

export function parseMDIJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // MDI / Azure ATP alert: alertType + targetUser + domainName + severity
  const alertType = obj.alertType ?? obj.title ?? obj.properties?.alertDisplayName ?? "";
  const product = obj.productName ?? obj.Product ?? obj.serviceSource ?? "";
  if (!/Defender.*Identity|Azure.*ATP|MDI/i.test(product + alertType + (obj.serviceSource ?? ""))) return null;
  if (!alertType) return null;
  const severity = obj.severity ?? obj.Severity ?? "Medium";
  const targetUser = obj.targetUser?.accountName ?? obj.targetUserName ?? obj.properties?.compromisedEntity ?? "";
  const domain = obj.domainName ?? obj.properties?.domainName ?? "";
  const dc = obj.domainControllerDnsName ?? obj.properties?.domainControllerDnsName ?? "";
  const lvl = /High/i.test(severity) ? "error" : "warn";
  return {
    timestamp: obj.createdDateTime ? vendorTime(obj.createdDateTime) : new Date(),
    source: "microsoft-defender-identity",
    level: lvl,
    category: "threat",
    message: `MDI ${alertType} user=${targetUser} domain=${domain} dc=${dc} severity=${severity}`,
    user: safeUser(targetUser),
    hostname: dc || domain,
    action: alertType,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseMDIJson",
  };
}

export function parseMSEntraIDJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Entra ID sign-in log: userPrincipalName + ipAddress + conditionalAccessStatus
  const upn = obj.userPrincipalName ?? obj.userId ?? "";
  const ip = obj.ipAddress ?? obj.location?.ipAddress ?? "";
  const caStatus = obj.conditionalAccessStatus ?? "";
  if (!upn || (!ip && !caStatus)) return null;
  if (!obj.resourceDisplayName && !obj.appDisplayName && !obj.conditionalAccessPolicies) return null;
  const status = obj.status?.errorCode === 0 ? "Success" : (obj.status?.errorCode ? "Failure" : "");
  const reason = obj.status?.failureReason ?? "";
  const app = obj.resourceDisplayName ?? obj.appDisplayName ?? "";
  const country = obj.location?.countryOrRegion ?? "";
  const risk = obj.riskLevelDuringSignIn ?? obj.riskLevelAggregated ?? "none";
  const lvl = /Failure/i.test(status) || /high|medium/i.test(risk) ? "warn" : "info";
  return {
    timestamp: obj.createdDateTime ? vendorTime(obj.createdDateTime) : new Date(),
    source: "microsoft-entra-id",
    level: lvl,
    category: "authentication",
    message: `Entra sign-in ${status} user=${upn} ip=${ip} country=${country} app=${app} risk=${risk} reason=${String(reason).slice(0, 60)}`,
    user: safeUser(upn),
    sourceIp: safeIp(ip),
    action: status || caStatus,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseMSEntraIDJson",
  };
}


export function parseMicrosoftGraphSecurityJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Microsoft Graph Security API alert: @odata.type + category + severity.
  // Alerts v2 (security/alerts_v2) drop the top-level @odata.type and carry
  // serviceSource (microsoftCloudAppSecurity / microsoftDefenderForEndpoint /
  // …) + evidence[] instead — accept that shape too.
  const odataType = obj["@odata.type"] ?? obj.odataType ?? "";
  const evidence = Array.isArray(obj.evidence) ? obj.evidence : [];
  if (!odataType.includes("microsoft.graph") && !obj.vendorInformation?.provider
      && !(obj.serviceSource && evidence.length)) return null;
  const category = obj.category ?? "";
  const title = obj.title ?? obj.displayName ?? "";
  if (!category && !title) return null;
  const severity = obj.severity ?? "informational";
  const provider = obj.vendorInformation?.provider ?? obj.serviceSource ?? "";
  const status = obj.status ?? obj.assignedTo ?? "";
  const srcIp = obj.networkConnections?.[0]?.sourceAddress ?? obj.hostStates?.[0]?.publicIpAddress
    ?? evidence.find((e: any) => e?.ipAddress)?.ipAddress ?? "";
  const user = obj.userStates?.[0]?.userPrincipalName ?? obj.actors?.[0]?.userPrincipalName
    ?? evidence.find((e: any) => e?.userAccount?.userPrincipalName)?.userAccount?.userPrincipalName ?? "";
  // `critical` had no arm, so the vendor's HIGHEST severity fell past `high` into
  // the default and scored BELOW it. Found by a monotonicity scan that walks a
  // severity ladder through each parser and flags any level that RISES as
  // severity falls — the same shape normalizeLevel's comment already describes
  // for "emergency".
  const lvl = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.createdDateTime ? vendorTime(obj.createdDateTime) : new Date(),
    source: "microsoft-graph-security",
    level: lvl,
    category: "threat",
    // An incident has no provider or category, and its title is a sentence,
    // not a verdict: empty brackets and "category=" are left out, and the title
    // stays in the message rather than the action column.
    message: [`Graph Security${provider ? ` [${provider}]` : ""}`, title, `severity=${severity}`,
      category ? `category=${category}` : "", status ? `status=${status}` : "",
      obj.incidentWebUrl ? `incident=${obj.id ?? ""}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: String(odataType).endsWith("security.incident") || obj.incidentWebUrl ? undefined : title,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseMicrosoftGraphSecurityJson",
  };
}

export function parseZscalerInternetAccessJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Zscaler Internet Access (ZIA) NSS/API log: source=zscaler or action + url + user.
  // ZIA's NSS feed ships uppercase camel-case keys (URL/Action/User/ClientIP/
  // ServerIP/Reason), while the streaming API ships lowercase. Accept both.
  const source = obj.sourcetype ?? obj.source ?? obj.product ?? "";
  if (!/zscaler/i.test(source + (obj.vendor ?? ""))) return null;
  const url = obj.url ?? obj.URL ?? obj.requestedUrl ?? "";
  const user = obj.login ?? obj.user ?? obj.User ?? obj.email ?? "";
  if (!url && !user) return null;
  const action = obj.action ?? obj.Action ?? obj.urlcategory ?? "";
  const cat = obj.urlcategory ?? obj.category ?? obj.URLCategory ?? "";
  const srcIp = obj.clientip ?? obj.ClientIP ?? obj.srcip ?? "";
  const dstIp = obj.serverip ?? obj.ServerIP ?? obj.dstip ?? "";
  const threat = obj.malwareclass ?? obj.threatname ?? obj.Reason ?? "";
  const isBlock = /block|deny|quarantine/i.test(String(action));
  const lvl = threat || isBlock ? "warn" : "info";
  return {
    timestamp: obj.datetime ? vendorTime(obj.datetime) : new Date(),
    source: "zscaler-ia",
    level: lvl,
    category: "network",
    message: `ZIA ${action} user=${user} url=${String(url).slice(0, 80)} cat=${cat} threat=${threat}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseZscalerInternetAccessJson",
  };
}

// ── Batch 47 JSON parsers — Intune, Defender for Cloud, SentinelOne Ranger, Tanium, Sophos ────

export function parseMSIntuneJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Two shapes reach this parser, and neither of the ones Microsoft Graph
  // actually returns used to match:
  //   deviceManagement/auditEvents  — `activity` / `activityOperationType` /
  //     `activityResult` / `actor.userPrincipalName` / `resources[]`. The old
  //     gate demanded `targetResources`, which is the AZURE AD audit shape, so a
  //     remote device **Wipe** performed by an admin fell through to the generic
  //     JSON reader: no user, no host, no verdict, the whole record as the
  //     message, and Microsoft's `componentName` leaking in as the category.
  //   deviceManagement/managedDevices — `deviceName` + `complianceState` with no
  //     operation field at all, so it was rejected here and claimed upstream by
  //     Ivanti EPMM instead (wrong vendor entirely).
  // `activity` ("Wipe ManagedDevice") and `displayName` ("Wipe") name the actual
  // operation; `activityType` is the coarse enum ("Action") and says nothing.
  const opType = obj.operationType ?? obj.operationName ?? obj.activity ?? obj.displayName
    ?? obj.activityType ?? obj.activityOperationType ?? "";
  const target = Array.isArray(obj.targetResources) ? obj.targetResources[0]
    : Array.isArray(obj.resources) ? obj.resources[0] : null;
  const compliance = obj.complianceState ?? obj.managedDeviceComplianceState ?? "";
  const deviceName = obj.deviceName ?? target?.displayName ?? "";
  // A managedDevices record is an inventory row, not an operation — accept it on
  // the device + compliance pair, but only with a marker Intune actually emits so
  // this does not become the over-broad MDM gate it just displaced.
  const isInventory = !!compliance && !!deviceName
    && (obj.managementAgent !== undefined || obj.managedDeviceOwnerType !== undefined
        || obj.azureADRegistered !== undefined || obj.deviceEnrollmentType !== undefined
        || obj.userPrincipalName !== undefined);
  // An operation name alone claims far too much — `displayName` is on half the
  // JSON in existence. The audit shape needs the operation AND something it acted
  // on AND a Graph audit marker before this parser may speak for the record.
  const hasTarget = !!target || !!obj.deviceName || !!obj.deviceId;
  const auditShape = obj.activityDateTime !== undefined || obj.componentName !== undefined
    || obj.actor !== undefined || obj.operationType !== undefined || obj.operationName !== undefined;
  if (!((opType && hasTarget && auditShape) || isInventory)) return null;
  const deviceId = obj.deviceId ?? target?.resourceId ?? target?.id ?? "";
  const user = obj.actor?.userPrincipalName ?? obj.userPrincipalName ?? obj.actor?.userId ?? obj.userId ?? "";
  const result = String(obj.activityResult ?? obj.result ?? "");
  const op = String(opType || obj.action || "");
  // Wipe / Retire / RemoteLock destroy or cut off a managed endpoint. They were
  // scored `info` because the old severity test only looked for the PAST tense
  // ("Wiped"), which Graph never writes — the operation name is the imperative.
  const destructive = /\b(?:Wipe|Retire|RemoteLock|ResetPasscode|Delete|FactoryReset|AutopilotReset)\b/i.test(op);
  const failed = /fail|error|denied/i.test(result);
  const isNonCompliant = /NonCompliant|Blocked|Failed|Retired|Wiped/i.test(String(compliance) + op);
  const level: "error" | "warn" | "info" =
    destructive || failed ? "warn" : isNonCompliant ? "warn" : "info";
  const extras: Record<string, string> = {};
  if (result) extras.activityResult = result;
  if (compliance) extras.complianceState = String(compliance);
  if (obj.componentName) extras.intuneComponent = String(obj.componentName);
  if (obj.actor?.ipAddress) extras.actorIp = String(obj.actor.ipAddress);
  if (obj.osVersion) extras.osVersion = String(obj.osVersion);
  if (obj.serialNumber) extras.serialNumber = String(obj.serialNumber);
  return {
    timestamp: obj.activityDateTime ? vendorTime(obj.activityDateTime)
      : obj.lastSyncDateTime ? vendorTime(obj.lastSyncDateTime) : new Date(),
    source: "microsoft-intune",
    level,
    category: "endpoint",
    message: `Intune ${op || "device"} device=${deviceName || deviceId || "?"}`
      + `${compliance ? ` compliance=${compliance}` : ""}`
      + `${result ? ` result=${result}` : ""}`
      + `${user ? ` by=${user}` : ""}`,
    user: safeUser(user),
    hostname: deviceName || undefined,
    sourceIp: safeIp(obj.actor?.ipAddress),
    // Prefer the outcome over the operation name: `action` is the verdict field
    // the shipped rule predicates key on, and "Wipe" answers a different question
    // than "did it succeed". The operation stays in the message either way.
    action: result ? (failed ? "deny" : "allow") : (op || undefined),
    fields: Object.keys(extras).length ? extras : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseMSIntuneJson",
  };
}

export function parseMSDefenderForCloudJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // MDFC alerts: alertType + compromisedEntity + severity + productName
  // `obj.name` on an ARM alert is the alert NUMBER ("2517"), and reading it ahead
  // of properties.alertType made every message read "MDFC 2517" — the alert's
  // identity replaced by its serial number, and the same string then written into
  // `action` as the verdict.
  // The Azure Security alert schema is PascalCase — AlertType, ProductName,
  // AlertDisplayName, Severity, CompromisedEntity — and only the camelCase
  // spellings were read, so every Defender for Cloud alert in the shape the
  // product actually emits failed this gate and reached the generic JSON
  // handler unparsed. An RDP brute force followed by a successful login was
  // stored as an anonymous blob at level info.
  const alertType = obj.alertType ?? obj.AlertType ?? obj.properties?.alertType ?? obj.name ?? "";
  const prodName = obj.productName ?? obj.ProductName ?? obj.properties?.productName ?? "";
  if (!/Defender.*Cloud|Security.*Center|ASC|MDFC|Azure.*Defender/i.test(prodName + alertType)) return null;
  if (!alertType) return null;
  // …and `compromisedEntity` is a RESOURCE NAME, not a severity. As the default
  // it made the level depend on whether a VM happened to be called "vm-high-01".
  const severity = String(obj.severity ?? obj.Severity ?? obj.properties?.severity ?? "Medium");
  const resource = obj.compromisedEntity ?? obj.CompromisedEntity ?? obj.properties?.compromisedEntity
    ?? obj.resourceId ?? "";
  const display = obj.alertDisplayName ?? obj.AlertDisplayName ?? obj.properties?.alertDisplayName ?? "";
  const desc = obj.description ?? obj.Description ?? obj.properties?.description ?? display ?? alertType;
  // ExtendedProperties is where Defender puts the evidence — the attacker
  // address and the attempt count on a brute force. It was never read, so the
  // alert named a victim and nothing about the attack.
  const ext = (obj.ExtendedProperties ?? obj.extendedProperties ?? obj.properties?.extendedProperties);
  const attacker = ext && typeof ext === "object"
    ? (ext["Attacker IP"] ?? ext["attacker IP"] ?? ext.attackerIp ?? ext["Client IP"]) : undefined;
  const lvl = /High|Critical/i.test(severity) ? "error" : /Medium/i.test(severity) ? "warn" : "info";
  // Every party to the alert is in properties.entities — the host it happened on,
  // the account that did it, the address it talked to. None of them was read, so
  // a high-severity host compromise named nobody and nothing to pivot on.
  const entities: any[] = Array.isArray(obj.properties?.entities) ? obj.properties.entities
    : Array.isArray(obj.entities) ? obj.entities : [];
  const ent = (t: string) => entities.find(e => String(e?.type ?? "").toLowerCase() === t);
  const hostEnt = ent("host"), acctEnt = ent("account"), ipEnt = ent("ip");
  const status = String(obj.properties?.status ?? obj.status ?? obj.Status ?? "");
  const intent = String(obj.properties?.intent ?? obj.intent ?? "");
  const extras: Record<string, string> = {};
  if (status) extras.alertStatus = status;
  if (intent) extras.killChainIntent = intent;
  if (alertType) extras.alertType = String(alertType);
  if (resource) extras.compromisedEntity = String(resource);
  return {
    timestamp: obj.timeGeneratedUtc ? vendorTime(obj.timeGeneratedUtc) : obj.properties?.timeGeneratedUtc ? vendorTime(obj.properties.timeGeneratedUtc) : new Date(),
    source: "microsoft-defender-cloud",
    level: lvl,
    category: "threat",
    message: [`MDFC ${display || alertType}`, `severity=${severity}`,
              intent ? `intent=${intent}` : "", `resource=${resource}`,
              status ? `status=${status}` : "",
              attacker ? `attacker=${attacker}` : "",
              `: ${String(desc).slice(0, 120)}`].filter(Boolean).join(" "),
    sourceIp: safeIp(ipEnt?.address ?? obj.properties?.sourceAddress ?? attacker),
    hostname: (typeof hostEnt?.hostName === "string" && hostEnt.hostName) || (typeof resource === "string" ? resource : undefined) || undefined,
    user: safeUser(acctEnt?.name ?? obj.properties?.userName),
    // A dismissed alert is not a live one. `action` is the verdict field, and it
    // used to hold the alert type — a label, not an outcome.
    // NO derived verdict. Defender for Cloud DETECTS; it permits and refuses
    // nothing, so mapping an Active alert to "deny" and a Dismissed one to
    // "allow" asserted an enforcement that never happened — and "allow" on a
    // dismissed alert reads as "this activity was permitted", which is the
    // more dangerous direction. Same class as the Inspector, Macie, SCC, Sumo,
    // Panther, Qualys, QRadar and OCI verdicts removed before it. The alert's
    // own status is a disposition and belongs in a field.
    fields: Object.keys(extras).length || status
      ? { ...extras, ...(status ? { outcome: status.toLowerCase() } : {}) }
      : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseMSDefenderForCloudJson",
  };
}

export function parseSentinelOneRangerJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // SentinelOne Ranger IoT: deviceType + networkStatus + riskLevel.
  // Original gate ("device-type-keyword OR any riskLevel") was too loose
  // and stole bare {riskLevel,userPrincipalName} shapes that belong to
  // Microsoft Identity Protection riskyUsers. Require the device-type
  // keyword OR a Ranger-distinctive marker (macAddress / openPorts /
  // sentinelone field). Having only `riskLevel` is not enough.
  const deviceType = obj.deviceType ?? obj.device?.type ?? "";
  const riskLevel = obj.riskLevel ?? obj.device?.riskLevel ?? "";
  const isIotDevice = /printer|camera|router|switch|iot|network|scanner|embedded/i.test(deviceType);
  // …and `macAddress` was not a Ranger marker either. Every asset-discovery
  // product on the market reports one, so an Armis MEDICAL INFUSION PUMP —
  // macAddress + riskLevel, no deviceType — was claimed here and reported as a
  // SentinelOne Ranger IoT device, under the wrong vendor, with Ranger's own
  // fields empty (`type=`, `ports=`, `os=`). A MAC address identifies hardware,
  // not the product that discovered it.
  const hasRangerMarker = !!(obj.openPorts || obj.sentinelone || obj.networkStatus
    || obj.device?.networkStatus || obj.vendor === "sentinelone" || obj.agentVersion);
  if (!isIotDevice && !hasRangerMarker) return null;
  if (!deviceType && !riskLevel) return null;
  const ip = obj.externalIp ?? obj.ip ?? obj.device?.ip ?? "";
  const mac = obj.macAddress ?? obj.device?.macAddress ?? "";
  const os = obj.osType ?? obj.device?.osType ?? "";
  const ports = Array.isArray(obj.openPorts) ? obj.openPorts.join(",") : (obj.openPorts ?? "");
  // Critical and high both landed on `warn`, so the worst finding Ranger can
  // report shared a level with the second-worst — and an unmanaged critical-risk
  // device is exactly what this product exists to surface.
  // riskLevel arrives as a word ("critical") or as a 0-10 number depending on the
  // export. Scoring a numeric 10 with a word test silently produced `info` — the
  // highest risk the product can report, filed as the lowest severity.
  const riskNum = typeof riskLevel === "number" ? riskLevel
    : /^\d+(?:\.\d+)?$/.test(String(riskLevel)) ? Number(riskLevel) : NaN;
  const lvl = Number.isFinite(riskNum)
    ? (riskNum >= 9 ? "error" : riskNum >= 7 ? "warn" : "info")
    : /critical/i.test(String(riskLevel)) ? "error" : /high/i.test(String(riskLevel)) ? "warn" : "info";
  const name = obj.deviceName ?? obj.device?.name ?? "";
  const managed = String(obj.networkStatus ?? obj.device?.networkStatus ?? "");
  const extras: Record<string, string> = {};
  if (mac) extras.macAddress = String(mac);
  if (name) extras.deviceName = String(name);
  if (managed) extras.networkStatus = managed;
  if (obj.manufacturer) extras.manufacturer = String(obj.manufacturer);
  if (ports) extras.openPorts = String(ports);
  if (riskLevel) extras.riskLevel = String(riskLevel);
  if (obj.accountName ?? obj.account_name) extras.accountName = String(obj.accountName ?? obj.account_name);
  return {
    timestamp: obj.firstSeen ? vendorTime(obj.firstSeen) : new Date(),
    source: "sentinelone-ranger",
    level: lvl,
    category: "network",
    // `mac=`, `riskLevel=`, `ports=` and `os=` were interpolated whether or not
    // the record carries them, so a printer with no scored risk and no open-port
    // list rendered "riskLevel= ports=" — keys asserted with no values.
    message: [`Ranger IoT ${deviceType}`.trim(),
              name ? `name=${name}` : "",
              mac ? `mac=${mac}` : "",
              riskLevel ? `riskLevel=${riskLevel}` : "",
              ports ? `ports=${ports}` : "",
              os ? `os=${os}` : "",
              managed ? `status=${managed}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(ip),
    hostname: (typeof name === "string" && name) || undefined,
    // Ranger inventories devices; it does not permit or refuse traffic. Writing
    // "risk=critical" into `action` put a risk score in the verdict field, where
    // every allow/deny filter reads it as neither. The risk level belongs in
    // fields, and an unmanaged device is the only thing resembling a verdict.
    action: /unmanaged|rogue|unauthorized/i.test(managed) ? "deny" : undefined,
    fields: Object.keys(extras).length ? extras : undefined,
    // NO `user`: Ranger's accountName is the SentinelOne management account —
    // the customer/site ("Contoso Ltd"), i.e. the TENANT — not a person. A
    // company name in the identity column poisons every user-keyed rule that
    // groups by it (one synthetic "user" absorbs the whole fleet's events).
    // The value stays available in fields.accountName for display and search.
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSentinelOneRangerJson",
  };
}

export function parseTaniumThreatJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Tanium Threat Response: intelId/intelType + computerName + severity.
  // The gate must require at least one Tanium-distinctive marker (intelId,
  // intel.id/name, threatName, or a nested threat object). The previous
  // check accepted `obj.name` + `obj.hostname` alone, which any Bunyan /
  // Pino app log carries — misclassifying generic Node.js application
  // logs as Tanium Threat Response events.
  const intelId    = obj.intelId    ?? obj.intel?.id   ?? obj.intel_id ?? "";
  // Threat Response alert exports flatten the intel document name to
  // intelDocName; Tanium Detect matches use intelName — accept both.
  const intelName  = obj.intel?.name ?? obj.intelDocName ?? obj.intelName ?? "";
  const threatName = obj.threatName ?? "";
  const threatObj  = (typeof obj.threat === "object" && obj.threat) || null;
  // …and `threatName` is that same universal AV word: Trellix and Avast/AVG
  // records were claimed as Tanium Threat Response detections. Tanium identifies
  // a detection by the INTEL DOCUMENT that matched, so require one.
  if (!intelId && !intelName && !threatObj) return null;
  const computer = obj.computerName ?? obj.hostname ?? "";
  if (!computer && !intelId) return null;
  const severity = obj.severity ?? obj.threat?.severity ?? "medium";
  const process = obj.processName ?? obj.threat?.processName ?? obj.processPath ?? "";
  const action = obj.action ?? obj.resolution ?? "detected";
  const lvl = /critical|high/i.test(severity) ? "error" : "warn";
  const displayName = threatName || intelName || `intel ${intelId}`;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "tanium-threat-response",
    level: lvl,
    category: "threat",
    message: [`Tanium threat ${displayName}`.trim(),
              computer ? `on ${computer}` : "",
              severity ? `severity=${severity}` : "",
              process ? `process=${process}` : ""].filter(Boolean).join(" "),
    hostname: computer,
    sourceIp: safeIp(obj.ip ?? obj.ipAddress ?? undefined),
    user: safeUser(obj.user ?? obj.userName ?? undefined),
    action,
    rawLine: JSON.stringify(obj),
    iocs: extractHashIocs(JSON.stringify(obj)),
    parserUsed: "parseTaniumThreatJson",
  };
}

export function parseSophosInterceptXJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Sophos Central / Intercept X: type=Event_Info/Event_Warn/etc. + name + location
  // Bare obj.threat='malware' matches generic threat JSON. Demand a
  // Sophos-distinctive envelope (endpoint_id, deviceId, the
  // Sophos vendor tag, or a Sophos-shaped type like 'Event_*').
  const type = obj.type ?? "";
  const name = obj.name ?? obj.threat ?? obj.alert?.name ?? "";
  const looksSophos =
    obj.endpoint_id || obj.deviceId || obj.endpointId
    || obj.vendor === 'sophos' || obj.source === 'sophos' || obj.sophos
    || /^Event_(?:Info|Warn|Critical|Alert|Notification)$/i.test(type)
    || /sophos|intercept(?:ion)?/i.test(type + (obj.source ?? "") + (obj.vendor ?? ""));
  if (!looksSophos) return null;
  if (!/ransomware|malware|exploit|pua|web.*threat|sophos|interception/i.test(type + name + (obj.source ?? ""))) return null;
  if (!name && !type) return null;
  const device = obj.location ?? obj.endpoint_id ?? obj.deviceId ?? "";
  const user = obj.username ?? obj.user?.name ?? "";
  const action = obj.action ?? obj.resolution ?? "detected";
  const sha256 = obj.sha256 ?? obj.details?.filePath ?? "";
  const severity = obj.severity ?? "medium";
  const lvl = /ransomware|exploit/i.test(name + type) ? "error" : "warn";
  return {
    timestamp: obj.when ? vendorTime(obj.when) : obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "sophos-intercept-x",
    level: lvl,
    category: "threat",
    // A TRUNCATED HASH IS NOT A HASH. It matches no IOC list, no threat-intel
    // lookup and no rule — "Known Malware Hash Executed" requires
    // [a-f0-9]{32,64} — and it is worse than an absent one because it looks
    // present. The full digest goes in the searchable text.
    // `device=` and `action=` were emitted whether or not the record stated
    // them, so a detection with neither ended `device= action=` — blank rather
    // than absent.
    message: [`Sophos ${name || type}`,
              device ? `device=${device}` : "",
              action ? `action=${action}` : "",
              sha256 ? `sha256=${String(sha256)}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    hostname: device,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSophosInterceptXJson",
  };
}

export function parseQualysCSAMJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Qualys CSAM / Cloud Agent: qid + severity + hostName + detection
  const qid = obj.QID ?? obj.qid ?? "";
  const hostName = obj.HostName ?? obj.hostName ?? obj.dnsName ?? "";
  if (!qid || !hostName) return null;
  const severity = obj.Severity ?? obj.severity ?? 3;
  const title = obj.Title ?? obj.title ?? obj.vulnTitle ?? "";
  const cvss = obj.cvss ?? obj.CVSS ?? obj.cvssBase ?? "";
  const cve = obj.CVEId ?? obj.cveId ?? "";
  const status = obj.Status ?? obj.status ?? "";
  const lvl = Number(severity) >= 4 ? "error" : Number(severity) >= 3 ? "warn" : "info";
  return {
    timestamp: obj.LastFound ? vendorTime(obj.LastFound) : obj.firstFound ? vendorTime(obj.firstFound) : new Date(),
    source: "qualys-csam",
    level: lvl,
    category: "vulnerability",
    message: `Qualys QID=${qid} host=${hostName} severity=${severity} cvss=${cvss} cve=${cve} title=${String(title).slice(0, 80)}`,
    hostname: hostName,
    action: status || "detected",
    rawLine: JSON.stringify(obj),
    parserUsed: "parseQualysCSAMJson",
  };
}

export function parseTenableIOJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Tenable.io / Tenable.sc: plugin_id + asset.hostname + severity
  const pluginId = obj.plugin_id ?? obj.plugin?.id ?? obj.plugin?.pluginID ?? "";
  // asset.ipv4 may be a string or array; pick a scalar.
  const ipv4Raw = obj.asset?.ipv4;
  const ipv4 = Array.isArray(ipv4Raw) ? ipv4Raw[0] : ipv4Raw;
  const assetHost = obj.asset?.hostname ?? obj.asset?.fqdn ?? ipv4 ?? "";
  if (!pluginId || !assetHost) return null;
  const severity = obj.severity?.name ?? obj.severity ?? "";
  const cve = Array.isArray(obj.plugin?.cve) ? obj.plugin.cve.join(",") : (obj.plugin?.cve ?? "");
  const pluginName = obj.plugin?.name ?? obj.name ?? "";
  const cvss3 = obj.plugin?.cvss3_base_score ?? obj.plugin?.cvss_base_score ?? "";
  const state = obj.state ?? obj.status ?? "OPEN";
  const lvl = /Critical/i.test(severity) ? "error" : /High/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.last_found ? vendorTime(obj.last_found) : obj.first_found ? vendorTime(obj.first_found) : new Date(),
    source: "tenable-io",
    level: lvl,
    category: "vulnerability",
    message: `Tenable plugin=${pluginId} host=${assetHost} severity=${severity} cvss3=${cvss3} cve=${String(cve).slice(0, 40)} state=${state} name=${String(pluginName).slice(0, 60)}`,
    sourceIp: safeIp(typeof ipv4 === "string" ? ipv4 : undefined),
    hostname: typeof assetHost === "string" ? assetHost : undefined,
    port: safePort(obj.port),
    action: state,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseTenableIOJson",
  };
}
