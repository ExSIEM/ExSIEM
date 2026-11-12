// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack03-apache-tomcat).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { _kvq, _kvqLoose,
  NormalizedLog, _envoyPeers, _extSyslogBody, _isJsonDoc, _nagiosCheckEndpoint, _parseRfc3164Utc, extractIPs, extractTimestamp,
  normalizeLevel, parseCsvLine, safeIp, safePort, safeProto, safeUser, hostOnly, _matchedTimestampUtc, _isIdsAlertLine, vendorTime } from "./common";


// ══════════════════════════════════════════════════════════════════════════════
// Apache Tomcat
//    <date> <level> [<thread>] <logger>: <message>
// ══════════════════════════════════════════════════════════════════════════════
export function parseTomcat(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\d{2}-\w+-\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+(SEVERE|WARNING|INFO|FINE|CONFIG)\s+\[([^\]]+)\]\s+(\S+):\s+(.*)/);
  if (!m) return null;
  return {
    timestamp: vendorTime(m[1]),
    source: "tomcat",
    level: m[2] === "SEVERE" ? "error" : m[2] === "WARNING" ? "warn" : "info",
    category: "webserver",
    message: m[5].substring(0, 400),
    sourceIp: safeIp(extractIPs(m[5])[0]),
    application: m[4].split(".").pop(),
    rawLine: line,
    parserUsed: "tomcat",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Spring Boot / Java app default log layout
//   "YYYY-MM-DD HH:MM:SS.fff  LEVEL <pid> --- [<thread>] <logger> : <msg>"
// LEVEL is one of ERROR/WARN/INFO/DEBUG/TRACE. Logger is a dotted Java
// class — keep only the last segment as the source for readability.
// Previously fell through to raw.
// ══════════════════════════════════════════════════════════════════════════════
export function parseSpringBoot(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+(ERROR|WARN|INFO|DEBUG|TRACE)\s+(\d+)\s+---\s+\[([^\]]+)\]\s+([\w.$]+)\s*:\s+(.*)/);
  if (!m) return null;
  return {
    timestamp: vendorTime(m[1]),
    source: m[5].split(".").pop() || "spring-boot",
    level: normalizeLevel(m[2]),
    category: "application",
    message: m[6].substring(0, 400),
    sourceIp: safeIp(extractIPs(m[6])[0]),
    application: m[5],
    rawLine: line,
    parserUsed: "spring-boot",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// LiteSpeed web server error log
//    'YYYY-MM-DD HH:MM:SS.fff [LEVEL] [ip:port-N#vhost] message'
// ══════════════════════════════════════════════════════════════════════════════
export function parseLiteSpeedError(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+\[(ERROR|WARN|NOTICE|INFO|DEBUG)\]\s+\[([^\]]+)\]\s+(.*)/);
  if (!m) return null;
  const connM = m[3].match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)/);
  const vhost = m[3].match(/#(\S+)/)?.[1];
  return {
    timestamp: vendorTime(m[1]),
    source: "litespeed",
    level: m[2] === "ERROR" ? "error" : m[2] === "WARN" ? "warn" : m[2] === "DEBUG" ? "debug" : "info",
    category: "webserver",
    message: m[4].substring(0, 400),
    sourceIp: safeIp(connM?.[1] ?? extractIPs(m[4])[0]),
    hostname: vhost,
    rawLine: line,
    parserUsed: "litespeed",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Elasticsearch server / deprecation log (log4j pattern layout)
//    '[YYYY-MM-DDTHH:MM:SS,mmm][LEVEL ][logger] [node-name] message'
// ══════════════════════════════════════════════════════════════════════════════
export function parseElasticsearchLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}),(\d+)\]\[\s*(INFO|WARN|ERROR|DEBUG|TRACE|FATAL)\s*\]\[([^\]]+)\]\s*(?:\[([^\]]+)\]\s*)?(.*)/);
  if (!m) return null;
  const logger = m[4].trim();
  return {
    timestamp: vendorTime(`${m[1]}.${m[2]}`),
    source: "elasticsearch",
    level: m[3] === "ERROR" || m[3] === "FATAL" ? "error" : m[3] === "WARN" ? "warn" : m[3] === "DEBUG" || m[3] === "TRACE" ? "debug" : "info",
    category: /deprecation/i.test(logger) || /Deprecated/i.test(m[6]) ? "deprecation" : "database",
    message: m[6].substring(0, 400) || line,
    hostname: m[5],
    application: logger,
    rawLine: line,
    parserUsed: "elasticsearch",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// McAfee / Skyhigh Web Gateway access log
//    '[dd/Mon/yyyy:HH:MM:SS ±zzzz] <client-ip> <status> "<METHOD url proto>"
//     "<url-category>" "<reputation>" <bytes> "<mime>" "<user-agent>"
//     "<user>" "<block-reason|- >"'
// ══════════════════════════════════════════════════════════════════════════════
export function parseMcAfeeWebGateway(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^\[(\d{2}\/\w{3}\/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4})\]\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{3})\s+"([A-Z]+)\s+(\S+)[^"]*"\s*(.*)/);
  if (!m) return null;
  const [, ts, clientIp, statusStr, method, url, rest] = m;
  const status = parseInt(statusStr, 10);
  // Remaining quoted fields: url-category, reputation, then after the byte
  // count: mime, user-agent, user, block-reason.
  const quoted = [...rest.matchAll(/"([^"]*)"/g)].map(q => q[1]);
  const urlCategory = quoted[0];
  const reputation = quoted[1];
  const user = quoted.length >= 4 ? quoted[quoted.length - 2] : undefined;
  const blockReason = quoted.length >= 4 ? quoted[quoted.length - 1] : undefined;
  const isBlocked = status >= 400 || (blockReason && blockReason !== "-");
  return {
    timestamp: vendorTime(ts.replace(/\//g, " ").replace(":", " ")),
    source: "mcafee-web-gateway",
    level: isBlocked ? "warn" : "info",
    category: "proxy",
    message: `${method} ${url} ${status}${urlCategory ? ` [${urlCategory}]` : ""}${reputation ? ` (${reputation})` : ""}${isBlocked && blockReason && blockReason !== "-" ? ` — ${blockReason}` : ""}`.substring(0, 400),
    sourceIp: safeIp(clientIp),
    action: isBlocked ? "blocked" : "allowed",
    user: safeUser(user && user !== "-" ? user : undefined),
    fields: { httpMethod: method, httpStatus: status, requestUrl: url },
    rawLine: line,
    parserUsed: "mcafee-web-gateway",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Umbrella DNS / proxy log CSV export (S3 log delivery — all fields quoted)
//    DNS:   "ts","policy identity","identities","internal ip","external ip",
//           "action","query type","response code","domain","categories"
//    Proxy: "ts","identity","identities","internal ip","external ip",
//           "destination ip","content type","verdict","url",...
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoUmbrellaCSV(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/^"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}","/.test(line)) return null;
  const fields = line.replace(/^"|"\s*$/g, "").split(/","/);
  if (fields.length < 8) return null;
  const [ts, identity, , internalIp, externalIp] = fields;
  const isIp = (v: string | undefined) => !!v && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(v);
  if (!isIp(internalIp)) return null;
  // Proxy rows carry a destination IP in field 5 and the verdict in field 7;
  // DNS rows carry the verdict directly in field 5.
  const isProxy = isIp(fields[5]);
  const action = isProxy ? fields[7] : fields[5];
  const isBlocked = /block/i.test(action || "");
  const domainOrUrl = fields[8];
  const categories = isProxy ? fields[10] : fields[9];
  return {
    // Umbrella CSV exports are UTC, but "YYYY-MM-DD HH:MM:SS" (space, no zone) is
    // parsed as LOCAL time by V8 — every event landed off by the host's UTC
    // offset. Pin it to UTC (siblings like the IIS/Exchange parsers do the same).
    timestamp: vendorTime(`${ts.replace(" ", "T")}Z`),
    source: "cisco-umbrella",
    level: isBlocked ? "warn" : "info",
    category: isProxy ? "proxy" : "dns",
    message: `[Umbrella ${isProxy ? "proxy" : "DNS"}] ${action || ""} ${domainOrUrl || ""}${categories ? ` [${categories}]` : ""} identity=${identity || ""}`.substring(0, 400),
    sourceIp: safeIp(internalIp),
    destinationIp: safeIp(isProxy ? fields[5] : externalIp),
    // The policy identity is the USER the block applies to — it was printed
    // into the message but never set as a field, so per-account rollups of
    // Umbrella blocks came up empty.
    user: identity && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(identity) ? safeUser(identity) : undefined,
    action: action ? action.toLowerCase() : undefined,
    rawLine: line,
    parserUsed: "cisco-umbrella",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Windows DNS Server debug log (dns.log packet capture format)
//   8/9/2026 2:22:31 PM 0E48 PACKET 000000C7D3A2B440 UDP Rcv 10.44.2.117 8213
//     Q [0001   D   NOERROR] A (7)invoice-payments-secure(7)example(0)
//   The question name is length-prefixed wire format; decode it to dots.
// ══════════════════════════════════════════════════════════════════════════════
export function parseWindowsDNSDebug(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})\s+(\d{1,2}):(\d{2}):(\d{2})\s+(AM|PM)\s+[0-9A-F]{3,4}\s+PACKET\s+\S+\s+(UDP|TCP)\s+(Rcv|Snd)\s+([0-9a-fA-F.:]+)\s+\S+\s+(Q|R)\s+\[[^\]]*?(\w+)\]\s+(\S+)\s+(.*)$/);
  if (!m) return null;
  const hour = (+m[4] % 12) + (m[7] === "PM" ? 12 : 0);
  const tsMs = Date.UTC(+m[3], +m[1] - 1, +m[2], hour, +m[5], +m[6]);
  const qname = m[14].trim().replace(/\((\d+)\)/g, (_, n, off) => (off === 0 || Number(n) === 0 ? "" : ".")).replace(/^\.|\.$/g, "")
    // the replace above turns "(7)a(7)b(0)" into "a.b" — leading marker first
    ;
  const rcode = m[12], qtype = m[13], dir = m[9], clientIp = m[10];
  return {
    timestamp: vendorTime(tsMs),
    source: "windows-dns",
    level: "info",
    category: "dns",
    message: `Windows DNS ${dir === "Rcv" ? "query" : "response"}: ${qname || "?"} ${qtype}${rcode && rcode !== "NOERROR" ? ` rcode=${rcode}` : ""} client=${clientIp}`,
    sourceIp: safeIp(clientIp),
    protocol: safeProto(m[8]),
    rawLine: line,
    parserUsed: "windows-dns",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// RSA SecurID / RSA Authentication Manager
//    RSA_ACE_SERVER SYSTEM_AUTH_ATTEMPT user= node= status= server-node=
// ══════════════════════════════════════════════════════════════════════════════
export function parseRSASecurID(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/RSA.{0,20}(SecurID|ACE|Authentication Manager|AM)|SECURID/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\S+)=([^\s,;]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2];
  const status = kv.status || kv.Status || "";
  const isFailure = /FAIL|REJECT|DENY|ERROR|BLOCK/i.test(status);
  return {
    timestamp: new Date(),
    source: "rsa-securid",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: line.replace(/^.*?(RSA|SECURID)\w*\s+/i, "").substring(0, 300),
    sourceIp: safeIp(kv.node || kv["client-ip"] || extractIPs(line)[0]),
    action: isFailure ? "deny" : "allow",
    user: safeUser(kv.user || kv.User || kv.username),
    rawLine: line,
    parserUsed: "rsa-securid",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// BeyondTrust Privileged Access Management
//    action=SESSION_START user= target= protocol= client_ip= duration=
// ══════════════════════════════════════════════════════════════════════════════
export function parseBeyondTrust(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/BeyondTrust|beyondtrust|BT-PAM|PasswordSafe|Privilege\s+Management/i.test(line)) return null;
  const kv: Record<string, string> = {};
  // Quoted values too. The old pattern excluded `"` from the value, so
  // Reason="Publisher not trusted" and PolicyName="Block-Unsigned" matched
  // nothing at all and the two fields that say WHY a launch was refused were
  // dropped on every Privilege Management record.
  const re = /(\w+)=(?:"([^"]*)"|([^\s,;"]+))/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2] ?? m[3];
  const action = kv.action || kv.Action || "";
  // Privilege Management reports the outcome as Result=/Status=, not action=.
  // Without this a refused privileged launch reached the rule engine with an
  // EMPTY action — indistinguishable from one that was allowed, on the product
  // whose entire job is refusing launches.
  const verdict = action || kv.Result || kv.result || kv.status || kv.Status || "";
  // BeyondTrust Privileged Remote Access writes the event under the bare key
  // `event=` — `session_start`, `session_end`, `file_transfer` — and only the
  // two `EventType` spellings were read. With no event and no verdict the
  // message fell through to the RAW LINE, so a contractor opening a shell
  // session on a production database rendered as the syslog line itself, at
  // `info`, with the jump target and the group it came from unread.
  const evt = kv.EventType || kv.eventType || kv.event || "";
  // `jump_item` is PRA's name for the system reached; `jump_group` is the
  // collection it belongs to, which is what an access review is written
  // against. Neither was read.
  const target = kv.target || kv.asset || kv.Application || kv.application
    || kv.jump_item || kv.jumpItem || "";
  const jumpGroup = kv.jump_group || kv.jumpGroup;
  const sessionType = kv.session_type || kv.sessionType;
  const user = kv.user || kv.User || kv.username;
  return {
    timestamp: new Date(),
    source: "beyondtrust",
    level: /fail|error|den(?:y|ied)|unauthorized|reject|block/i.test(verdict + line) ? "warn" : "info",
    category: "iam",
    message: verdict || evt
      ? [`${evt || verdict}${evt && verdict ? ` ${verdict.toLowerCase()}` : ""}`,
         user ? `user=${user}` : "",
         target ? `target=${target}` : "",
         sessionType ? `session_type=${sessionType}` : "",
         jumpGroup ? `jump_group="${jumpGroup}"` : "",
         kv.Reason ? `reason="${kv.Reason}"` : "",
         kv.PolicyName ? `policy=${kv.PolicyName}` : ""].filter(Boolean).join(" ").replace(/\s+/g, " ").trim()
      : line.substring(0, 300),
    // The workstation is the entity a privilege-management rule groups on, and
    // it was never populated, so every threshold rule keyed on hostname was
    // unable to group these records.
    hostname: kv.Host || kv.host || kv.hostname || kv.ComputerName || kv.computer,
    sourceIp: safeIp(kv.client_ip || kv.ClientIP || extractIPs(line)[0]),
    protocol: safeProto(kv.protocol),
    action: verdict ? verdict.toLowerCase() : (evt ? String(evt).toLowerCase() : undefined),
    user: safeUser(user),
    fields: {
      ...(target ? { targetObject: String(target).slice(0, 200) } : {}),
      ...(jumpGroup ? { site: String(jumpGroup).slice(0, 128) } : {}),
      ...(sessionType ? { operation: String(sessionType).slice(0, 64) } : {}),
      ...(kv.session_id || kv.SessionID ? { sessionId: String(kv.session_id ?? kv.SessionID).slice(0, 64) } : {}),
    },
    rawLine: line,
    parserUsed: "beyondtrust",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Delinea / Thycotic Secret Server
//    Action="SECRET - VIEW" ItemId= ItemName= UserId= UserName= IPAddress=
// ══════════════════════════════════════════════════════════════════════════════
export function parseDelinea(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/SecretServer|Delinea|Thycotic|Secret\s+Server/i.test(line) && !/Action="SECRET/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)="([^"]*)"|(\w+)=(\S+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1] || m[3]] = m[2] !== undefined ? m[2] : m[4];
  const action = kv.Action || kv.EventType || "";
  return {
    timestamp: new Date(),
    source: "delinea-secretserver",
    level: /fail|error|deny|invalid/i.test(line) ? "warn" : "info",
    category: "iam",
    message: action ? `${action} secret="${kv.ItemName || kv.SecretName || ""}" user=${kv.UserName || kv.UserDisplayName || ""}` : line.substring(0, 300),
    sourceIp: safeIp(kv.IPAddress || kv.UserIPAddress || extractIPs(line)[0]),
    action: /VIEW|ACCESS/i.test(action) ? "read" : /EDIT|UPDATE/i.test(action) ? "write" : action.toLowerCase(),
    user: safeUser(kv.UserName),
    rawLine: line,
    parserUsed: "delinea",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Jenkins CI/CD
//    <ts> [LEVEL] <logger>: message
// ══════════════════════════════════════════════════════════════════════════════
export function parseJenkins(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // The Audit Trail plugin's log — who touched which job or setting:
  //   Jul 2, 2026 11:00:00 AM /job/deploy-prod/configSubmit by jdoe
  // The line names no Java class and does not contain the word "Jenkins", so
  // the guard below refused it and it was stored unparsed: a pipeline's
  // configuration being rewritten had no user and no object.
  const at = line.match(/^(\w{3} \d{1,2}, \d{4} \d{1,2}:\d{2}:\d{2}(?:,\d{1,3})? [AP]M)\s+(\/\S*)\s+by\s+(\S+)\s*$/);
  if (at) {
    const path = at[2];
    const verb = path.match(/\/([A-Za-z]+)\/?$/)?.[1] ?? "request";
    const job = [...path.matchAll(/\/job\/([^/]+)/g)].map((x) => x[1]).join("/");
    return {
      // The stamp carries no zone. Read as UTC, like every other zoneless vendor
      // time here — handing "Jul 2, 2026 11:00:00 AM" to the Date constructor
      // read it in the COLLECTOR's zone, so the same line became a different
      // event time on a server in New York and one in Frankfurt.
      timestamp: (() => {
        const t = at[1].match(/^(\w{3}) (\d{1,2}), (\d{4}) (\d{1,2}):(\d{2}):(\d{2})(?:,(\d{1,3}))? ([AP])M$/);
        const mon = t ? ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"].indexOf(t[1].toLowerCase()) : -1;
        if (!t || mon < 0) return new Date();
        const h = (Number(t[4]) % 12) + (t[8] === "P" ? 12 : 0);
        return new Date(Date.UTC(Number(t[3]), mon, Number(t[2]), h, Number(t[5]), Number(t[6]), Number(t[7] ?? 0)));
      })(),
      source: "jenkins",
      level: /delete|doDelete|disable|script|configSubmit|updateSubmit/i.test(verb) ? "warn" : "info",
      category: "devops",
      message: `Jenkins ${verb}${job ? ` job=${job}` : ""} by ${at[3]}`,
      user: safeUser(at[3]),
      action: verb,
      fields: { urlPath: path.slice(0, 400), ...(job ? { job: job.slice(0, 200) } : {}) },
      rawLine: line,
      parserUsed: "jenkins",
    };
  }
  if (!/hudson\.|jenkins\.|Jenkins/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[.,]\d+[+\-\d:Z]*)\s+\[(\w+)\]\s+([\w.$]+):\s+(.*)/);
  const msg = m ? m[4] : line;
  const level = m ? m[2] : "INFO";
  const isAuth = /auth|password|login|securityRealm|credential/i.test(msg);
  return {
    timestamp: m ? vendorTime(m[1].replace(",", ".")) : new Date(),
    source: "jenkins",
    level: level === "SEVERE" || level === "ERROR" ? "error" : level === "WARNING" ? "warn" : "info",
    category: isAuth ? "authentication" : "devops",
    message: msg.substring(0, 400),
    sourceIp: safeIp(extractIPs(msg)[0]),
    user: safeUser((msg.match(/user\s+(\S+)/i) || [])[1]),
    rawLine: line,
    parserUsed: "jenkins",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco IronPort / Email Security Appliance (ESA)
//    Mon Mar 15 12:00:00 2023 Info: MID 123 ICID 456 From: <sender@example.com>
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoESA(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bMID\s+\d+\b|\bICID\s+\d+\b|ironport|esa/i.test(line)) return null;
  const isThreat = /threat|virus|spam|graymail|outbreak|block|quarantine|reject/i.test(line);
  const emailM = line.match(/(?:From|To):\s*<?([^\s>]+@[^\s>]+)>?/i);
  // An explicit engine verdict outranks the keyword heuristic: "Antivirus:
  // MALICIOUS ... action: quarantined" was filing at warn with the verdict,
  // threat name and the line's own ctime stamp all unread.
  const verdict = line.match(/\bAntivirus:\s*(\w+)/i)?.[1] ?? line.match(/\b(?:Outbreak|AMP|CASE)\s+verdict:?\s*(\w+)/i)?.[1];
  const isMalicious = /MALICIOUS|POSITIVE|VIRAL/i.test(verdict ?? "");
  const ct = line.match(/^(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})\b/);
  const ctMs = ct ? Date.UTC(+ct[6], "JanFebMarAprMayJunJulAugSepOctNovDec".indexOf(ct[1]) / 3, +ct[2], +ct[3], +ct[4], +ct[5]) : NaN;
  return {
    timestamp: isNaN(ctMs) ? new Date() : vendorTime(ctMs),
    source: "cisco-esa",
    level: isMalicious ? "error" : isThreat ? "warn" : "info",
    category: isMalicious ? "email_threat" : "email",
    message: line.replace(/^\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+/, "").substring(0, 400),
    // ICID connection lines log the local listener in parens
    // ("interface Data 1 (10.1.1.10)") and the remote relay after
    // "address" — the relay is the interesting source.
    sourceIp: safeIp(line.match(/\baddress\s+(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1] ?? extractIPs(line)[0]),
    action: /block|reject|quarantine/i.test(line) ? "reject" : "accept",
    user: safeUser(emailM ? emailM[1] : undefined),
    rawLine: line,
    parserUsed: "cisco-esa",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft Exchange Server (SMTP transport log)
//    date,time,session,seq-number,local-endpoint,remote-endpoint,event,data,context
// ══════════════════════════════════════════════════════════════════════════════
// Exchange message-tracking (MSGTRK) rows are RFC-4180 CSV: the
// recipient-address and message-subject columns are quoted and may contain
// commas and semicolons, so a bare split() shifts every later column.
export function _msgtrkSplit(line: string): string[] | null {
  const out: string[] = [];
  let cur = "", i = 0, quoted = false;
  while (i < line.length) {
    const c = line[i];
    if (quoted) {
      if (c === '"') {
        if (line[i + 1] === '"') { cur += '"'; i += 2; continue; }
        quoted = false; i++; continue;
      }
      cur += c; i++; continue;
    }
    if (c === '"') { quoted = true; i++; continue; }
    if (c === ",") { out.push(cur); cur = ""; i++; continue; }
    cur += c; i++;
  }
  out.push(cur);
  // The MSGTRK schema has 25+ columns; anything shorter is a different export
  // and must not be read positionally.
  return out.length >= 23 ? out : null;
}

// The event-id and source vocabularies MSGTRK uses. Together they identify the
// schema unambiguously — no other comma-separated mail export pairs them.
export const _MSGTRK_EVENTS = new Set(["RECEIVE", "SEND", "DELIVER", "FAIL", "SUBMIT", "TRANSFER",
  "DEFER", "EXPAND", "RESOLVE", "BADMAIL", "DSN", "DUPLICATEDELIVER", "POISONMESSAGE",
  "DROP", "AGENTINFO", "HAREDIRECT", "NOTIFYMAPI", "THROTTLE", "MODERATIONEXPIRE",
  "SUBMITFAIL", "HARECEIVE", "HADISCARD", "MODERATORAPPROVE", "MODERATORREJECT"]);
export const _MSGTRK_SOURCES = new Set(["SMTP", "STOREDRIVER", "AGENT", "ROUTING", "MAILBOXRULE",
  "DSN", "GATEWAY", "PICKUP", "ADMIN", "META", "ORAR", "REDUNDANCY", "SAFETYNET", "APPROVAL"]);

// True when the row is an Exchange message-tracking record, which has a
// dedicated positional parser.
export function _isMsgtrkRow(line: string): boolean {
  const cols = _msgtrkSplit(line);
  if (!cols) return false;
  return _MSGTRK_SOURCES.has(String(cols[7] || "").toUpperCase())
      && _MSGTRK_EVENTS.has(String(cols[8] || "").toUpperCase());
}

export function parseExchange(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (line.startsWith("#")) return null;
  // CSV: date,time,session-id,seq,local,remote,event,data,context
  const parts = line.split(",");
  if (parts.length < 7) return null;
  // Message-tracking log export:
  //   <ISO-ts>,<client-ip>,<client-host>,<server-ip>,<server-host>,...,
  //   with a RECEIVE/SEND/DELIVER/FAIL event-id somewhere in the row.
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(parts[0]) && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(parts[1] || "")) {
    const evtM = line.match(/[,;](RECEIVE|SEND|DELIVER|FAIL|SUBMIT|TRANSFER|DEFER|EXPAND|RESOLVE|BADMAIL|DSN|DUPLICATEDELIVER|POISONMESSAGE)[,;]/);
    if (evtM) {
      const event = evtM[1];
      // The MSGTRK schema is POSITIONAL and fixed. The old extraction guessed:
      // the recipient regex looked for an address inside CURLY BRACES, which
      // Exchange message tracking never emits — it writes a quoted,
      // semicolon-separated recipient-address column — so every row came out
      // `to=?` with no recipient field at all; and the sender regex took the
      // first bare comma-delimited address, which on a single-recipient RECEIVE
      // row is the RECIPIENT. Any exfiltration or BEC rule keyed on "internal
      // user sent mail to an external domain" was therefore blind in both
      // directions. Read the columns instead:
      //   1 client-ip · 8 event-id · 10 message-id · 12 recipient-address
      //   13 recipient-status · 18 message-subject · 19 sender-address
      //   22 directionality
      // A 23-column floor is not a schema check, and _msgtrkSplit only counts.
      // The second Exchange export in the corpus clears that floor with 33
      // columns of an entirely DIFFERENT layout — source and event-id sit at 13
      // and 14 there, not 7 and 8 — so every positional read landed on the wrong
      // field: col 22 (directionality) returned "MAILEDGE01", a SERVER NAME, and
      // col 19 (sender-address) was empty. `_isMsgtrkRow` right above already
      // does this correctly with the two vocabularies this file documents as
      // identifying the schema unambiguously; it simply was not consulted here.
      // Reuse the check rather than the column count, re-splitting once so the
      // positional reads and the validation cannot disagree.
      const rawCols = _msgtrkSplit(line);
      const cols = rawCols
        && _MSGTRK_SOURCES.has(String(rawCols[7] ?? "").toUpperCase())
        && _MSGTRK_EVENTS.has(String(rawCols[8] ?? "").toUpperCase())
        ? rawCols : null;
      const sender = cols?.[19] || line.match(/,([\w.+%-]+@[\w.-]+),/)?.[1];
      const recipList = (cols?.[12] || "").split(";").map((r) => r.trim()).filter(Boolean);
      const recipient = recipList[0] || line.match(/\{([\w.+%-]+@[\w.-]+)\}/)?.[1];
      const subject = cols?.[18];
      const recipStatus = cols?.[13];
      // Directionality comes from the MSGTRK column when the row IS MSGTRK, and
      // otherwise from the NAMED token Exchange Online writes into custom-data
      // (`FromEntity:Internet` / `ToEntity:Internet`). That token identifies
      // itself, so reading it costs no assumption about which layout this is —
      // which is the mistake the column read made.
      const direction = cols?.[22]
        || (/\bFromEntity[:=]\s*Internet\b/i.test(line) ? "Incoming"
          : /\bToEntity[:=]\s*Internet\b/i.test(line) ? "Outgoing" : undefined);
      const isFailure = /FAIL|DEFER|BADMAIL|POISON/i.test(event);
      return {
        timestamp: vendorTime(parts[0]),
        source: "exchange",
        level: isFailure ? "warn" : "info",
        category: "email",
        message: [`${event} from=${sender || "?"}`,
                  `to=${recipList.length ? recipList.slice(0, 5).join(",") : (recipient || "?")}`,
                  recipList.length > 5 ? `(+${recipList.length - 5} more)` : "",
                  subject ? `subject="${subject.slice(0, 200)}"` : "",
                  recipStatus ? `status=${recipStatus.slice(0, 80)}` : "",
                  direction ? `direction=${direction}` : "",
                  `client=${parts[1]}`].filter(Boolean).join(" ").substring(0, 500),
        sourceIp: safeIp(parts[1]),
        destinationIp: safeIp(/^\d{1,3}(?:\.\d{1,3}){3}$/.test(parts[3] || "") ? parts[3] : undefined),
        action: event.toLowerCase(),
        // A tracking row is a message HOP, not a verdict, so the party inside
        // the organisation depends on which way the message was going: the
        // sender on outbound mail, the recipient on inbound. Previously it was
        // always the sender, which on every inbound row named whoever wrote in —
        // the corpus row is a spam-rejected invoice lure from
        // billing@vendor-invoices.example to amcguire@acme.example, and it was
        // the vendor domain that became a principal of the tenant.
        //
        // This is only decidable now that `direction` is read from something
        // that identifies itself; while it could return a server name, guessing
        // an identity from it would have been worse than leaving it alone. When
        // the direction is still unknown the old behaviour stands.
        user: safeUser(/^incoming$/i.test(direction ?? "") ? (recipient || sender) : sender),
        fields: {
          ...(sender ? { senderAddress: String(sender).slice(0, 320) } : {}),
          ...(recipList.length ? { recipients: recipList.join(",").slice(0, 400) } : {}),
          ...(recipList.length ? { recipientCount: recipList.length } : {}),
          ...(subject ? { subject: subject.slice(0, 300) } : {}),
          ...(direction ? { direction: String(direction).slice(0, 40) } : {}),
        },
        rawLine: line,
        parserUsed: "exchange",
      };
    }
  }
  if (!/^\d{4}-\d{2}-\d{2}/.test(parts[0]) || !/^\d{2}:\d{2}:\d{2}/.test(parts[1])) return null;
  if (!/^[0-9A-F]{16}/i.test(parts[2] || "")) return null; // session ID is hex
  const event = parts[6] || "", data = parts[7] || "";
  const isFailure = /fail|error|reject|550|530|503/i.test(event + data);
  return {
    timestamp: vendorTime(`${parts[0]}T${parts[1]}Z`),
    source: "exchange",
    level: isFailure ? "warn" : "info",
    category: "email",
    message: `${event} ${data}`.substring(0, 400),
    sourceIp: safeIp((parts[5] || "").split(":")[0] || undefined),
    action: isFailure ? "reject" : "accept",
    rawLine: line,
    parserUsed: "exchange",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Exim MTA
//    2023-03-15 12:00:00 <msgid> <= sender@example.com H=host [ip] ...
//    2023-03-15 12:00:00 <msgid> => recipient@example.com ...
// ══════════════════════════════════════════════════════════════════════════════
export function parseExim(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Standard transaction line: "<ISO TS> <msg-id> <direction> <rest>"
  //
  // The alternative to `^` is the parser's OWN syslog tag, not a loose search. A
  // relayed transaction reads `Aug 10 14:22:31 mail01 exim[9912]: 2026-08-10
  // 14:22:31 1sK9f3-0008e7-Ac <= billing@vendor.example H=… [203.0.113.99]`, so
  // the anchored form never matched and the line fell to the rejection branch
  // below — which is written for connection events and reads no sender or
  // recipient at all. Every forwarded Exim transaction therefore arrived with no
  // `user`: neither the address that sent the message nor the one it was
  // delivered to, on the parser for the mail transfer agent itself.
  // Requiring `exim[pid]:` immediately before the timestamp keeps a date written
  // inside a subject line from being read as the start of a transaction.
  const m = line.match(/(?:^|\bexim(?:\[\d+\])?:\s*)(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(<=|=>|==|[*]{2}|@@)\s+(.*)/);
  if (m) {
    const dir = m[3], rest = m[4];
    const emailM = rest.match(/[\w.+%-]+@[\w.-]+/);
    const isError = dir === "**";
    return {
      timestamp: vendorTime(m[1]),
      source: "exim",
      level: isError ? "warn" : "info",
      category: "email",
      message: `${dir} ${rest}`.substring(0, 400),
      sourceIp: safeIp(extractIPs(rest)[0]),
      action: dir === "<=" ? "receive" : dir === "=>" ? "deliver" : isError ? "reject" : "info",
      user: safeUser(emailM ? emailM[0] : undefined),
      rawLine: line,
      parserUsed: "exim",
    };
  }
  // Rejection / connection event line forwarded via syslog:
  //   "<ISO TS> exim[<pid>]: <msg-id> H=<host> [<ip>] F=<from> rejected RCPT <to>: <reason>"
  //   "<ISO TS> exim[<pid>]: SMTP connection from [<ip>] closed by ..."
  //   "<ISO TS> exim[<pid>]: temporarily refused connection from [<ip>]"
  if (!/\bexim(?:\[\d+\])?:/i.test(line)) return null;
  const tsM = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})/);
  const hostM = line.match(/\bH=(\S+)/);
  const fromM = line.match(/\bF=<([^>]+)>/);
  const rcptM = line.match(/\b(?:rejected\s+RCPT|RCPT)\s+<([^>]+)>/i);
  const ip = extractIPs(line)[0];
  const isReject = /\b(rejected|refused|denied|blocked|deferred|temporarily refused)\b/i.test(line);
  const isError = /\b(error|fatal|panic|alert)\b/i.test(line);
  const payload = line.replace(/^.*?exim(?:\[\d+\])?:\s*/i, "").trim();
  return {
    timestamp: (tsM ? _matchedTimestampUtc(tsM[1]) : null) ?? new Date(),
    source: "exim",
    level: isError ? "error" : isReject ? "warn" : "info",
    category: "email",
    message: payload.substring(0, 400),
    sourceIp: safeIp(ip),
    hostname: hostM?.[1],
    action: isReject ? "reject" : "info",
    user: safeUser(rcptM?.[1] || fromM?.[1]),
    rawLine: line,
    parserUsed: "exim",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Dovecot IMAP/POP3 Server
//    <ts> dovecot: imap-login: Login: user=<u>, method=PLAIN, rip=x, lip=y
// ══════════════════════════════════════════════════════════════════════════════
export function parseDovecot(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/dovecot:/i.test(line)) return null;
  const isFailure = /Aborted login|auth failed|no auth|disconnected/i.test(line);
  const userM = line.match(/user=<?([^\s,>]+)/i);
  const ripM  = line.match(/rip=([\d.]+)/i);
  const method = (line.match(/method=(\w+)/i) || [])[1];
  return {
    timestamp: new Date(),
    source: "dovecot",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: line.replace(/^.*dovecot:\s+/i, "").substring(0, 400),
    sourceIp: safeIp(ripM ? ripM[1] : extractIPs(line)[0]),
    action: isFailure ? "deny" : "allow",
    user: safeUser(userM ? userM[1] : undefined),
    protocol: safeProto(method || "IMAP"),
    rawLine: line,
    parserUsed: "dovecot",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft ADFS (Active Directory Federation Services)
//    Syslog/Event: requestMethod, upn, clientIP, authType, result
// ══════════════════════════════════════════════════════════════════════════════
export function parseADFS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ADFS|AD\s*FS|federation|adfs/i.test(line)) return null;
  const kv: Record<string, string> = {};
  // Quote-aware for the same reason as the Forcepoint map: a value with a
  // space is quoted by the vendor, and a whitespace-forbidding class captured
  // the opening quote and stopped inside the string.
  const re = /(\w+)=(?:"([^"]*)"|'([^']*)'|([^\s,;]+))/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2] ?? m[3] ?? m[4];
  const isFailure = /fail|error|deny|reject|invalid|block/i.test(line);
  return {
    timestamp: new Date(),
    source: "adfs",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    // `line.replace(/^.*(ADFS|AD\s*FS)\s*/i, "")` — `^.*` is GREEDY, so it ran to
    // the LAST "adfs" on the line, which on a real record is inside the hostname
    // `adfs-01.corp.example`. Every message began mid-hostname: "-01.corp.example
    // Token Validation Failed …". And the replace DELETES the matched token, so
    // the literal string "ADFS" — including `Microsoft-Windows-ADFS`, the event
    // provider — was cut out of the text. The shipped rule for this product,
    // "ADFS Authentication Failure", matches on `ADFS.*token.*fail` and
    // `Microsoft-Windows-ADFS.*fail`: the parser was removing the exact token the
    // only rule written for it keys on. 300 chars then cut the record before its
    // own reason ("Error: ID4063 … incorrect username or password").
    //
    // Strip the RFC-3164 header — which is what this was reaching for — and keep
    // the event.
    message: line
      .replace(/^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+/, "")
      .trim()
      .substring(0, 600),
    sourceIp: safeIp(kv.clientIP || kv.ipAddress || extractIPs(line)[0]),
    action: isFailure ? "deny" : "allow",
    user: safeUser(kv.upn || kv.user || kv.username
      || line.match(/\bCaller:\s+(?:[A-Za-z0-9_.-]+\\)?([A-Za-z0-9_.@-]+)/)?.[1]),
    protocol: safeProto(kv.authType || kv.authMethod || "SAML"),
    rawLine: line,
    parserUsed: "adfs",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Nexus / NX-OS Data Center Switching
//    %FEATURE-SEVERITY-MSGTYPE: message (same syntax as IOS, different products)
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoNXOS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/%(\w+)-(\d)-([\w_]+):\s*(.*)/);
  if (!m) return null;
  // Distinguish NX-OS by common module names
  if (!/NXOS|VSHD|VDC|FEX|ETHPORT|STP|BGP|OSPF|ISIS|VRRP|HSRP|LACP|VPC|PLATFORM|PLATFORM_FX|AUTHPRIV/i.test(m[1])) return null;
  const sev = parseInt(m[2]);
  return {
    timestamp: new Date(),
    source: `cisco-nxos-${m[1].toLowerCase()}`,
    level: sev <= 3 ? "error" : sev <= 5 ? "warn" : "info",
    category: /auth|sec|login|password/i.test(m[3]) ? "authentication" : "network",
    message: m[4],
    sourceIp: safeIp(extractIPs(m[4])[0]),
    action: /deny|block|drop/i.test(m[4]) ? "blocked" : undefined,
    rawLine: line,
    parserUsed: "cisco-nxos",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Arista EOS
//    Mar 15 12:00:00 switch <module>: %CATEGORY-LEVEL-MSGTYPE: message
// ══════════════════════════════════════════════════════════════════════════════
export function parseAristaEOS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bArista\b|EOS|%SEC-|%BGP-|%OSPF-|%MLAG-|%VXLAN-|%ZTP-/i.test(line)) return null;
  const m = line.match(/%(\w+)-(\d+)-(\w+):\s*(.*)/);
  const msg = m ? m[4] : line;
  const lvlNum = m ? parseInt(m[2]) : 6;
  return {
    timestamp: new Date(),
    source: "arista-eos",
    level: lvlNum <= 3 ? "error" : lvlNum <= 5 ? "warn" : "info",
    category: /sec|acl|access|deny|auth/i.test(m ? m[1] : "") ? "firewall" : "network",
    message: msg.substring(0, 400),
    sourceIp: safeIp(extractIPs(msg)[0]),
    destinationIp: safeIp(extractIPs(msg)[1]),
    action: /denied|blocked|dropped/i.test(msg) ? "blocked" : undefined,
    rawLine: line,
    parserUsed: "arista-eos",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// A10 Networks Thunder ADC / TPS (DDoS Protection)
//    Key-value: msg= src= dst= attack_type= action=
// ══════════════════════════════════════════════════════════════════════════════
export function parseA10Networks(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/A10|aXAPI|Thunder|TPS/i.test(line) || !/attack_type=|vip=|virtual_server=/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)="([^"]*)"|(\w+)=([^\s]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1] || m[3]] = m[2] !== undefined ? m[2] : m[4];
  return {
    timestamp: new Date(),
    source: "a10-networks",
    level: /attack|ddos|flood|anomaly/i.test(line) ? "warn" : "info",
    category: /ddos|flood|amplif/i.test(kv.attack_type || "") ? "ddos" : "firewall",
    // `kv.msg || <the detailed form>` picks ONE, and every real TPS line carries
    // `msg=`, so the detailed form was unreachable: `msg="SYN flood detected"
    // attack_type=syn_flood src=… dst=… dst_port=443 action=drop` reduced to the
    // four words "SYN flood detected". The attack class, the destination port
    // and — most of all — the mitigation verdict were all in the record and in
    // no searchable text, and every shipped rule condition but a handful reads
    // `message`. Compose, do not choose.
    message: [kv.msg || `${kv.attack_type || "event"} event`,
              kv.attack_type && kv.attack_type !== kv.msg ? `attack_type=${kv.attack_type}` : "",
              (kv.src || kv.src_ip) ? `src=${kv.src || kv.src_ip}` : "",
              (kv.dst || kv.vip) ? `dst=${kv.dst || kv.vip}` : "",
              kv.dst_port ? `dst_port=${kv.dst_port}` : "",
              kv.action ? `action=${kv.action}` : ""].filter(Boolean).join(" ").slice(0, 500),
    sourceIp: safeIp(kv.src || kv.src_ip),
    destinationIp: safeIp(kv.dst || kv.vip),
    port: safePort(kv.dst_port ? parseInt(kv.dst_port) : undefined),
    protocol: safeProto(kv.protocol),
    action: (kv.action || "").toLowerCase(),
    rawLine: line,
    parserUsed: "a10-networks",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Nagios / Icinga monitoring alerts
//    [timestamp] SERVICE ALERT: host;service;state;statetype;attempt;output
//    [timestamp] HOST ALERT: host;state;statetype;attempt;output
// ══════════════════════════════════════════════════════════════════════════════
export function parseNagios(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/\[(\d+)\]\s+(SERVICE|HOST)\s+ALERT:\s+(.*)/i);
  if (!m) return null;
  const parts = m[3].split(";");
  // SERVICE ALERT: host;service;state;...  → state is parts[2]
  // HOST ALERT:    host;state;...          → state is parts[1]
  // The old `parts[1] === "HOST ALERT"` was dead (parts is the text AFTER the
  // "HOST ALERT: " prefix, so it never contains that literal), so HOST alerts
  // always took parts[2] (the HARD/SOFT state type) — level was always "info".
  const host = parts[0], state = m[2].toUpperCase() === "HOST" ? parts[1] : parts[2];
  const output = parts[parts.length - 1] || "";
  return {
    timestamp: vendorTime(parseInt(m[1]) * 1000),
    source: "nagios",
    level: /CRITICAL|DOWN|UNKNOWN/i.test(state || "") ? "error" : /WARNING/i.test(state || "") ? "warn" : "info",
    category: "monitoring",
    message: `[${m[2]} ALERT] ${m[3]}`,
    hostname: host,
    // Nagios plugin output states the endpoint that actually failed
    // ("TCP CONNECT CRITICAL - 10.20.8.44 port 1521: Connection refused"), and
    // it was dropped — so a monitoring alert could not be correlated with the
    // firewall or NetFlow record for the same refused connection, which is the
    // main reason to ship Nagios into a SIEM at all. Only the "<ip> port <n>"
    // form is read, so prose that merely happens to contain a dotted quad does
    // not manufacture an endpoint. Stump Industries, LLC
    ..._nagiosCheckEndpoint(output),
    rawLine: line,
    parserUsed: "nagios",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Zabbix monitoring
//    Problem: <host> <trigger_name> <description>
// ══════════════════════════════════════════════════════════════════════════════
export function parseZabbix(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/zabbix|Zabbix/i.test(line) && !/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(Problem|Recovery|Resolved|Trigger)/i.test(line)) return null;
  const isProblem = /problem|trigger|alert/i.test(line);
  const hostM = line.match(/host[:\s]+(\S+)/i) || line.match(/\[(\S+)\]/);
  return {
    timestamp: new Date(),
    source: "zabbix",
    level: /disaster|high|critical/i.test(line) ? "error" : /warning|average/i.test(line) ? "warn" : "info",
    category: "monitoring",
    message: line.replace(/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+/, "").substring(0, 400),
    hostname: hostM ? hostM[1] : undefined,
    action: isProblem ? "alert" : "resolved",
    rawLine: line,
    parserUsed: "zabbix",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Redis
//    pid:role DD Mon YYYY HH:MM:SS.ms level message
//    levels: . (debug), - (verbose), * (notice), # (warning)
// ══════════════════════════════════════════════════════════════════════════════
export function parseRedis(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\d+):([MCSX])\s+(\d{2}\s+\w+\s+\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+([.*#\-])\s+(.*)/);
  if (!m) return null;
  const lvlChar = m[4];
  return {
    timestamp: vendorTime(m[3]),
    source: "redis",
    level: lvlChar === "#" ? "warn" : lvlChar === "*" ? "info" : "debug",
    category: "database",
    message: m[5].substring(0, 400),
    sourceIp: safeIp(extractIPs(m[5])[0]),
    rawLine: line,
    parserUsed: "redis",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache Cassandra
//    LEVEL  [thread] YYYY-MM-DD HH:MM:SS,ms  logger.java:line - message
// ══════════════════════════════════════════════════════════════════════════════
export function parseCassandra(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(ERROR|WARN|INFO|DEBUG)\s+\[([^\]]+)\]\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+\S+\.java:\d+\s+-\s+(.*)/);
  if (!m) return null;
  return {
    timestamp: vendorTime(m[3].replace(",", ".")),
    source: "cassandra",
    level: m[1] === "ERROR" ? "error" : m[1] === "WARN" ? "warn" : "info",
    category: "database",
    message: m[4].substring(0, 400),
    sourceIp: safeIp(extractIPs(m[4])[0]),
    rawLine: line,
    parserUsed: "cassandra",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// IBM Db2 (diagnostic log — db2diag.log)
//    YYYY-MM-DD-HH.MM.SS.UUUUUU+TZ  instance/pid  LEVEL: category ... MSG=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseDB2(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/^\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}/.test(line) && !/DB2|db2diag|SQLCODE/i.test(line)) return null;
  const m = line.match(/^(\d{4}-\d{2}-\d{2})-(\d{2})\.(\d{2})\.(\d{2})\.(\d+)([+-]\d+)?\s+(.+)/);
  const isError = /Error|SEVERE|CRITICAL|SQLCODE\s+-/i.test(line);
  // db2diag's trailing offset is MINUTES east of UTC ("+120" = +02:00), not an
  // ISO ±HHMM — Date.parse read "+120" as +01:20, skewing every timestamp by
  // up to 40 minutes. Convert the minute count to a real ±HH:MM offset.
  let db2Ts: Date | null = null;
  if (m) {
    const offMin = m[6] !== undefined ? parseInt(m[6], 10) : null;
    const off = offMin === null ? "" :
      `${offMin < 0 ? "-" : "+"}${String(Math.floor(Math.abs(offMin) / 60)).padStart(2, "0")}:${String(Math.abs(offMin) % 60).padStart(2, "0")}`;
    const d = new Date(`${m[1]}T${m[2]}:${m[3]}:${m[4]}.${m[5].slice(0, 3)}${off}`);
    if (!isNaN(d.getTime())) db2Ts = d;
  }
  return {
    timestamp: db2Ts ?? new Date(),
    source: "db2",
    level: isError ? "error" : /Warning/i.test(line) ? "warn" : "info",
    category: "database",
    message: (m ? m[7] : line).substring(0, 400),
    rawLine: line,
    parserUsed: "db2",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// JFrog Artifactory access log
//    date time [LEVEL] request_thread ip user action /repo:artifact status bytes
// ══════════════════════════════════════════════════════════════════════════════
export function parseArtifactory(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ACCEPTED\s+(DOWNLOAD|UPLOAD|DEPLOY)|\bDEPLOY\b.*libs-|REQUEST\s+DENIED|artifactory/i.test(line)) return null;
  const m = line.match(/(ACCEPTED\s+\w+|REQUEST\s+DENIED|DEPLOY|DOWNLOAD|UPLOAD)/i);
  const action = m ? m[1].toLowerCase().trim() : "access";
  // request.log columns after the "[ACTION]" bracket: request_thread ip user
  // /repo:artifact. The old code read m[2]/m[3] from a single-group regex, so
  // both were always undefined (user — a security field — was never populated).
  const cols = line.match(/\]\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)/);
  // Artifactory ships TWO access formats and only the space-delimited
  // request.log shape was handled. `artifactory-access.log` is PIPE-delimited —
  // `timestamp|trace|ACTION|user/ip|repo:path|size` — so on the format most
  // deployments forward, the user and the artifact were both empty and the
  // message rendered as "download  by ": a jar leaving the registry with
  // neither the account that took it nor its name.
  const pipeCols = /\|/.test(line)
    ? line.split("|").map((c) => c.trim())
    : undefined;
  const pipeIdx = pipeCols ? pipeCols.findIndex((c) => /^(?:DOWNLOAD|UPLOAD|DEPLOY|DELETE|DENIED)$/i.test(c)) : -1;
  // `user/ip` share one column; the address half is already read by extractIPs.
  const pipeUser = pipeIdx > 0 && pipeCols ? pipeCols[pipeIdx + 1]?.split("/")[0] : undefined;
  const pipeArtifact = pipeIdx > 0 && pipeCols ? pipeCols[pipeIdx + 2] : undefined;
  const user = (cols ? cols[3] : "") || pipeUser || "";
  const artifact = (cols ? cols[4] : "") || pipeArtifact || "";
  return {
    timestamp: new Date(),
    source: "artifactory",
    level: /denied|error|fail/i.test(action) ? "warn" : "info",
    category: "devops",
    // Only the parts the record carried — this used to append " by " whether or
    // not either half was known.
    message: [action, artifact, user ? `by ${user}` : ""].filter(Boolean).join(" ").substring(0, 300),
    sourceIp: safeIp(extractIPs(line)[0]),
    action,
    user: safeUser(user),
    fields: artifact ? { targetObject: artifact.slice(0, 300) } : undefined,
    rawLine: line,
    parserUsed: "artifactory",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache Kafka broker log
//    [YYYY-MM-DD HH:MM:SS,ms] LEVEL logger (component): message
// ══════════════════════════════════════════════════════════════════════════════
export function parseKafka(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Two real-world shapes:
  //   A.  "[<ts>] LEVEL <logger> (thread-name): message"  (older log4j)
  //   B.  "[<ts>] LEVEL [thread-name] message (<logger>)"  (Confluent)
  let m = line.match(/^\[(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\]\s+(ERROR|WARN|INFO|DEBUG|TRACE)\s+([\w.$]+)\s+\(([^)]*)\):\s+(.*)/);
  let msg: string;
  let levelTok: string;
  let ts: string;
  if (m) {
    ts = m[1]; levelTok = m[2]; msg = m[5];
  } else {
    m = line.match(/^\[(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\]\s+(ERROR|WARN|INFO|DEBUG|TRACE)\s+\[[^\]]+\]\s+(.*?)\s*\(([\w.$]+)\)\s*$/);
    if (!m) return null;
    ts = m[1]; levelTok = m[2]; msg = m[3];
  }
  return {
    timestamp: vendorTime(ts.replace(",", ".")),
    source: "kafka",
    level: levelTok === "ERROR" ? "error" : levelTok === "WARN" ? "warn" : "info",
    category: "messaging",
    message: msg.substring(0, 400),
    sourceIp: safeIp(extractIPs(msg)[0]),
    rawLine: line,
    parserUsed: "kafka",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// RabbitMQ
//    YYYY-MM-DD HH:MM:SS.ms+TZ [level] <pid.nnn.nnn> message
// ══════════════════════════════════════════════════════════════════════════════
export function parseRabbitMQ(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+[+\-\d:Z]*)\s+\[(warn|info|error|debug|crit)\]\s+<[^>]+>\s+(.*)/i);
  if (!m) return null;
  return {
    timestamp: vendorTime(m[1]),
    source: "rabbitmq",
    level: m[2].toLowerCase() === "warn" ? "warn" : m[2].toLowerCase() === "error" || m[2].toLowerCase() === "crit" ? "error" : "info",
    category: "messaging",
    message: m[3].substring(0, 400),
    sourceIp: safeIp(extractIPs(m[3])[0]),
    action: /refused|fail|unauthori/i.test(m[3]) ? "deny" : undefined,
    rawLine: line,
    parserUsed: "rabbitmq",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Envoy Proxy / Istio Service Mesh access log
//    [date] "METHOD URI PROTO" STATUS - RBYTES SBYTES DURATION FLAGS "REFERER" "UA" "REQ-ID" "UPSTREAM" "UPSTREAM-HOST"
// ══════════════════════════════════════════════════════════════════════════════
export function parseEnvoy(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^\[(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\]\s+"(\w+)\s+(\S+)\s+HTTP\/[\d.]+"?\s+(\d+)\s+\S+\s+\d+\s+\d+\s+\d+\s+/);
  if (!m) return null;
  const status = parseInt(m[4]);
  return {
    timestamp: vendorTime(m[1]),
    source: "envoy",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "webserver",
    message: `${m[2]} ${m[3]} ${status}`,
    protocol: "http",
    action: status >= 400 ? "deny" : "allow",
    // Envoy's default access-log format ends with the quoted fields
    // …"REQ-ID" "AUTHORITY" "UPSTREAM-HOST" — the downstream client sits in the
    // quoted field before the user agent. Only the request line and status were
    // parsed, so a service-mesh feed named neither WHO called nor WHICH service
    // answered: an access log with no client IP cannot rate-limit, geo-locate,
    // or attribute a single request. Stump Industries, LLC
    ..._envoyPeers(line),
    rawLine: line,
    parserUsed: "envoy",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Keycloak (Red Hat SSO / RHSSO)
//   YYYY-MM-DD HH:MM:SS,ms INFO  [org.keycloak.events] ... type=LOGIN realm=... user=... ipAddress=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseKeycloak(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/keycloak|rhsso|org\.keycloak/i.test(line)) return null;
  const ts = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})/);
  // Keycloak writes this line in two forms — space-delimited and
  // comma-delimited — and `(\S+)` swallows the delimiter, so every value in the
  // comma form carried a trailing comma: type "LOGIN_ERROR," realm "master,".
  const kcVal = (re: RegExp) => line.match(re)?.[1]?.replace(/,$/, "") || undefined;
  const type = kcVal(/type=(\S+)/);
  const realm = kcVal(/realmId=(\S+)/) || kcVal(/realm=(\S+)/);
  // `userId ?? username` put the GUID first, and Keycloak sends BOTH on the
  // events that matter. The same person was `f47ac10b-58cc-…` on a record that
  // carried a userId and `jsmith` on one that did not — so a brute-force rule
  // grouped by user split one account's failures across two identities, and a
  // search for the human name missed the events that named them. The name is
  // the identity; the GUID is a join key and belongs in a field.
  const kcUserId = kcVal(/userId=([0-9a-fA-F-]{8,})/);
  const kcName = kcVal(/username=(\S+)/);
  const user = kcName || (kcUserId && kcUserId !== "null" ? kcUserId : undefined);
  const ip = line.match(/ipAddress=([0-9a-fA-F.:]+)/)?.[1];
  // `error=` is Keycloak's own reason, and it was dropped. invalid_user_credentials
  // (a wrong password) and user_temporarily_disabled (a lockout that has already
  // tripped) call for different responses, and the record distinguishes them.
  const kcError = kcVal(/error=(\S+)/);
  const kcClient = kcVal(/clientId=(\S+)/);
  const isFailure = /LOGIN_ERROR|REFRESH_TOKEN_ERROR|LOGOUT_ERROR|CODE_TO_TOKEN_ERROR/i.test(type || line);
  return {
    timestamp: (ts ? _matchedTimestampUtc(ts[1]) : null) ?? new Date(),
    source: "keycloak",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: [type || "event",
              realm ? `realm=${realm}` : "",
              user ? `user=${user}` : "",
              ip ? `ip=${ip}` : "",
              kcClient ? `client=${kcClient}` : "",
              kcError ? `error=${kcError}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    fields: (kcUserId || kcError || kcClient) ? {
      ...(kcUserId && kcUserId !== "null" ? { userId: kcUserId.slice(0, 64) } : {}),
      ...(kcError ? { failureReason: kcError.slice(0, 96) } : {}),
      ...(kcClient ? { application: kcClient.slice(0, 96) } : {}),
      ...(isFailure ? { outcome: "failure" } : {}),
    } : undefined,
    rawLine: line,
    parserUsed: "keycloak",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// JBoss / WildFly Application Server
//   HH:MM:SS,ms LEVEL  [logger.class] (thread) message
// ══════════════════════════════════════════════════════════════════════════════
export function parseJBoss(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/jboss|wildfly|undertow|JBoss|WildFly|EAP/i.test(line)) return null;
  const m = line.match(/(\d{2}:\d{2}:\d{2},\d+)\s+(ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\s+\[([^\]]+)\]\s+\(([^)]*)\)\s+(.*)/);
  if (!m) return null;
  return {
    timestamp: vendorTime(`1970-01-01T${m[1].replace(",", ".")}Z`),
    source: "jboss",
    level: normalizeLevel(m[2]),
    category: "application",
    message: `[${m[3]}] ${m[5]}`,
    rawLine: line,
    parserUsed: "jboss",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Oracle WebLogic Server
//   ####<date> <level> <subsystem> <machine> <server> <thread> ... <msg>
// ══════════════════════════════════════════════════════════════════════════════
export function parseWebLogic(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.startsWith("####")) return null;
  if (!/weblogic|WebLogic|WL-/i.test(line)) return null;
  const parts = line.split("><").map(p => p.replace(/[<>]/g, "").trim());
  if (parts.length < 5) return null;
  const level = parts[1] || "info";
  const subsystem = parts[2] || "";
  const machine = parts[3] || "";
  const message = parts[parts.length - 1] || line;
  return {
    timestamp: parts[0] ? vendorTime(parts[0]) : new Date(),
    source: "weblogic",
    level: normalizeLevel(level),
    category: "application",
    message: `[${subsystem}] ${machine} ${message.substring(0, 300)}`,
    hostname: machine,
    rawLine: line,
    parserUsed: "weblogic",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// IBM WebSphere Application Server
//   [DD/Mon/YYYY HH:MM:SS:ms ZZZ] pid tid level class msg
// ══════════════════════════════════════════════════════════════════════════════
export function parseWebSphere(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/websphere|WebSphere|IBM WAS|com\.ibm\.ws/i.test(line)) return null;
  const m = line.match(/\[(\d{2}\/\w+\/\d{4}\s+\d{2}:\d{2}:\d{2}:\d+\s+\S+)\]\s+\S+\s+\S+\s+(A|E|W|I|F)\s+\S+\s+(.*)/);
  if (!m) return null;
  const levelMap: Record<string, string> = { E: "error", W: "warn", A: "warn", I: "info", F: "error" };
  return {
    timestamp: vendorTime(m[1]),
    source: "websphere",
    level: levelMap[m[2]] || "info",
    category: "application",
    message: m[3].substring(0, 300),
    rawLine: line,
    parserUsed: "websphere",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Tripwire / AIDE File Integrity Monitoring
//   Syslog: hostname tripwire[pid]: Integrity Check: file=/path policy=... status=modified|added|removed
// ══════════════════════════════════════════════════════════════════════════════
export function parseTripwire(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/tripwire|aide|AIDE/i.test(line)) return null;
  if (!/integrity|modified|added|removed|violation/i.test(line)) return null;
  const file = line.match(/file[=:\s]+([/\\]\S+)/i)?.[1];
  const status = line.match(/status[=:\s]+(\S+)/i)?.[1] || (line.match(/modified|added|removed/i)?.[0]);
  const isHigh = /modified|removed/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "tripwire",
    level: isHigh ? "warn" : "info",
    category: "fim",
    message: `FIM: ${status || "change"} detected on ${file || "file"}`,
    rawLine: line,
    parserUsed: "tripwire",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// OpenVAS / Greenbone Vulnerability Scanner
//   openvas: host=x.x.x.x  port=NN  severity=N  name=...  category=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseOpenVAS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/openvas|greenbone|gvmd|gvm-/i.test(line)) return null;
  const host = line.match(/host[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const severity = parseFloat(line.match(/severity[=:\s]+([\d.]+)/i)?.[1] || "0");
  const name = line.match(/name[=:\s]+"?([^"]+)"?/i)?.[1] || line.match(/vuln(?:erability)?[=:\s]+"?([^"]+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "openvas",
    level: severity >= 7 ? "error" : severity >= 4 ? "warn" : "info",
    category: "vulnerability",
    message: `[CVSS:${severity}] ${name || "Finding"} on ${host || "target"}`,
    sourceIp: safeIp(host),
    rawLine: line,
    parserUsed: "openvas",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Extreme Networks ExtremeXOS / EXOS
//   <PRI>date time: <process>: <level>: <message>
// ══════════════════════════════════════════════════════════════════════════════
export function parseExtremeXOS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/extreme|ExtremeXOS|EXOS|Summit|BlackDiamond/i.test(line)) return null;
  if (!/\b(CRIT|ERROR|WARN|INFO|DEBUG)\b/i.test(line) && !/\b(Slot|Port|Link|AAA|Security)\b/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/);
  const level = line.match(/\b(CRIT(?:ICAL)?|ERROR|WARN(?:ING)?|INFO|DEBUG)\b/i)?.[1] || "info";
  const src = line.match(/src\s*=\s*([0-9a-fA-F.:]+)/)?.[1];
  return {
    timestamp: (m ? _matchedTimestampUtc(m[1]) : null) ?? new Date(),
    source: "extreme-networks",
    level: normalizeLevel(level),
    category: "network",
    message: line.replace(/^[<\d>]+/, "").trim().substring(0, 300),
    sourceIp: safeIp(src),
    rawLine: line,
    parserUsed: "extreme-networks",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Ruckus / Brocade / CommScope ICX Switches
//   <PRI>hostname Brocade: syslog message
// ══════════════════════════════════════════════════════════════════════════════
export function parseRuckusBrocade(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ruckus|brocade|Brocade|Ruckus|ICX\s*\d|FastIron|TurboIron/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/);
  const src = line.match(/src[=\s]+([0-9.]+)/i)?.[1];
  return {
    timestamp: (m ? _matchedTimestampUtc(m[1]) : null) ?? new Date(),
    source: "ruckus-brocade",
    level: /error|fail|denied|critical/i.test(line) ? "error" : /warn|reject/i.test(line) ? "warn" : "info",
    category: "network",
    message: line.replace(/^[<\d>]+/, "").trim().substring(0, 300),
    sourceIp: safeIp(src),
    rawLine: line,
    parserUsed: "ruckus-brocade",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// PRTG Network Monitor
//   [PRTG] date Sensor "name" on device "host" status: Down/Up/Warning
// ══════════════════════════════════════════════════════════════════════════════
export function parsePRTG(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bPRTG\b/i.test(line)) return null;
  const sensor = line.match(/[Ss]ensor\s+"([^"]+)"/)?.[1];
  const device = line.match(/(?:device|host)\s+"([^"]+)"/i)?.[1];
  const status = line.match(/status[:\s]+"?(\w+)"?/i)?.[1] || line.match(/\b(Down|Up|Warning|Error|Unusual|Paused)\b/)?.[1];
  return {
    timestamp: new Date(),
    source: "prtg",
    level: /down|error|critical/i.test(status || "") ? "error" : /warn|unusual/i.test(status || "") ? "warn" : "info",
    category: "monitoring",
    message: `${status || "alert"}: sensor=${sensor || "?"} device=${device || "?"}`,
    hostname: device,
    rawLine: line,
    parserUsed: "prtg",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ManageEngine (ADAudit Plus, PAM360, EventLog Analyzer, etc.)
//   Syslog: ManageEngine|ADAudit|PAM360 with user= action= event_type=
// ══════════════════════════════════════════════════════════════════════════════
export function parseManageEngine(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/manageengine|ManageEngine|ADAudit|PAM360|EventLog\s*Analyzer|OpManager|ServiceDesk/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"\s,]+)"?/i)?.[1];
  // ADAudit Plus — the ManageEngine product that actually produces the security
  // events this parser is here for — writes `Status=`, `From=` and `On=`, not
  // `action=`, `src_ip=` and `computer=`. Only the latter set was matched, so an
  // ACCOUNT LOCKOUT arrived with no outcome, no origin address and no domain
  // controller: an account-lockout feed that cannot say where the lockout came
  // from is the one thing it must not be. The original patterns are kept, so a
  // PAM360 or EventLog Analyzer line in the older shape still parses.
  // Stump Industries, LLC
  const action = line.match(/(?:action|Status|Report)[=:\s]+"?([^"\s,]+)"?/i)?.[1];
  const src = line.match(/(?:(?:src|source)[_\s]?[Ii][Pp]|\bFrom)[=:\s]+"?((?:\d{1,3}\.){3}\d{1,3})"?/)?.[1];
  const host = line.match(/(?:computer|machine|hostname|host|\bOn)[=:\s]+"?([^"\s,]+)"?/i)?.[1];
  const isFailure = /fail|denied|error|invalid|lockout/i.test(action || line);
  return {
    timestamp: new Date(),
    source: "manageengine",
    level: isFailure ? "warn" : "info",
    category: "iam",
    message: `${action || "event"} user=${user || ""} host=${host || ""}`,
    sourceIp: safeIp(src),
    user: safeUser(user),
    hostname: host,
    action: action,
    rawLine: line,
    parserUsed: "manageengine",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ForgeRock Access Management / Identity Management
//   Java log: HH:MM:SS.ms thread amInfo  ... "ipAddress":"..." "userId":"..."
// ══════════════════════════════════════════════════════════════════════════════
export function parseForgeRock(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/forgerock|ForgeRock|openam|openidm|opendj|am\.audit|idm\.audit/i.test(line)) return null;
  // This matched the TIME OF DAY only and then built `1970-01-01T${ts}Z`,
  // throwing the date away — so every ForgeRock event was stamped 1 January
  // 1970, which the post-parse clamp (>50 years past) replaced with ingest
  // time. Read the whole leading datetime.
  const tsFull = line.match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)/);
  const ts = line.match(/(\d{2}:\d{2}:\d{2}\.\d+)/)?.[1];
  const level = line.match(/\b(ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\b/i)?.[1] || "info";
  const userId = line.match(/"userId"\s*:\s*"([^"]+)"/)?.[1] || line.match(/userId=(\S+)/)?.[1];
  const ip = line.match(/"ipAddress"\s*:\s*"([^"]+)"/)?.[1] || line.match(/ipAddress=([0-9a-fA-F.:]+)/)?.[1];
  const result = line.match(/"result"\s*:\s*"([^"]+)"/)?.[1] || line.match(/result=(\S+)/)?.[1];
  const isFailure = /fail|FAIL|denied|DENIED|reject/i.test(result || line);
  return {
    timestamp: tsFull ? vendorTime(`${tsFull[1]}T${tsFull[2]}Z`)
             : ts ? vendorTime(`1970-01-01T${ts}Z`) : new Date(),
    source: "forgerock",
    level: isFailure ? "warn" : normalizeLevel(level),
    category: "authentication",
    message: `${result || "event"} user=${userId || ""} ip=${ip || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(userId),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "forgerock",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Shibboleth Identity Provider (university/enterprise SAML IdP)
//   Java log: HH:MM:SS,ms - edu.internet2.middleware.shibboleth.idp... message
// ══════════════════════════════════════════════════════════════════════════════
export function parseShibboleth(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/shibboleth|edu\.internet2\.middleware|Shibboleth/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+-\s+(ERROR|WARN(?:ING)?|INFO|DEBUG)\s+/i);
  const principal = line.match(/principal[=:\s]+'?([^',\s]+)/i)?.[1];
  const relyingParty = line.match(/relyingParty[=:\s]+'?([^',\s]+)/i)?.[1];
  const ip = line.match(/remoteAddress[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const isFailure = /Authentication failure|error|failed|denied/i.test(line);
  return {
    timestamp: m ? vendorTime(m[1].replace(",", ".")) : new Date(),
    source: "shibboleth",
    level: isFailure ? "warn" : normalizeLevel(m?.[2] || "info"),
    category: "authentication",
    message: `${isFailure ? "auth_failure" : "auth_success"} principal=${principal || ""} rp=${relyingParty || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(principal),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "shibboleth",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// MikroTik RouterOS (CHR / hAP / CCR)
//   RouterOS log: date time interface,info/error message
//   Syslog from RouterOS: <PRI>hostname firewall,info forward: in:eth0 out:eth1 src-mac=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseMikrotik(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // `/mikrotik|RouterOS|/` — the alternation ENDS IN AN EMPTY ALTERNATIVE, so
  // it matched every string ever passed to it and the vendor test did nothing
  // at all. The whole guard collapsed to the topic list below, which is why
  // this parser claimed an AWS Network Firewall record: the word "firewall"
  // was the only thing being checked. A one-character typo, invisible because
  // the regex still compiles and the parser still works on real RouterOS.
  if (!/mikrotik|RouterOS/i.test(line) && !/\b(forward|input|output):.*in:\S+.*out:\S+/i.test(line)) return null;
  if (!/\b(firewall|ipsec|l2tp|pppoe|dhcp|radius|hotspot|vpn|bridge|interface)\b/i.test(line)) return null;
  // RouterOS firewall log lines carry the flow inline:
  //   "proto TCP (SYN), 10.110.1.20:52344->172.217.16.142:443, len 60"
  const flow = line.match(/(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s*->\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d+)/);
  const srcIp = line.match(/src-address=([0-9a-fA-F.:]+)/)?.[1] || line.match(/src=([0-9a-fA-F.:]+)/)?.[1] || flow?.[1];
  const dstIp = line.match(/dst-address=([0-9a-fA-F.:]+)/)?.[1] || line.match(/dst=([0-9a-fA-F.:]+)/)?.[1] || flow?.[3];
  const proto = line.match(/protocol=(\S+)/)?.[1] || line.match(/\bproto\s+(\w+)/i)?.[1]?.toLowerCase();
  const action = /\bdrop|blocked|reject/i.test(line) ? "deny" : "allow";
  return {
    timestamp: new Date(),
    source: "mikrotik",
    level: /dropped|blocked|denied|error/i.test(line) ? "warn" : "info",
    category: "firewall",
    message: line.replace(/^[<\d>]*/, "").trim().substring(0, 300),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(flow?.[4]),
    protocol: safeProto(proto),
    action,
    rawLine: line,
    parserUsed: "mikrotik",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Ceph (OSD / MON / MDS / RGW)
//   '<ts> <thread> <severity-int> osd.<n> mon.<n> <ip>:<port> <message>'
//   Severity int: 0 = info-ish in the OSD subsystem, higher = noisier.
// ══════════════════════════════════════════════════════════════════════════════
export function parseCeph(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Need both a ts prefix and a ceph subsystem marker.
  const m = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[.\d]*)\s+\S+\s+\d+\s+(osd\.\d+|mon\.\d+|mds\.\S+|rgw\.\S+|client\.\S+)\b(.*)/);
  if (!m) return null;
  const subsystem = m[2].split(".")[0]; // osd | mon | mds | rgw | client
  const body = m[3].trim();
  const isFail = /\b(fail|error|down|stale|stuck|degraded|unclean|inconsistent|slow)\b/i.test(body);
  return {
    timestamp: vendorTime(m[1]),
    source: `ceph-${subsystem}`,
    level: isFail ? "warn" : "info",
    category: "storage",
    message: `${m[2]} ${body}`.substring(0, 400),
    sourceIp: safeIp(extractIPs(body)[0]),
    rawLine: line,
    parserUsed: "ceph",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// macOS Apple System Log (ASL)
//   '<ts> +TZ <subsystem>: <message>'
//   Subsystem is reverse-DNS-ish ('com.apple.security.authd').
// ══════════════════════════════════════════════════════════════════════════════
export function parseMacosASL(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+[+\-]\d{4}\s+([\w.\-]+):\s+(.*)/);
  if (!m) return null;
  const subsystem = m[2];
  // Require the subsystem to look like a reverse-DNS-ish macOS identifier —
  // otherwise this gate is too eager and steals generic '<ts> <proc>:' lines.
  if (!/\./.test(subsystem)) return null;
  const body = m[3];
  const isFail = /\b(fail|error|denied|invalid|unauthor|reject)\b/i.test(body);
  // Avoid the over-eager "user logged" capture — match "for user X"
  // (sshd-style) or a kv form, not bare "user <verb>".
  const forUser  = body.match(/\bfor\s+(?:user\s+)?([A-Za-z_][\w.@-]*)/i)?.[1];
  const kvUser   = body.match(/\b(?:user|username|uid)=([^\s,;)]+)/i)?.[1];
  // Both kvUser and forUser are already the captured string — don't
  // index into them again (this is what produced user="0" on inputs
  // like "uid=501").
  const user = kvUser ?? forUser;
  const ip = extractIPs(body)[0];
  return {
    timestamp: vendorTime(m[1]),
    source: subsystem,
    level: isFail ? "warn" : "info",
    category: /auth|secur|login/i.test(subsystem) ? "authentication" : "system",
    message: body.substring(0, 400),
    sourceIp: safeIp(ip),
    user: safeUser(user),
    rawLine: line,
    parserUsed: "macos-asl",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Traefik text log (zerolog) — '<ts> <LVL> <msg> key=val key=val'
//   '2026-06-02T22:00:00Z INF Anonymous usage statistics... version=v2.0.0'
//   The JSON-shaped access log is handled by parseTraefik in the JSON path.
// ══════════════════════════════════════════════════════════════════════════════
export function parseTraefikText(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(TRC|DBG|INF|WRN|ERR|FTL|PNC)\s+(.*)/);
  if (!m) return null;
  const lvlTok = m[2];
  const body = m[3];
  // Try to identify the emitting product from the body so we tag the source
  // honestly instead of always claiming "traefik".
  const product =
    /\btraefik\b/i.test(body) ? "traefik" :
    /\bminio\b/i.test(body)   ? "minio"   :
    /\bargocd\b/i.test(body)  ? "argocd"  :
    /\bvault\b/i.test(body)   ? "vault"   :
    "zerolog";
  return {
    timestamp: vendorTime(m[1]),
    source: product,
    level: /ERR|FTL|PNC/.test(lvlTok) ? "error" : /WRN/.test(lvlTok) ? "warn" : /DBG|TRC/.test(lvlTok) ? "debug" : "info",
    category: product === "traefik" ? "webserver" : "application",
    message: body.substring(0, 400),
    sourceIp: safeIp(extractIPs(body)[0]),
    rawLine: line,
    parserUsed: "zerolog",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Kubernetes event text export (kubectl get events / event-router):
//   '<ts> <count> <Reason> <Object> <Message>'
//   '2026-06-02T22:00:00Z 1 Killing pod default/nginx-abc Container nginx failed liveness probe'
// ══════════════════════════════════════════════════════════════════════════════
export function parseK8sEvent(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(\d+)\s+([A-Z][A-Za-z]+)\s+(\S+)\s+(.*)/);
  if (!m) return null;
  const reason = m[3];
  const isFail = /Fail|Error|Backoff|Unhealthy|Evict|Killing|OOM/i.test(reason);
  return {
    timestamp: vendorTime(m[1]),
    source: "k8s",
    level: isFail ? "warn" : "info",
    category: "container",
    message: `${reason} ${m[4]}: ${m[5]}`.substring(0, 400),
    action: reason.toLowerCase(),
    rawLine: line,
    parserUsed: "k8s-event",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HPE Aruba OS / ProCurve switches and wireless controllers
//   Syslog: hostname Aruba-WC: [module] severity message
//   Or ProCurve: "W <date> <time> chassis: port x changed state to..."
// ══════════════════════════════════════════════════════════════════════════════
// ══════════════════════════════════════════════════════════════════════════════
// AWS Lambda function REPORT line
//   "REPORT RequestId: <id> Duration: <n> ms Billed Duration: <n> ms ..."
// One per invocation, emitted to CloudWatch alongside START / END lines.
// Worth pulling out for cost visibility + cold-start detection.
// ══════════════════════════════════════════════════════════════════════════════
export function parseLambdaReport(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/^REPORT\s+RequestId:\s+/i.test(line)) return null;
  const reqId = line.match(/RequestId:\s+(\S+)/i)?.[1];
  const dur = line.match(/Duration:\s+([\d.]+)\s*ms/i)?.[1];
  const mem = line.match(/Max Memory Used:\s+(\d+)\s*MB/i)?.[1];
  const init = line.match(/Init Duration:\s+([\d.]+)\s*ms/i)?.[1];
  return {
    timestamp: new Date(),
    source: "aws-lambda",
    level: "info",
    category: "compute",
    message: `Lambda invocation ${reqId ?? ""}: duration=${dur ?? "?"}ms memory=${mem ?? "?"}MB${init ? ` cold-start init=${init}ms` : ""}`,
    action: "invoke",
    rawLine: line,
    parserUsed: "aws-lambda",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Kerberos KDC events (MIT krb5 / Heimdal / Microsoft KDC syslog forward)
//   "<ts> <host> kdc[<pid>]: AS_REQ ... principal=<u>@<R> from <ip>"
//   "<ts> <host> krb5kdc[<pid>]: TGS_REQ ... KRB5KRB_AP_ERR_TKT_EXPIRED ..."
// Surfaces auth attempts + the specific error codes the gate uses to score.
// ══════════════════════════════════════════════════════════════════════════════
export function parseKerberos(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(krb5kdc|kdc|KRB5|TGS_REQ|AS_REQ)\b/.test(line)) return null;
  const principal = line.match(/principal=(\S+?)(?:\s|$)/i)?.[1]
    ?? line.match(/:\s+([A-Za-z0-9_.\/-]+@[A-Za-z0-9.-]+)\s+for\s+/)?.[1];
  const fromIp = line.match(/\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\])/i)?.[1] ?? extractIPs(line)[0];
  // Require a real error token (…_ERR_…). The old `KRB5\w+` with /i matched the
  // MIT daemon tag "krb5kdc" on EVERY line, so successful ticket issuances were
  // scored as failures (level "warn", action "deny").
  const errCode = line.match(/\b(KRB5?KDC_ERR_\w+|KDC_ERR_\w+|KRB_AP_ERR_\w+)\b/i)?.[1]
    ?? line.match(/\b(PREAUTH_FAILED|CLIENT_NOT_FOUND|CLIENT_REVOKED|KEY_EXPIRED|WRONG_REALM|BAD_ENCRYPTION_TYPE)\b/)?.[1];
  const op = line.match(/\b(AS_REQ|TGS_REQ|AS_REP|TGS_REP)\b/)?.[1];
  const isFail = !!errCode || /fail|error|denied|reject|invalid/i.test(line);
  const tsM = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/);
  return {
    // `new Date("Oct 15 14:22:31 2026")` reads in the SERVER's local timezone —
    // the same off-by-offset bug _parseRfc3164Utc exists to prevent — and pinned
    // the current year, stamping already-passed dates into the future.
    timestamp: (tsM ? _matchedTimestampUtc(tsM[1]) : null) ?? new Date(),
    source: "kerberos",
    level: isFail ? "warn" : "info",
    category: "authentication",
    message: `${op ?? "Kerberos"} ${errCode ?? ""}${principal ? ` principal=${principal}` : ""}`.trim().substring(0, 400),
    sourceIp: safeIp(fromIp),
    user: safeUser(principal),
    action: isFail ? "deny" : "allow",
    protocol: "kerberos",
    rawLine: line,
    parserUsed: "kerberos",
  };
}

export function parseArubaOS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/aruba|ArubaOS|ProCurve|HP\s*ProCurve|Aruba-WC|AOS-CX/i.test(line)) return null;
  if (/clearpass/i.test(line)) return null; // handled by parseArubaClearPass
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/);
  const src = line.match(/(?:src[_\s]?ip|SRC)[=:\s]+([0-9.]+)/i)?.[1];
  const mac = line.match(/([0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2})/i)?.[1];
  const isError = /error|fail|deauth|disassoc|blocked|denied/i.test(line);
  return {
    timestamp: (m ? _matchedTimestampUtc(m[1]) : null) ?? new Date(),
    source: "aruba-os",
    level: isError ? "warn" : "info",
    category: "network",
    message: line.replace(/^[<\d>]+/, "").trim().substring(0, 300),
    sourceIp: safeIp(src),
    rawLine: line,
    parserUsed: "aruba-os",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Falco (runtime security for containers/Linux)
//   Text: HH:MM:SS.xxxxxxxxx: Priority EVT_TYPE ... (proc.name=... k8s.pod.name=...)
// ══════════════════════════════════════════════════════════════════════════════
export function parseFalcoText(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(Emergency|Alert|Critical|Error|Warning|Notice|Informational|Debug)\b/.test(line)) return null;
  if (!/proc\.name=|container\.name=|k8s\.pod\.name=|falco/i.test(line)) return null;
  const m = line.match(/(\d{2}:\d{2}:\d{2}\.\d+):\s+(Emergency|Alert|Critical|Error|Warning|Notice|Informational|Debug)\s+(.*)/);
  if (!m) return null;
  const proc = line.match(/proc\.name=(\S+)/)?.[1];
  const container = line.match(/container\.name=(\S+)/)?.[1] || line.match(/k8s\.pod\.name=(\S+)/)?.[1];
  const ip = line.match(/fd\.cip=([0-9.]+)/)?.[1] || line.match(/fd\.rip=([0-9.]+)/)?.[1];
  return {
    timestamp: new Date(),
    source: "falco",
    level: normalizeLevel(m[2]),
    category: "container_security",
    message: `${m[3].substring(0, 250)} proc=${proc || ""} container=${container || ""}`,
    sourceIp: safeIp(ip),
    rawLine: line,
    parserUsed: "falco",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// LibreNMS / Observium (open-source network monitoring)
//   Syslog: date time host librenms: alert triggered/recovered for device ...
// ══════════════════════════════════════════════════════════════════════════════
export function parseLibreNMS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/librenms|observium|LibreNMS|Observium/i.test(line)) return null;
  const device = line.match(/device[=:\s]+"?([^"',\s]+)"?/i)?.[1];
  const rule = line.match(/rule[=:\s]+"?([^"]+)"?/i)?.[1];
  const state = line.match(/\b(triggered|recovered|alert|cleared|ok)\b/i)?.[1];
  return {
    timestamp: new Date(),
    source: "librenms",
    level: /triggered|alert/i.test(state || "") ? "warn" : "info",
    category: "monitoring",
    message: `${state || "event"}: ${rule || "alert"} device=${device || ""}`,
    hostname: device,
    rawLine: line,
    parserUsed: "librenms",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// SAP Security Audit Log
//   Syslog/text: SAP/R3 with AUW|AUF prefix, user=, tcode=, client=
// ══════════════════════════════════════════════════════════════════════════════
// Oracle E-Business Suite has no parser at all, so its audit records fell to
// the generic key/value fallback — which reported `action: UPDATE` and the
// operator, and dropped the two fields that ARE the record: the account the
// change was made TO, and the privilege granted. Adding "Payables Super User"
// to a user is a segregation-of-duties event; it read as an anonymous update.
//
// `MODULE=FND_*` identifies EBS unambiguously: FND is its applications-object
// library, and no other product namespaces its packages that way.
export function parseOracleEBSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bORACLE[- ]?EBS\b/i.test(line) && !/\bMODULE=FND_/i.test(line)) return null;
  const g = (re: RegExp) => re.exec(line)?.[1];
  const action = g(/\bACTION=([^\s,]+)/i) ?? "";
  const actor = g(/\bUSER_NAME=([^\s,]+)/i);
  const targetUser = g(/\bTARGET_USER=([^\s,]+)/i);
  const change = g(/\bCHANGE=([^\s,]+)/i) ?? "";
  const value = g(/\bVALUE="([^"]+)"/i) ?? g(/\bVALUE=([^\s,]+)/i);
  const resp = g(/\bRESP=([^,]+?)(?=\s+[A-Z_]+=|$)/i);
  // Granting or removing a responsibility changes what an account may do in
  // the finance system; that is the event worth waking someone for.
  const privileged = /RESPONSIBILITY_(?:ADDED|REMOVED)|ROLE_(?:GRANT|REVOKE)|PASSWORD_RESET|USER_(?:CREATE|DISABLE)/i
    .test(change + " " + action);
  return {
    timestamp: extractTimestamp(line) ?? new Date(),
    source: "oracle-ebs",
    level: privileged ? "warn" : "info",
    category: "iam",
    message: [`Oracle EBS ${change || action || "event"}`,
              targetUser ? `target=${targetUser}` : "",
              value ? `value="${value}"` : "",
              resp ? `resp=${resp.trim()}` : "",
              g(/\bMODULE=([^\s,]+)/i) ? `module=${g(/\bMODULE=([^\s,]+)/i)}` : ""].filter(Boolean).join(" "),
    // The OPERATOR is the actor; the account changed is named in the message,
    // because putting it in `user` would make a groupBy-user rule attribute the
    // change to the person it was done TO.
    user: safeUser(actor),
    sourceIp: safeIp(g(/\bIP=([\d.]+)/i)),
    action: action ? action.toLowerCase() : undefined,
    rawLine: line,
    parserUsed: "oracle-ebs-syslog",
  };
}

export function parseSAP(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bSAP\b|R\/3|ABAP|BASIS|SapIDS/i.test(line)) return null;
  if (!/\b(AU[A-Z]|Logon|Logoff|Failed|RFC|transaction|tcode|SU01)\b/i.test(line)) return null;
  // The separator class was `[=:\s]+`, so a BARE SPACE counted: any English
  // sentence containing the word "user" handed its next word to the user
  // column. SM20's own wording — "User master record for user JRIVERA changed"
  // — therefore produced `user=master`, a fabricated principal that every
  // groupBy-user rule and every UEBA baseline treats as a real account. An
  // explicit `user=` / `user:` key is required now, plus SAP's own "for user
  // NAME" phrasing; SAP account names are uppercase alphanumeric, max 12.
  const user = line.match(/\buser\s*[=:]\s*"?([^"',\s]+)"?/i)?.[1]
    ?? line.match(/\bfor\s+user\s+([A-Z0-9_.\-]{1,12})\b/)?.[1];
  // Same trap, same fix, on the two fields either side of it.
  const tcode = line.match(/\btcode\s*[=:]\s*"?([^"',\s]+)"?/i)?.[1];
  const client = line.match(/\bclient\s*[=:]\s*"?([^"',\s]+)"?/i)?.[1];
  const ip = line.match(/\b(?:terminal|workstation|ip)\s*[=:]\s*"?([0-9.]+)"?/i)?.[1];
  const isFailure = /fail|denied|locked|invalid|unauthorized/i.test(line);
  // Granting a role or profile, and any change to a user master record, is the
  // SAP segregation-of-duties event — SAP_ALL is total authorization — and it
  // read at `info` with the grant itself nowhere in the record.
  const isAuthzChange = /\buser master record\b|\brole\s+\S+\s+(?:assigned|removed)|\bprofile\s+\S+\s+(?:assigned|removed)|\bSAP_ALL\b|\bSAP_NEW\b/i.test(line);
  // SM20's descriptive text is the tail of the line, and it was dropped
  // entirely: the message named three fields and not the event.
  const detail = (line.match(/\bTerminal\s*=\s*[0-9.]+\s+(.{1,300})$/i)?.[1]
    ?? line.match(/\bSAP:\s*(.{1,300})$/)?.[1])?.trim();
  return {
    timestamp: new Date(),
    source: "sap",
    level: isFailure || isAuthzChange ? "warn" : "info",
    category: "authentication",
    // Only the parts the record carried — `tcode= client=` used to be appended
    // whether or not either was present.
    message: ["SAP event",
              user ? `user=${user}` : "",
              tcode ? `tcode=${tcode}` : "",
              client ? `client=${client}` : "",
              detail ? `— ${detail}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(ip),
    user: safeUser(user),
    fields: {
      ...(tcode ? { operation: tcode.slice(0, 32) } : {}),
      ...(isAuthzChange ? { category: "authorization_change" } : {}),
    },
    rawLine: line,
    parserUsed: "sap",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Zyxel USG / ATP / VPN Firewall
//   Syslog: hostname zyxel_fw: srcIp=x.x.x.x dstIp=y.y.y.y action=accept|block ...
// ══════════════════════════════════════════════════════════════════════════════
export function parseZyxel(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/zyxel|ZyWALL|USG|ATP\d+|zyxel_fw/i.test(line)) return null;
  const srcIp = line.match(/srcIp[=:\s]+([0-9a-fA-F.:]+)/i)?.[1] || line.match(/src[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const dstIp = line.match(/dstIp[=:\s]+([0-9a-fA-F.:]+)/i)?.[1] || line.match(/dst[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const action = line.match(/action[=:\s]+(\S+)/i)?.[1];
  const proto = line.match(/proto(?:col)?[=:\s]+(\S+)/i)?.[1];
  const dport = line.match(/dstPort[=:\s]+(\d+)/i)?.[1] || line.match(/dport[=:\s]+(\d+)/i)?.[1];
  const isBlocked = /block|deny|drop|reject/i.test(action || line);
  return {
    timestamp: new Date(),
    source: "zyxel",
    level: isBlocked ? "warn" : "info",
    category: "firewall",
    message: [action || "access",
              srcIp && dstIp ? `${srcIp} -> ${dstIp}${dport ? `:${dport}` : ""}`
                : srcIp || dstIp || "",
              proto ? `proto=${proto}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dport ? parseInt(dport) : undefined),
    protocol: safeProto(proto),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "zyxel",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Teleport (privileged access management / zero-trust infra)
//   Audit JSON exported as syslog text: hostname teleport[pid]: {"event":"session.start",...}
//   Or pure text: teleport: user=alice login=root addr=1.2.3.4 event=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseTeleport(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/teleport|gravitational/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const event = line.match(/event[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/addr[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1] || line.match(/(?:src_?ip|remote_addr)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const login = line.match(/login[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /error|fail|denied|disconnect/i.test(event || line);
  return {
    timestamp: new Date(),
    source: "teleport",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${event || "session"} user=${user || ""} login=${login || ""} addr=${ip || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "teleport",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Osquery (endpoint telemetry query framework)
//   Text log: {"name":"...", "action":"added|removed", "columns":{...}, "hostIdentifier":"..."}
//   or: [I YYYYMMDD time pid osquery.scheduler] Executing scheduled query ...
// ══════════════════════════════════════════════════════════════════════════════
export function parseOsqueryText(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/osquery|osqueryd|osqueryi/i.test(line)) return null;
  const query = line.match(/(?:query|Executing scheduled query)[=:\s]+"?([^"',\n]+)/i)?.[1];
  const pid = line.match(/pid[=:\s]+(\d+)/i)?.[1];
  const isError = /error|fail|exception/i.test(line);
  return {
    timestamp: new Date(),
    source: "osquery",
    level: isError ? "error" : "info",
    category: "endpoint",
    message: query ? `osquery: ${query.substring(0, 200)}` : line.substring(0, 200),
    rawLine: line,
    parserUsed: "osquery",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// AlienVault OSSIM / AT&T USM Anywhere
//   Syslog text: usm|alienvault: event_type=... source=... risk=N message=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseAlienVault(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/alienvault|AlienVault|OSSIM|USM\s*Anywhere|at&t\s*usm/i.test(line)) return null;
  const risk = parseInt(line.match(/risk[=:\s]+(\d+)/i)?.[1] || "0");
  const evType = line.match(/event_type[=:\s]+"?([^"',\s]+)/i)?.[1];
  const src = line.match(/(?:src|source)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const dst = line.match(/(?:dst|dest)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "alienvault",
    level: risk >= 7 ? "error" : risk >= 4 ? "warn" : "info",
    category: "threat_detection",
    message: `[risk:${risk}] ${evType || "event"} src=${src || ""} dst=${dst || ""}`,
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    rawLine: line,
    parserUsed: "alienvault",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache ActiveMQ broker logs
//   Java log: YYYY-MM-DD HH:MM:SS,ms | INFO | ... | org.apache.activemq...
// ══════════════════════════════════════════════════════════════════════════════
export function parseActiveMQ(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/activemq|ActiveMQ|org\.apache\.activemq/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s*\|\s*(ERROR|WARN(?:ING)?|INFO|DEBUG)\s*\|\s*(.+)/i);
  if (!m) return null;
  return {
    timestamp: vendorTime(m[1].replace(",", ".")),
    source: "activemq",
    level: normalizeLevel(m[2]),
    category: "application",
    message: m[3].substring(0, 300),
    rawLine: line,
    parserUsed: "activemq",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Ansible Tower / AWX (automation platform)
//   Log: date level[component] Job NNN|workflow|user: message
// ══════════════════════════════════════════════════════════════════════════════
export function parseAnsibleTower(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ansible.?tower|awx|AnsibleTower|AWX/i.test(line)) return null;
  const job = line.match(/\bJob[_\s]+(\d+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /FAILED|ERROR|failed|error/i.test(line);
  return {
    timestamp: new Date(),
    source: "ansible-tower",
    level: isFailure ? "error" : "info",
    category: "devops",
    message: `${isFailure ? "failure" : "success"} job=${job || ""} user=${user || ""}: ${line.substring(0, 200)}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "ansible-tower",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Nginx Ingress Controller (Kubernetes)
//   JSON access log from nginx-ingress with "ingress" or "namespace" fields
// ══════════════════════════════════════════════════════════════════════════════
export function parseNginxIngress(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/nginx.ingress|ingress.nginx|kubernetes.io\/ingress/i.test(line)) return null;
  // `nginx-ingress` (hyphen) is the controller's actual name and the tag it logs
  // under; only the underscore forms were accepted before, so the real one fell
  // through.
  // Both spellings are real products: `ingress-nginx` is the Kubernetes
  // project (tag `ingress-nginx-controller`), `nginx-ingress` is NGINX Inc.'s.
  // Only the underscore forms were accepted, so neither real tag matched.
  if (!/\[nginx\]|nginx_ingress|ingress_nginx|nginx-ingress|ingress-nginx/i.test(line)) return null;
  // The CLF match is anchored, so it has to run against the BODY, not the raw
  // line. These two gates and this anchor used to be mutually exclusive and the
  // parser could never fire:
  //
  //   · bare container stdout starts with the client IP and satisfies the
  //     anchor, but the k8s access-log format contains no "nginx" token at all,
  //     so the gates above reject it (correctly — a bare CLF line carries
  //     nothing that identifies it as ingress rather than any other web server)
  //   · a syslog-forwarded line DOES carry the marker, in the tag — and that
  //     same prefix then pushed the client IP off the start of the line, so the
  //     anchor failed
  //
  // Stripping the syslog header and the program tag leaves the CLF payload the
  // anchor was written for, which is the form that actually reaches a SIEM.
  const body = _extSyslogBody(line).replace(/^[\w.-]+(?:\[\d+\])?:\s+/, "");
  const m = body.match(/^(\S+)\s+-\s+(\S+)\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)/);
  // Only the ACCESS log (CLF) was handled. nginx's ERROR log is a completely
  // different shape —
  //   2026/08/08 12:45:17 [error] 41#41: *8821 upstream timed out (110: …)
  //   while reading response header from upstream, client: 198.51.100.77,
  //   server: siem.corp.example, request: "GET /api/search HTTP/1.1",
  //   upstream: "http://10.244.1.9:5000/…", host: "siem.corp.example"
  // — so the anchored CLF match failed and every ingress error fell through to
  // the generic syslog catch-all. That is the half of an ingress feed an
  // operator actually watches (upstream timeouts, 502s, connection refused),
  // and it arrived with source="syslog": no client IP, no upstream, no server
  // name, and invisible to every rule scoped to the ingress controller.
  // Stump Industries, LLC
  if (!m) {
    const err = body.match(/^(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+\d+#\d+:\s*(.*)$/s);
    if (!err) return null;
    const detail = err[3];
    const client = detail.match(/\bclient:\s*((?:\d{1,3}\.){3}\d{1,3})/)?.[1];
    const server = detail.match(/\bserver:\s*([^\s,]+)/)?.[1];
    const request = detail.match(/\brequest:\s*"([^"]{0,300})"/)?.[1];
    const upstream = detail.match(/\bupstream:\s*"?(?:https?:\/\/)?((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?/);
    const reason = detail.split(/,\s*client:/)[0].trim();
    const sev = err[2].toLowerCase();
    return {
      // nginx writes `YYYY/MM/DD HH:MM:SS`, which `new Date` will not take.
      timestamp: vendorTime(err[1].replace(/\//g, "-").replace(" ", "T") + "Z"),
      source: "nginx-ingress",
      level: sev === "emerg" || sev === "alert" || sev === "crit" || sev === "error" ? "error"
        : sev === "warn" ? "warn" : "info",
      category: "webserver",
      message: `[${sev}] ${reason}`.slice(0, 400),
      sourceIp: safeIp(client),
      destinationIp: safeIp(upstream?.[1]),
      port: safePort(upstream?.[2]),
      protocol: "http",
      hostname: server,
      fields: {
        ...(request ? { requestUrl: request.split(/\s+/)[1] ?? request, httpMethod: request.split(/\s+/)[0] } : {}),
        ...(upstream?.[1] ? { upstream: `${upstream[1]}${upstream[2] ? ":" + upstream[2] : ""}` } : {}),
        nginxLevel: sev,
      },
      rawLine: line,
      parserUsed: "nginx-ingress",
    };
  }
  const status = parseInt(m[6]);
  return {
    // CLF bracket date "10/Oct/2000:13:55:36 -0700" isn't parseable by `new Date`
    // as-is (→ Invalid Date → ingest-time clamp). Normalize like parseWebAccessLog.
    timestamp: vendorTime(m[3].replace(/\//g, " ").replace(":", " ")),
    source: "nginx-ingress",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "webserver",
    message: `${m[4]} ${m[5]} ${status}`,
    sourceIp: safeIp(m[1]),
    protocol: "http",
    action: status >= 400 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "nginx-ingress",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Panorama (centralized management/logging server)
//   CSV syslog same as PAN-OS but with serial number and vsys in different positions
// ══════════════════════════════════════════════════════════════════════════════
export function parsePanorama(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/PANORAMA|Panorama/i.test(line)) return null;
  if (!line.includes(",TRAFFIC,") && !line.includes(",THREAT,") && !line.includes(",SYSTEM,") && !line.includes(",CONFIG,")) return null;
  const fields = parseCsvLine(line);
  if (fields.length < 10) return null;
  const type = fields[3] || "";
  const action = fields[fields.length - 1] || "";
  const src = fields[7] || "";
  const dst = fields[8] || "";
  return {
    timestamp: fields[1] ? vendorTime(fields[1]) : new Date(),
    source: "panorama",
    level: /THREAT/i.test(type) ? "warn" : "info",
    category: /THREAT/i.test(type) ? "threat" : "firewall",
    message: `[${type}] ${src} -> ${dst} action=${action}`,
    sourceIp: safeIp(src || undefined),
    destinationIp: safeIp(dst || undefined),
    action: action.toLowerCase(),
    rawLine: line,
    parserUsed: "panorama",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// VMware NSX-T (network virtualization / micro-segmentation)
//   Syslog: hostname nsxmgr/nsx-manager: [module] LEVEL message
// ══════════════════════════════════════════════════════════════════════════════
export function parseNSXT(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/nsx|NSX-T|NSX\s*Manager|nsxmgr|nsx-manager|nsx-edge/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/);
  const srcIp = line.match(/src[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const dstIp = line.match(/dst[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const action = line.match(/action[=:\s]+(\S+)/i)?.[1] || (line.match(/ALLOW|DENY|REJECT|DROP/i)?.[0]);
  const isBlocked = /deny|drop|reject|DENY|DROP/i.test(action || "");
  return {
    timestamp: (m ? _matchedTimestampUtc(m[1]) : null) ?? new Date(),
    source: "nsx-t",
    level: isBlocked ? "warn" : "info",
    category: "microsegmentation",
    message: line.replace(/^[<\d>]*/, "").trim().substring(0, 300),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "nsx-t",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco SD-WAN (vManage) audit log
//   Syslog: vManage audit: user=... activity=... status=success|failure ip=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoSDWAN(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/vManage|vmanage|SD.WAN|SDWAN|vedge|vbond|vsmart/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const activity = line.match(/activity[=:\s]+"?([^"',]+)"?/i)?.[1];
  const status = line.match(/status[=:\s]+"?(\S+)"?/i)?.[1];
  const ip = line.match(/ip[=:\s]+"?([0-9a-fA-F.:]+)"?/i)?.[1];
  const isFailure = /fail|error|denied|reject/i.test(status || line);
  return {
    timestamp: new Date(),
    source: "cisco-sdwan",
    level: isFailure ? "warn" : "info",
    category: "network",
    message: `${activity || "event"} user=${user || ""} status=${status || ""} ip=${ip || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cisco-sdwan",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HashiCorp Consul (service mesh / service discovery)
//   Text log: YYYY/MM/DD HH:MM:SS [LEVEL] agent: message
// ══════════════════════════════════════════════════════════════════════════════
// HashiCorp's hclog JSON envelope — `@level`, `@message`, `@timestamp` — is
// what Consul, Nomad, Vault and Boundary all emit when JSON logging is on. The
// existing parsers for those products read the TEXT form only and decline JSON
// outright, so the whole family reached the generic handler unparsed. The
// record that prompted this was a Consul service-mesh INTENTION DENIED: one
// service refused permission to reach another, which is the mesh's entire
// authorization decision and arrived with no verdict, no principal and no
// destination.
export function parseHashiCorpHclogJson(obj: any): NormalizedLog | null {
  if (!obj || typeof obj !== "object") return null;
  const lvl = obj["@level"], msg = obj["@message"];
  if (typeof lvl !== "string" || typeof msg !== "string") return null;
  // Which product. `intention` and source/destination_name are Consul's mesh
  // vocabulary; the others identify themselves by their own keys.
  const product = obj.consul || obj.intention || obj.destination_name ? "consul"
    : obj.nomad || obj.alloc_id ? "nomad"
    : obj.vault || obj.mount_type ? "vault"
    : obj.boundary || obj.session_id ? "boundary"
    : "hashicorp";
  const denied = /deny|denied|refus|reject/i.test(String(obj.intention ?? "") + " " + msg);
  return {
    timestamp: obj["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: product,
    level: normalizeLevel(lvl),
    category: product === "consul" ? "service_mesh" : "infrastructure",
    message: [msg,
              obj.source_name ? `src=${obj.source_name}` : "",
              obj.destination_name ? `dst=${obj.destination_name}` : "",
              obj.intention ? `intention=${obj.intention}` : "",
              obj.accessor_id ? `accessor=${obj.accessor_id}` : ""].filter(Boolean).join(" "),
    // The calling service is the principal in a mesh; the remote address is
    // "ip:port" as Envoy reports it.
    user: safeUser(obj.source_name ?? obj.user ?? obj.username),
    hostname: typeof obj.destination_name === "string" ? obj.destination_name : undefined,
    sourceIp: safeIp(typeof obj.remote_addr === "string"
      ? obj.remote_addr.split(":")[0] : obj.remote_addr),
    action: denied ? "deny" : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "hashicorp-hclog-json",
  };
}

export function parseConsul(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Accept both the legacy syslog-style "YYYY/MM/DD HH:MM:SS [LEVEL] msg"
  // and modern hclog-style "YYYY-MM-DDTHH:MM:SS.fffZ [LEVEL]  agent: msg".
  // hclog is what Consul, Nomad, Vault, and Boundary all ship today.
  const isoM = line.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+\[(ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\]\s+(.*)/i);
  const oldM = line.match(/(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\]\s+(.*)/i);
  // Real deployments forward hclog THROUGH syslog, so the hclog stamp sits
  // mid-line after the BSD header ("Aug 8 .. nomad[1201]: 2026-..Z [WARN]
  // nomad.heartbeat: ..."). The anchored form missed all of those and the
  // [WARN] was thrown away by the generic syslog catch. Require the dotted
  // subsystem tail here so free text mentioning a level can't match.
  const embM = !isoM && !oldM
    ? line.match(/\b(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+\[(ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\]\s+(\w[\w.-]*:\s.*)/i)
    : null;
  const m = isoM || oldM || embM;
  if (!m) return null;
  // Bucketed source name. If the line clearly identifies the subsystem
  // (consul, vault, nomad, boundary) use that; otherwise tag as hclog so
  // we don't lie about the origin.
  const lower = line.toLowerCase();
  const source =
    lower.includes("consul") ? "consul" :
    lower.includes("vault") ? "vault" :
    lower.includes("nomad") ? "nomad" :
    lower.includes("boundary") ? "boundary" :
    "hclog";
  const ts = isoM ? isoM[1] : embM ? embM[1] : oldM![1].replace(/\//g, "-");
  return {
    timestamp: vendorTime(ts),
    source,
    level: normalizeLevel(m[2]),
    category: "infrastructure",
    message: m[3].substring(0, 300),
    sourceIp: safeIp(extractIPs(m[3])[0]),
    rawLine: line,
    parserUsed: "consul",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// containerd / dockerd daemon logfmt
//   time="2026-08-08T14:22:31.847Z" level=error msg="Failed to pull image" image=... error=...
//   Shared logrus shape; gated on container-runtime evidence so it does not
//   claim every product that logs time=/level=/msg= (traefik et al.).
// ══════════════════════════════════════════════════════════════════════════════
export function parseContainerRuntimeLogfmt(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const head = line.match(/^time="(\d{4}-\d{2}-\d{2}T[0-9:.]+Z?[^"]*)"\s+level=(\w+)\s+msg="([^"]*)"/);
  if (!head) return null;
  if (!/\bcontainer(?:_?id)?=|\bimage=|\bcontainerd\b|\bdockerd\b|\bsnapshotter\b|\bcri\b|\bshim\b|\bmoby\b/i.test(line)) return null;
  const image = line.match(/\bimage="([^"]+)"/)?.[1];
  const container = line.match(/\bcontainer(?:_?id)?=([0-9a-f]{12,64})\b/i)?.[1];
  const errDetail = line.match(/\berror="([^"]+)"/)?.[1];
  const host = line.match(/\bhost=([^\s"]+)/)?.[1];
  const lvl = normalizeLevel(head[2]);
  return {
    timestamp: vendorTime(head[1]),
    source: "container-runtime",
    level: lvl,
    category: "container",
    message: `${head[3]}${image ? ` image=${image}` : ""}${container ? ` container=${container.slice(0, 12)}` : ""}${errDetail ? `: ${errDetail}` : ""}`.substring(0, 400),
    hostname: host,
    // A 401/403 pulling from a registry is an auth event worth acting on
    action: /unauthorized|401|403|forbidden/i.test(errDetail ?? "") ? "fail" : undefined,
    rawLine: line,
    parserUsed: "container-runtime",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Veeam Backup & Replication
//   Text/Syslog: Veeam/VeeamAgent with Job|Task|Session + success/warning/failed
// ══════════════════════════════════════════════════════════════════════════════
export function parseVeeam(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/veeam|Veeam|VeeamAgent/i.test(line)) return null;
  if (!/job|backup|restore|task|session|replication/i.test(line)) return null;
  const job = line.match(/[Jj]ob[=:\s]+"?([^"',\n]+)"?/)?.[1]?.trim();
  const status = line.match(/\b(Success|Warning|Failed|Error|Running)\b/i)?.[1];
  return {
    timestamp: new Date(),
    source: "veeam",
    level: /failed|error/i.test(status || "") ? "error" : /warning/i.test(status || "") ? "warn" : "info",
    category: "backup",
    message: `${status || "event"}: ${job || line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "veeam",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// OpenLDAP / 389-DS (LDAP directory access)
//   Syslog: hostname slapd[pid]: ACCEPT fd=N IP=x.x.x.x:NN
//   Or: hostname slapd[pid]: conn=N op=N BIND dn="..." method=128
// ══════════════════════════════════════════════════════════════════════════════
export function parseOpenLDAP(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/slapd|openldap|389-ds|dirsrv|LDAP/i.test(line)) return null;
  const ip = line.match(/IP=([0-9a-fA-F.:]+)/)?.[1] || line.match(/(?:from|ACCEPT\s+fd=\d+\s+IP=)([0-9a-fA-F.:]+)/)?.[1];
  const dn = line.match(/dn="([^"]+)"/)?.[1];
  const method = line.match(/method=(\d+)/)?.[1];
  const result = line.match(/err=(\d+)/)?.[1];
  const isFailure = result && result !== "0";
  return {
    timestamp: new Date(),
    source: "openldap",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    // slapd writes the bind DN and the client address on the BIND line and
    // the code on the RESULT line — so on a RESULT record these were empty and
    // rendered `dn= ip=`, which reads as "this bind had no DN" rather than
    // "this line does not carry one".
    message: [`LDAP ${isFailure ? "bind_failure" : "bind"}`,
              dn ? `dn=${dn}` : "",
              ip ? `ip=${ip}` : "",
              `err=${result || "0"}`].filter(Boolean).join(" "),
    sourceIp: safeIp(ip),
    user: safeUser(dn),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "openldap",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// vsftpd / ProFTPD (FTP server audit)
//   Syslog: vsftpd[pid]: [pid/hostname] FAIL LOGIN: Client "x.x.x.x"
//   Or: proftpd[pid]: hostname - hostname[ip] - USER user (Login failed):
// ══════════════════════════════════════════════════════════════════════════════
export function parseFTP(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/vsftpd|proftpd|pure-ftpd|ftpd/i.test(line)) return null;
  // ProFTPD: `proftpd[pid]: <server address> (<client host>[<client address>]) - <event>`
  //   proftpd[20311]: 10.0.0.5 (203.0.113.7[203.0.113.7]) - USER admin (Login failed): Incorrect password
  // The FIRST address on the line is the server's own. Taking it as the source
  // attributed every failed login to the FTP server itself, so a brute-force
  // rule grouping by source saw one "attacker" — the victim.
  const pf = line.match(/\bproftpd(?:\[\d+\])?:\s+\S+\s+\(([^\[\s]*)\[([0-9a-fA-F.:]+)\]\)\s+-\s+(.+)$/);
  if (pf) {
    const text = pf[3];
    const u = text.match(/\bUSER\s+([^\s:(]+)/)?.[1];
    const failed = /Login failed|no such user|Maximum login attempts|denied|refused/i.test(text);
    const ok = /Login successful/i.test(text);
    const host = line.match(/^(?:<\d+>)?\w{3}\s+\d{1,2}\s[\d:]{8}\s(\S+)\s/)?.[1];
    return {
      timestamp: new Date(),
      source: "ftp",
      level: failed ? "warn" : "info",
      category: failed || ok ? "authentication" : "ftp",
      message: `FTP ${text.slice(0, 300)}`,
      sourceIp: safeIp(pf[2]),
      user: safeUser(u),
      hostname: host,
      ...(failed ? { action: "login_failed" } : ok ? { action: "login" } : {}),
      ...(failed || ok ? { fields: { outcome: failed ? "failure" : "success" } } : {}),
      rawLine: line,
      parserUsed: "ftp",
    };
  }
  const ip = line.match(/\b([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\b/)?.[1];
  const user = line.match(/(?:USER|user)\s+"?([^"'\s,]+)/)?.[1];
  const isFailure = /FAIL|failed|Failed|invalid/i.test(line);
  return {
    timestamp: new Date(),
    source: "ftp",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `FTP ${isFailure ? "login_failure" : "login"} user=${user || ""} ip=${ip || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "ftp",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Samba / CIFS (Windows file sharing on Linux)
//   Syslog: smbd[pid]: ... smb_buf_len=N AUTHENTICATE_USER: user=... workstation=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseSamba(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsmbd\b|\bsamba\b|\bnmbd\b|SAMBA|winbindd|smbd_audit/i.test(line)) return null;
  // vfs_full_audit — the record of WHO did WHAT to WHICH file on a share:
  //   smbd_audit: CORP\jdoe|203.0.113.7|finance|unlink|ok|Q3/payroll.xlsx
  // The leading fields are the operator's `full_audit:prefix` (%u|%I, usually
  // with %S and sometimes %m); then operation | ok-or-fail | arguments. This
  // parser only knew `user=` / `workstation=`, which smbd does not write here,
  // so the line fell to the generic syslog reader and a mass delete on a file
  // share had no user, no operation and no path.
  const fa = line.match(/\bsmbd_audit(?:\[\d+\])?:\s*(.+)$/);
  if (fa) {
    const parts = fa[1].split("|");
    const ri = parts.findIndex((x) => /^(?:ok|fail(?:\s*\(.*\))?)$/i.test(x.trim()));
    if (ri >= 2) {
      const op = parts[ri - 1].trim().toLowerCase();
      const prefix = parts.slice(0, ri - 1).map((x) => x.trim());
      const result = parts[ri].trim();
      const failed = !/^ok$/i.test(result);
      const ipTok = prefix.find((x) => !!safeIp(x));
      const rest = prefix.filter((x, idx) => idx > 0 && x !== ipTok);
      const share = rest.length ? rest[rest.length - 1] : undefined;
      const target = parts.slice(ri + 1).join("|").trim();
      const host = line.match(/^(?:<\d+>)?\w{3}\s+\d{1,2}\s[\d:]{8}\s(\S+)\s/)?.[1];
      return {
        timestamp: new Date(),
        source: "samba",
        level: failed ? "warn" : "info",
        category: "file",
        message: `SMB ${op} ${failed ? "failed" : "ok"}${share ? ` share=${share}` : ""}${target ? ` path=${target.slice(0, 200)}` : ""}`,
        sourceIp: safeIp(ipTok),
        user: safeUser(prefix[0]),
        hostname: host,
        action: op,
        fields: {
          outcome: failed ? "failure" : "success",
          ...(share ? { share: share.slice(0, 128) } : {}),
          ...(target ? { filePath: target.slice(0, 400) } : {}),
          ...(failed && /\((.+)\)/.test(result) ? { reason: result.match(/\((.+)\)/)![1].slice(0, 200) } : {}),
        },
        rawLine: line,
        parserUsed: "samba",
      };
    }
  }
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ws = line.match(/workstation[=:\s]+"?([^"',\s]+)/i)?.[1] || line.match(/machine[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/\b([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\b/)?.[1];
  const isFailure = /failed|FAILED|denied|invalid|rejected/i.test(line);
  return {
    timestamp: new Date(),
    source: "samba",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `SMB ${isFailure ? "auth_failure" : "access"} user=${user || ""} workstation=${ws || ""} ip=${ip || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    hostname: ws,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "samba",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Cortex XSOAR (Security Orchestration / SOAR)
//   Text syslog: XSOAR: incident/playbook/task events
// ══════════════════════════════════════════════════════════════════════════════
export function parseXSOAR(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/xsoar|XSOAR|demisto|Demisto|cortex.soar/i.test(line)) return null;
  const incident = line.match(/incident[=:\s]+"?([^"',\s]+)/i)?.[1];
  const playbook = line.match(/playbook[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const status = line.match(/status[=:\s]+"?(\S+)"?/i)?.[1];
  const isError = /error|failed|FAILED|exception/i.test(line);
  // XSOAR incident syslog carries severity=high|critical — it was never read,
  // so a high-severity incident logged at "info".
  const xsoarSev = line.match(/severity[=:\s]+"?(\w+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "xsoar",
    level: isError ? "error" : /critical|high/i.test(xsoarSev || "") ? "warn" : "info",
    category: "soar",
    message: `${status || "event"} incident=${incident || ""} playbook=${playbook || ""}: ${line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "xsoar",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// LogRhythm SIEM (syslog from LogRhythm Data Processors)
//   Syslog: <PRI>date time hostname LR-Process: message_class|priority|... msg
// ══════════════════════════════════════════════════════════════════════════════
export function parseLogRhythm(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/logrhythm|LogRhythm|LR-|LRPM|LrAIE/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})/);
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const src = line.match(/(?:src|saddr)[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const isAlert = /alarm|alert|ALARM|ALERT|threat/i.test(line);
  return {
    timestamp: (m ? _matchedTimestampUtc(m[1]) : null) ?? new Date(),
    source: "logrhythm",
    level: isAlert ? "warn" : "info",
    category: "threat_detection",
    message: line.replace(/^[<\d>]*/, "").trim().substring(0, 300),
    sourceIp: safeIp(src),
    user: safeUser(user),
    rawLine: line,
    parserUsed: "logrhythm",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco FireSIGHT / Firepower Management Center (FMC)
//   Syslog: FMC exports eStreamer events with AC_BLOCKED_BY|AC_ALLOW etc.
// ══════════════════════════════════════════════════════════════════════════════
export function parseFMC(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/FireSIGHT|FMC|NGFW|AC_BLOCKED\b|AC_ALLOW\b|firepower\s*management|\bSFIMS\b/i.test(line)) return null;
  // SFIMS intrusion-event syslog:
  //   'firepower SFIMS: Protocol: TCP, SrcIP: 192.168.1.100, DstIP: ...,
  //    SrcPort: 45123, DstPort: 80, ... GID: 1, SID: 2100498, ...,
  //    Message: "GPL ATTACK_RESPONSE ...", ..., InlineResult: Blocked'
  // Firepower also emits the BRACKETED Snort alert form, and none of it was
  // read:
  //   SFIMS: [Primary Detection Engine (…)] [Rule: 1:2019401:5] [Impact: 2]
  //   [Classification: A Network Trojan was Detected] [Priority: 1] {TCP}
  //   203.0.113.55:44321 -> 10.4.2.30:445
  // A network-trojan detection against SMB therefore arrived with no source,
  // no destination, no port, no signature id and no severity — `info`, below
  // every threshold, with nothing to pivot on.
  const snortTuple = line.match(
    /\{(\w+)\}\s+([0-9a-fA-F.:]+?):(\d+)\s*->\s*([0-9a-fA-F.:]+?):(\d+)/);
  // `[Rule: gid:sid:rev]` is the bracketed spelling of GID/SID.
  const bracketRule = line.match(/\[Rule:\s*(\d+):(\d+)(?::(\d+))?\s*\]/i);
  const impact = line.match(/\[Impact:\s*(\d+)\s*\]/i)?.[1];
  const priority = line.match(/\[Priority:\s*(\d+)\s*\]/i)?.[1];
  const src = line.match(/\bSrcIP[=:\s]+([0-9a-fA-F.:]+)/i)?.[1] ?? line.match(/\bSRC[=:\s]+([0-9a-fA-F.:]+)/i)?.[1]
    ?? snortTuple?.[2];
  const dst = line.match(/\bDstIP[=:\s]+([0-9a-fA-F.:]+)/i)?.[1] ?? line.match(/\bDST[=:\s]+([0-9a-fA-F.:]+)/i)?.[1]
    ?? snortTuple?.[4];
  const dstPort = line.match(/\bDstPort[=:\s]+(\d+)/i)?.[1] ?? snortTuple?.[5];
  const proto = line.match(/\bProtocol[=:\s]+(\w+)/i)?.[1] ?? snortTuple?.[1];
  const sid = line.match(/\bSID[=:\s]+(\d+)/i)?.[1] ?? bracketRule?.[2];
  // The SFIMS syslog form QUOTES the signature name and the FMC key-value form
  // does not — `Message=SERVER-WEBAPP Log4j JNDI remote code execution attempt`
  // runs unquoted to end of line. Only the quoted spelling was read, so on the
  // KV form the Snort rule name — the entire content of an intrusion event, and
  // the only text that says WHAT was detected — was dropped, and the record
  // fell to a fallback that rendered a bare `Blocked src -> dst policy=`. Every
  // rule keyed on a signature name (Log4Shell among them) was therefore dark on
  // this source. The unquoted capture ends at the next ` Key=` pair.
  const sigMsg = line.match(/\bMessage[=:\s]+"([^"]+)"/i)?.[1]
    ?? line.match(/\bMessage\s*[=:]\s*([^"\n]{1,300}?)(?=\s+[A-Z][A-Za-z_]{2,}\s*[=:]|$)/)?.[1]?.trim();
  const gid = line.match(/\bGID[=:\s]+(\d+)/i)?.[1] ?? bracketRule?.[1];
  // The bracketed classification is a SENTENCE — "A Network Trojan was
  // Detected" — and the old capture stopped at the first whitespace, so the
  // category column read "A". Read to the closing bracket in that form; the
  // key-value form ("attempted-admin") is unchanged.
  const classification = line.match(/\[Classification:\s*([^\]]{1,96})\]/i)?.[1]?.trim()
    ?? line.match(/\bClassification[=:\s]+([^\s,]{1,64})/i)?.[1];
  const inlineResult = line.match(/\bInlineResult[=:\s]+(\w+)/i)?.[1];
  // `[^"',\n]+` had no right-hand boundary, so on the bracketed form
  // `[Rule: 1:2019401:5] [Impact: 2] …` the policy capture ran on and
  // swallowed the remainder of the line — the whole alert as a "policy name".
  // A `]` ends a bracketed field, and `[` begins the next one.
  // …and the alternation includes `rule`, so on the bracketed form it captured
  // `[Rule: 1:2019401:5]` — a SIGNATURE ID filed as a policy name. That is a
  // different thing in Firepower, and the id is already carried as
  // `signatureId`. When the bracketed rule matched, this is not a policy.
  const policyRaw = line.match(/(?:policy|rule)[=:\s]+"?([^"',\n\][]+)"?/i)?.[1]?.trim();
  const policy = bracketRule && policyRaw && /^\d+:\d+(?::\d+)?$/.test(policyRaw)
    ? undefined : policyRaw;
  const action = inlineResult ?? line.match(/\b(AC_BLOCKED_BY|AC_ALLOW|BLOCKED|ALLOW|DENY)\b/i)?.[1];
  const isBlocked = /block|BLOCK|deny|DENY|drop/i.test(action || "");
  const isIntrusion = /\bSFIMS\b/i.test(line) || !!sid;
  return {
    timestamp: new Date(),
    source: "fmc",
    // An intrusion event is a DETECTION, and in IDS (non-inline) mode nothing
    // is blocked — so keying level on `isBlocked` alone filed every detection
    // a sensor could only watch at `info`, below every alerting threshold. A
    // network trojan against SMB at Priority 1 was informational. Firepower
    // states its own severity twice: Priority 1 is its highest, and Impact 1
    // and 2 mean the target is confirmed or potentially vulnerable — the two
    // that say this one landed somewhere it could work.
    level: (priority === "1" || impact === "1" || impact === "2") ? "error"
      : isBlocked ? "warn"
      : isIntrusion ? "warn"
      : "info",
    category: isIntrusion ? "ids" : "firewall",
    message: sigMsg
      ? `${sigMsg} [SID ${sid || "?"}] ${action || ""} ${src || ""} -> ${dst || ""}`.trim()
      // `policy=` was appended whether or not a policy had been named, so a
      // record without one ended in an empty assignment — read as "the policy
      // was blank" rather than "none was stated".
      // The bracketed form carries no `Message:` at all — its descriptive text
      // IS the classification, and without it the record read "event
      // 203.0.113.55 -> 10.4.2.30": a detection that never said what was
      // detected, matching no rule keyed on a threat name.
      : [classification ?? action ?? "event",
         sid ? `[SID ${gid ?? "1"}:${sid}]` : "",
         action && classification ? action : "",
         src && dst ? `${src} -> ${dst}` : "",
         dstPort ? `port=${dstPort}` : "",
         impact ? `impact=${impact}` : "",
         priority ? `priority=${priority}` : "",
         policy ? `policy=${policy}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    port: safePort(dstPort ? parseInt(dstPort) : undefined),
    protocol: safeProto(proto),
    action: action?.toLowerCase(),
    fields: {
      ...(sigMsg ? { threatName: sigMsg.slice(0, 200) } : {}),
      ...(sid ? { signatureId: `${gid ?? "1"}:${sid}` } : {}),
      ...(classification ? { category: classification.slice(0, 96) } : {}),
      ...(policy ? { policyName: policy.slice(0, 128) } : {}),
      // Firepower's own two severity statements, both previously unread.
      ...(impact ? { impact: parseInt(impact) } : {}),
      ...(priority ? { vendorSeverity: priority } : {}),
    },
    rawLine: line,
    parserUsed: "fmc",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Ivanti Neurons EPM / Ivanti Endpoint Manager (formerly LANDesk)
//   Syslog: Ivanti/LANDesk/HEAT with device= user= patch= action= events
// ══════════════════════════════════════════════════════════════════════════════
export function parseIvanti(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ivanti|Ivanti|landesk|LANDesk|heat\s*itsm/i.test(line)) return null;
  if (/pulse|connect\s*secure/i.test(line)) return null; // handled by parsePulseSecure
  const device = line.match(/device[=:\s]+"?([^"',\s]+)/i)?.[1];
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const patch = line.match(/patch[=:\s]+"?([^"',\s]+)/i)?.[1];
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const isFailure = /fail|failed|error/i.test(action || line);
  return {
    timestamp: new Date(),
    source: "ivanti-epm",
    level: isFailure ? "warn" : "info",
    category: "endpoint",
    message: `${action || "event"} device=${device || ""} user=${user || ""} ${patch ? `patch=${patch}` : ""}`,
    user: safeUser(user),
    hostname: device,
    rawLine: line,
    parserUsed: "ivanti-epm",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Ping One / Ping Identity Cloud
//   Text: pingone/PingOne with eventType= actor.userId= client.userAgent=
// ══════════════════════════════════════════════════════════════════════════════
export function parsePingOne(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/pingone|PingOne|ping.identity|ping\s*one/i.test(line)) return null;
  const evType = line.match(/eventType[=:\s]+"?([^"',\s]+)/i)?.[1];
  const user = line.match(/(?:actor\.)?userId[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:ipAddress|ip)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const isFailure = /fail|error|denied|rejected/i.test(evType || line);
  return {
    timestamp: new Date(),
    source: "pingone",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${evType || "event"} user=${user || ""} ip=${ip || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "pingone",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Barracuda WAF (Web Application Firewall — not NG Firewall, not email)
//   Syslog KV: log_type=WF|AT|SG|AC srcIP=... dstPort=... action=LOG|DENY|ALLOW...
// ══════════════════════════════════════════════════════════════════════════════
export function parseBarracudaWAF(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Positional Web Firewall (WF) export — no key=value pairs:
  //   <date> <time> <tz> <unit-name> WF <attack-group> <ACTION> <status>
  //   <METHOD> <client-ip> <client-port> <service-ip> <service-port> <host> "<url>" ...
  const wf = line.match(
    /^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+([+-]\d{4})\s+(\S+)\s+WF\s+(\S+)\s+(ALLOW|DENY|LOG|WARN|MONITOR)\s+(\d{3})\s+([A-Z]+)\s+((?:\d{1,3}\.){3}\d{1,3})\s+(\d{1,5})\s+((?:\d{1,3}\.){3}\d{1,3})\s+(\d{1,5})\s+(\S+)/
  );
  if (wf) {
    const [, ts, tz, unit, attackGroup, verdict, status, method, clientIp, , serviceIp, servicePort, host] = wf;
    return {
      timestamp: vendorTime(`${ts.replace(" ", "T")}${tz}`),
      source: "barracuda-waf",
      level: verdict === "DENY" || parseInt(status) >= 400 ? "warn" : "info",
      category: "waf",
      message: `[${attackGroup}] ${verdict} ${method} ${host} → ${status}`,
      sourceIp: safeIp(clientIp),
      destinationIp: safeIp(serviceIp),
      port: safePort(servicePort),
      protocol: "http",
      action: verdict.toLowerCase(),
      hostname: unit,
      rawLine: line,
      parserUsed: "barracuda-waf",
    };
  }
  if (!/barracuda|Barracuda/i.test(line)) return null;
  if (!/log_type=(?:WF|AT|SG|AC)\b/i.test(line)) return null;
  const srcIp = line.match(/srcIP[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const dstPort = line.match(/dstPort[=:\s]+(\d+)/i)?.[1];
  const action = line.match(/action[=:\s]+(\S+)/i)?.[1];
  const url = line.match(/url[=:\s]+"?([^"',\s]+)/i)?.[1];
  const logType = line.match(/log_type[=:\s]+(\S+)/i)?.[1];
  const isBlocked = /DENY|BLOCK/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "barracuda-waf",
    level: isBlocked ? "warn" : "info",
    category: "waf",
    message: `[${logType || "WAF"}] ${action || "access"} ${srcIp || ""} -> ${url || ""} port=${dstPort || ""}`,
    sourceIp: safeIp(srcIp),
    port: safePort(dstPort ? parseInt(dstPort) : undefined),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "barracuda-waf",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Catalyst (IOS-based switches) — separate detection from generic Cisco IOS
//   Syslog: %SW_MATM|%SPANNING_TREE|%PORT_SECURITY|%MAC_MOVE prefix
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoCatalyst(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/%(SW_MATM|SPANNING_TREE|PORT_SECURITY|LINEPROTO|STORM_CONTROL|AUTHMGR|DOT1X|MAB|VLAN)/i.test(line)) return null;
  if (!/%(CISCO|catalyst|SW_MATM)/i.test(line) && !/%(SW_MATM|PORT_SECURITY)/i.test(line)) {
    if (!/\b(Gi|Fa|Te|Hu|Et)\d+\/\d+/i.test(line)) return null;
  }
  const m = line.match(/%([A-Z0-9_]+)-([A-Z0-9_]+)-([A-Z0-9_]+):/);
  const mod = m?.[1];
  const severity = m?.[2];
  const msgId = m?.[3];
  const ip = line.match(/([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})/)?.[1];
  const mac = line.match(/([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})/)?.[1];
  const sevNum = parseInt(severity || "6");
  return {
    timestamp: new Date(),
    source: "cisco-catalyst",
    level: sevNum <= 2 ? "error" : sevNum <= 4 ? "warn" : "info",
    category: "network",
    // The prefix is made of the `%MOD-SEV-ID:` triple, and only `mod` was
    // guarded — so a record naming its module without carrying the whole triple
    // composed `CISCO-undefined-undefined:` into the column an analyst reads.
    // That is not a corner: a well-formed Catalyst line routes to `cisco`, and
    // what reaches THIS parser is the degraded shape a relay left behind, which
    // is exactly the case with no triple to read. Verified against this tree —
    // `… sw-core-01 STORM_CONTROL alert: %STORM_CONTROL reached threshold on
    // Gi7/7` produced `CISCO-undefined-undefined: …`. With no triple there is no
    // tag to state, so none is stated.
    //
    // `indexOf(": ")` returning -1 also made the body `substring(1, 300)`,
    // silently dropping the line's first character. No line that reaches this
    // parser without a colon could be constructed, so that one is guarded
    // rather than demonstrated.
    message: (() => {
      const at = line.indexOf(": ");
      const body = at >= 0 ? line.substring(at + 2, 300) : line.substring(0, 300);
      return m ? `${mod}-${severity}-${msgId}: ${body}` : body;
    })(),
    sourceIp: safeIp(ip),
    rawLine: line,
    parserUsed: "cisco-catalyst",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Splunk Universal Forwarder / indexer logs (internal Splunk events)
//   Syslog/text: SplunkD[pid]: category=metrics|TcpOutputProc|... message
// ══════════════════════════════════════════════════════════════════════════════
export function parseSplunk(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/splunk|splunkd|SplunkD|SplunkForwarder/i.test(line)) return null;
  // splunkd.log writes `07-28-2023 14:32:11.123 -0500`: the offset after the
  // fraction is the daemon's own zone and is captured with the stamp, so the
  // helper applies it rather than reading the stamp in the collector's zone.
  const m = line.match(/(\d{2}-\d{2}-\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+(?:\s+[+-]\d{4})?|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})/);
  const level = line.match(/\b(ERROR|WARN(?:ING)?|INFO|DEBUG)\b/i)?.[1] || "info";
  const category = line.match(/category[=:\s]+(\S+)/i)?.[1];
  const isError = /error|fail|Exception|EXCEPTION/i.test(line);
  return {
    timestamp: (m ? _matchedTimestampUtc(m[1]) : null) ?? new Date(),
    source: "splunk",
    level: isError ? "error" : normalizeLevel(level),
    category: "siem",
    message: (category ? `[${category}] ` : "") + line.replace(/^[<\d>]*/, "").trim().substring(0, 300),
    rawLine: line,
    parserUsed: "splunk",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Grafana Alerting / Grafana On-call
//   Syslog/text: grafana[pid]: lvl=warn msg=... alertname=... state=alerting|ok
// ══════════════════════════════════════════════════════════════════════════════
export function parseGrafana(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bgrafana\b|grafana-server|GF_/i.test(line)) return null;
  // Grafana 9+ writes `level=`; older releases wrote `lvl=`. The pair is read
  // before falling back to "the first level-like word on the line", which on
  // a request line is as likely to be in the path or the message.
  const level = line.match(/\b(?:lvl|level)=(\w+)/i)?.[1] || line.match(/\blvl[=:\s]+(\S+)/i)?.[1] || line.match(/\b(error|warn|info|debug)\b/i)?.[1] || "info";
  const msg = line.match(/\bmsg[=:\s]+"?([^"'\n]+)"?/i)?.[1];
  const alertname = line.match(/(?:alertname|rule)[=:\s]+"?([^"',\s]+)/i)?.[1];
  const state = line.match(/state[=:\s]+(\S+)/i)?.[1];
  // The request logger (`logger=context … msg="Request Completed"`) names the
  // signed-in user as `uname=`, and states what was asked and how it ended in
  // `method=`, `path=` and `status=`. None of the four was read: every API
  // call — including one refused with 403 — was an anonymous "Request
  // Completed" with no path and no outcome.
  const gfLogin = line.match(/\b(?:login|username|user)\s*=\s*"?([^"\s]{1,128})/i)?.[1]
    // No whitespace is allowed after the `=`: an anonymous request is written
    // `uname= t=2026-…`, and skipping the space made the timestamp the user.
    ?? line.match(/\buname="?([^"\s]{1,128})/)?.[1];
  const gfMethod = line.match(/\bmethod=([A-Z]{3,7})\b/)?.[1];
  const gfPath = line.match(/\bpath=(\S{1,300})/)?.[1];
  const gfStatus = line.match(/\bstatus=(\d{3})\b/)?.[1];
  const gfRefused = gfStatus === "401" || gfStatus === "403";
  const gfAddr = line.match(/\b(?:remote_addr|client)\s*=\s*"?([0-9a-fA-F.:]+)/i)?.[1];
  const gfError = line.match(/\berror\s*=\s*"([^"]{1,200})"/i)?.[1];
  const gfAuthFail = /invalid username or password|invalid password|unauthorized|login attempt failed/i.test(line);
  return {
    timestamp: new Date(),
    source: "grafana",
    level: normalizeLevel(level),
    category: "monitoring",
    // Grafana's authn logger states the account being tried in `login=` and the
    // peer in `remote_addr=`, and neither was read — so "Invalid username or
    // password" arrived with no principal and no address, which is every field
    // a brute-force rule needs.
    message: [msg || "",
              gfMethod && gfPath ? `${gfMethod} ${gfPath}` : "",
              gfStatus ? `status=${gfStatus}` : "",
              gfLogin ? `login=${gfLogin}` : "",
              gfError ? `error=${gfError}` : "",
              alertname ? `alert=${alertname}` : "",
              state ? `state=${state}` : ""].filter(Boolean).join(" ").trim() || line.substring(0, 200),
    sourceIp: safeIp(gfAddr),
    user: safeUser(gfLogin),
    // Authentication is one of the few classes where allow/deny genuinely IS
    // the outcome; anything else Grafana logs gets no verdict invented for it.
    action: gfAuthFail || gfRefused ? "deny" : undefined,
    fields: gfAuthFail || gfRefused ? { outcome: "failure" } : undefined,
    rawLine: line,
    parserUsed: "grafana",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Prometheus Alertmanager
//   Text: alertmanager[pid]: ts=... caller=... msg=... alertname=... labels=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseAlertmanager(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/alertmanager|AlertManager|prometheus.alertmanager/i.test(line)) return null;
  const level = line.match(/level[=:\s]+"?(\S+)"?/i)?.[1] || "info";
  const msg = line.match(/\bmsg[=:\s]+"?([^"'\n]+)"?/i)?.[1];
  // In Alertmanager's own log the alert name sits inside the quoted aggrGroup
  // (`aggrGroup="{}:{alertname=\"HighErrorRate\"}"`), so its quotes arrive
  // escaped. The pattern stopped at the backslash and reported the alert as `\`.
  const alert = line.match(/alertname\s*[=:]\s*\\?"?([^"\\,\s}]+)/i)?.[1];
  // Why a notification did not go out is the whole content of a notify failure.
  // Lazy and bounded, ending at the quote that closes the pair (followed by the
  // next key or the end of the line) — the value itself holds escaped quotes.
  const amErr = line.match(/\berr="(.{1,300}?)"(?:\s+[A-Za-z_]+=|\s*$)/)?.[1]?.replace(/\\"/g, '"');
  const amReceiver = line.match(/\breceiver=([^\s"]{1,120})/)?.[1];
  return {
    timestamp: new Date(),
    source: "alertmanager",
    level: normalizeLevel(level),
    category: "monitoring",
    message: [msg || "", alert ? `alert=${alert}` : "", amReceiver ? `receiver=${amReceiver}` : "", amErr ? `err=${amErr}` : ""]
      .filter(Boolean).join(" ").trim() || line.substring(0, 200),
    rawLine: line,
    parserUsed: "alertmanager",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// GitLab CI/CD pipeline runner (distinct from GitLab audit above)
//   Text: gitlab-runner[pid]: level=warning msg="Job failed" job=N project=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseGitlabRunner(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/gitlab.?runner|gitlab-runner/i.test(line)) return null;
  const level = line.match(/level[=:\s]+"?(\w+)"?/i)?.[1] || "info";
  const msg = line.match(/msg[=:\s]+"?([^"'\n]+)"?/i)?.[1];
  const job = line.match(/\bjob[=:\s]+(\d+)/i)?.[1];
  const project = line.match(/\bproject[=:\s]+"?([^"',\s]+)/i)?.[1];
  // The runner's own identity and the coordinator's HTTP status. A runner
  // whose token was revoked or rotated logs `forbidden` with status=403 on
  // every poll, and both the status and WHICH runner is locked out were
  // dropped — leaving an untyped error string that names no CI asset.
  const runner = line.match(/\brunner[=:\s]+"?([A-Za-z0-9_.-]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+"?(\d{3})\b/i)?.[1];
  const fields: Record<string, string | number> = {};
  if (job) fields.jobId = job;
  if (project) fields.projectId = project;
  if (runner) fields.runnerId = runner;
  if (status) fields.status = Number(status);
  return {
    timestamp: new Date(),
    source: "gitlab-runner",
    level: normalizeLevel(level),
    category: "devops",
    // Only name the parts the line actually carried. This used to append
    // `job= project=` unconditionally, so a poll rejection — which names
    // neither — rendered as "forbidden job= project=", two empty assignments
    // read by a human as "the job and project are blank" rather than absent.
    message: [msg || "ci_event",
              job ? `job=${job}` : null,
              project ? `project=${project}` : null,
              runner ? `runner=${runner}` : null].filter(Boolean).join(" "),
    fields: Object.keys(fields).length ? fields : undefined,
    rawLine: line,
    parserUsed: "gitlab-runner",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// SolarWinds SIEM / LEM / Threat Monitor
//   Syslog: SolarWinds|SWSIEM with EventSeverity= EventCategory= EventText=
// ══════════════════════════════════════════════════════════════════════════════
export function parseSolarWinds(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/solarwinds|SolarWinds|SWSIEM|LEM\b|ORION|SWEvent/i.test(line)) return null;
  const evText = line.match(/EventText[=:\s]+"?([^"',\n]+)"?/i)?.[1];
  const severity = line.match(/(?:EventSeverity|Severity)[=:\s]+"?(\S+)"?/i)?.[1];
  const category = line.match(/EventCategory[=:\s]+"?([^"',\s]+)"?/i)?.[1];
  const src = line.match(/SourceIPAddress[=:\s]+"?([0-9a-fA-F.:]+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "solarwinds",
    level: /critical|error|high/i.test(severity || "") ? "error" : /warn|medium/i.test(severity || "") ? "warn" : "info",
    category: category?.toLowerCase() || "monitoring",
    message: evText || line.substring(0, 300),
    sourceIp: safeIp(src),
    rawLine: line,
    parserUsed: "solarwinds",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto WildFire (sandbox / threat intelligence)
//   Syslog CSV: same format as PAN-OS but type=WILDFIRE
// ══════════════════════════════════════════════════════════════════════════════
export function parseWildFire(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes(",WILDFIRE,") && !line.includes(",WILDFIRE-VIRUS,")) return null;
  const fields = parseCsvLine(line);
  if (fields.length < 30) return null;
  // fields[3]/[4] are the Type/Subtype columns (literally "WILDFIRE"/"virus"),
  // not addresses. PAN-OS CSV carries source/dest at fields[7]/[8] (as parsePaloAlto
  // and parsePanorama read them); the old code put "WILDFIRE"/"virus" in src/dst
  // and read a destination IP (fields[8]) as the verdict, so level was always
  // "info". The WildFire verdict keyword can sit far along the CSV and shifts by
  // PAN-OS version, so match it from the line rather than a fixed column.
  const srcIp = fields[7] || "";
  const dstIp = fields[8] || "";
  const verdict = (line.match(/\b(malicious|grayware|phishing|benign)\b/i)?.[1] ?? "").toLowerCase();
  return {
    timestamp: fields[1] ? vendorTime(fields[1]) : new Date(),
    source: "wildfire",
    level: verdict === "malicious" ? "error" : verdict === "grayware" || verdict === "phishing" ? "warn" : "info",
    category: "malware",
    message: `WildFire verdict=${verdict || "unknown"} src=${srcIp} dst=${dstIp}`,
    sourceIp: safeIp(srcIp || undefined),
    destinationIp: safeIp(dstIp || undefined),
    rawLine: line,
    parserUsed: "wildfire",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cato Networks SASE
//   Syslog KV: vendor=Cato event_type=... src_ip=... dst_ip=... action=Allow|Block
// ══════════════════════════════════════════════════════════════════════════════
export function parseCatoNetworks(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcato\b|CatoNetworks|vendor=Cato\b/i.test(line)) return null;
  const evType = line.match(/event_type[=:\s]+"?([^"',\s]+)/i)?.[1];
  const srcIp = line.match(/src_ip[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const dstIp = line.match(/dst_ip[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const user = line.match(/user_name[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isBlocked = /block|deny/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "cato-networks",
    level: isBlocked ? "warn" : "info",
    category: "sase",
    message: `${evType || "event"} ${srcIp || ""} -> ${dstIp || ""} action=${action || ""} user=${user || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    user: safeUser(user),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "cato-networks",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Versa Networks SD-WAN / SASE
//   Syslog KV: versa/VOS with src-ip=/dst-ip= and action=permit|deny
// ══════════════════════════════════════════════════════════════════════════════
export function parseVersa(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Word-bounded: bare /versa/ matched 'traversal' in IPS signature names.
  if (!/\bversa\b|\bVOS\b|Versa\s*Networks/i.test(line)) return null;
  const srcIp = line.match(/src.ip[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const dstIp = line.match(/dst.ip[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const action = line.match(/action[=:\s]+(permit|deny|allow|block|drop)/i)?.[1];
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isBlocked = /deny|drop|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "versa",
    level: isBlocked ? "warn" : "info",
    category: "sase",
    message: `${action || "access"} ${srcIp || ""} -> ${dstIp || ""} user=${user || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    user: safeUser(user),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "versa",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Dell EMC / PowerEdge iDRAC (server management BMC)
//   Syslog: idrac|IDRAC|iDRAC with EventCode= Message= Severity=
// ══════════════════════════════════════════════════════════════════════════════
export function parseiDRAC(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // What an iDRAC actually sends to a remote syslog server:
  //   <134>Jul  2 11:00:00 idrac-r740 Severity: Informational, Category: Audit, MessageID: USR0030, Message: Successfully logged in using root, from 203.0.113.7 and GUI.
  // There is no `EventCode=`; the code is `MessageID:`. Because the body begins
  // "Severity:", the generic syslog reader took that word for the program name
  // and the record's source became "Severity".
  const lc = line.match(/Severity:\s*(\w+),\s*Category:\s*([\w ]+?),\s*MessageID:\s*(\w+),\s*Message:\s*(.+)$/);
  if (lc) {
    const [, sev, cat, msgId, text] = lc;
    const host = line.match(/^(?:<\d+>)?\w{3}\s+\d{1,2}\s[\d:]{8}\s(\S+)\s/)?.[1];
    const ip = text.match(/\bfrom\s+((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})/)?.[1];
    const who = text.match(/\busing\s+([^\s,]+),?\s+from\b/)?.[1]
      || text.match(/\bfor\s+([^\s,]+)\s+from\b/)?.[1]
      || text.match(/\buser(?:name)?\s+([^\s,]+)/i)?.[1];
    // USR0030 logged in · USR0031 unable to log in · USR0032 session ended ·
    // USR0034 login blocked after repeated failures.
    const failed = /^USR003[14]$/.test(msgId) || /unable to log in|login (?:attempt )?(?:failed|blocked)/i.test(text);
    const loggedIn = msgId === "USR0030" || /successfully logged in/i.test(text);
    const isAuth = failed || loggedIn || msgId === "USR0032";
    return {
      timestamp: new Date(),
      source: "idrac",
      level: /critical/i.test(sev) ? "error" : /warning/i.test(sev) || failed ? "warn" : "info",
      category: isAuth ? "authentication" : "infrastructure",
      message: `${msgId}: ${text.slice(0, 300)}`,
      sourceIp: safeIp(ip),
      user: safeUser(who),
      hostname: host,
      ...(failed ? { action: "login_failed" } : loggedIn ? { action: "login" } : msgId === "USR0032" ? { action: "logout" } : {}),
      fields: {
        eventCode: msgId,
        idracCategory: cat.trim().slice(0, 64),
        ...(isAuth && msgId !== "USR0032" ? { outcome: failed ? "failure" : "success" } : {}),
      },
      rawLine: line,
      parserUsed: "idrac",
    };
  }
  if (!/idrac|IDRAC|iDRAC|dell\s*emc|poweredge/i.test(line)) return null;
  const evCode = line.match(/EventCode[=:\s]+"?([^"',\s]+)/i)?.[1];
  const severity = line.match(/Severity[=:\s]+"?(\S+)"?/i)?.[1];
  const message = line.match(/Message[=:\s]+"?([^"'\n]{1,200})/i)?.[1];
  return {
    timestamp: new Date(),
    source: "idrac",
    level: /critical|error|warning/i.test(severity || "") ? (/critical|error/i.test(severity || "") ? "error" : "warn") : "info",
    category: "infrastructure",
    message: `${evCode || "event"}: ${message || line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "idrac",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HPE iLO (Integrated Lights-Out) server management
//   Syslog: ilo|ILO|iLO with event_class= event_id= description=
// ══════════════════════════════════════════════════════════════════════════════
export function parseHPEiLO(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bilo\b|iLO|HP\s*iLO|hpe.ilo|#ILO\s*\d/i.test(line)) return null;
  // The Integrated Management Log as iLO forwards it:
  //   <14>Jul  2 11:00:00 ilo-esx07 #ILO 5: 07/02/2026 11:00 Login failure: Administrator - 203.0.113.7(DNS name not found).
  // `event_class=` / `description=` are not in it. The whole event was kept as
  // message text, so a password-guessing run against a BMC — which owns the
  // server beneath every OS control — had no user, no source and no verdict.
  const iml = line.match(/#ILO\s*(\d+):\s*(?:\d{2}\/\d{2}\/\d{4}\s+\d{2}:\d{2}\s+)?(.+)$/);
  if (iml) {
    const text = iml[2].trim();
    const host = line.match(/^(?:<\d+>)?\w{3}\s+\d{1,2}\s[\d:]{8}\s(\S+)\s/)?.[1];
    // "<what>: <user> - <ip>(DNS name …)."
    const who = text.match(/^([^:]{3,60}):\s*(\S+)\s+-\s+([0-9a-fA-F.:]{3,45})\(/);
    const failed = /login failure|failed login|unauthorized/i.test(text);
    const loggedIn = !failed && /\blogin\b/i.test(text) && !!who;
    const loggedOut = /\blogout\b/i.test(text);
    return {
      timestamp: new Date(),
      source: "hpe-ilo",
      level: failed ? "warn" : /critical|failed|failure|degraded/i.test(text) ? "warn" : "info",
      category: failed || loggedIn || loggedOut ? "authentication" : "infrastructure",
      message: `iLO ${iml[1]}: ${text.slice(0, 300)}`,
      sourceIp: safeIp(who?.[3]),
      user: safeUser(who?.[2]),
      hostname: host,
      ...(failed ? { action: "login_failed" } : loggedOut ? { action: "logout" } : loggedIn ? { action: "login" } : {}),
      ...(failed || loggedIn ? { fields: { outcome: failed ? "failure" : "success" } } : {}),
      rawLine: line,
      parserUsed: "hpe-ilo",
    };
  }
  const evClass = line.match(/event_class[=:\s]+"?([^"',\s]+)/i)?.[1];
  const desc = line.match(/description[=:\s]+"?([^"'\n]{1,200})/i)?.[1];
  const severity = line.match(/severity[=:\s]+"?(\S+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "hpe-ilo",
    level: /critical|error/i.test(severity || "") ? "error" : /caution|warning/i.test(severity || "") ? "warn" : "info",
    category: "infrastructure",
    message: `${evClass || "ilo_event"}: ${desc || line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "hpe-ilo",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Nutanix HCI (hyperconverged infrastructure)
//   Syslog: nutanix|Nutanix with cluster_name= vm_name= operation= severity=
// ══════════════════════════════════════════════════════════════════════════════
export function parseNutanix(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/nutanix|Nutanix|NTNX|AOS\b/i.test(line)) return null;
  const op = line.match(/operation[=:\s]+"?([^"',\s]+)/i)?.[1];
  const vm = line.match(/vm_name[=:\s]+"?([^"',\s]+)/i)?.[1];
  const cluster = line.match(/cluster_name[=:\s]+"?([^"',\s]+)/i)?.[1];
  const severity = line.match(/severity[=:\s]+"?(\S+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "nutanix",
    level: /critical|error/i.test(severity || "") ? "error" : /warning|warn/i.test(severity || "") ? "warn" : "info",
    category: "infrastructure",
    message: `${op || "event"} vm=${vm || ""} cluster=${cluster || ""}`,
    rawLine: line,
    parserUsed: "nutanix",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Cortex Analytics (XSIAM behavioural analytics)
//   Syslog KV: x-forwarded-for= threat_name= category= confidence= action=
// ══════════════════════════════════════════════════════════════════════════════
export function parseCortexAnalytics(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cortex.?analytics|XSIAM|XDR.?analytics|cortex_analytics/i.test(line)) return null;
  const threat = line.match(/threat_name[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const confidence = parseFloat(line.match(/confidence[=:\s]+([\d.]+)/i)?.[1] || "0");
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const srcIp = line.match(/src_ip[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const isBlocked = /block|deny/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "cortex-analytics",
    level: isBlocked ? "warn" : confidence >= 0.8 ? "error" : "info",
    category: "threat_detection",
    message: `${threat || "threat"} confidence=${confidence} action=${action || ""} src=${srcIp || ""}`,
    sourceIp: safeIp(srcIp),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "cortex-analytics",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco DNA Center (network automation / assurance)
//   Syslog: dnac|DNAC|DNA\s*Center with severity= description= type=
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoDNAC(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/dnac|DNAC|DNA\s*Center|Cisco.*DNA/i.test(line)) return null;
  const desc = line.match(/description[=:\s]+"?([^"'\n]{1,200})/i)?.[1];
  const severity = line.match(/severity[=:\s]+"?(\S+)"?/i)?.[1];
  const type = line.match(/type[=:\s]+"?([^"',\s]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cisco-dnac",
    level: /critical|p1/i.test(severity || "") ? "error" : /warn|high|p2/i.test(severity || "") ? "warn" : "info",
    category: "network",
    message: `${type || "event"}: ${desc || line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "cisco-dnac",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Azure Application Gateway / WAF (distinct from Azure Firewall)
//   Syslog: ApplicationGateway with category=ApplicationGatewayFirewallLog
// ══════════════════════════════════════════════════════════════════════════════
export function parseAzureAppGW(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ApplicationGateway|appGW|app-gateway/i.test(line)) return null;
  if (!/Firewall|WAF|Access|Performance/i.test(line)) return null;
  const ruleId = line.match(/ruleId[=:\s]+"?([^"',\s]+)/i)?.[1];
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const clientIp = line.match(/clientIP[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const requestUri = line.match(/requestUri[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isBlocked = /block|deny/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "azure-appgw",
    level: isBlocked ? "warn" : "info",
    category: "waf",
    message: `${action || "access"} ruleId=${ruleId || ""} uri=${requestUri || ""} ip=${clientIp || ""}`,
    sourceIp: safeIp(clientIp),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "azure-appgw",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco ACI (Application Centric Infrastructure — SDN)
//   Syslog: ACI|apic|APIC with fault code fltCode= severity= dn=
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoACI(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // An APIC fault, event or audit record over syslog:
  //   <186>Jul  2 11:00:00 apic1 %LOG_LOCAL7-2-SYSTEM_MSG [F0532][raised][interface-physical-down][critical][topology/pod-1/node-101/sys/phys-[eth1/12]/phys/fault-F0532] Port is down, …
  // code · lifecycle · cause · severity · DN, then the description. The line
  // contains neither "ACI" nor "APIC" (the host is whatever the operator named
  // it) and no `fltCode=`, so it was never recognised.
  const f = line.match(/%LOG_LOCAL\d-(\d)-SYSTEM_MSG\s+\[([FE]\d+)\]\[([\w-]+)\]\[([\w-]+)\]\[(\w+)\]\[(.+?)\]\s+(.+)$/);
  if (f) {
    const [, , code, lifecycle, cause, sev, dn, descr] = f;
    const host = line.match(/^(?:<\d+>)?\w{3}\s+\d{1,2}\s[\d:]{8}\s(\S+)\s/)?.[1];
    const node = dn.match(/\bnode-(\d+)/)?.[1];
    const cleared = /clear|retaining/i.test(lifecycle);
    return {
      timestamp: new Date(),
      source: "cisco-aci",
      level: cleared ? "info" : /critical|major/i.test(sev) ? "error" : /minor|warning/i.test(sev) ? "warn" : "info",
      category: "network",
      message: `${code} ${lifecycle} ${cause} [${sev}] ${descr.slice(0, 240)}`,
      hostname: host,
      fields: {
        eventCode: code, lifecycle: lifecycle.slice(0, 32), cause: cause.slice(0, 80),
        aciSeverity: sev.slice(0, 16), dn: dn.slice(0, 300), ...(node ? { node } : {}),
      },
      rawLine: line,
      parserUsed: "cisco-aci",
    };
  }
  if (!/\bACI\b|\bAPIC\b|cisco.aci|applicationPolicy|fltCode/i.test(line)) return null;
  const flt = line.match(/fltCode[=:\s]+"?([^"',\s]+)/i)?.[1];
  const severity = line.match(/severity[=:\s]+"?(\S+)"?/i)?.[1];
  const dn = line.match(/\bdn[=:\s]+"?([^"',\s]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cisco-aci",
    level: /major|critical/i.test(severity || "") ? "error" : /minor|warning/i.test(severity || "") ? "warn" : "info",
    category: "network",
    message: `${flt || "aci_event"} severity=${severity || ""} dn=${dn || ""}`,
    rawLine: line,
    parserUsed: "cisco-aci",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Commvault (enterprise backup)
//   Syslog/text: commvault|CommServe with jobId= status= operation= client=
// ══════════════════════════════════════════════════════════════════════════════
export function parseCommvault(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/commvault|CommServe|Commvault|CommCell/i.test(line)) return null;
  const jobId = line.match(/jobId[=:\s]+"?(\d+)/i)?.[1];
  const status = line.match(/status[=:\s]+"?(\S+)"?/i)?.[1];
  const client = line.match(/client[=:\s]+"?([^"',\s]+)/i)?.[1];
  const op = line.match(/operation[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /fail|error|killed|failed/i.test(status || line);
  return {
    timestamp: new Date(),
    source: "commvault",
    level: isFailure ? "error" : "info",
    category: "backup",
    message: `${op || "backup"} job=${jobId || ""} client=${client || ""} status=${status || ""}`,
    hostname: client,
    rawLine: line,
    parserUsed: "commvault",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Veritas NetBackup
//   Syslog/text: netbackup|NetBackup|nbpemreq with status=N client= policy=
// ══════════════════════════════════════════════════════════════════════════════
export function parseNetBackup(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/netbackup|NetBackup|nbpem|nbu\b/i.test(line)) return null;
  const status = line.match(/status[=:\s]+(\d+)/i)?.[1];
  const client = line.match(/client[=:\s]+"?([^"',\s]+)/i)?.[1];
  const policy = line.match(/policy[=:\s]+"?([^"',\s]+)/i)?.[1];
  const statusNum = parseInt(status || "0");
  return {
    timestamp: new Date(),
    source: "netbackup",
    level: statusNum > 0 ? (statusNum >= 20 ? "error" : "warn") : "info",
    category: "backup",
    message: `backup status=${statusNum} client=${client || ""} policy=${policy || ""}`,
    hostname: client,
    rawLine: line,
    parserUsed: "netbackup",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Webex / Teams meeting / collaboration audit
//   Syslog: webex|Webex with event_type= actor= target= action=
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoWebex(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bwebex\b|Webex|WEBEX|cisco.webex/i.test(line)) return null;
  const actor = line.match(/actor[=:\s]+"?([^"',\s]+)/i)?.[1];
  const evType = line.match(/event_type[=:\s]+"?([^"',\s]+)/i)?.[1];
  const target = line.match(/target[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:ip|ipAddress)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cisco-webex",
    level: /delete|remove|violation|blocked/i.test(evType || "") ? "warn" : "info",
    category: "application",
    message: `${evType || "event"} actor=${actor || ""} target=${target || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(actor),
    rawLine: line,
    parserUsed: "cisco-webex",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Zoom (video conferencing security events)
//   Text: zoom|Zoom with operation= user_id= account_id= action=
// ══════════════════════════════════════════════════════════════════════════════
export function parseZoom(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bzoom\b|Zoom|ZOOM/i.test(line)) return null;
  if (!/account_id=|user_id=|meeting_id=|operation=/i.test(line)) return null;
  const user = line.match(/user_?id[=:\s]+"?([^"',\s]+)/i)?.[1];
  const op = line.match(/operation[=:\s]+"?([^"',\s]+)/i)?.[1];
  const meeting = line.match(/meeting_id[=:\s]+"?([^"',\s]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "zoom",
    level: /delete|remove|terminated|violation/i.test(op || "") ? "warn" : "info",
    category: "application",
    message: `${op || "event"} user=${user || ""} meeting=${meeting || ""}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "zoom",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HashiCorp Nomad (workload orchestrator) audit log
//   Text: nomad|Nomad with EventType= Namespace= Job= Node= Stage=
// ══════════════════════════════════════════════════════════════════════════════
export function parseNomad(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bnomad\b|Nomad|NOMAD|hashicorp.nomad/i.test(line)) return null;
  if (!/EventType=|Namespace=|JobID=|Job\s*=/i.test(line)) return null;
  const evType = line.match(/EventType[=:\s]+"?([^"',\s]+)/i)?.[1];
  const job = line.match(/(?:JobID|Job)[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ns = line.match(/Namespace[=:\s]+"?([^"',\s]+)/i)?.[1];
  const stage = line.match(/Stage[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /error|fail|denied/i.test(evType || line);
  return {
    timestamp: new Date(),
    source: "nomad",
    level: isFailure ? "error" : "info",
    category: "devops",
    message: `${evType || "event"} job=${job || ""} ns=${ns || ""} stage=${stage || ""}`,
    rawLine: line,
    parserUsed: "nomad",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Stealthwatch / Secure Network Analytics
//   Text: stealthwatch|Stealthwatch|Cisco SNA with AlarmId= AlarmName= Subject=
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoSNA(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/stealthwatch|Stealthwatch|Cisco\s*SNA|SecureNetworkAnalytics/i.test(line)) return null;
  const alarm = line.match(/AlarmName[=:\s]+"?([^"'\n]+)"?/i)?.[1]?.trim();
  const subject = line.match(/Subject\s+IP\s+Address[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const severity = line.match(/Alarm\s*Severity[=:\s]+"?(\S+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cisco-sna",
    level: /High|Critical/i.test(severity || "") ? "error" : /Medium/i.test(severity || "") ? "warn" : "info",
    category: "network_detection",
    message: `${alarm || "alarm"} subject=${subject || ""} severity=${severity || ""}`,
    sourceIp: safeIp(subject),
    rawLine: line,
    parserUsed: "cisco-sna",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// BeyondTrust Remote Support (remote access audit — distinct from PAM)
//   Text: bomgar|BeyondTrust.*Remote with session_type= customer= username=
// ══════════════════════════════════════════════════════════════════════════════
export function parseBomgar(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/bomgar|Bomgar|BeyondTrust.*Remote\s*Support/i.test(line)) return null;
  const user = line.match(/(?:username|rep_username)[=:\s]+"?([^"',\s]+)/i)?.[1];
  const customer = line.match(/customer[=:\s]+"?([^"',\s]+)/i)?.[1];
  const evType = line.match(/event_type[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:ip_address|remote_ip)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "bomgar",
    // A denied/failed privileged-remote-access attempt is security-relevant → warn;
    // routine session lifecycle (started/terminated/closed) stays info. The old ternary
    // returned "info" on BOTH arms, so the test was inoperative and a denied access
    // event was tagged identically to a normal session.
    level: /denied|failed|blocked|unauthorized/i.test(evType || "") ? "warn" : "info",
    category: "privileged_access",
    message: `${evType || "session"} user=${user || ""} customer=${customer || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    rawLine: line,
    parserUsed: "bomgar",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Trellix (McAfee) Network Security Platform (NSP / IPS)
//   Text: trellix.nsp|McAfee IPS|NSP with AlertName= AttackId= SrcIP= DstIP=
// ══════════════════════════════════════════════════════════════════════════════
export function parseTrellixNSP(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/trellix.nsp|McAfee\s*IPS|McAfee\s*NSP|NetworkSecurityPlatform/i.test(line)) return null;
  const alertName = line.match(/AlertName[=:\s]+"?([^"'\n]+)"?/i)?.[1]?.trim();
  const srcIp = line.match(/SrcIP[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const dstIp = line.match(/DstIP[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const severity = line.match(/Severity[=:\s]+"?(\S+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "trellix-nsp",
    level: /High|Critical/i.test(severity || "") ? "error" : /Medium/i.test(severity || "") ? "warn" : "info",
    category: "ids",
    message: `${alertName || "alert"} src=${srcIp || ""} dst=${dstIp || ""} severity=${severity || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    rawLine: line,
    parserUsed: "trellix-nsp",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Zimperium zIPS / MTDS (mobile threat defense)
//   Text: zimperium|zIPS|MTDS with threat_name= device_id= severity=
// ══════════════════════════════════════════════════════════════════════════════
export function parseZimperium(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/zimperium|zIPS|MTDS|mobile\s*threat/i.test(line)) return null;
  const threat = line.match(/threat_name[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const device = line.match(/device_id[=:\s]+"?([^"',\s]+)/i)?.[1];
  const severity = line.match(/severity[=:\s]+"?(\S+)"?/i)?.[1];
  return {
    timestamp: new Date(),
    source: "zimperium",
    level: /high|critical/i.test(severity || "") ? "error" : /medium/i.test(severity || "") ? "warn" : "info",
    category: "mobile_security",
    message: `${threat || "threat"} device=${device || ""} severity=${severity || ""}`,
    rawLine: line,
    parserUsed: "zimperium",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Duo Mobile Push audit (text syslog from Duo)
//   Text: duo with eventType=auth result=ALLOW|DENY factor= username= ip=
// ══════════════════════════════════════════════════════════════════════════════
export function parseDuoText(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bduo\b|\bDuo\b/i.test(line)) return null;
  if (!/result=(?:ALLOW|DENY|FRAUD)|factor=|username=/i.test(line)) return null;
  const result = line.match(/result[=:\s]+"?(\S+)"?/i)?.[1];
  const factor = line.match(/factor[=:\s]+"?([^"',\s]+)/i)?.[1];
  const user = line.match(/username[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:ip|access_device_ip)[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const isFailure = /DENY|FRAUD/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "duo",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${result || "auth"} user=${user || ""} factor=${factor || ""} ip=${ip || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "duo",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto NGFW Auth (RADIUS/LDAP auth events — separate from traffic/threat)
//   Syslog CSV: type=AUTH fields with authnam= user= authprof= srcIP=
// ══════════════════════════════════════════════════════════════════════════════
export function parsePaloAltoAuth(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes(",AUTH,") && !line.includes(",USERID,")) return null;
  if (!/PANOS|PAN-OS|vsys\d+/i.test(line) && !/\d+,\d{4}[\/-]\d{2}[\/-]\d{2}.*?,\w+,(?:AUTH|USERID),/i.test(line)) return null;
  const fields = parseCsvLine(line);
  if (fields.length < 10) return null;
  // PAN-OS AUTH CSV (with syslog prefix offset by 1):
  // [0]=ts+version, [1]=receive_time, [2]=serial, [3]=AUTH, [7]=src_ip, [9]=user, [11]=description, [12]=result
  const user = fields[9] || fields[5] || fields[6] || "";
  const srcIp = fields[7] || fields[3] || "";
  const desc = fields[11] || "";
  const result = fields[12] || fields[8] || "";
  const isFailure = /fail|denied/i.test(result) || /fail|denied|invalid/i.test(desc);
  return {
    timestamp: fields[1] ? vendorTime(fields[1]) : new Date(),
    source: "paloalto",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${isFailure ? "auth_failure" : "auth_success"} user=${user} src=${srcIp}${desc ? ` desc="${desc}"` : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "paloalto-auth",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Juniper Mist (cloud-managed WiFi / SD-WAN)
//   Syslog: mist|MistSystems with site_name= ap_mac= event_type= client_mac=
// ══════════════════════════════════════════════════════════════════════════════
export function parseJuniperMist(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bmist\b|MistSystems|juniper.mist/i.test(line)) return null;
  if (!/site_name=|ap_mac=|event_type=/i.test(line)) return null;
  const evType = line.match(/event_type[=:\s]+"?([^"',\s]+)/i)?.[1];
  const client = line.match(/client_mac[=:\s]+"?([^"',\s]+)/i)?.[1];
  const site = line.match(/site_name[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ap = line.match(/ap_mac[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /fail|denied|disconnect|deauth/i.test(evType || line);
  return {
    timestamp: new Date(),
    source: "juniper-mist",
    level: isFailure ? "warn" : "info",
    category: "network",
    message: `${evType || "event"} site=${site || ""} ap=${ap || ""} client=${client || ""}`,
    rawLine: line,
    parserUsed: "juniper-mist",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Rapid7 InsightConnect (SOAR — separate from InsightIDR SIEM)
//   Text: insightconnect|InsightConnect with workflow= step= status= error=
// ══════════════════════════════════════════════════════════════════════════════
export function parseInsightConnect(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/insightconnect|InsightConnect|rapid7.*soar/i.test(line)) return null;
  const workflow = line.match(/workflow[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const status = line.match(/status[=:\s]+"?(\S+)"?/i)?.[1];
  const step = line.match(/step[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /fail|error|exception/i.test(status || line);
  return {
    timestamp: new Date(),
    source: "insightconnect",
    level: isFailure ? "error" : "info",
    category: "soar",
    message: `${status || "event"} workflow=${workflow || ""} step=${step || ""}`,
    rawLine: line,
    parserUsed: "insightconnect",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Forescout (NAC / device visibility platform)
//   Syslog: forescout|CounterACT|CounterAct with action= policy= host= ip=
// ══════════════════════════════════════════════════════════════════════════════
export function parseForescout(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/forescout|Forescout|CounterACT|counteract/i.test(line)) return null;
  // Explicit `=`/`:` only. The `\s` in these separator classes meant a bare
  // space counted, so ordinary prose containing "host" or "policy" handed over
  // its next word — the same trap the SAP parser had.
  const ip = line.match(/\bip\s*[=:]\s*"?([0-9a-fA-F.:]+)/i)?.[1];
  const hostRaw = line.match(/\bhost\s*[=:]\s*"?([^"',\s]+)/i)?.[1];
  // CounterACT writes the endpoint's ADDRESS under `Host=`, so an IP was
  // landing in the hostname column while `sourceIp` stayed empty — the two
  // fields inverted, and the message rendered a bare `ip=` next to it.
  const hostIsIp = hostRaw !== undefined && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostRaw);
  const host = hostIsIp ? undefined : hostRaw;
  // `[^"',\s]+` stopped at the space INSIDE the quoted value, so
  // `Action="Assign to VLAN"` came back as "Assign" — a truncated verdict that
  // no vocabulary recognises. Read the quoted form whole.
  const action = line.match(/\baction\s*[=:]\s*"([^"]{1,64})"/i)?.[1]
    ?? line.match(/\baction\s*[=:]\s*([^"',\s]+)/i)?.[1];
  const policy = _kvq(line, "policy")
    ?? _kvq(line, "policy")?.trim();
  // The RULE is why the policy matched — "Antivirus Not Running" — and it was
  // dropped, so every match under one policy read identically.
  const rule = _kvq(line, "rule");
  const fsUser = line.match(/\buser\s*[=:]\s*"?([^"',\s]{1,128})/i)?.[1];
  const segment = line.match(/\bsegment\s*[=:]\s*"([^"]{1,128})"/i)?.[1];
  // Reassigning a non-compliant endpoint to a remediation VLAN IS an
  // enforcement action; only the explicit block words were being counted.
  const isBlocked = /block|isolate|quarantine|deny|assign to vlan|restrict/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "forescout",
    level: isBlocked ? "warn" : "info",
    category: "nac",
    // Only what the record carried — this used to append `host= ip= policy=`
    // whether or not any of them was known.
    message: [action || "event",
              rule ? `rule="${rule}"` : "",
              policy ? `policy="${policy}"` : "",
              host ? `host=${host}` : "",
              ip ?? (hostIsIp ? hostRaw : undefined) ? `ip=${ip ?? hostRaw}` : "",
              fsUser ? `user=${fsUser}` : "",
              segment ? `segment=${segment}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(ip ?? (hostIsIp ? hostRaw : undefined)),
    hostname: host,
    user: safeUser(fsUser),
    action: action?.toLowerCase(),
    fields: {
      ...(rule ? { ruleName: rule.slice(0, 200) } : {}),
      ...(policy ? { policyName: policy.slice(0, 200) } : {}),
      ...(segment ? { site: segment.slice(0, 128) } : {}),
    },
    rawLine: line,
    parserUsed: "forescout",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Global Protect VPN
//   Syslog: GlobalProtect/globalprotect with user= ip= action= reason=
// ══════════════════════════════════════════════════════════════════════════════
export function parseGlobalProtect(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/GlobalProtect|global.protect|GLOBALPROTECT/i.test(line)) return null;
  // PAN-OS GLOBALPROTECT CSV log (Type column = GLOBALPROTECT):
  //   ...,serial,GLOBALPROTECT,subtype,...,vsys,event_id,stage,...,
  //   source_user(12),region,public_ip / private_ip columns,...,status
  if (line.includes(",GLOBALPROTECT,")) {
    const f = line.split(",");
    if (f.length >= 20) {
      const csvUser = f[12] || undefined;
      // The client's public IP is the first real address in the IP column
      // group (the private/tunnel column can be 0.0.0.0 on auth failures).
      const csvIp = f.slice(13, 18).find(v => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(v) && v !== "0.0.0.0");
      const status = f.find(v => v === "success" || v === "failure");
      const eventId = f[8] || undefined;
      return {
        timestamp: f[1] ? vendorTime(f[1]) : new Date(),
        source: "globalprotect",
        level: status === "failure" ? "warn" : "info",
        category: "vpn",
        message: `${eventId || "gp_event"} user=${csvUser || ""} ip=${csvIp || ""} status=${status || ""}`,
        sourceIp: safeIp(csvIp),
        user: safeUser(csvUser),
        // The stage of the event with its outcome — a failed gateway or portal
        // authentication is a failed LOGIN. The bare status ("failure") said
        // nothing about what failed, and no login rule reads it.
        action: status === "failure" && /auth|login|connect/i.test(`${eventId ?? ""} ${f[9] ?? ""}`) ? "login_failed"
          : status === "success" && /auth|login/i.test(`${eventId ?? ""} ${f[9] ?? ""}`) ? "login"
          : status || eventId,
        ...(status ? { fields: { outcome: status, ...(eventId ? { gpEvent: eventId } : {}), ...(f[14] ? { clientHost: f[14].slice(0, 255) } : {}) } } : {}),
        rawLine: line,
        parserUsed: "globalprotect",
      };
    }
  }
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:src|client)[_\s]?ip[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const reason = line.match(/reason[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const isFailure = /fail|error|denied|disconnect/i.test(action || reason || "");
  return {
    timestamp: new Date(),
    source: "globalprotect",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `${action || "vpn"} user=${user || ""} ip=${ip || ""} reason=${reason || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "globalprotect",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Ivanti Pulse Connect Secure extra events (supplemental to parsePulseSecure)
//   Distinct syslog that includes policy compliance events
// ══════════════════════════════════════════════════════════════════════════════
export function parseIvantiVPN(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ivanti.*(?:vpn|connect|pulse)|Ivanti\s*Connect/i.test(line)) return null;
  if (/pulse\s*secure|PulseSecure/i.test(line)) return null; // handled by parsePulseSecure
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const ip = line.match(/(?:client|src)[_\s]?ip[=:\s]+"?([0-9a-fA-F.:]+)/i)?.[1];
  const event = line.match(/event[=:\s]+"?([^"',\n]+)"?/i)?.[1]?.trim();
  const isFailure = /fail|denied|error/i.test(event || line);
  return {
    timestamp: new Date(),
    source: "ivanti-vpn",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `${event || "vpn_event"} user=${user || ""} ip=${ip || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "ivanti-vpn",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Broadcom / CA PAM (Privileged Access Manager)
//   Text: broadcom.pam|CA PAM|CyberArk.CA with user= session= target= action=
// ══════════════════════════════════════════════════════════════════════════════
export function parseBroadcomPAM(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/broadcom.*pam|CA\s*PAM|CA\s*Privileged\s*Access|CAPAM/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const target = line.match(/target[=:\s]+"?([^"',\s]+)/i)?.[1];
  const session = line.match(/session[=:\s]+"?([^"',\s]+)/i)?.[1];
  const action = line.match(/action[=:\s]+"?(\S+)"?/i)?.[1];
  const isFailure = /fail|denied|error/i.test(action || line);
  return {
    timestamp: new Date(),
    source: "broadcom-pam",
    level: isFailure ? "warn" : "info",
    category: "privileged_access",
    message: `${action || "pam_event"} user=${user || ""} target=${target || ""} session=${session || ""}`,
    user: safeUser(user),
    hostname: target,
    rawLine: line,
    parserUsed: "broadcom-pam",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Centrify / Delinea Server Suite (privilege elevation on Linux/Unix)
//   Syslog: centrify|dzdo|dzsh with user= command= host= role=
// ══════════════════════════════════════════════════════════════════════════════
export function parseCentrify(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/centrify|Centrify|dzdo|dzsh|delinea.*server/i.test(line)) return null;
  const user = line.match(/user[=:\s]+"?([^"',\s]+)/i)?.[1];
  const cmd = line.match(/command[=:\s]+"?([^"'\n]{1,200})/i)?.[1];
  const host = line.match(/host[=:\s]+"?([^"',\s]+)/i)?.[1];
  const role = line.match(/role[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /fail|denied|error/i.test(line);
  return {
    timestamp: new Date(),
    source: "centrify",
    level: isFailure ? "warn" : "info",
    category: "privileged_access",
    message: `${isFailure ? "privilege_deny" : "privilege_use"} user=${user || ""} cmd=${cmd || ""} host=${host || ""} role=${role || ""}`,
    user: safeUser(user),
    hostname: host,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "centrify",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco CSR 1000V / ISR (enterprise router IOS-XE)
//   Syslog: %IPSEC-|%CRYPTO-|%OSPF-|%BGP- with IOS-XE router-specific codes
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoIosXE(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/%(?:IPSEC|CRYPTO|BGP|OSPF|EIGRP|MPLS|QOS|PLATFORM|CPPOSLIB|RP_SPA)-/i.test(line)) return null;
  if (/%CISCO|%ASA|%FTD|%NXOS/i.test(line)) return null; // handled by other parsers
  const m = line.match(/%([A-Z0-9_]+)-([A-Z0-9_]+)-([A-Z0-9_]+):\s*(.*)/);
  if (!m) return null;
  const facility = m[1];
  // `parseInt(m[2]) || 6` coerced severity 0 (Emergency) to 6 (info) because 0 is
  // falsy — so %…-0-… messages were logged at "info" instead of "error".
  const sevParsed = parseInt(m[2], 10);
  const sevNum = Number.isFinite(sevParsed) ? sevParsed : 6;
  const msgId = m[3];
  const msg = m[4] || "";
  return {
    timestamp: new Date(),
    source: "cisco-ios-xe",
    level: sevNum <= 2 ? "error" : sevNum <= 4 ? "warn" : "info",
    category: "network",
    message: `${facility}-${m[2]}-${msgId}: ${msg.substring(0, 250)}`,
    rawLine: line,
    parserUsed: "cisco-ios-xe",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Juniper SRX (additional patterns — complements existing parseJuniper)
//   Syslog: SRX-specific flows with RT_FLOW_SESSION_CREATE/CLOSE and policy names
// ══════════════════════════════════════════════════════════════════════════════
export function parseJuniperSRX(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/RT_FLOW_SESSION|SRX\d+|JUNOS_RT/i.test(line)) return null;
  const m = line.match(/session\s+created.*src=([0-9.]+)\/(\d+)->dst=([0-9.]+)\/(\d+).*service=(\S+)/i)
    || line.match(/session\s+closed.*src=([0-9.]+)\/(\d+)->dst=([0-9.]+)\/(\d+)/i);
  // RT_IDP attack tuple: "<45.1.2.3/40011->10.0.0.1/80> for TCP protocol";
  // RT_SCREEN events: "Screen: TCP SYN flood! source: 1.2.3.4, destination:
  // 5.6.7.8, ... action: drop".
  const idp = line.match(/<([0-9.]+)\/(\d+)->([0-9.]+)\/(\d+)>/);
  const screenSrc = line.match(/\bsource:\s*([0-9.]+)/i)?.[1];
  const screenDst = line.match(/\bdestination:\s*([0-9.]+)/i)?.[1];
  const actionAttr = line.match(/\baction[=:]\s*"?([A-Za-z_-]+)/i)?.[1]?.toLowerCase();
  const action = actionAttr ?? (/closed|denied|DENY/i.test(line) ? "deny" : "allow");
  const srcIp = m?.[1] || idp?.[1] || screenSrc || line.match(/(?:src-ip|src)=([0-9.]+)/)?.[1];
  const dstIp = m?.[3] || idp?.[3] || screenDst || line.match(/(?:dst-ip|dst)=([0-9.]+)/)?.[1];
  const srcPort = m?.[2] || idp?.[2];
  const dstPort = m?.[4] || idp?.[4];
  const proto = line.match(/proto=(\S+)/i)?.[1]
    ?? line.match(/\bfor\s+(TCP|UDP|ICMP)\s+protocol/i)?.[1]?.toLowerCase()
    ?? line.match(/RT_SCREEN_(TCP|UDP|ICMP|IP)/i)?.[1]?.toLowerCase();
  // An RT_IDP attack log is NOT a flow record, and it was rendered as one:
  // "HTTP:SQL:INJECTION dropped, threat-severity=HIGH" came out as
  // `flow_close 45.146.164.110:40011->10.30.1.100:80 proto=tcp` — the attack
  // name, the IPS verdict and the severity all gone, and the event graded
  // `info` because nothing read `threat-severity`. Juniper HYPHENATES it, so a
  // `severity=` matcher never sees it. An IDP attack log is the highest-value
  // event an SRX produces; filed as a routine flow close it is invisible.
  // Stump Industries, LLC
  const idpAttack = line.match(/\bname=([A-Za-z0-9:._-]+)/)?.[1];
  const threatSev = line.match(/\bthreat-severity=([A-Za-z]+)/i)?.[1];
  const isIdp = /RT_IDP|IDP_ATTACK_LOG_EVENT/i.test(line);
  const sevLevel: "error" | "warn" | "info" | undefined = threatSev
    ? (/CRITICAL|HIGH/i.test(threatSev) ? "error" : /MEDIUM/i.test(threatSev) ? "warn" : "info")
    : undefined;
  return {
    timestamp: extractTimestamp(line),
    source: "juniper-srx",
    level: sevLevel ?? (action === "deny" || action === "drop" ? "warn" : "info"),
    category: isIdp ? "ids" : "firewall",
    message: isIdp
      ? `IDP ${idpAttack ?? "attack"} ${action}${threatSev ? ` threat-severity=${threatSev}` : ""} `
        + `${srcIp}:${srcPort || ""}->${dstIp}:${dstPort || ""} proto=${proto || ""}`
      : `${/CREATE/i.test(line) ? "flow_create" : "flow_close"} ${srcIp}:${srcPort || ""}->${dstIp}:${dstPort || ""} proto=${proto || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(dstPort) : undefined),
    protocol: safeProto(proto),
    action: action,
    rawLine: line,
    parserUsed: "juniper-srx",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// AWS ELB / ALB Access Logs (text format)
//   Space-separated: type timestamp elb client:port target:port request
// ══════════════════════════════════════════════════════════════════════════════
export function parseAWSELB(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // ALB format starts with type (http, https, h2, ws, wss, grpcs)
  if (!/^(?:http|https|h2|ws|wss|grpcs)\s+\d{4}-\d{2}-\d{2}T/i.test(line)) return null;
  const fields = line.split(" ");
  if (fields.length < 12) return null;
  const ts = fields[1];
  const clientPort = fields[3] || "";
  const clientIp = clientPort.split(":")[0];
  // ALB access-log positional layout: [5] request_processing_time,
  // [6] target_processing_time, [7] response_processing_time, [8] elb_status_code,
  // [9] target_status_code, [10] received_bytes, [11] sent_bytes, [12..] "METHOD url proto".
  // The status/request were read from [7] (a processing-time float → parseInt→0→200)
  // and [11] (sent_bytes), so every ALB 4xx/5xx was mis-labeled info/allow and the
  // method/URL were garbage. Read elb_status_code from [8] and the request from the
  // quoted field (starts with an uppercase HTTP method, so it won't match the
  // lowercase user-agent quote).
  const status = parseInt(fields[8]) || 200;
  const request = line.match(/"([A-Z]+\s+[^"]*)"/)?.[1] || "";
  const method = request.split(" ")[0] || "GET";
  const url = request.split(" ")[1] || "";
  return {
    timestamp: vendorTime(ts),
    source: "aws-elb",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "webserver",
    message: `${method} ${url} ${status}`,
    sourceIp: safeIp(clientIp),
    protocol: "http",
    action: status >= 400 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "aws-elb",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// CloudWatch Logs (AWS Lambda / ECS / EC2 structured logs)
//   Text: JSON-like structured CloudWatch events with logGroup logStream
// ══════════════════════════════════════════════════════════════════════════════
export function parseCloudWatchText(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/CloudWatch|cloudwatch|logGroup|LogGroup/i.test(line)) return null;
  if (!/logStream|LogStream|RequestId/i.test(line)) return null;
  const level = line.match(/\b(ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE|FATAL|CRITICAL)\b/i)?.[1] || "info";
  const requestId = line.match(/RequestId[=:\s]+([a-f0-9-]{36})/i)?.[1];
  const logGroup = line.match(/logGroup[=:\s]+"?([^"',\s]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cloudwatch",
    level: normalizeLevel(level),
    category: "cloud",
    message: `${logGroup ? `[${logGroup}] ` : ""}${line.substring(0, 250)}`,
    rawLine: line,
    parserUsed: "cloudwatch",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HashiCorp Packer (image build audit)
//   Text: packer|Packer with --| arrow prefix, Build 'builder' finished|failed
// ══════════════════════════════════════════════════════════════════════════════
export function parsePacker(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bpacker\b|Packer|hashicorp.packer/i.test(line)) return null;
  if (!/Build|build|artifact|image/i.test(line)) return null;
  const build = line.match(/Build '([^']+)'/)?.[1] || line.match(/Build[=:\s]+"?([^"',\s]+)/i)?.[1];
  const isFailure = /failed|error|FAILED/i.test(line);
  return {
    timestamp: new Date(),
    source: "packer",
    level: isFailure ? "error" : "info",
    category: "devops",
    message: `${isFailure ? "build_failure" : "build_event"} build=${build || ""}: ${line.substring(0, 200)}`,
    rawLine: line,
    parserUsed: "packer",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Datadog Agent (internal agent logs — separate from Datadog security signals)
//   Text: datadog.agent with level= msg= component= source=
// ══════════════════════════════════════════════════════════════════════════════
export function parseDatadogAgent(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/datadog.agent|datadog-agent|ddagent|dd.agent/i.test(line)) return null;
  const level = line.match(/level[=:\s]+"?(\S+)"?/i)?.[1] || line.match(/\b(ERROR|WARN|INFO|DEBUG)\b/i)?.[1] || "info";
  const msg = line.match(/msg[=:\s]+"?([^"'\n]+)"?/i)?.[1];
  const component = line.match(/component[=:\s]+"?([^"',\s]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "datadog-agent",
    level: normalizeLevel(level),
    category: "monitoring",
    message: (component ? `[${component}] ` : "") + (msg || line.substring(0, 200)),
    rawLine: line,
    parserUsed: "datadog-agent",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache Hadoop HDFS / YARN security events
//   Text: HDFS/NameNode/DataNode/ResourceManager Java logs with security events
// ══════════════════════════════════════════════════════════════════════════════
export function parseHadoop(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/hadoop|HDFS|NameNode|DataNode|ResourceManager|YARN|MapReduce/i.test(line)) return null;
  if (!/org\.apache\.hadoop/i.test(line) && !/\b(HDFS|YARN|MR)\b/i.test(line)) return null;
  const m = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+(ERROR|WARN(?:ING)?|INFO|DEBUG)\s+(\S+)\s+(.*)/i);
  if (!m) return null;
  return {
    timestamp: vendorTime(m[1].replace(",", ".")),
    source: "hadoop",
    level: normalizeLevel(m[2]),
    category: "application",
    message: `[${m[3]}] ${m[4].substring(0, 250)}`,
    rawLine: line,
    parserUsed: "hadoop",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache Spark security / audit
//   Text: SparkContext|SparkSession with WARN/ERROR + org.apache.spark
// ══════════════════════════════════════════════════════════════════════════════
export function parseSpark(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bspark\b|SparkContext|SparkSession|org\.apache\.spark/i.test(line)) return null;
  const m = line.match(/(\d{2}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(ERROR|WARN(?:ING)?|INFO|DEBUG)\s+(.*)/i);
  if (!m) return null;
  return {
    timestamp: vendorTime(m[1]),
    source: "spark",
    level: normalizeLevel(m[2]),
    category: "application",
    message: m[3].substring(0, 300),
    rawLine: line,
    parserUsed: "spark",
  };
}

// ── JSON-only new parsers (called from parseJSON) ─────────────────────────────

// ══════════════════════════════════════════════════════════════════════════════
// HashiCorp Vault Audit Log
//    { "time": "...", "type": "request|response", "auth": {}, "request": { "operation": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseVaultAudit(obj: any): NormalizedLog | null {
  if (!obj?.request?.operation || !["request", "response"].includes(obj.type)) return null;
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "vault",
    level: obj.error ? "warn" : "info",
    category: "iam",
    // The refusal reached `action` and `level` but never the MESSAGE, so a
    // denied read of secret/data/prod/db/master rendered the same sentence as
    // the successful one. Anyone reading the message — an analyst triaging, a
    // rule keying on text — could not tell the two apart.
    message: [`Vault ${obj.type}:`, obj.request.operation, obj.request?.path || "",
              obj.error ? `DENIED (${String(obj.error).replace(/\s+/g, " ").trim().slice(0, 80)})` : "",
              Array.isArray(obj.auth?.token_policies) && obj.auth.token_policies.length
                ? `policies=${obj.auth.token_policies.slice(0, 5).join(",")}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.request?.remote_address),
    // Same defect: a Vault read of secret/data/prod/db that was DENIED reported
    // `action: "read"`, exactly like the one that succeeded. Vault states the
    // refusal in `error`, which no generic extractor reads.
    action: obj.error
      ? (/permission denied|forbidden|unauthorized/i.test(String(obj.error)) ? "block" : "fail")
      : obj.request?.operation,
    fields: { operation: String(obj.request?.operation ?? ""), outcome: obj.error ? "failure" : "success" },
    // `display_name` is the AUTH METHOD for token auth — literally the string
    // "token" — not an identity, so every token-authenticated Vault operation
    // collapsed onto one synthetic principal in UEBA and entity search. Prefer a
    // real identity, and fall back to display_name only when it names someone.
    user: safeUser(obj.auth?.metadata?.username || obj.auth?.metadata?.role
      || (obj.auth?.display_name && !/^(?:token|approle|cert|userpass|ldap|aws|kubernetes|jwt|oidc)$/i.test(String(obj.auth.display_name))
          ? obj.auth.display_name : undefined)
      || obj.auth?.entity_id),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "vault",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Traefik Access Log (JSON mode)
//    { "RouterName": "...", "RequestAddr": "...", "DownstreamStatus": 200 }
// ══════════════════════════════════════════════════════════════════════════════
export function parseTraefik(obj: any): NormalizedLog | null {
  // Two shapes: the access-log JSON (RouterName/entryPointName + RequestAddr/
  // RequestPath) and the zerolog application log ({"level","time","msg",
  // "entryPointName","routerName","ClientAddr":"ip:port"}).
  const hasRouter = obj?.RouterName || obj?.routerName || obj?.entryPointName;
  if (!hasRouter || (!obj?.RequestAddr && !obj?.RequestPath && !obj?.ClientAddr)) return null;
  const clientAddr = typeof obj.ClientAddr === "string" ? obj.ClientAddr.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/) : null;
  const status = obj.DownstreamStatus || obj.downstream_status_code || 0;
  const lvl = String(obj.level || "").toLowerCase();
  return {
    timestamp: obj.time || obj.StartUTC ? vendorTime(obj.time || obj.StartUTC) : new Date(),
    source: "traefik",
    level: status >= 500 || lvl === "error" || lvl === "fatal" ? "error"
         : status >= 400 || lvl === "warn" ? "warn" : "info",
    category: "webserver",
    message: obj.RequestAddr || obj.RequestPath
      ? `${obj.RequestMethod || "GET"} ${obj.RequestAddr || obj.RequestPath} → ${status}`
      : `${obj.msg || "traefik event"} router=${obj.routerName || obj.RouterName || ""} entryPoint=${obj.entryPointName || ""}`,
    sourceIp: safeIp(obj.ClientHost || clientAddr?.[1]),
    port: safePort(clientAddr?.[2]),
    protocol: "http",
    action: status >= 400 ? "deny" : "allow",
    user: safeUser(obj.ClientUsername),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "traefik",
  };
}

// ── Batch 20 text parsers ─────────────────────────────────────────────────────

// Infoblox NIOS DNS/DHCP/IPAM syslog
//   named[pid]: client <ip>#<port> (<query>): query: <name> IN A NOERROR
//   dhcpd[pid]: DHCPACK on <ip> to <mac> via <iface>
export function parseInfobloxNIOS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/infoblox|NIOS|named|dhcpd/i.test(line)) return null;
  if (!/client\s+\S+#\d+|DHCPACK|DHCPREQUEST|DHCPOFFER|DHCPNAK|query:|RPZ|SERVFAIL|NXDOMAIN/i.test(line)) return null;
  const clientIp = line.match(/client\s+([\d.]+)#\d+/)?.[1] || line.match(/\bto\s+([\d.]+)\b/)?.[1];
  const mac = line.match(/\b([0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2})\b/i)?.[1];
  const query = line.match(/query:\s+(\S+)\s+IN/)?.[1] || line.match(/\(([^)]+)\):\s+query:/)?.[1];
  // Those five are DNS RESPONSE CODES, and BIND does not use one when access
  // control is what stopped the query — it writes the plain English word:
  // `client 203.0.113.222#41002: query (cache) 'isc.org/A/IN' denied`. So the
  // one shape here that is a security control firing, rather than a lookup that
  // merely failed, was the shape this test could not see, and the record
  // reached the verdict column as `allow`. A denied query reported as allowed
  // is the wrong direction to be wrong in: it is invisible to "what was
  // blocked", and an analyst reading the event concludes the lookup succeeded.
  // The same wording covers the other refusals BIND spells out — `zone transfer
  // … denied`, `update … denied` on dynamic DNS.
  const isError = /SERVFAIL|NXDOMAIN|REFUSED|FORMERR|RPZ QNAME|\bdenied\b/i.test(line);
  return {
    timestamp: new Date(),
    source: "infoblox",
    level: isError ? "warn" : "info",
    category: /named|query|DNS/i.test(line) ? "dns" : "network",
    message: `[Infoblox NIOS] ${line.substring(0, 300)}`,
    sourceIp: safeIp(clientIp),
    hostname: mac,
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "infoblox-nios",
  };
}

// PowerDNS Authoritative / Recursor syslog
//   pdns_server[pid]: Remote X.X.X.X wants 'name'/A: allowed|denied
//   pdns_recursor: question for 'name' from X.X.X.X
export function parsePowerDNS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/pdns_server|pdns_recursor|PowerDNS/i.test(line)) return null;
  const remoteIp = line.match(/Remote\s+([\d.a-f:]+)/i)?.[1] || line.match(/from\s+([\d.a-f:]+)/i)?.[1];
  const name = line.match(/wants\s+'([^']+)'/)?.[1] || line.match(/question for\s+'([^']+)'/)?.[1];
  const isDenied = /denied|blocked|refused/i.test(line);
  return {
    timestamp: new Date(),
    source: "powerdns",
    level: isDenied ? "warn" : "info",
    category: "dns",
    message: `[PowerDNS] ${line.substring(0, 300)}`,
    sourceIp: safeIp(remoteIp),
    // The host is the resolver that wrote the line. This used to be the QUERIED
    // name with its type still attached ("c2.badsite.example|A"), which put a
    // domain an attacker chose into the column assets are looked up by.
    hostname: line.match(/^(?:<\d+>)?\w{3}\s+\d{1,2}\s[\d:]{8}\s(\S+)\s/)?.[1],
    action: isDenied ? "deny" : "allow",
    ...(name ? { fields: { dnsQuery: name.split("|")[0].replace(/\.$/, "").slice(0, 253), ...(name.includes("|") ? { dnsQueryType: name.split("|")[1].slice(0, 16) } : {}) } } : {}),
    rawLine: line,
    parserUsed: "powerdns",
  };
}

// ISC BIND named syslog
//   named[pid]: client @0x... 1.2.3.4#53 (example.com): query (cache) 'example.com/A/IN' denied
//   named[pid]: zone example.com/IN: loaded serial 2024010101
export function parseBINDNamed(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bnamed\[/i.test(line)) return null;
  if (!/query|zone|transfer|AXFR|IXFR|SERVFAIL|NXDOMAIN|denied|loading|loaded/i.test(line)) return null;
  const clientIp = line.match(/\b([\d.]+)#\d+\s+\(/)?.[1] || line.match(/from\s+([\d.]+)/)?.[1];
  const zone = line.match(/zone\s+([^\s/]+)/)?.[1];
  const isDenied = /denied|refused|SERVFAIL/i.test(line);
  return {
    timestamp: new Date(),
    source: "bind-named",
    level: isDenied ? "warn" : "info",
    category: "dns",
    message: `[BIND named] ${line.substring(0, 300)}`,
    sourceIp: safeIp(clientIp),
    // A DNS ZONE is not the host that emitted the record. `zone example.com/IN:
    // transfer … failed` was filed under hostname `example.com`, so the name
    // server itself — `ns1`, in the syslog header of that very line — never
    // appeared in the column that groups by asset, and `example.com` appeared
    // there as though it were a machine in the estate. The zone is the OBJECT
    // the event is about, which has its own canonical home; leaving hostname
    // unset lets parseLogLine read the header.
    ...(zone ? { fields: { targetObject: zone.slice(0, 253) } } : {}),
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "bind-named",
  };
}

// Symantec / Blue Coat ProxySG access log (ELFF/W3C format)
//   date time ip-address cs-username cs-auth-group cs-method cs-uri-stem sc-status cs-bytes sc-bytes s-action
export function parseBlueCoatProxySG(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Gate ONLY on tokens unambiguous to Blue Coat ProxySG. Uppercase DENIED /
  // OBSERVED are NOT proxy-specific — AppArmor ("apparmor=DENIED"), SELinux AVC
  // and firewalls all emit them, so gating on them misattributed those logs to
  // Blue Coat. PROXIED / TCP_MISS / TCP_HIT / TCP_TUNNEL / TUNNELED and the
  // explicit product markers are distinctive; a Blue Coat DENIED/OBSERVED line
  // always also carries one of those (and DENIED/OBSERVED stay in the action
  // extraction below).
  // `TCP_<CODE>` is the proxy cache-result family (TCP_MISS/HIT/DENIED/TUNNEL/
  // NC_MISS/REFRESH_HIT…) — distinctive to proxy access logs; apparmor/selinux/
  // firewalls don't emit it.
  if (!/bluecoat|ProxySG|proxy_log|\bPROXIED\b|\bTUNNELED\b|\bTCP_[A-Z]/.test(line)) return null;
  // ProxySG's default bcreportermain_v1 layout is POSITIONAL ELFF, and none of it
  // was read: the URL was hunted for with /\s(https?:\/\/\S+)/, which cannot match
  // because ELFF splits the URL across cs-uri-scheme / cs-host / cs-uri-port /
  // cs-uri-path / cs-uri-query. The status, the method and the entire request path
  // and QUERY STRING were dropped, and the verdict came from a keyword scan that
  // matched "OBSERVED" — a monitoring disposition, not a decision — so a 403
  // TCP_DENIED malware download was recorded as an allowed, informational request,
  // byte-identical to a 200. sc-filter-result is the real verdict.
  //   0 date 1 time 2 time-taken 3 c-ip 4 cs-username 5 cs-auth-group
  //   6 x-exception-id 7 sc-filter-result 8 cs-categories 9 cs(Referer)
  //   10 sc-status 11 s-action 12 cs-method 13 rs(Content-Type)
  //   14 cs-uri-scheme 15 cs-host 16 cs-uri-port 17 cs-uri-path 18 cs-uri-query
  //   19 cs-uri-extension 20 cs(User-Agent) 21 s-ip 22 sc-bytes 23 cs-bytes
  const elff = (() => {
    const out: string[] = [];
    let cur = "", q = false;
    for (const ch of line) {
      if (ch === '"') { q = !q; continue; }
      if (ch === " " && !q) { if (cur !== "") { out.push(cur); cur = ""; } continue; }
      cur += ch;
    }
    if (cur !== "") out.push(cur);
    return out.length >= 20 && /^\d{4}-\d{2}-\d{2}$/.test(out[0]) && /^\d{2}:\d{2}:\d{2}$/.test(out[1])
      ? out : null;
  })();
  const parts = line.split(/\s+/);
  const filterResult = elff?.[7];
  const sAction = elff?.[11];
  const bcStatus = elff?.[10];
  const bcMethod = elff?.[12];
  const action = filterResult || sAction
    || line.match(/\b(PROXIED|TCP_MISS|TCP_HIT|TCP_TUNNEL|DENIED|OBSERVED|TUNNELED)\b/i)?.[1];
  const clientIp = elff?.[3] ?? parts.find(p => /^\d+\.\d+\.\d+\.\d+$/.test(p));
  // Rebuild the request from its columns — the query string is where web-attack
  // rules match SQLi / XSS / traversal, and it was never present at all.
  // ProxySG writes cs-uri-query WITH its leading "?"; adding one gave "/gate.php??id=1".
  const uriQuery = elff?.[18] && elff[18] !== "-" ? (elff[18].startsWith("?") ? elff[18] : `?${elff[18]}`) : "";
  const url = elff
    ? `${elff[14] && elff[14] !== "-" ? elff[14] + "://" : ""}${elff[15] ?? ""}${elff[17] ?? ""}${uriQuery}`
    : (line.match(/\s(https?:\/\/\S+)/)?.[1] || line.match(/\s(\S+\.\S+\/\S*)\s/)?.[1]);
  const bcStatusNum = bcStatus ? parseInt(bcStatus, 10) : NaN;
  // OBSERVED is a monitoring disposition, not an allow.
  const isDenied = /denied|blocked|deny/i.test(`${filterResult ?? ""} ${sAction ?? ""}`)
    || bcStatusNum === 403 || bcStatusNum === 407;
  return {
    timestamp: new Date(),
    source: "bluecoat-proxysg",
    level: isDenied ? "warn" : Number.isFinite(bcStatusNum) && bcStatusNum >= 500 ? "warn" : "info",
    category: "proxy",
    message: [`[ProxySG]`, bcMethod || "", url || "",
              bcStatus ? `status=${bcStatus}` : "",
              filterResult ? `filter=${filterResult}` : "",
              sAction && sAction !== filterResult ? `cache=${sAction}` : "",
              elff?.[8] && elff[8] !== "-" ? `category=${elff[8]}` : "",
              elff?.[4] && elff[4] !== "-" ? `user=${elff[4]}` : "",
              `client=${clientIp || ""}`].filter(Boolean).join(" "),
    sourceIp: safeIp(clientIp),
    // The authenticated proxy user was printed into the MESSAGE and never put
    // in the user column, so a denied download of an executable from a
    // Malicious Sources category could not be grouped or counted by the person
    // who requested it — the field every threshold and UEBA rule keys on. ELFF
    // writes "-" when the request was unauthenticated, which safeUser refuses.
    user: safeUser(elff?.[4] && elff[4] !== "-" ? elff[4] : undefined),
    // ELFF main-format column order is 'cs-uri-scheme cs-host cs-uri-port'
    // — pick the port straight after the scheme+host pair.
    port: safePort(line.match(/\s(?:https?|ssl|ftp|tcp)\s+\S+\s+(\d{1,5})\s/)?.[1]),
    action: isDenied ? "deny" : "allow",
    rawLine: line,
    parserUsed: "bluecoat-proxysg",
  };
}

// Acunetix Web Vulnerability Scanner syslog/export
//   Acunetix WVS: [host] vulnerability=... severity=... uri=... param=...
export function parseAcunetix(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/acunetix|Acunetix|WVS/i.test(line)) return null;
  if (!/vulnerabilit|severity|scan|alert|finding/i.test(line)) return null;
  const host = line.match(/\bhost[=:\s]+([^\s,;]+)/i)?.[1];
  const sev = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const uri = _kvqLoose(line, "uri") || _kvqLoose(line, "url");
  const vuln = line.match(/\bvulnerabilit[^\s=]*[=:\s]+([^,;]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "acunetix",
    level: /critical|high/i.test(sev || "") ? "error" : /medium/i.test(sev || "") ? "warn" : "info",
    category: "vulnerability",
    message: `[Acunetix] severity=${sev || ""} vuln="${vuln || ""}" host=${host || ""} uri=${uri || ""}`,
    hostname: host,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: line,
    parserUsed: "acunetix",
  };
}

// Nikto web server scanner output
//   + OSVDB-...: ...  or  + Server: Apache/... or  + /path: ...
export function parseNikto(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // "ET SCAN Nikto Web App Scan" is an IDS signature naming Nikto, not Nikto's
  // own scan output. See _isIdsAlertLine.
  if (_isIdsAlertLine(line)) return null;
  if (!/nikto|OSVDB-\d+|Target IP:|Target Port:|Nikto/i.test(line)) return null;
  const osvdb = line.match(/OSVDB-(\d+)/i)?.[1];
  const targetIp = line.match(/Target IP:\s*([\d.]+)/i)?.[1];
  const path = line.match(/\+\s+(\/[^\s:]+)/)?.[1];
  const isVuln = /OSVDB|vulnerability|injection|xss|directory|auth bypass/i.test(line);
  return {
    timestamp: new Date(),
    source: "nikto",
    level: isVuln ? "warn" : "info",
    category: "vulnerability",
    message: `[Nikto] ${line.replace(/^\+\s+/, "").substring(0, 300)}`,
    destinationIp: safeIp(targetIp),
    // NO action. This is a web scanner; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: line,
    parserUsed: "nikto",
  };
}

// JetBrains TeamCity CI/CD build server log
//   [date time] buildId=... agentName=... status=SUCCESS|FAILURE|ERROR
//   TeamCity log4j: [... INFO  buildServer] ...
export function parseTeamCity(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/teamcity|TeamCity/i.test(line)) return null;
  if (!/buildId=|build status|agentName=|BUILD|ARTIFACT|DEPLOY|artifact/i.test(line)) return null;
  const buildId = line.match(/\bbuildId[=:\s]+(\d+)/i)?.[1];
  const agent = line.match(/\bagentName[=:\s]+([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(SUCCESS|FAILURE|ERROR|RUNNING)/i)?.[1];
  const project = line.match(/\bproject[=:\s]+([^\s,]+)/i)?.[1];
  const isFailure = /failure|error|failed/i.test(status || line);
  return {
    timestamp: new Date(),
    source: "teamcity",
    level: isFailure ? "error" : "info",
    category: "application",
    message: `[TeamCity] buildId=${buildId || ""} agent=${agent || ""} status=${status || ""} project=${project || ""}`,
    hostname: agent,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "teamcity",
  };
}

// CircleCI pipeline log
//   circle-ci: workflow_id=... job=... status=success|failed|canceled pipeline=...
export function parseCircleCI(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/circleci|circle-ci|CircleCI/i.test(line)) return null;
  if (!/workflow|job|pipeline|status/i.test(line)) return null;
  const workflow = line.match(/\bworkflow_?id[=:\s]+([^\s,]+)/i)?.[1];
  const job = line.match(/\bjob[=:\s]+([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus[=:\s]+(\w+)/i)?.[1];
  const isFailure = /fail|error|cancel/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "circleci",
    level: isFailure ? "error" : "info",
    category: "application",
    message: `[CircleCI] workflow=${workflow || ""} job=${job || ""} status=${status || ""}`,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "circleci",
  };
}

// Sonatype Nexus IQ / Nexus Repository Manager audit log
//   nexus: user=... action=... type=... repository=... result=...
//   IQ Server: applicationId=... policyName=... threatLevel=...
export function parseSonatypeNexus(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/nexus|Nexus|sonatype|Sonatype/i.test(line)) return null;
  if (!/applicationId=|policyName=|threatLevel=|repository=|action=|componentId=/i.test(line)) return null;
  const user = line.match(/\buser[=:\s]+([^\s,]+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+([^\s,]+)/i)?.[1];
  const policy = _kvqLoose(line, "policyName");
  const threat = line.match(/\bthreatLevel[=:\s]+(\d+)/i)?.[1];
  const result = line.match(/\bresult[=:\s]+(\w+)/i)?.[1];
  const isHigh = threat ? parseInt(threat) >= 7 : /fail|block|violat/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "sonatype-nexus",
    level: isHigh ? "error" : "info",
    category: "application",
    message: `[Sonatype Nexus] user=${user || ""} action=${action || ""} policy="${policy || ""}" threat=${threat || ""}`,
    user: safeUser(user),
    action: /fail|block|deny/i.test(result || action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "sonatype-nexus",
  };
}

// JFrog Xray security scanning / Artifactory audit
//   xray: component=... cve=... severity=... impacted_artifact=...
//   artifactory audit: user=... action=... repo=... artifact=...
export function parseJFrogXray(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/jfrog|JFrog|xray|Xray|artifactory/i.test(line)) return null;
  if (!/cve=|severity=|impacted_artifact=|component=|violation|vulnerabilit/i.test(line)) return null;
  const cve = line.match(/\bcve[=:\s]+(CVE-[\d-]+)/i)?.[1];
  const severity = line.match(/\bseverity[=:\s]+(\w+)/i)?.[1];
  const component = line.match(/\bcomponent[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bartifact[=:\s]+([^\s,;]+)/i)?.[1];
  const isHigh = /critical|high/i.test(severity || "");
  return {
    timestamp: new Date(),
    source: "jfrog-xray",
    level: isHigh ? "error" : /medium/i.test(severity || "") ? "warn" : "info",
    category: "vulnerability",
    message: `[JFrog Xray] ${cve ? cve + " " : ""}severity=${severity || ""} component=${component || ""}`,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: line,
    parserUsed: "jfrog-xray",
  };
}

// Venafi Trust Protection Platform certificate management
//   venafi: CertDN=... Action=... Result=... CertExpiry=...
export function parseVenafi(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/venafi|Venafi|TrustAuthority|TrustProtect/i.test(line)) return null;
  if (!/CertDN=|CertExpiry=|PolicyDN=|Revoke|Renew|Provision|Action=/i.test(line)) return null;
  const certDN = line.match(/\bCertDN[=:\s]+([^\s,;]+)/i)?.[1];
  const action = line.match(/\bAction[=:\s]+([^\s,;]+)/i)?.[1];
  const result = line.match(/\bResult[=:\s]+([^\s,;]+)/i)?.[1];
  const expiry = line.match(/\bCertExpiry[=:\s]+([^\s,;]+)/i)?.[1];
  const isFailure = /fail|error|revoke|expire/i.test(result || action || "");
  return {
    timestamp: new Date(),
    source: "venafi",
    level: isFailure ? "error" : "info",
    category: "application",
    message: `[Venafi] CertDN=${certDN || ""} action=${action || ""} result=${result || ""} expiry=${expiry || ""}`,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "venafi",
  };
}

// Trustwave Managed Security / SpiderLabs WAF syslog
//   trustwave: src=<ip> dst=<ip> rule=... action=block|allow category=... reason=...
export function parseTrustwave(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/trustwave|Trustwave|SpiderLabs|TWIMS/i.test(line)) return null;
  const srcIp = line.match(/\bsrc[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdst[=:\s]+([\d.]+)/i)?.[1];
  const rule = _kvqLoose(line, "rule");
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const isDeny = /block|deny|drop/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "trustwave",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[Trustwave] src=${srcIp || ""} dst=${dstIp || ""} rule=${rule || ""} action=${action || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "trustwave",
  };
}

// WALLIX Bastion PAM session audit
//   wallix: session_id=... user=... target=... protocol=SSH|RDP action=open|close|kill reason=...
export function parseWALLIX(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/wallix|WALLIX|Bastion/i.test(line)) return null;
  if (!/session_id=|target=|protocol=(SSH|RDP|TELNET|FTP)|action=(open|close|kill)/i.test(line)) return null;
  const sessionId = line.match(/\bsession_id[=:\s]+([^\s,;]+)/i)?.[1];
  const user = line.match(/\buser[=:\s]+([^\s,;]+)/i)?.[1];
  const target = line.match(/\btarget[=:\s]+([^\s,;]+)/i)?.[1];
  const protocol = line.match(/\bprotocol[=:\s]+(\w+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const sourceIp = line.match(/\bsource[=:\s]+([0-9a-fA-F.:]+)/i)?.[1]
    ?? line.match(/\bsrc_ip[=:\s]+([0-9a-fA-F.:]+)/i)?.[1];
  const isSuspicious = /kill|block|terminate|unauthor/i.test(action || line);
  return {
    timestamp: new Date(),
    source: "wallix-bastion",
    level: isSuspicious ? "warn" : "info",
    category: "authentication",
    // `source=` is the address the operator connected FROM — on a bastion, the
    // one thing that says whether a privileged session came from the office or
    // from the internet — and it was matched by nothing. The empty assignments
    // went with it: a record stating no protocol printed `proto=` regardless.
    message: [`[WALLIX Bastion]`,
              user ? `user=${user}` : "",
              target ? `target=${target}` : "",
              protocol ? `proto=${protocol}` : "",
              action ? `action=${action}` : "",
              sourceIp ? `source=${sourceIp}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    sourceIp: safeIp(sourceIp),
    // `target` is `account@host` — the account being assumed is the point of
    // the record, but it is not part of the server's name. It stays in
    // `message` as `target=`.
    hostname: hostOnly(target),
    protocol: safeProto(protocol),
    action: isSuspicious ? "deny" : "allow",
    rawLine: line,
    parserUsed: "wallix-bastion",
  };
}

// Sangfor Next-Gen Firewall / SSL VPN syslog
//   SangforNGFW: src_ip=... dst_ip=... policy_id=... action=permit|deny service=... threat=...
export function parseSangfor(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/sangfor|SangFor|SANGFOR/i.test(line)) return null;
  const srcIp = line.match(/\bsrc_?ip[=:\s]+([\d.]+)/i)?.[1];
  const dstIp = line.match(/\bdst_?ip[=:\s]+([\d.]+)/i)?.[1];
  const dstPort = line.match(/\bdst_?port[=:\s]+(\d+)/i)?.[1];
  const action = line.match(/\baction[=:\s]+(\w+)/i)?.[1];
  const threat = line.match(/\bthreat[=:\s]+([^\s,;]+)/i)?.[1];
  const policy = line.match(/\bpolicy_?id[=:\s]+([^\s,;]+)/i)?.[1];
  const isDeny = /deny|drop|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "sangfor",
    level: isDeny ? "warn" : "info",
    category: threat ? "threat" : "firewall",
    message: ["[Sangfor]",
              srcIp ? `src=${srcIp}` : "",
              dstIp ? `dst=${dstIp}${dstPort ? `:${dstPort}` : ""}` : "",
              action ? `action=${action}` : "",
              threat ? `threat=${threat}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(dstPort) : undefined),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "sangfor",
  };
}

// Hillstone Networks NIPS/NGFW syslog (text parsers already exist; this covers audit events)
// Alibaba Cloud ActionTrail / SLS audit event (text format)
//   aliyun|ActionTrail: eventName=... eventTime=... userAgent=... sourceIpAddress=... userIdentity.accountId=...
export function parseAlibabaCloud(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/aliyun|alibaba|ActionTrail|AliyunLog|SLS/i.test(line)) return null;
  if (!/eventName=|eventTime=|sourceIpAddress=|userIdentity/i.test(line)) return null;
  const event = line.match(/\beventName[=:\s]+([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsourceIpAddress[=:\s]+([\d.]+)/i)?.[1];
  const user = line.match(/\buserIdentity\.userName[=:\s]+([^\s,;]+)/i)?.[1] || line.match(/\bprincipalId[=:\s]+([^\s,;]+)/i)?.[1];
  const region = line.match(/\bregion[=:\s]+([^\s,;]+)/i)?.[1];
  const isError = /error|fail|denied|unauthorized/i.test(line);
  return {
    timestamp: new Date(),
    source: "alibaba-cloud",
    level: isError ? "warn" : "info",
    category: "cloud",
    message: `[Alibaba Cloud] event=${event || ""} user=${user || ""} src=${srcIp || ""} region=${region || ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action: isError ? "deny" : "allow",
    rawLine: line,
    parserUsed: "alibaba-cloud",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// vsftpd
//    <ctime with year> [pid N] [<user>] <OK|FAIL> <OP>: Client "<ip>"[, ...]
//    <ctime with year> [pid N] CONNECT: Client "<ip>"
//
// The username sits in its OWN bracket, separate from the pid bracket, and the
// client address is quoted after `Client`. `FAIL LOGIN` is the line a password
// spray produces once per attempt, so it is the record this parser exists for.
// ══════════════════════════════════════════════════════════════════════════════
export function parseVsftpd(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\w{3}\s+\w{3}\s+[\s\d]?\d\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+\[pid\s+(\d+)\]\s+(?:\[([^\]]{1,64})\]\s+)?(OK|FAIL|CONNECT)\b\s*([A-Z]+)?:?\s*(.*)$/);
  if (!m) return null;
  // `CONNECT` has no verdict of its own and no user; OK/FAIL always name an
  // operation. Requiring one of the three keeps this off unrelated bracketed
  // lines that happen to start with a ctime stamp.
  const verdict = m[4], op = m[5], rest = m[6] ?? "";
  if (verdict !== "CONNECT" && !op) return null;
  const clientIp = rest.match(/Client\s+"([^"]+)"/i)?.[1];
  const path = rest.match(/Client\s+"[^"]+",\s*"([^"]+)"/)?.[1];
  const isLogin = op === "LOGIN";
  const isFail = verdict === "FAIL";
  return {
    timestamp: _matchedTimestampUtc(m[1]) ?? new Date(),
    source: "vsftpd",
    level: isFail ? "warn" : "info",
    category: isLogin || verdict === "CONNECT" ? "authentication" : "file",
    message: `${verdict}${op ? ` ${op}` : ""}${m[3] ? ` user=${m[3]}` : ""}${path ? ` path=${path}` : ""}`.substring(0, 400),
    sourceIp: safeIp(clientIp),
    user: safeUser(m[3]),
    // A bare `CONNECT` states that a client opened a control channel and
    // nothing else — vsftpd has not yet decided anything about it. Filing a
    // verdict here would answer a question the line does not ask, so the field
    // is absent until the OK/FAIL line arrives.
    ...(verdict === "CONNECT" ? {} : { action: isFail ? "deny" : "allow" }),
    protocol: "ftp",
    ...(path ? { fields: { filePath: path.slice(0, 200) } } : {}),
    rawLine: line,
    parserUsed: "vsftpd",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Unbound recursive DNS
//    <syslog header> unbound[<pid>:<thread>] info: <client-ip> <qname>. <type> <class>
//
// The query log is the record: who asked for what. `qname` keeps its trailing
// dot in unbound's output and is stripped here, so a query for `evil.example`
// joins to the same indicator whichever source reported it.
// ══════════════════════════════════════════════════════════════════════════════
export function parseUnbound(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const tag = line.match(/\bunbound(?:\[(\d+):(\d+)\])?:?\s+(\w+):\s+(.*)$/);
  if (!tag) return null;
  const sev = tag[3].toLowerCase(), body = tag[4] ?? "";
  // `info: <ip> <qname>. <TYPE> <CLASS>` is the query log; anything else from
  // unbound is an operational message and keeps the daemon's own severity.
  const q = body.match(/^([0-9a-fA-F.:]+)\s+(\S+?)\.?\s+(A|AAAA|CNAME|MX|NS|PTR|SOA|SRV|TXT|ANY|CAA|DS|DNSKEY|HTTPS|SVCB)\s+(IN|CH|HS)\b/);
  return {
    timestamp: _parseRfc3164Utc(extractTimestamp(line)) ?? vendorTime(extractTimestamp(line)),
    source: "unbound",
    level: normalizeLevel(sev),
    category: "dns",
    message: (q ? `query ${q[2]} ${q[3]} from ${q[1]}` : body).substring(0, 400),
    sourceIp: safeIp(q?.[1]),
    protocol: "dns",
    ...(q ? { fields: { dnsQuery: q[2].slice(0, 253), dnsType: q[3] } } : {}),
    rawLine: line,
    parserUsed: "unbound",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// chronyd time synchronisation
//    <syslog header> chronyd[<pid>]: <message>
//
// A clock that moves is a security record, not housekeeping: every correlation
// window, certificate validity check and log ordering depends on it, and a
// step backwards is one of the ways an intruder hides. `System clock wrong by`
// and `was stepped by` are reported at warn for that reason; source selection
// and the rest stay info.
// ══════════════════════════════════════════════════════════════════════════════
export function parseChronyd(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/\bchronyd(?:\[\d+\])?:\s+(.*)$/);
  if (!m) return null;
  const body = m[1] ?? "";
  const stepped = /\bSystem clock (?:wrong by|was stepped by)\b/i.test(body);
  const lost = /Can't synchronise|no selectable sources|Source .* (?:unreachable|replaced)/i.test(body);
  const offset = body.match(/(?:wrong by|stepped by)\s+([-+]?[\d.]+)\s*seconds?/i)?.[1];
  const peer = body.match(/\b(?:Selected source|Source)\s+([0-9a-fA-F.:]+)/)?.[1];
  return {
    timestamp: _parseRfc3164Utc(extractTimestamp(line)) ?? vendorTime(extractTimestamp(line)),
    source: "chronyd",
    level: stepped || lost ? "warn" : "info",
    category: "system",
    message: body.substring(0, 400),
    sourceIp: safeIp(peer),
    action: stepped ? "clock_step" : lost ? "sync_lost" : "info",
    ...(offset ? { fields: { clockOffsetSeconds: offset.slice(0, 32) } } : {}),
    rawLine: line,
    parserUsed: "chronyd",
  };
}
