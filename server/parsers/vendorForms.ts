/**
 * Vendor record forms that the generic readers take apart wrongly or not at
 * all: Juniper's structured-data syslog, and what a handful of products mean
 * by the fields of a CEF record.
 *
 * Its own module because pack01-cef.ts sits at the module-size threshold.
 *
 * #StumpIndustriesLLC;)
 */
import { type NormalizedLog, _isJsonDoc, safeIp, safePort, safeProto, safeUser, vendorTime } from "./common";

export function readJuniperStructuredData(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Structured-data syslog (`set system syslog … structured-data`), which is
  // what Juniper's own SIEM guides tell an SRX to send:
  //   <14>1 2024-05-16T10:00:00.123Z srx01 RT_FLOW - RT_FLOW_SESSION_DENY
  //     [junos@2636.1.1.1.2.40 source-address="10.0.0.5" source-port="51234" …]
  // Every value is in the STRUCTURED-DATA element and the MSG part is empty, so
  // the RFC 5424 reader had no body to hand on and the record was stored as a
  // bare syslog line: no addresses, no port, no verdict — a denied session
  // that no firewall rule could see. The `a/p->b/p` pattern below is the
  // other, unstructured format and never appears here.
  const sd = line.match(/\b(RT_FLOW|RT_IDS|RT_UTM|RT_AAMW|RT_SECINTEL)\s+-\s+(\w+)\s+\[junos@[\d.]+\s+(.*)\]\s*$/);
  if (sd) {
    const kv: Record<string, string> = {};
    for (const m of sd[3].matchAll(/([\w-]+)="([^"]*)"/g)) if (!(m[1] in kv)) kv[m[1]] = m[2];
    const has = (k: string) => { const v = kv[k]; return v && v !== "N/A" && v !== "UNKNOWN" && v !== "None" ? v : undefined; };
    const evt = sd[2];
    const hdr = line.match(/^<\d{1,3}>1\s+(\S+)\s+(\S+)\s/);
    const protoNum = kv["protocol-id"];
    const protocol = protoNum === "6" ? "tcp" : protoNum === "17" ? "udp" : protoNum === "1" ? "icmp" : (has("protocol-name")?.toLowerCase() ?? protoNum);
    // The verdict is the event name for sessions and web filtering; IDP states
    // its own action, where NONE means the attack was logged and let through.
    const idpAct = (kv["action"] ?? "").toUpperCase();
    const blocked = /_DENY\b|_BLOCKED\b|VIRUS_DETECTED|_DROP\b/.test(evt)
      || (sd[1] === "RT_IDS" && /^(DROP|DROP_PACKET|CLOSE|CLOSE_CLIENT|CLOSE_SERVER|IGNORE_CONNECTION)$/.test(idpAct))
      || (sd[1] !== "RT_IDS" && /^(BLOCK|DROP|DENY|CLOSE)/.test(idpAct));
    const allowed = /SESSION_(?:CREATE|CLOSE|UPDATE)|_PERMITTED\b/.test(evt)
      || (sd[1] === "RT_IDS" && idpAct === "NONE");
    const src = has("source-address"), dst = has("destination-address");
    const attack = has("attack-name") ?? has("threat-name") ?? has("name");
    // Web filtering splits the address into `url` (the host) and `obj` (the path).
    const url = has("url") ? `${kv["url"]}${has("obj") && kv["obj"].startsWith("/") ? kv["obj"] : ""}` : undefined;
    const fields: Record<string, string> = {};
    const put = (k: string, v: string | undefined) => { if (v) fields[k] = v.slice(0, 400); };
    put("event", evt); put("policyName", has("policy-name")); put("sourceZone", has("source-zone-name"));
    put("destinationZone", has("destination-zone-name")); put("application", has("application"));
    put("service", has("service-name")); put("reason", has("reason")); put("sourcePort", has("source-port"));
    put("natSourceIp", has("nat-source-address")); put("sessionId", has("session-id-32") ?? has("session-id"));
    put("bytesFromClient", has("bytes-from-client")); put("bytesFromServer", has("bytes-from-server"));
    put("elapsedSeconds", has("elapsed-time")); put("interface", has("packet-incoming-interface"));
    put("attackName", attack); put("url", url); put("category", has("category")); put("idpAction", has("action"));
    return {
      timestamp: hdr && hdr[1] !== "-" ? vendorTime(hdr[1]) : new Date(),
      source: "juniper",
      level: blocked || sd[1] === "RT_IDS" || /VIRUS|ATTACK/.test(evt) ? "warn" : "info",
      category: sd[1] === "RT_IDS" ? "ids" : /WEBFILTER/.test(evt) ? "web_filtering" : /^AV_/.test(evt) ? "malware" : "firewall",
      message: (`${evt}${attack ? ` ${attack}` : ""} ${src ?? "?"}${kv["source-port"] ? `:${kv["source-port"]}` : ""} -> `
        + `${dst ?? "?"}${kv["destination-port"] ? `:${kv["destination-port"]}` : ""}`
        + (has("policy-name") ? ` policy=${kv["policy-name"]}` : "")
        + (has("source-zone-name") ? ` zone=${kv["source-zone-name"]}->${kv["destination-zone-name"] ?? "?"}` : "")
        + (has("application") ? ` app=${kv["application"]}` : "")
        + (url ? ` url=${url}` : "")
        + (has("reason") ? ` reason=${kv["reason"]}` : "")).substring(0, 600),
      sourceIp: safeIp(src), destinationIp: safeIp(dst),
      port: safePort(kv["destination-port"]), protocol,
      user: safeUser(has("username")),
      hostname: hdr && hdr[2] !== "-" ? hdr[2] : undefined,
      action: blocked ? "blocked" : allowed ? "allowed" : undefined,
      fields,
      rawLine: line, parserUsed: "juniper",
    };
  }
  return null;
}

/** An extension value that is an IPv4 address rather than a host name. */
export function cefIpLiteral(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const t = v.trim();
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(t) ? t : undefined;
}

/**
 * Cortex XDR writes its user fields as a Python list literal —
 * `suser=['CORP\\mreyes']` — and the brackets and quotes went into the user
 * column with it. Reduced in place to the first name in the list.
 */
export function cefListUser(ext: Record<string, string>): void {
  for (const k of ["suser", "duser", "sourceUserName", "destinationUserName"]) {
    const v = ext[k];
    if (typeof v !== "string" || v.charCodeAt(0) !== 91 /* [ */) continue;
    const first = v.match(/^\[\s*\\?['"]?(.*?)\\?['"]?\s*(?:,.*)?\]$/)?.[1];
    if (first === undefined) continue;
    const name = first.replace(/\\{2,}/g, "\\").trim();
    if (name && name !== "None" && name !== "N/A") ext[k] = name; else delete ext[k];
  }
}

/**
 * What a product means by its CEF fields, for the products whose meaning the
 * generic reading gets wrong. Each branch states the record it was written
 * against. Nothing here invents a value: it re-files what the record says.
 */
export function refineCefVendor(
  vendor: string, product: string, sigId: string, name: string,
  ext: Record<string, string>, out: NormalizedLog,
): NormalizedLog {
  const v = vendor.toLowerCase();
  const fields: Record<string, string | number> = { ...(out.fields ?? {}) };
  const put = (k: string, val: string | undefined) => { if (val && val.trim()) fields[k] = val.trim().slice(0, 400); };
  const done = (patch: Partial<NormalizedLog>): NormalizedLog =>
    ({ ...out, ...patch, fields: Object.keys(fields).length ? fields : out.fields });

  // CyberArk Vault: `suser` is the person, `duser`/`dhost` the privileged
  // account and the machine it belongs to, `fname` the account object,
  // `cs2` the Safe. "Logon Failure" is a failed login to the Vault itself.
  if (v === "cyber-ark" || v === "cyberark") {
    put("targetUser", ext.duser); put("safe", ext.cs2); put("accountObject", ext.fname);
    put("ticketId", ext.cn2); put("reason", ext.reason);
    if (ext.dhost && !cefIpLiteral(ext.dhost)) put("targetHost", ext.dhost);
    const failed = /\b(?:logon|authentication) failure\b/i.test(name) || /^Failure:/i.test(ext.msg ?? "");
    const logon = /^logon$/i.test(name.trim());
    return done({
      category: failed || logon ? "authentication" : "privileged_access",
      action: failed ? "login_failed" : logon ? "login" : out.action,
      level: failed && out.level === "info" ? "warn" : out.level,
    });
  }

  // Imperva Cloud WAF (Incapsula): `act` is REQ_PASSED, REQ_BLOCKED_*,
  // REQ_CHALLENGE_* or REQ_CACHED_*; `sourceServiceName` is the protected site
  // and `sip` the origin server the request was for.
  if (v === "incapsula" || (v === "imperva inc." && /waf|siem/i.test(product))) {
    const act = (ext.act ?? "").toUpperCase();
    put("site", ext.sourceServiceName); put("wafVerdict", ext.act); put("clientApp", ext.cs6);
    put("requestMethod", ext.requestMethod ?? ext.requestmethod); put("queryString", ext.qstr);
    // Imperva ends its rule list with the separator ("…,High Risk Resources,").
    put("ruleName", ext.cs9?.replace(/[,\s]+$/, "")); put("country", ext.ccode);
    const blocked = act.startsWith("REQ_BLOCKED") || act.startsWith("REQ_BAD");
    return done({
      category: "waf",
      action: blocked ? "blocked" : act.startsWith("REQ_CHALLENGE") ? "challenge"
        : act.startsWith("REQ_PASSED") || act.startsWith("REQ_CACHED") ? "allowed" : out.action,
      level: blocked && out.level === "info" ? "warn" : out.level,
      destinationIp: out.destinationIp ?? safeIp(ext.sip),
      // `spt` is the origin server's port in Imperva's layout but the SOURCE
      // port everywhere else in CEF; it is left unfiled rather than guessed.
      hostname: undefined,
    });
  }

  // Zscaler NSS feeds: `dhost` is the web site or server the user reached —
  // never the reporting machine. Filed as the host it made every destination
  // on the internet look like an asset.
  if (v === "zscaler") {
    const web = /weblog/i.test(product), fw = /fwlog/i.test(product), dns = /dnslog/i.test(product);
    put("destinationHost", ext.dhost); put("url", ext.request); put("urlCategory", ext.cs2Label === "urlcat" ? ext.cs2 : undefined);
    put("department", ext.cs1Label === "dept" ? ext.cs1 : undefined); put("ruleLabel", ext.rulelabel);
    put("threatName", ext.cs5Label === "threatname" && ext.cs5 !== "None" ? ext.cs5 : undefined);
    put("httpStatus", ext.outcome); put("location", ext.spriv);
    return done({
      category: web ? "proxy" : fw ? "firewall" : dns ? "dns" : out.category,
      hostname: ext.devicehostname && ext.devicehostname !== "None" ? ext.devicehostname : undefined,
    });
  }

  // Cortex XDR alert forwarding: `act` is "Prevented (Blocked)" or
  // "Detected (Reported)"; the endpoint is `shost`.
  if (v === "palo alto networks" && /cortex xdr/i.test(product)) {
    const act = ext.act ?? "";
    put("alertCategory", ext.cat); put("alertSource", sigId); put("alertId", ext.externalId);
    return done({
      category: "edr",
      action: /prevented|blocked/i.test(act) ? "blocked" : /detected|reported/i.test(act) ? "detected" : out.action,
    });
  }

  // SentinelOne's syslog integration stamps CEF severity 1 on everything, so
  // "New active threat" arrived at debug level in a generic category and no
  // malware rule could see it. The event NAME says what it is.
  if (v === "sentinelone") {
    const threat = /\b(?:active|suspicious|malicious) threat\b|\bthreat (?:detected|not mitigated)\b|\bmalware\b|\bransomware\b/i.test(name);
    if (threat) {
      const handled = /\bmitigated\b|\bkilled\b|\bquarantined\b|\bblocked\b|\bresolved\b/i.test(name) && !/not mitigated/i.test(name);
      put("fileName", ext.fileName); put("filePath", ext.filePath); put("fileHash", ext.fileHash); put("site", ext.siteName);
      const machine = name.match(/\bmachine\s+([\w.-]{1,128})/i)?.[1];
      return done({
        category: "malware", level: handled ? "warn" : "error",
        action: handled ? "blocked" : "detected",
        ...(machine && !out.hostname ? { hostname: machine } : {}),
        message: `SentinelOne: ${name}${ext.fileName ? ` file=${ext.fileName}` : ""}${ext.filePath ? ` path=${ext.filePath}` : ""}${ext.fileHash ? ` hash=${ext.fileHash}` : ""}`.slice(0, 500),
      });
    }
  }

  // Kaspersky Security Center: `dhost`/`dst` are the protected machine the
  // event happened ON. There is no other party, so the address stays where the
  // record put it and is not copied to the source: one address at both ends
  // reads as a host talking to itself. `cs1` is the detected object's
  // name, and `msg` a multi-line text with literal \r\n between its lines.
  if (v === "kasperskylab" || v === "kaspersky") {
    put("threatName", ext.cs1Label === "VirusName" ? ext.cs1 : undefined);
    put("product", ext.cs2Label === "ProductName" ? ext.cs2 : undefined);
    const virus = /^GNRL_EV_(?:VIRUS|SUSPICIOUS_OBJECT|ATTACK)/.test(sigId);
    return done({
      category: virus ? "malware" : out.category,
      action: /^GNRL_EV_VIRUS_FOUND$|^GNRL_EV_SUSPICIOUS_OBJECT_FOUND$/.test(sigId) ? "detected"
        : /^GNRL_EV_OBJECT_(?:DELETED|CURED|QUARANTINED|BLOCKED)$/.test(sigId) ? "blocked" : out.action,
      message: out.message.replace(/\\r\\n|\r?\n/g, " · "),
    });
  }

  // Delinea (Thycotic) Secret Server: every record is someone doing something
  // to a secret, a folder or a user. `fname` is the item, `cs3` its folder.
  if (v === "thycotic software" || v === "delinea") {
    put("secretName", ext.fname); put("folder", ext.cs3Label === "Folder" ? ext.cs3 : undefined);
    put("itemType", ext.fileType); put("userDisplayName", /Display Name/i.test(ext.cs4Label ?? "") ? ext.cs4 : undefined);
    const login = /^(?:USER|SYSTEM)\s*-\s*LOGIN(?:FAILURE)?$/i.test(name.trim());
    return done({
      category: login ? "authentication" : "privileged_access",
      action: /LOGINFAILURE/i.test(name) ? "login_failed" : /-\s*LOGIN$/i.test(name.trim()) ? "login" : out.action,
    });
  }

  // Trend Micro Deep Security: the signature id says which module wrote the
  // event — 4,000,000s are Anti-Malware, 5,000,000s Web Reputation.
  if (v === "trend micro" && /deep security/i.test(product)) {
    const id = Number(sigId);
    if (id >= 4000000 && id < 5000000) return done({ category: "malware" });
    if (id >= 5000000 && id < 6000000) return done({ category: "web_filtering" });
  }
  return out;
}

/**
 * Trend Vision One Workbench alert (the `/v3.0/workbench/alerts` record and the
 * SIEM connectors that forward it). The affected machine and account are in
 * `impactScope.entities`, and what was seen is in `indicators` — nested, so the
 * generic JSON reader kept only the document.
 */
export function parseTrendVisionOneWorkbench(obj: any): NormalizedLog | null {
  if (!obj || typeof obj !== "object" || typeof obj.id !== "string") return null;
  if (!(typeof obj.workbenchLink === "string" || (/^WB-\d+-\d+-\d+$/.test(obj.id) && obj.impactScope))) return null;
  if (!obj.model && !obj.impactScope) return null;
  const ents: any[] = Array.isArray(obj.impactScope?.entities) ? obj.impactScope.entities : [];
  const host = ents.find((e) => e?.entityType === "host" && e.entityValue && typeof e.entityValue === "object")?.entityValue;
  const acct = ents.find((e) => e?.entityType === "account" && typeof e.entityValue === "string")?.entityValue;
  const inds: any[] = Array.isArray(obj.indicators) ? obj.indicators : [];
  const cmd = inds.find((i) => i?.type === "command_line" && typeof i.value === "string")?.value;
  const techniques = Array.from(new Set((Array.isArray(obj.matchedRules) ? obj.matchedRules : [])
    .flatMap((r: any) => Array.isArray(r?.matchedFilters) ? r.matchedFilters : [])
    .flatMap((f: any) => Array.isArray(f?.mitreTechniqueIds) ? f.mitreTechniqueIds : [])
    .filter((t: unknown) => typeof t === "string"))).slice(0, 8) as string[];
  const sev = String(obj.severity ?? "").toLowerCase();
  const fields: Record<string, string | number> = { alertId: obj.id.slice(0, 64) };
  if (typeof obj.model === "string") fields.detectionModel = obj.model.slice(0, 200);
  if (typeof obj.score === "number") fields.riskScore = obj.score;
  if (typeof obj.investigationStatus === "string") fields.investigationStatus = obj.investigationStatus.slice(0, 40);
  if (techniques.length) fields.mitreTechniques = techniques.join(",");
  if (cmd) fields.commandLine = cmd.slice(0, 1000);
  return {
    timestamp: obj.createdDateTime ? vendorTime(obj.createdDateTime) : new Date(),
    source: "trend-vision-one",
    level: sev === "critical" || sev === "high" ? "error" : sev === "medium" ? "warn" : "info",
    category: "edr",
    message: (`${obj.model ?? "Workbench alert"}`
      + (typeof obj.description === "string" && obj.description ? ` — ${obj.description}` : "")
      + (cmd ? ` cmd=${cmd}` : "")
      + (techniques.length ? ` MITRE=${techniques.join(",")}` : "")).slice(0, 800),
    hostname: typeof host?.name === "string" ? host.name : undefined,
    sourceIp: safeIp(Array.isArray(host?.ips) ? host.ips.find((i: unknown) => typeof i === "string" && /^\d/.test(i)) : undefined),
    user: safeUser(acct),
    fields,
    rawLine: JSON.stringify(obj).substring(0, 2000),
    parserUsed: "trend-vision-one",
  };
}

/**
 * CrowdStrike Falcon Data Replicator: the sensor's raw event stream, one JSON
 * document per event, delivered to an S3 bucket. Nothing in it names the
 * product — a record is recognised by `event_simpleName` beside the agent id
 * `aid` — and the raw stream carries NO host name: the machine is `aid`, and
 * `aip` is the address the sensor reached the cloud from (the site's public
 * address), not the host's own. Field names are the sensor's.
 */
export function parseCrowdStrikeFdr(obj: any): NormalizedLog | null {
  const ev = obj?.event_simpleName;
  if (typeof ev !== "string" || !ev || typeof obj.aid !== "string" || !obj.aid) return null;
  if (obj["#event_simpleName"] || typeof obj.cid !== "string") return null;
  // The raw stream always carries the versioned event name and its own
  // timestamp. Detection and audit summaries are a different feed (Event
  // Streams) with their own reader.
  if (typeof obj.name !== "string" || obj.timestamp === undefined || /SummaryEvent$|AuditEvent$/.test(ev)) return null;
  const s = (v: unknown, n = 400) => (v === undefined || v === null || v === "" ? undefined : String(v).slice(0, n));
  const base = (path: unknown) => { const t = s(path, 600); return t ? t.split(/[\\/]/).pop() : undefined; };
  const tsNum = Number(obj.timestamp);
  const isProc = /^(?:Synthetic)?ProcessRollup2$/.test(ev);
  const isNet = /^Network(?:Connect|ReceiveAccept|Listen)IP[46]$/.test(ev);
  const isDns = ev === "DnsRequest";
  const isLogon = /^UserLogon(?:Failed2?)?$|^UserLogoff$/.test(ev);
  const local = s(obj.LocalAddressIP4 ?? obj.LocalAddressIP6, 64);
  const remote = s(obj.RemoteAddressIP4 ?? obj.RemoteAddressIP6, 64);
  // ConnectionDirection: 0 outbound, 1 inbound. An accepted connection is
  // inbound whatever the field says.
  const inbound = isNet && (String(obj.ConnectionDirection) === "1" || /ReceiveAccept/.test(ev));
  const proto = String(obj.Protocol ?? "");
  const fields: Record<string, string | number> = { event: ev, agentId: obj.aid.slice(0, 64) };
  const put = (k: string, v: string | undefined) => { if (v) fields[k] = v; };
  put("processName", isProc ? base(obj.ImageFileName) : undefined);
  put("processPath", isProc ? s(obj.ImageFileName, 600) : undefined);
  put("commandLine", s(obj.CommandLine, 1000));
  put("parentProcessName", s(obj.ParentBaseFileName, 255));
  put("sha256", /^[0-9a-f]{64}$/i.test(String(obj.SHA256HashData ?? "")) ? String(obj.SHA256HashData).toLowerCase() : undefined);
  put("processId", s(obj.RawProcessId, 16));
  put("dnsQuery", isDns ? s(obj.DomainName, 255) : undefined);
  put("logonType", isLogon ? s(obj.LogonType, 8) : undefined);
  put("logonDomain", isLogon ? s(obj.LogonDomain, 128) : undefined);
  put("clientHost", isLogon ? s(obj.ClientComputerName, 255) : undefined);
  put("agentExternalIp", s(obj.aip, 64));
  put("platform", s(obj.event_platform, 16));
  if (isLogon && ev !== "UserLogoff") fields.outcome = /Failed/.test(ev) ? "failure" : "success";
  const what = isProc ? (s(obj.CommandLine, 300) ?? base(obj.ImageFileName))
    : isNet ? `${inbound ? remote : local ?? "?"} -> ${inbound ? local : remote ?? "?"}:${inbound ? obj.LocalPort : obj.RemotePort}`
    : isDns ? s(obj.DomainName, 255)
    : isLogon ? `${obj.LogonDomain ? `${obj.LogonDomain}\\` : ""}${obj.UserName ?? "?"} type=${obj.LogonType ?? "?"}${remote ? ` from ${remote}` : ""}`
    : s(obj.TargetFileName ?? obj.RegObjectName ?? obj.ServiceDisplayName ?? obj.TaskName, 300);
  return {
    timestamp: Number.isFinite(tsNum) && tsNum > 0 ? new Date(tsNum > 1e12 ? tsNum : tsNum * 1000) : new Date(),
    source: "crowdstrike-fdr",
    level: /Failed/.test(ev) ? "warn" : "info",
    category: isProc ? "process" : isNet ? "network" : isDns ? "dns" : isLogon ? "authentication"
      : /File|Written$/.test(ev) ? "file" : /^(?:AsepValueUpdate|Reg\w+)$/.test(ev) ? "registry" : "endpoint",
    message: (`${ev}${what ? `: ${what}` : ""}`
      + (isProc && obj.ParentBaseFileName ? ` parent=${obj.ParentBaseFileName}` : "")
      + (obj.UserName && !isLogon ? ` user=${obj.UserName}` : "")).slice(0, 700),
    sourceIp: safeIp(isNet ? (inbound ? remote : local) : isLogon ? remote : undefined),
    destinationIp: safeIp(isNet ? (inbound ? local : remote) : undefined),
    port: isNet ? safePort(inbound ? obj.LocalPort : obj.RemotePort) : undefined,
    protocol: isNet ? safeProto(proto === "6" ? "tcp" : proto === "17" ? "udp" : proto === "1" ? "icmp" : proto || undefined) : undefined,
    user: safeUser(s(obj.UserName, 128)),
    hostname: s(obj.ComputerName, 255),
    action: ev === "UserLogon" ? "login" : /^UserLogonFailed/.test(ev) ? "login_failed" : ev === "UserLogoff" ? "logout" : undefined,
    fields,
    rawLine: JSON.stringify(obj),
    parserUsed: "crowdstrike-fdr",
  };
}

/**
 * Azure Firewall, structured ("resource-specific") logs: category AZFW…, with
 * the 5-tuple and the verdict as their own properties. The older
 * AzureFirewall… categories put all of it in one sentence, and that sentence
 * was the only form read — a structured Deny came out with no addresses, no
 * port and the category name where the verdict belongs.
 */
export function parseAzureFirewallStructured(obj: any): NormalizedLog | null {
  const cat = typeof obj?.category === "string" ? obj.category : typeof obj?.Category === "string" ? obj.Category : "";
  const p = obj?.properties;
  if (!/^AZFW[A-Za-z]+$/.test(cat) || !p || typeof p !== "object") return null;
  const s = (v: unknown, n = 300) => (v === undefined || v === null || v === "" ? undefined : String(v).slice(0, n));
  const act = s(p.Action, 32);
  const denied = /^(?:deny|drop|alert and deny|block)/i.test(act ?? "");
  const rid = s(obj.resourceId ?? obj.ResourceId, 600);
  const fields: Record<string, string | number> = { logCategory: cat };
  const put = (k: string, v: string | undefined) => { if (v) fields[k] = v; };
  put("rule", s(p.Rule)); put("ruleCollection", s(p.RuleCollection)); put("ruleCollectionGroup", s(p.RuleCollectionGroup));
  put("policy", s(p.Policy)); put("fqdn", s(p.Fqdn ?? p.QueryName)); put("url", s(p.TargetUrl, 400));
  put("webCategory", s(p.WebCategory)); put("threat", s(p.ThreatDescription ?? p.Description, 400));
  put("signatureId", s(p.SignatureId, 32)); put("actionReason", s(p.ActionReason)); put("sourcePort", s(p.SourcePort, 8));
  const dstText = s(p.DestinationIp) ?? s(p.Fqdn) ?? s(p.QueryName);
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "azure-firewall",
    level: denied || cat === "AZFWThreatIntel" || cat === "AZFWIdpsSignature" ? "warn" : "info",
    category: cat === "AZFWIdpsSignature" ? "ids" : cat === "AZFWDnsQuery" ? "dns" : "firewall",
    message: [`AzFW ${cat.slice(4)}`, act, s(p.Protocol, 16),
      s(p.SourceIp) && dstText ? `${p.SourceIp}${p.SourcePort ? `:${p.SourcePort}` : ""} → ${dstText}${p.DestinationPort ? `:${p.DestinationPort}` : ""}` : "",
      s(p.Rule) ? `rule=${p.Rule}` : "", s(p.ThreatDescription ?? p.Description) ? `— ${String(p.ThreatDescription ?? p.Description).slice(0, 200)}` : "",
    ].filter(Boolean).join(" "),
    sourceIp: safeIp(s(p.SourceIp, 64)),
    destinationIp: safeIp(s(p.DestinationIp, 64)),
    port: safePort(p.DestinationPort),
    protocol: safeProto(s(p.Protocol, 16)?.toLowerCase()),
    hostname: rid ? rid.split("/").pop() : undefined,
    action: act ? (denied ? "blocked" : /^allow/i.test(act) ? "allowed" : act.toLowerCase()) : undefined,
    fields,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAzureFirewallJson",
  };
}
