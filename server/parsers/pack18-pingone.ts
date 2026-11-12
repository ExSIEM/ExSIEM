// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack18-pingone).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { NormalizedLog, _ecsDetectionFields, _extActor, _extRiskLevel, _extSyslogBody, _extVerdict, _isJsonDoc, _msgOrSummary, _parseJsonMemo, _str, extractHashIocs, extractHostname, extractTimestamp, mapSeverity, normalizeLevel, safeIp, safePort, safeProto, safeUser, worstLevel, vendorTime, targetPrincipal} from "./common";


// ══════════════════════════════════════════════════════════════════════════════
// PingOne (Ping Identity cloud) — JSON format
//    { "id": "...", "type": "SIGN_ON_COMPLETE|...", "actors": { "client": {...} } }
// ══════════════════════════════════════════════════════════════════════════════
export function parsePingOneJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.actors) return null;
  if (!obj?.id || !obj?.createdAt) return null;
  if (!obj?.actors?.user && !obj?.actors?.client) return null;
  const user = obj.actors?.user?.name || obj.actors?.user?.id;
  const ip = obj.client?.ipAddress || obj.context?.remoteIp;
  const isFailure = /fail|error|denied/i.test(obj.result?.status || obj.type);
  return {
    timestamp: vendorTime(obj.createdAt),
    source: "pingone",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${obj.type}: ${obj.result?.description || ""} user=${user || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "pingone",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Rubrik Backup / CDM (Cloud Data Management)
//    { "eventId": "...", "objectType": "VirtualMachine|...", "status": "Success|Failure", "eventType": "Backup|..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseRubrik(obj: any): NormalizedLog | null {
  if (!obj?.objectType || !obj?.eventType || !obj?.status) return null;
  if (!obj?.eventId && !obj?.jobId && !obj?.objectName) return null;
  const isFailure = /failure|failed|error/i.test(String(obj.status ?? ""));
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "rubrik",
    // Rubrik states its own severity and it was ignored: level came only from
    // whether the operation FAILED. So a CRITICAL security event — the
    // retention lock being disabled on an SLA domain, which is the control
    // that makes backups ransomware-proof — arrived at `info` precisely
    // BECAUSE it succeeded. On an immutability platform, a successful
    // retention-lock removal is the alarming case, not the quiet one.
    level: worstLevel(isFailure ? "error" : "info",
      mapSeverity(String(obj.severity ?? "info"))),
    category: "backup",
    // The event's own message says what changed; the operator who changed it
    // is the only actor the record carries. Both were dropped.
    message: [`${obj.eventType} ${obj.objectType}=${obj.objectName || ""}`,
              obj.message ? `— ${obj.message}` : "",
              `status=${obj.status}`].filter(Boolean).join(" "),
    user: safeUser(obj.userName ?? obj.user ?? obj.username),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "rubrik",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Netflow v9 / IPFIX enriched JSON (from collectors like Elastiflow, Akvorado)
//    { "type": "flow", "src_addr": "...", "dst_addr": "...", "proto": N, "bytes": N }
// ══════════════════════════════════════════════════════════════════════════════
export function parseNetflowJson(obj: any): NormalizedLog | null {
  if (!obj?.src_addr || !obj?.dst_addr || !obj?.proto) return null;
  if (!obj?.bytes && !obj?.in_bytes && !obj?.packets) return null;
  if (!obj?.src_port && !obj?.dst_port && !obj?.direction) return null;
  const protoNum = parseInt(obj.proto) || 0;
  const protoName = protoNum === 6 ? "TCP" : protoNum === 17 ? "UDP" : protoNum === 1 ? "ICMP" : String(protoNum);
  // `|| 0` guards a FALSY input, not a non-numeric one, so a byte count that
  // is present but unparseable yields NaN and the message read `bytes=NaN`.
  // The clause is dropped rather than defaulted to 0, because "0 bytes" is a
  // claim about the flow and "we could not read it" is not the same claim.
  const bytes = parseInt(obj.bytes || obj.in_bytes || 0);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "netflow",
    level: "info",
    category: "network",
    message: `FLOW ${obj.src_addr}:${obj.src_port || ""} -> ${obj.dst_addr}:${obj.dst_port || ""} proto=${protoName}${Number.isFinite(bytes) ? ` bytes=${bytes}` : ""}`,
    sourceIp: safeIp(obj.src_addr),
    destinationIp: safeIp(obj.dst_addr),
    // safePort, not parseInt: collectors emit dst_port as "" or a service name
    // ("https") often enough, and parseInt turns both into NaN — which the
    // universe shape sweep flags because a NaN port poisons range queries and
    // the CH writer's UInt16 column downstream.
    port: safePort(obj.dst_port),
    protocol: safeProto(protoName),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "netflow-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco ThousandEyes (network monitoring / synthetic testing)
//    { "type": "alert", "alertName": "...", "severity": "CRITICAL|WARN|...", "permalink": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseThousandEyes(obj: any): NormalizedLog | null {
  // The alert API names the rule `ruleName` and the kind `alertType`; only
  // `alertName`/`type` were accepted, so a BGP route-leak alert — someone
  // else originating the company's own prefix — failed the gate entirely and
  // was stored unparsed.
  const teName = obj?.alertName ?? obj?.ruleName;
  const teType = obj?.type ?? obj?.alertType;
  if (!teName || !obj?.severity || !teType) return null;
  if (!obj?.permalink && !obj?.agents && !obj?.testId && !obj?.thousandeyes && !obj?.monitors) return null;
  const sev = String(obj.severity ?? "").toLowerCase();
  // With no severity word to read, grade it the way Abnormal itself does: the
  // money-movement attack types are the ones that cost, and a VIP or executive
  // as the attacked party is the same signal from the other direction.
  const isFraud = /fraud|invoice|payroll|billing|wire|payment|extortion/i.test(String(obj.attackType))
    || /vip|executive/i.test(String(obj.attackedParty ?? ""));
  return {
    timestamp: obj.dateStart ? vendorTime(obj.dateStart) : new Date(),
    source: "thousandeyes",
    level: /critical/.test(sev) ? "error" : /warn|major/i.test(sev) ? "warn" : "info",
    category: "monitoring",
    // A BGP alert is ABOUT a prefix and about who originated it; the prefix and
    // the two origin ASNs are the entire content and none of them appeared.
    message: [`[${sev}] ${teName}`,
              `test=${obj.testName || obj.testId || ""}`,
              obj.prefix ? `prefix=${obj.prefix}` : "",
              obj.expectedOrigin && obj.observedOrigin
                ? `origin=${obj.observedOrigin} expected=${obj.expectedOrigin}` : ""].filter(Boolean).join(" "),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "thousandeyes",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// AppDynamics (APM / application performance monitoring)
//    { "eventType": "ERROR|POLICY_VIOLATION|...", "application": "...", "tier": "...", "severity": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseAppDynamics(obj: any): NormalizedLog | null {
  if (!obj?.eventType || !obj?.application || !obj?.severity) return null;
  if (!obj?.tier && !obj?.node && !obj?.accountName) return null;
  const sev = String(obj.severity).toLowerCase();
  return {
    timestamp: obj.eventTime ? vendorTime(obj.eventTime) : new Date(),
    source: "appdynamics",
    level: /critical|high/.test(sev) ? "error" : /warn|medium/i.test(sev) ? "warn" : "info",
    category: "application",
    message: `[${sev}] ${obj.eventType}: ${obj.summary || ""} app=${obj.application} tier=${obj.tier || ""}`,
    // `accountName` is the only principal an AppDynamics event carries.
    user: safeUser(obj.accountName ?? obj.account_name ?? obj.userName),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "appdynamics",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// New Relic (APM / observability)
//    { "eventType": "ApmApplicationExit|...", "appName": "...", "severity": "...", "message": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseNewRelic(obj: any): NormalizedLog | null {
  if (!obj?.appName || !obj?.eventType) return null;
  if (!obj?.accountId && !obj?.appId) return null;
  if (!/NewRelic|Apm|Synthetics|Infrastructure|Alert|Violation/i.test(obj.eventType)) return null;
  const sev = String(obj.severity || obj.priority || "info").toLowerCase();
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "newrelic",
    level: /critical/.test(sev) ? "error" : /warn|high/i.test(sev) ? "warn" : "info",
    category: "monitoring",
    message: `[${obj.eventType}] ${obj.message || obj.conditionName || ""} app=${obj.appName}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "newrelic",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Datadog (security signals / log management)
//    { "type": "signal", "attributes": { "title": "...", "severity": "...", "rule": {...} } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseDatadog(obj: any): NormalizedLog | null {
  const attrs = obj?.attributes;
  if (!attrs?.title || !attrs?.severity || !attrs?.rule) return null;
  if (!obj?.type || !["signal", "finding", "incident"].includes(obj.type)) return null;
  const sev = String(attrs.severity).toLowerCase();
  const srcIp = (attrs.tags || []).find((t: string) => t.startsWith("network.client.ip:"))?.split(":")[1];
  return {
    timestamp: attrs.timestamp ? vendorTime(attrs.timestamp) : new Date(),
    source: "datadog",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "security",
    message: `[${sev}] ${attrs.title}: ${(attrs.message || "").substring(0, 200)}`,
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "datadog",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Splunk Cloud / HEC (HTTP Event Collector) forwarded JSON
//    { "sourcetype": "...", "source": "...", "host": "...", "event": {...} }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSplunkHEC(obj: any): NormalizedLog | null {
  if (!obj?.sourcetype || !obj?.host || !obj?.event) return null;
  if (typeof obj.event !== "object" && typeof obj.event !== "string") return null;
  const ev = typeof obj.event === "object" ? obj.event : {};
  const msg = typeof obj.event === "string" ? obj.event : ev.message || ev.msg || JSON.stringify(ev).substring(0, 200);
  return {
    timestamp: obj.time ? vendorTime(parseFloat(obj.time) * 1000) : new Date(),
    source: obj.source || "splunk",
    level: normalizeLevel(ev.level || ev.severity || "info"),
    // A Splunk sourcetype names the DATA SHAPE the event arrived in
    // (`aws:cloudtrail`, `WinEventLog:Security`, `cisco:asa:v1`) and is
    // unbounded — every index in an estate mints its own. Writing it into
    // `category` gave the taxonomy one bucket per sourcetype, including the
    // fragment `v1` observed in the corpus. It is still the most useful thing
    // this envelope carries, so it stays — under its own name, in `fields`.
    category: _houseCategory(obj.sourcetype) ?? "application",
    message: `[${obj.sourcetype}] ${msg}`,
    fields: { sourcetype: String(obj.sourcetype) },
    hostname: obj.host,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "splunk-hec",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// PagerDuty alert webhooks
//    { "event": "incident.trigger|acknowledge|resolve", "incident": { "id": "...", "urgency": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parsePagerDuty(obj: any): NormalizedLog | null {
  const incident = obj?.incident || (obj?.messages || [])[0]?.incident;
  if (!incident?.id || !incident?.urgency) return null;
  if (!obj?.event && !incident?.status) return null;
  const urgency = String(incident.urgency).toLowerCase();
  return {
    timestamp: incident.created_at ? vendorTime(incident.created_at) : new Date(),
    source: "pagerduty",
    level: /high/.test(urgency) ? "error" : /low/.test(urgency) ? "warn" : "info",
    category: "monitoring",
    message: `${obj.event || incident.status}: #${incident.incident_number || incident.id} ${incident.title || incident.summary || ""} urgency=${urgency}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "pagerduty",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Atlassian Jira / Confluence audit logs
//    { "type": "...", "affectedObject": { "name": "...", "id": "..." }, "author": {...} }
// ══════════════════════════════════════════════════════════════════════════════
export function parseAtlassian(obj: any): NormalizedLog | null {
  // Original Atlassian admin audit (Cloud admin/console events).
  if (obj?.type && obj?.affectedObject && obj?.author && (obj?.changedValues || obj?.associatedItems)) {
    const isRisky = /delete|admin|permission|global_role|password|token|api_key/i.test(obj.type);
    return {
      timestamp: obj.created ? vendorTime(obj.created) : new Date(),
      source: "atlassian",
      level: isRisky ? "warn" : "info",
      category: "application",
      message: `${obj.type}: ${obj.affectedObject?.name || ""} by ${obj.author?.displayName || ""}`,
      user: safeUser(obj.author?.id),
      action: obj.type.toLowerCase(),
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "atlassian",
    };
  }
  // Atlassian Organizations audit API (/v1/orgs/{id}/events). Shape:
  //   { id, type, attributes: { time, action, actor: { id, name, email },
  //     context: [...], container: [...] }, message: { content } }
  if (obj?.type && obj?.attributes?.action && obj?.attributes?.actor) {
    const attrs = obj.attributes;
    // Granting or revoking product access IS a privilege change, and no verb in
    // this list matched `user_granted_product_access` — so handing jira-admin
    // to an external contractor was filed at `info`.
    const isRisky = /delete|admin|permission|role|password|token|api_key|added_to_group|removed|grant|revok|deactivat|suspend/i.test(String(attrs.action));
    return {
      timestamp: attrs.time ? vendorTime(attrs.time) : new Date(),
      source: "atlassian",
      level: isRisky ? "warn" : "info",
      category: "application",
      // An access grant is ABOUT the person who received it and the product
      // they got. `context[]` names the target and `changedValues[]` names what
      // changed; both were dropped, so granting jira-admin to an external
      // contractor read as "user_granted_product_access by admin@acme.com" —
      // the same line as granting it to anyone else, or to no one.
      message: obj.message?.content
        || [`${attrs.action} by ${attrs.actor?.email || attrs.actor?.name || ""}`,
            Array.isArray(attrs.context) && attrs.context.length
              ? `target=${attrs.context.map((c: any) => c?.attributes?.email ?? c?.attributes?.name ?? c?.id)
                  .filter(Boolean).slice(0, 3).join(",")}` : "",
            Array.isArray(attrs.changedValues) && attrs.changedValues.length
              ? attrs.changedValues.slice(0, 3)
                  .map((v: any) => `${v?.key}: ${v?.from ?? "?"}->${v?.to ?? "?"}`).join(" ") : ""]
           .filter(Boolean).join(" "),
      user: safeUser(attrs.actor?.email || attrs.actor?.name),
      // WHO WAS ADDED TO THE GROUP. An Atlassian audit record carries a typed
      // `context[]` array beside the actor, and an entry whose `type` is
      // `user` is a person BY THE VENDOR'S OWN DECLARATION — which is what
      // makes this readable where a bare `target` would not be, since the same
      // array carries `type: "group"` entries (`jira-administrators`) and the
      // `container[]` beside it is the group itself. The corpus holds a
      // `user_added_to_group` whose actor is admin@example.com and whose
      // context user is newuser@example.com; only the actor reached a column.
      ...((): Record<string, never> | { fields: { targetUser: string } } => {
        const ctx: any[] = Array.isArray(attrs.context) ? attrs.context : [];
        const person = ctx.find((c) => /^user$/i.test(String(c?.type)));
        const tgt = targetPrincipal(person?.attributes?.email ?? person?.attributes?.name);
        return tgt && tgt.toLowerCase() !== String(attrs.actor?.email ?? "").toLowerCase()
          ? { fields: { targetUser: tgt } } : {};
      })(),
      sourceIp: safeIp(attrs.location?.ip),
      action: attrs.action,
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "atlassian",
    };
  }
  // Jira Cloud audit record (REST /rest/api/3/auditing/record). Shape:
  //   { id, authorKey, authorAccountId, created, summary, category,
  //     eventSource, remoteAddress, objectItem?, changedValues?, associatedItems? }
  if (obj?.summary && obj?.category && (obj?.authorKey || obj?.authorAccountId) && (obj?.remoteAddress || obj?.created)) {
    const cat = String(obj.category).toLowerCase();
    const isRisky = /permission|user management|group management|password|workflow|project|application|auth/i.test(cat)
                 || /delete|remov|disable|revok|grant/i.test(String(obj.summary).toLowerCase());
    return {
      timestamp: obj.created ? vendorTime(obj.created) : new Date(),
      source: "jira-cloud-audit",
      level: isRisky ? "warn" : "info",
      category: "application",
      message: `[Jira audit] ${obj.summary}${obj.category ? ` category=${obj.category}` : ""}${obj.eventSource ? ` source=${obj.eventSource}` : ""}`,
      sourceIp: safeIp(obj.remoteAddress),
      user: safeUser(obj.authorKey || obj.authorAccountId),
      action: String(obj.summary).toLowerCase().replace(/\s+/g, "_").slice(0, 60),
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "jira-cloud-audit",
    };
  }
  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// Workday (HCM / ERP security events)
//    { "type": "SignOn", "signon": { "sysAccount": "...", "networkAddress": "...", "successful": true } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseWorkday(obj: any): NormalizedLog | null {
  const signon = obj?.signon || obj?.SignOn;
  if (!signon?.sysAccount && !signon?.subject) return null;
  if (!signon?.networkAddress && !signon?.ipAddress) return null;
  const isFailure = signon.successful === false || /fail|failed/i.test(signon.sessionStatus || "");
  return {
    timestamp: signon.signedOn ? vendorTime(signon.signedOn) : new Date(),
    source: "workday",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${isFailure ? "login_failure" : "login"} user=${signon.sysAccount || signon.subject || ""} ip=${signon.networkAddress || signon.ipAddress || ""}`,
    sourceIp: safeIp(signon.networkAddress || signon.ipAddress),
    user: safeUser(signon.sysAccount || signon.subject),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "workday",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ServiceNow Security Operations / CMDB events
//    { "number": "INC...", "category": "...", "severity": "1|2|3|...", "state": "New|..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseServiceNow(obj: any): NormalizedLog | null {
  if (!obj?.number || !obj?.category || !obj?.severity) return null;
  if (!/^(?:INC|CHG|PRB|SEC)\d+/.test(obj.number)) return null;
  const sev = parseInt(obj.severity) || 3;
  return {
    timestamp: obj.sys_created_on ? vendorTime(obj.sys_created_on) : new Date(),
    source: "servicenow",
    level: sev <= 1 ? "error" : sev <= 2 ? "warn" : "info",
    category: "itsm",
    message: `${obj.number} [sev:${sev}] ${obj.short_description || obj.category} state=${obj.state || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "servicenow",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco SecureX / XDR (threat response correlation)
//    { "type": "judgement|verdict|indicator", "disposition": N, "observable": { "type": "ip|domain", "value": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoSecureX(obj: any): NormalizedLog | null {
  if (!obj?.observable || !obj?.disposition) return null;
  if (!obj?.type || !["judgement", "verdict", "indicator", "sighting"].includes(obj.type)) return null;
  const disp = parseInt(obj.disposition) || 5;
  const dispLabels: Record<number, string> = { 1: "clean", 2: "malicious", 3: "suspicious", 4: "common", 5: "unknown" };
  return {
    timestamp: obj.start_time ? vendorTime(obj.start_time) : new Date(),
    source: "cisco-securex",
    level: disp === 2 ? "error" : disp === 3 ? "warn" : "info",
    category: "threat_intelligence",
    // CTIA grades a judgement on 0-100 (`priority`) and states its `confidence`
    // separately from `severity`; both decided nothing and reached nothing, so a
    // priority-90 Talos verdict on a live C2 address and a priority-10 stale
    // sighting produced the same row.
    message: [`${obj.type} ${obj.observable?.type}=${obj.observable?.value}`,
              `disposition=${dispLabels[disp] || disp}`,
              obj.priority !== undefined && obj.priority !== null ? `priority=${obj.priority}` : "",
              obj.confidence ? `confidence=${obj.confidence}` : "",
             ].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.observable?.type === "ip" ? obj.observable?.value : undefined),
    // A threat-intel record exists to deliver an INDICATOR, and this one reached
    // no `iocs` list — the same gap the Cisco Talos parser in this repo already
    // had. Nothing could match a SecureX observable against an observed lookup
    // or connection, which is the entire use of a verdict feed.
    iocs: (() => {
      const t = String(obj.observable?.type ?? "").toLowerCase();
      const v = String(obj.observable?.value ?? "");
      if (!v) return undefined;
      const kind = t === "ip" || t === "ipv6" ? "ip"
        : t === "domain" || t === "hostname" ? "domain"
        : t === "url" ? "url"
        : t === "sha256" || /^[0-9a-f]{64}$/i.test(v) ? "sha256"
        : t === "md5" || /^[0-9a-f]{32}$/i.test(v) ? "md5"
        : t === "sha1" || /^[0-9a-f]{40}$/i.test(v) ? "sha1"
        : t === "email" ? "email" : undefined;
      return kind ? [`${kind}:${v.slice(0, 300)}`] : undefined;
    })(),
    fields: {
      ...(obj.priority !== undefined && obj.priority !== null ? { riskScore: String(obj.priority) } : {}),
      ...(obj.confidence ? { confidence: String(obj.confidence).slice(0, 16) } : {}),
      ...(obj.severity ? { vendorSeverity: String(obj.severity).slice(0, 16) } : {}),
    },
    // The disposition IS the judgement — "malicious" vs "clean" is the entire
    // content of a SecureX verdict — and it was rendered into the message and
    // set as no field, so an intel feed could not be filtered to the malicious
    // half. Stump Industries, LLC
    action: dispLabels[disp] ?? String(disp),
    application: typeof obj.source === "string" ? obj.source : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-securex",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cato Networks SASE (JSON events from Cato API)
//    { "event_type": "...", "src_ip": "...", "dst_ip": "...", "action": "...", "account_id": N }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCatoJson(obj: any): NormalizedLog | null {
  if (!obj?.event_type || !obj?.account_id) return null;
  if (!obj?.src_ip && !obj?.dst_ip && !obj?.user_name) return null;
  const isBlocked = /block|deny/i.test(obj.action || "");
  return {
    timestamp: obj.event_timestamp ? vendorTime(parseInt(obj.event_timestamp)) : new Date(),
    source: "cato-networks",
    level: isBlocked ? "warn" : "info",
    category: "sase",
    message: `${obj.event_type} ${obj.src_ip || ""} -> ${obj.dst_ip || ""} user=${obj.user_name || ""} action=${obj.action || ""}`,
    sourceIp: safeIp(obj.src_ip),
    destinationIp: safeIp(obj.dst_ip),
    user: safeUser(obj.user_name),
    action: obj.action?.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cato-networks",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Nutanix Prism (HCI) JSON events
//    { "operationType": "CREATE|UPDATE|DELETE", "entityType": "vm|storage|...", "clusterUuid": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseNutanixJson(obj: any): NormalizedLog | null {
  if (!obj?.operationType || !obj?.entityType || !obj?.clusterUuid) return null;
  if (!obj?.entityList && !obj?.status) return null;
  const isFailure = /fail|error/i.test(obj.status || "");
  return {
    timestamp: obj.startTime ? vendorTime(obj.startTime) : new Date(),
    source: "nutanix",
    level: isFailure ? "error" : "info",
    category: "infrastructure",
    message: `${obj.operationType} ${obj.entityType} status=${obj.status || ""} cluster=${obj.clusterUuid?.substring(0, 8)}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nutanix",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Google Chronicle (SIEM detection alert)
//    { "id": "...", "type": "RULE_DETECTION|IOC_MATCHES|...", "detection": { "ruleName": "...", "severity": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseChronicle(obj: any): NormalizedLog | null {
  // In the Chronicle / Google SecOps Detection resource, `detection` is a
  // REPEATED field — a JSON ARRAY — so `obj.detection.ruleName` is undefined for
  // every real record and this parser was unreachable for actual vendor data.
  // Google's own api-samples-python list_detections sample shows the array form.
  const det = Array.isArray(obj?.detection) ? obj.detection[0] : obj?.detection;
  if (!det?.ruleName || !obj?.type) return null;
  if (!["RULE_DETECTION", "IOC_MATCHES", "GCTI_FINDING"].includes(obj.type)) return null;
  const sev = String(det.severity || "medium").toLowerCase();
  // The SAME repeated-field trap this function already documents for
  // `detection`, one level deeper and unfixed: in Chronicle's UDM,
  // principal.ip is a REPEATED field, so the real payload is `"ip": ["10.4.0.21"]`.
  // safeIp() received the array, returned undefined, and every detection from
  // Google SecOps arrived with no source IP — blinding every threshold,
  // groupBy and uniqueField rule that keys on one. hostname and user.userid sit
  // beside it in the same principal noun and were never read at all.
  const principal = obj.collectionElements?.find((e: any) => e.label === "src")
    ?.references?.[0]?.event?.principal;
  const rawIp = principal?.ip;
  const srcIp = Array.isArray(rawIp) ? rawIp[0] : rawIp;
  const hostname = principal?.hostname;
  // UDM nests the account under principal.user; `userid` is the canonical field,
  // with emailAddresses as the fallback some sources populate instead.
  const user = principal?.user?.userid
    ?? (Array.isArray(principal?.user?.emailAddresses) ? principal.user.emailAddresses[0] : undefined);
  return {
    // Google's Detection resource field is `detectionTime`; `detectionTimestamp`
    // is not a UDM field name, so every record fell back to Date.now() and the
    // event carried the INGEST time rather than the detection time.
    timestamp: obj.detectionTime ? vendorTime(obj.detectionTime)
      : obj.detectionTimestamp ? vendorTime(obj.detectionTimestamp) : new Date(),
    source: "google-chronicle",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "threat_detection",
    message: `[${sev}] ${det.ruleName}: ${(det.alertState || "").toLowerCase()} type=${obj.type}`,
    sourceIp: safeIp(srcIp),
    hostname: typeof hostname === "string" ? hostname : undefined,
    user: typeof user === "string" ? user : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "google-chronicle",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Tenable.io / Tenable Security Center (vulnerability JSON — cloud API format)
//    { "id": "...", "severity": 0-4, "plugin": { "id": N, "name": "..." }, "asset": { "ipv4": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseTenableCloud(obj: any): NormalizedLog | null {
  if (!obj?.plugin?.name || obj?.severity === undefined) return null;
  if (!obj?.asset?.ipv4 && !obj?.asset?.hostname) return null;
  if (!obj?.plugin?.id) return null;
  // Tenable emits `severity` as a WORD ("critical") and `severity_id` as the
  // number. `parseInt("critical")` is NaN, `|| 0` made it 0, and a regreSSHion
  // RCE finding was graded `info` — and said so in its own message, which
  // rendered the label from the same 0. Read the id first, then map the word.
  // Stump Industries, LLC
  const sevNames: Record<string, number> = { info: 0, informational: 0, low: 1, medium: 2, high: 3, critical: 4 };
  const sev = Number.isFinite(Number(obj.severity_id)) ? Number(obj.severity_id)
    : Number.isFinite(Number(obj.severity)) ? Number(obj.severity)
    : (sevNames[String(obj.severity ?? "").toLowerCase()] ?? 0);
  const sevLabels = ["info", "low", "medium", "high", "critical"];
  return {
    timestamp: obj.last_found ? vendorTime(obj.last_found) : new Date(),
    source: "tenable-cloud",
    level: sev >= 4 ? "error" : sev >= 3 ? "error" : sev >= 2 ? "warn" : "info",
    category: "vulnerability",
    message: `[${sevLabels[sev] || "unknown"}] Plugin ${obj.plugin.id}: ${obj.plugin.name} on ${obj.asset?.ipv4 || obj.asset?.hostname}`,
    // The SCANNED asset was filed as the source — see the same fix in
    // parseNessusScan. A vulnerability finding's asset is its subject, not the
    // origin of traffic.
    destinationIp: safeIp(obj.asset?.ipv4),
    hostname: obj.asset?.hostname,
    // Tenable nests the affected service under `port: {port, protocol}` and it
    // was not read, so "regreSSHion on 22/tcp" arrived without the port — the
    // field that says WHICH listener to patch, and the only way to join a
    // finding to the traffic actually reaching it. Stump Industries, LLC
    port: safePort(obj.port?.port ?? obj.port),
    protocol: typeof obj.port?.protocol === "string" ? obj.port.protocol.toLowerCase() : undefined,
    // NO verdict. Tenable reports vulnerabilities and enforces nothing, and
    // `state` is a DISPOSITION whose values are OPEN and CLOSED — which the
    // action normaliser maps to "allow" and "block" respectively. So a live,
    // unremediated finding was filed as ALLOWED and a closed one as BLOCKED:
    // exactly backwards, and both invented. The state goes to a field.
    // `outcome: ""` on a record with no state asserted the key and gave it
    // nothing — and it OVERRODE the shared extractor's own outcome, since a
    // parser wins per key. Omit it instead.
    fields: {
      ...(typeof obj.state === "string" && obj.state ? { outcome: obj.state.toLowerCase() } : {}),
      ...(obj.asset?.hostname || obj.asset?.ipv4
        ? { targetObject: String(obj.asset.hostname || obj.asset.ipv4).slice(0, 128) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "tenable-cloud",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cribl (log pipeline / data plane) internal events
//    { "channel": "cribl", "level": "...", "message": "...", "worker": "...", "sourcetype": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCribl(obj: any): NormalizedLog | null {
  if (obj?.channel !== "cribl" && !obj?.cribl_host) return null;
  if (!obj?.message && !obj?.msg) return null;
  return {
    timestamp: obj.time ? vendorTime(parseFloat(obj.time) * 1000) : new Date(),
    source: "cribl",
    level: normalizeLevel(obj.level || obj.severity || "info"),
    category: "log_pipeline",
    message: obj.message || obj.msg || "",
    hostname: obj.worker || obj.cribl_host,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cribl",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Elastic Security (detection engine alerts)
//    { "kibana.alert.rule.name": "...", "kibana.alert.severity": "...", "kibana.alert.status": "..." }
// ══════════════════════════════════════════════════════════════════════════════
// ══════════════════════════════════════════════════════════════════════════════
// Elastic Common Schema (ECS) generic event — Beats/Agent network/host events,
// generic flow records, and any third-party shipper that adopts ECS naming.
// Distinguishing markers: @timestamp + nested event.category + (source.ip /
// destination.ip / host.name / network.transport) addressed as nested objects
// (not flat dotted strings — those land on parseElasticSecurity).
// ══════════════════════════════════════════════════════════════════════════════
export function parseElasticECS(obj: any): NormalizedLog | null {
  if (!obj || typeof obj !== "object") return null;
  if (!obj["@timestamp"]) return null;
  const ev = obj.event;
  if (!ev || typeof ev !== "object") return null;
  // A winlogbeat / Elastic Agent WINDOWS event (event.code + winlog.*) has a
  // dedicated parser that maps the event id (4625 → failed logon, warn) and
  // reads TargetUserName/IpAddress from winlog.event_data — namespaces this
  // generic ECS view never looks in. Claiming it here rendered a failed
  // domain logon as info with no user and no source IP. Defer.
  if (ev.code != null && obj.winlog?.channel
      && (obj.winlog?.event_data || obj.winlog?.provider_name)) return null;
  // event.category or event.action is the ECS-mandatory routing field.
  if (!ev.category && !ev.action && !ev.kind && !ev.dataset) return null;
  const src = obj.source && typeof obj.source === "object" ? obj.source : null;
  const dst = obj.destination && typeof obj.destination === "object" ? obj.destination : null;
  const host = obj.host && typeof obj.host === "object" ? obj.host : null;
  const user = obj.user && typeof obj.user === "object" ? obj.user : null;
  const net  = obj.network && typeof obj.network === "object" ? obj.network : null;
  // Need at least one nested ECS object — bare `event.category` on its own can
  // also describe vendor-specific shapes already handled upstream.
  if (!src && !dst && !host && !user && !net) return null;
  const outcome = String(ev.outcome ?? "").toLowerCase();
  const category = Array.isArray(ev.category) ? ev.category.join(",") : String(ev.category ?? ev.kind ?? "event");
  const action = Array.isArray(ev.action) ? ev.action.join(",") : (ev.action ?? ev.type ?? "");

  // ECS puts the whole substance of an endpoint alert in nested objects the old
  // message never touched: process.name / process.executable /
  // process.hash.sha256, file.path, rule.name, and event.type — which is where
  // Elastic Endpoint records the verdict ("denied"). A malware PREVENTION alert
  // therefore arrived as "[ECS] malware action=prevention src=10.130.4.9": no
  // binary, no path, no hash, no verdict. Elastic Agent is a first-class
  // shipper, so this was a blackout across an entire ingest path.
  const proc = obj.process && typeof obj.process === "object" ? obj.process : null;
  const file = obj.file && typeof obj.file === "object" ? obj.file : null;
  const rule = obj.rule && typeof obj.rule === "object" ? obj.rule : null;
  const evType = Array.isArray(ev.type) ? ev.type.join(",") : (ev.type ?? "");
  const hashOf = (o: any): string | undefined => {
    const h = o?.hash && typeof o.hash === "object" ? o.hash : null;
    const v = h?.sha256 ?? h?.sha1 ?? h?.md5;
    return typeof v === "string" ? v : undefined;
  };
  const procHash = hashOf(proc);
  const fileHash = hashOf(file);
  const kind = String(ev.kind ?? "").toLowerCase();
  const sevNum = Number(ev.severity ?? obj["kibana.alert.severity"]);

  return {
    timestamp: vendorTime(obj["@timestamp"]),
    source: "elastic-ecs",
    // An event.kind of "alert" is the shipper telling us it already decided
    // this matters; filing it at "info" put it in the slowest batch lane and
    // under-ranked it everywhere severity is read.
    level: kind === "alert" || outcome === "failure" ? "warn"
         : Number.isFinite(sevNum) && sevNum >= 73 ? "warn"
         : "info",
    // event.category is a LIST in ECS ("malware","intrusion_detection","file").
    // Joined with commas it is one string no filter matches; the first entry is
    // the primary one.
    category: (category || "event").split(",")[0],
    message: typeof obj.message === "string"
      ? obj.message
      : `[ECS] ${category}${action ? ` action=${action}` : ""}${evType && evType !== action ? ` type=${evType}` : ""}`
        + (rule?.name ? ` rule="${rule.name}"` : "")
        + (proc?.name ? ` process=${proc.name}` : "")
        + (proc?.executable ? ` image=${proc.executable}` : "")
        + (file?.path ? ` file=${file.path}` : file?.name ? ` file=${file.name}` : "")
        + (procHash ? ` hash=${procHash}` : "")
        + (fileHash && fileHash !== procHash ? ` filehash=${fileHash}` : "")
        + (src?.ip ? ` src=${src.ip}` : "") + (dst?.ip ? ` dst=${dst.ip}` : "")
        + (net?.transport ? ` proto=${net.transport}` : ""),
    sourceIp: safeIp(src?.ip),
    destinationIp: safeIp(dst?.ip),
    port: safePort(typeof dst?.port === "number" ? dst.port : undefined),
    protocol: safeProto(net?.transport ?? net?.protocol),
    user: safeUser(user?.name ?? user?.email),
    hostname: host?.name ?? host?.hostname,
    // event.action names WHAT happened ("prevention", "deletion"); event.type
    // carries the allow/deny verdict. Prefer the verdict when there is one, so
    // normalizeAction sees a verdict rather than a noun.
    // …and event.type is a list too: ["info","denied"] is a denial.
    action: (/\bdenied\b/i.test(evType) ? "denied" : /\ballowed\b/i.test(evType) ? "allowed"
      : /^(?:denied|allowed|blocked|start|end|creation|deletion|info)$/i.test(evType) ? evType : action) || undefined,
    // This parser set NO structured fields at all. Everything above spends the
    // record's substance on the message string — `process=`, `image=`, `file=`,
    // `hash=` — which an analyst can read and nothing can filter, group or
    // match a rule against. The ECS tree an event is searched through is built
    // from this `fields` map by logNormalizer's alias map, so an ECS record
    // naming powershell.exe arrived with process.name empty. Eight of the
    // twelve detection fields this schema specifies were lost; the three that
    // survived did so through a regex over the raw text happening to find a
    // distinctive leaf key.
    fields: _ecsDetectionFields(obj),
    iocs: extractHashIocs(JSON.stringify(obj)),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "elastic-ecs",
  };
}

export function parseElasticSecurity(obj: any): NormalizedLog | null {
  const ruleName = obj?.["kibana.alert.rule.name"] || obj?.["signal.rule.name"];
  const sev = obj?.["kibana.alert.severity"] || obj?.["signal.rule.severity"];
  if (!ruleName || !sev) return null;
  if (!obj?.["kibana.alert.status"] && !obj?.["signal.status"]) return null;
  const srcIp = obj?.["source.ip"] || obj?.["client.ip"];
  return {
    timestamp: obj?.["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "elastic-security",
    level: /critical|high/.test(String(sev).toLowerCase()) ? "error" : /medium/.test(String(sev).toLowerCase()) ? "warn" : "info",
    category: "threat_detection",
    message: `[${sev}] ${ruleName}: ${obj?.["kibana.alert.reason"] || obj?.["signal.rule.description"] || ""}`.substring(0, 300),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "elastic-security",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Abnormal Security (cloud email / business email compromise)
//    { "threatId": "...", "attackType": "...", "severity": "...", "recipientAddress": "...", "senderAddress": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseAbnormalSecurity(obj: any): NormalizedLog | null {
  // …and the gate demanded a THIRD field the product does not send. Abnormal's
  // Threat Log has no `severity`: it grades an attack by `attackType` and
  // `attackedParty`, not by a severity word. So the same record the comment
  // below describes — a documented BEC, with threatId and attackType present —
  // still failed here and still reached the generic JSON handler, where the
  // Office 365 message-trace gate then claimed it and filed an auto-remediated
  // Billing Account Update Fraud as a plain message trace at `info`, under a
  // different vendor's name.
  if (!obj?.threatId || !obj?.attackType) return null;
  // Abnormal's own API names these `fromAddress` and `toAddresses`/`recipients`;
  // only the `senderAddress`/`recipientAddress` spellings were accepted, so a
  // Business Email Compromise threat in the vendor's documented shape failed
  // this gate and fell through to the generic JSON handler — an
  // auto-remediated wire-transfer impersonation stored with no sender, no
  // recipient, no attack type and no severity.
  const sender = obj.senderAddress ?? obj.fromAddress ?? obj.from_address;
  const recipientRaw = obj.recipientAddress ?? obj.toAddresses ?? obj.recipients ?? obj.to_addresses;
  const recipient = Array.isArray(recipientRaw)
    ? recipientRaw.filter((x: unknown) => typeof x === "string")[0]
    : recipientRaw;
  if (!recipient && !sender) return null;
  const sev = String(obj.severity ?? "").toLowerCase();
  // With no severity word to read, grade it the way Abnormal itself does: the
  // money-movement attack types are the ones that cost, and a VIP or executive
  // as the attacked party is the same signal from the other direction.
  const isFraud = /fraud|invoice|payroll|billing|wire|payment|extortion/i.test(String(obj.attackType))
    || /vip|executive/i.test(String(obj.attackedParty ?? ""));
  return {
    timestamp: obj.firstObserved ?? obj.receivedTime ? vendorTime(obj.firstObserved ?? obj.receivedTime) : new Date(),
    source: "abnormal-security",
    level: /critical|extreme|high/.test(sev) || isFraud ? "error" : /medium/i.test(sev) ? "warn" : "info",
    category: "email_security",
    // The attack STRATEGY (impersonation of an external party, of the CEO, a
    // compromised internal account) and the subject line are what separate one
    // BEC from another; neither reached the message.
    message: `${sev ? `[${sev}] ` : ""}${obj.attackType}${obj.attackStrategy ? ` / ${obj.attackStrategy}` : ""}: from=${sender || ""} to=${recipient || ""}${obj.subject ? ` subject="${String(obj.subject).slice(0, 80)}"` : ""}`,
    user: safeUser(recipient),
    action: obj.remediationStatus || "detected",
    sourceIp: safeIp(obj.senderIpAddress ?? obj.sender_ip_address),
    fields: {
      ...(obj.attackType ? { threatName: String(obj.attackType).slice(0, 128) } : {}),
      ...(obj.attackVector ? { attackVector: String(obj.attackVector).slice(0, 64) } : {}),
      ...(obj.impersonatedParty ? { targetObject: String(obj.impersonatedParty).slice(0, 128) } : {}),
      ...(obj.attackedParty ? { attackedParty: String(obj.attackedParty).slice(0, 64) } : {}),
      ...(obj.remediationStatus ? { disposition: String(obj.remediationStatus).slice(0, 64) } : {}),
      ...(sender ? { senderAddress: String(sender).slice(0, 320) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "abnormal-security",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Area 1 / Cloudflare Email Security
//    { "alert": { "type": "BEC|PHISHING|MALWARE", "score": N, "sender": "...", "recipient": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseArea1(obj: any): NormalizedLog | null {
  const alert = obj?.alert || obj;
  if (!alert?.type || !alert?.score || !alert?.sender) return null;
  if (!["BEC", "PHISHING", "MALWARE", "SPAM", "BULK"].includes(alert.type)) return null;
  const score = parseFloat(alert.score) || 0;
  return {
    timestamp: alert.ts ? vendorTime(alert.ts) : new Date(),
    source: "cloudflare-email",
    level: score >= 0.9 ? "error" : score >= 0.7 ? "warn" : "info",
    category: "email_security",
    message: `[${alert.type}] score=${score} from=${alert.sender} to=${alert.recipient || ""}`,
    action: alert.disposition || "detected",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "area1-email",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft Teams (compliance / security audit — E5 license)
//    { "Workload": "MicrosoftTeams", "Operation": "...", "UserId": "...", "ClientIP": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseMSTeams(obj: any): NormalizedLog | null {
  if (obj?.Workload !== "MicrosoftTeams") return null;
  if (!obj?.Operation || !obj?.UserId) return null;
  const isRisky = /delete|remove|bypass|leak|exfil|external/i.test(obj.Operation);
  return {
    timestamp: obj.CreationTime ? vendorTime(obj.CreationTime) : new Date(),
    source: "ms-teams",
    level: isRisky ? "warn" : "info",
    category: "application",
    message: `${obj.Operation}: user=${obj.UserId} ip=${obj.ClientIP || ""}`,
    sourceIp: safeIp(obj.ClientIP),
    user: safeUser(obj.UserId),
    action: obj.Operation.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "ms-teams",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Google Drive / Google Workspace Drive events (separate from general Workspace)
//    { "kind": "admin#reports#activity", "actor": {...}, "events": [{ "name": "download|share|..." }] }
// ══════════════════════════════════════════════════════════════════════════════
export function parseGoogleDrive(obj: any): NormalizedLog | null {
  if (obj?.kind !== "admin#reports#activity") return null;
  if (!obj?.actor?.email || !obj?.events) return null;
  if (!obj?.id?.applicationName?.includes("drive")) return null;
  const ev = (obj.events || [])[0] || {};
  const isRisky = /share|download|delete|move|external/i.test(ev.name || "");
  return {
    timestamp: obj.id?.time ? vendorTime(obj.id.time) : new Date(),
    source: "google-drive",
    level: isRisky ? "warn" : "info",
    category: "application",
    // NOTE: this parser is SHADOWED for the records it was written for.
    // parseGoogleWorkspace (pack02-sonicwall) accepts any `admin#reports#
    // activity` document carrying `id.applicationName`, and runs first — so a
    // Drive ACL change is claimed there, not here, and this body is unreachable
    // on real input. The same shadowing the Azure generic parser had over its
    // resource-specific siblings, and the same shadowing the Workspace ADMIN
    // parser has one pack over.
    //
    // It is left alone deliberately. Drive's parameters DO now reach the
    // message, through the allow-list in _gwParams that the claiming parser
    // uses. Rewriting this body as well would be a change nothing exercises,
    // and this repo has twice recorded that a parser widened without a record
    // to prove it is not a fix. Changing the dispatch order is the real repair
    // and it needs its own batch.
    message: `${ev.name || "event"}: user=${obj.actor?.email || ""} ip=${obj.ipAddress || ""}`,
    sourceIp: safeIp(obj.ipAddress),
    user: safeUser(obj.actor?.email),
    action: (ev.name || "").toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "google-drive",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Dropbox Business (enterprise file sharing audit)
//    { "events": [{ "event_type": { "description": "..." }, "actor": { "user": {...} } }] }
// ══════════════════════════════════════════════════════════════════════════════
export function parseDropbox(obj: any): NormalizedLog | null {
  // The team_log API returns {events:[...]}; per-event shippers emit each
  // event object directly ({event_type:{".tag",description}, actor, origin}).
  const events = obj?.events;
  const ev = Array.isArray(events) && events.length > 0 ? events[0]
    : (obj?.event_type && obj?.actor ? obj : null);
  if (!ev?.event_type || !ev?.actor) return null;
  const desc = ev.event_type.description || ev.event_type[".tag"];
  if (!desc) return null;
  const tag = ev.event_type[".tag"] || "";
  const isRisky = /delete|share|external|download|password|admin/i.test(desc + tag);
  const ip = ev.origin?.geo_location?.ip_address;
  const user = ev.actor?.user?.email;
  return {
    timestamp: ev.timestamp ? vendorTime(ev.timestamp) : new Date(),
    source: "dropbox",
    level: isRisky ? "warn" : "info",
    category: "application",
    message: `${desc}: user=${user || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: tag || desc.toLowerCase().replace(/\s+/g, "_"),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "dropbox",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Webex JSON (Webex Control Hub compliance audit)
//    { "actorId": "...", "actorEmail": "...", "eventType": "...", "targetType": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoWebexJson(obj: any): NormalizedLog | null {
  if (!obj?.actorEmail || !obj?.eventType) return null;
  if (!obj?.actorId && !obj?.targetType) return null;
  // The Events API names it `actorOrgId`; only `orgId` was accepted, so every
  // Webex admin event failed this gate — including a board deck downloaded out
  // of a private space with externalShare set.
  if (!obj?.orgId && !obj?.actorOrgId) return null;
  // A file leaving a private space, and an external share, are the events this
  // product is ingested for; neither verb was in the list.
  const isRisky = /delete|remove|ban|blocked|exfil|data_loss|download|share/i.test(String(obj.eventType))
    || obj?.data?.externalShare === true;
  return {
    timestamp: obj.created ? vendorTime(obj.created) : new Date(),
    source: "cisco-webex",
    level: isRisky ? "warn" : "info",
    category: "application",
    // WHICH file, and out of WHICH space, is the content of a download record —
    // "target=" empty said only that something happened.
    message: [`${obj.eventType}:`,
              `user=${obj.actorEmail}`,
              obj.data?.fileName ? `file=${obj.data.fileName}` : "",
              obj.data?.spaceName ? `space="${obj.data.spaceName}"` : "",
              obj.data?.externalShare === true ? "externalShare=true" : "",
              obj.targetType ? `target=${obj.targetType}` : ""].filter(Boolean).join(" "),
    user: safeUser(obj.actorEmail),
    // WHO WAS DEACTIVATED. A Webex admin audit event names the actor in
    // `actorEmail` and its subject in `targetName`, with `targetType` saying
    // what kind of thing the subject is. Only `USER` is read, because the same
    // pair names rooms, devices and licences on other events, and a room name
    // in a person column is the defect this guard exists to prevent.
    //
    // The message above interpolates `targetType`, not `targetName` — so a
    // `user_deactivated` rendered as `target=USER` and the account that was
    // deactivated, contractor@example.com in the corpus, appeared nowhere at
    // all: not in a column, and not even in the prose.
    ...(/^user$/i.test(String(obj.targetType ?? "")) && targetPrincipal(obj.targetName ?? obj.targetEmail)
      ? { fields: { targetUser: targetPrincipal(obj.targetName ?? obj.targetEmail)! } } : {}),
    action: obj.eventType.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-webex",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Okta System Log (newer format — separate from existing Okta parser)
//    { "eventType": "...", "actor": { "alternateId": "...", "type": "User" }, "client": { "ipAddress": "..." } }
// This supplements the existing parseOkta with broader event coverage.
// ══════════════════════════════════════════════════════════════════════════════
export function parseOktaV2(obj: any): NormalizedLog | null {
  if (!obj?.eventType || !obj?.actor?.alternateId || !obj?.client?.ipAddress) return null;
  if (!obj?.uuid || !obj?.published) return null;
  const isFailure = /fail|FAIL|denied|suspended|locked/i.test(obj.outcome?.result || obj.eventType);
  const isRisky = /admin|privilege|mfa|factor|bypass|policy/i.test(obj.eventType);
  return {
    timestamp: vendorTime(obj.published),
    source: "okta",
    level: isFailure ? "warn" : isRisky ? "warn" : "info",
    category: "authentication",
    message: `${obj.eventType}: ${obj.outcome?.reason || ""} user=${obj.actor?.alternateId} ip=${obj.client?.ipAddress}`,
    sourceIp: safeIp(obj.client?.ipAddress),
    user: safeUser(obj.actor?.alternateId),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "okta",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Proofpoint TAP (Targeted Attack Protection) — webhooks/SIEM JSON
//    { "GUID": "...", "classification": "malware|phish|...", "severity": "critical|high|...", "recipients": [...] }
// ══════════════════════════════════════════════════════════════════════════════
export function parseProofpointTAP(obj: any): NormalizedLog | null {
  if (!obj?.GUID || !obj?.classification || !obj?.recipients) return null;
  if (!obj?.severity && !obj?.scoreThreshold) return null;
  const sev = String(obj.severity || "medium").toLowerCase();
  const recipient = (obj.recipients || [])[0] || "";
  return {
    timestamp: obj.messageTime ? vendorTime(obj.messageTime) : new Date(),
    source: "proofpoint-tap",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "email_security",
    message: `[${sev}] ${obj.classification}: ${obj.subject || ""} to=${recipient}`,
    user: safeUser(recipient),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "proofpoint-tap",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Mimecast SIEM Integration (JSON API export — complements existing Mimecast parser)
//    { "type": "MTA|PROCESS|JRNL|AV|SPAM|...", "senderAddress": "...", "recipientAddress": "...", "action": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseMimecastJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.senderAddress || !obj?.recipientAddress) return null;
  if (!["MTA", "PROCESS", "JRNL", "AV", "SPAM", "IMPERSONATION", "URL", "ATTACHMENT"].includes(obj.type)) return null;
  const isBlocked = /block|reject|quarantine/i.test(obj.action || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "mimecast",
    level: /AV|SPAM|IMPERSONATION/.test(obj.type) ? "warn" : "info",
    category: "email_security",
    message: `[${obj.type}] ${obj.action || ""}: from=${obj.senderAddress} to=${obj.recipientAddress}`,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "mimecast",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Juniper Mist Cloud (AI-driven WiFi / SD-WAN) — JSON API events
//    { "type": "CLIENT_DHCP_FAILED|ASSOCIATE|DISASSOCIATE|...", "site_name": "...", "mac": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseJuniperMistJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.site_name || !obj?.mac) return null;
  if (!obj?.ap && !obj?.site_id && !obj?.timestamp) return null;
  const isFailure = /fail|error|disconnect|deauth/i.test(obj.type);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp * 1000) : new Date(),
    source: "juniper-mist",
    level: isFailure ? "warn" : "info",
    category: "network",
    message: `${obj.type} site=${obj.site_name} ap=${obj.ap || ""} client=${obj.mac}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "juniper-mist",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Forescout CounterACT (JSON API export)
//    { "ip": "...", "host_name": "...", "action": "...", "policy_name": "...", "status": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseForescoutJson(obj: any): NormalizedLog | null {
  if (!obj?.ip || !obj?.policy_name || !obj?.action) return null;
  if (!obj?.host_name && !obj?.mac_address) return null;
  const isBlocked = /block|isolate|quarantine|deny/i.test(obj.action);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "forescout",
    level: isBlocked ? "warn" : "info",
    category: "nac",
    message: `${obj.action} host=${obj.host_name || ""} ip=${obj.ip} policy=${obj.policy_name}`,
    sourceIp: safeIp(obj.ip),
    hostname: obj.host_name,
    action: obj.action.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "forescout",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Tines SOAR (no-code security automation)
//    { "type": "story_run|agent_run|...", "story_name": "...", "status": "success|error", "timestamp": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseTines(obj: any): NormalizedLog | null {
  // Tines' AUDIT LOG — GET /api/v1/audit_logs, which is the feed Panther,
  // Google SecOps and Hunters actually ingest — carries none of these: its
  // entries are {created_at, operation_name, id, inputs, outputs, request_ip,
  // request_user_agent, user_id, user_email, tenant_id}. Requiring type+status
  // plus a story/agent/team name made this parser unreachable for the only
  // Tines feed a SIEM receives.
  const tinesAudit = obj?.operation_name != null
    && (obj?.user_email != null || obj?.user_id != null || obj?.request_ip != null);
  if (!tinesAudit) {
    if (!obj?.type || !obj?.status) return null;
    if (!obj?.story_name && !obj?.agent_name && !obj?.team_name) return null;
  }
  if (!tinesAudit
      && !["story_run", "agent_run", "story_error", "audit"].includes(obj.type)
      && !/tines/i.test(JSON.stringify(obj).substring(0, 100))) return null;
  const isFailure = /error|fail/i.test(String(obj.status ?? ""));
  // The body assumed the story-run shape too, so an audit entry rendered as
  // "undefined story= status=undefined" — claimed, and then emptied. An audit
  // log's content is the OPERATION, who performed it and from where.
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp)
             : obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "tines",
    level: isFailure ? "error" : "info",
    category: "soar",
    message: tinesAudit
      ? `Tines audit: ${obj.operation_name}`
        + `${obj.user_email ? ` user=${obj.user_email}` : obj.user_id ? ` user_id=${obj.user_id}` : ""}`
        + `${obj.request_ip ? ` from=${obj.request_ip}` : ""}`
        + `${obj.tenant_id ? ` tenant=${obj.tenant_id}` : ""}`
      : `${obj.type} story=${obj.story_name || ""} status=${obj.status}`,
    user: safeUser(obj.user_email),
    sourceIp: safeIp(obj.request_ip),
    action: tinesAudit ? String(obj.operation_name) : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "tines",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Swimlane SOAR (security orchestration)
//    { "type": "case|record|action", "applicationId": "...", "status": "In Progress|...", "assignedTo": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSwimlaneSoar(obj: any): NormalizedLog | null {
  if (!obj?.applicationId || !obj?.status) return null;
  if (!obj?.type || !["case", "record", "action", "workflow"].includes(obj.type)) return null;
  if (!obj?.createdByUser && !obj?.modifiedByUser) return null;
  const isFailure = /error|fail/i.test(obj.status);
  return {
    timestamp: obj.createdDate ? vendorTime(obj.createdDate) : new Date(),
    source: "swimlane",
    level: isFailure ? "error" : "info",
    category: "soar",
    message: `${obj.type}=${obj.name || obj.id || ""} status=${obj.status} app=${obj.applicationId}`,
    user: safeUser(obj.createdByUser?.displayName || obj.assignedTo),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "swimlane",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Global Protect (JSON format from PAN-OS)
//    { "type": "globalprotect", "stage": "...", "user": "...", "srcip": "...", "reason": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseGlobalProtectJson(obj: any): NormalizedLog | null {
  if (obj?.type !== "globalprotect" && obj?.logtype !== "globalprotect") return null;
  if (!obj?.user || !obj?.srcip) return null;
  if (!obj?.stage && !obj?.description) return null;
  const isFailure = /fail|error|denied|disconnect/i.test(obj.stage || obj.description || "");
  return {
    timestamp: obj.time_generated ? vendorTime(obj.time_generated) : new Date(),
    source: "globalprotect",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `${obj.stage || "vpn"} user=${obj.user} src=${obj.srcip} reason=${obj.reason || ""}`,
    sourceIp: safeIp(obj.srcip),
    user: safeUser(obj.user),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "globalprotect",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// CrowdStrike Humio / LogScale (cloud log management)
//    { "@type": "Alert|Detection", "@timestamp": "...", "rule": "...", "severity": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseHumio(obj: any): NormalizedLog | null {
  if (!obj?.["@type"] || !obj?.["@timestamp"]) return null;
  if (!["Alert", "Detection", "Event"].includes(obj["@type"])) return null;
  if (!obj?.rule && !obj?.name && !obj?.query) return null;
  const sev = String(obj.severity || "medium").toLowerCase();
  return {
    timestamp: vendorTime(obj["@timestamp"]),
    source: "humio",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "siem",
    message: `[${sev}] ${obj.rule || obj.name || "detection"}: ${(obj.description || "").substring(0, 200)}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "humio",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Obsidian Security (SaaS security / SSPM)
//    { "type": "threat|policy|anomaly", "app": "...", "user": {"email": "..."}, "risk_score": N }
// ══════════════════════════════════════════════════════════════════════════════
export function parseObsidian(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.app || !obj?.user?.email) return null;
  if (!["threat", "policy", "anomaly", "alert"].includes(obj.type)) return null;
  const risk = parseFloat(obj.risk_score || obj.riskScore || 0);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "obsidian",
    level: risk >= 70 ? "error" : risk >= 40 ? "warn" : "info",
    category: "sspm",
    message: `[risk:${risk}] ${obj.type}: ${obj.title || ""} app=${obj.app} user=${obj.user.email}`,
    user: safeUser(obj.user.email),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "obsidian",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Auth0 tenant log (log stream / Management API)
//    { "date": "...", "type": "s|f|fp|gd_...", "client_id": "...", "ip": "...",
//      "user_name": "...", "log_id": "...", "connection": "...", "tenant_name": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export const _AUTH0_TYPE_ACTIONS: Record<string, string> = {
  s: "login_success", f: "login_failed", fp: "login_failed_password",
  fu: "login_failed_user", flo: "logout_failed", slo: "logout_success",
  ss: "signup_success", fs: "signup_failed", sce: "change_email_success",
  scp: "change_password_success", fcp: "change_password_failed",
  gd_enrollment_complete: "mfa_enrolled", gd_auth_succeed: "mfa_success",
  gd_auth_failed: "mfa_failed", limit_wc: "blocked_account", limit_mu: "blocked_ip",
};
export function parseAuth0Log(obj: any): NormalizedLog | null {
  // log_id + client_id + short type code is the Auth0 tenant-log signature.
  if (!obj?.log_id || !obj?.client_id || typeof obj?.type !== "string" || !obj?.date) return null;
  const action = _AUTH0_TYPE_ACTIONS[obj.type] ?? obj.type;
  const isFailure = /^f|failed|limit|blocked/i.test(obj.type) || /fail|block/i.test(action);
  return {
    timestamp: vendorTime(obj.date),
    source: "auth0",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: [String(obj.description || action || "").trim(),
              (obj.user_name || obj.user_id) ? `user=${obj.user_name || obj.user_id}` : "",
              obj.connection ? `connection=${obj.connection}` : "",
              (obj.client_name || obj.client_id) ? `client=${obj.client_name || obj.client_id}` : "",
             ].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.ip),
    user: safeUser(obj.user_name || obj.user_id),
    action,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "auth0",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cloudflare Access (Zero Trust) authentication audit log
//    { "Event": "login", "UserEmail": "...", "IPAddress": "...", "Allowed": true,
//      "AppDomain": "...", "AppUUID": "...", "Connection": "...", "RayID": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCloudflareAccessAudit(obj: any): NormalizedLog | null {
  if (!obj?.AppDomain || !obj?.UserEmail || obj?.Allowed === undefined) return null;
  const allowed = obj.Allowed !== false;
  return {
    timestamp: obj.CreatedAt ? vendorTime(obj.CreatedAt) : new Date(),
    source: "cloudflare-access",
    level: allowed ? "info" : "warn",
    category: "authentication",
    message: `${obj.Event || "login"} ${allowed ? "allowed" : "denied"} user=${obj.UserEmail} app=${obj.AppDomain} via ${obj.Connection || ""} country=${obj.Country || ""}`,
    sourceIp: safeIp(obj.IPAddress),
    user: safeUser(obj.UserEmail),
    action: allowed ? "allow" : "deny",
    application: obj.AppDomain,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cloudflare-access",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cloudflare Gateway HTTP log (Zero Trust web filtering)
//    { "Datetime": "...", "Action": "block", "PolicyName": "...", "Email": "...",
//      "SourceIP": "...", "DestinationIP": "...", "HTTPHost": "...", "URL": "...",
//      "HTTPMethod": "...", "DeviceName": "...", "URLCategoryNames": [...] }
//
// The DNS half of Gateway had a parser and the HTTP half did not, so a blocked
// request reached no Cloudflare parser at all — and was picked up instead by
// the CyberArk audit gate, which accepted any record carrying a `PolicyID`.
// A POST to a command-and-control domain, blocked by policy, was reported as a
// privileged-access audit event at `info` with the message "block".
// ══════════════════════════════════════════════════════════════════════════════
export function parseCloudflareGatewayHttp(obj: any): NormalizedLog | null {
  // `HTTPHost`+`URL` together are Gateway's own HTTP-log spelling. Requiring an
  // Action or a policy alongside them keeps this from claiming any record that
  // merely mentions a URL.
  if (typeof obj?.HTTPHost !== "string" || typeof obj?.URL !== "string") return null;
  if (obj?.Action === undefined && obj?.PolicyName === undefined) return null;
  const act = String(obj.Action ?? "");
  const isBlocked = /block|isolate/i.test(act);
  const cats = Array.isArray(obj.URLCategoryNames) ? obj.URLCategoryNames
    : Array.isArray(obj.Categories) ? obj.Categories : [];
  return {
    timestamp: obj.Datetime ? vendorTime(obj.Datetime) : new Date(),
    source: "cloudflare-gateway",
    level: isBlocked ? "warn" : "info",
    category: "proxy",
    message: [act || "http",
              obj.HTTPMethod ? String(obj.HTTPMethod) : "",
              obj.URL,
              obj.Email ? `user=${obj.Email}` : "",
              obj.DeviceName ? `device=${obj.DeviceName}` : "",
              obj.PolicyName ? `policy=${obj.PolicyName}` : "",
              cats.length ? `category=${cats.join(",")}` : "",
              // A file stopped on the way out names itself and says why.
              obj.BlockedFileName ? `file=${obj.BlockedFileName}` : "",
              obj.BlockedFileReason ? `reason=${obj.BlockedFileReason}` : ""]
             .filter(Boolean).join(" "),
    sourceIp: safeIp(obj.SourceIP ?? obj.SourceInternalIP),
    destinationIp: safeIp(obj.DestinationIP),
    // `DestinationPort` is on every Gateway HTTP record and was read by
    // nothing, so the destination was half an address: rules and pivots that
    // key a service port — 443 against 8080, a proxy on an odd port — had
    // nothing to match, though the column was right there in the record.
    port: safePort(obj.DestinationPort ?? obj.DstPort),
    user: safeUser(obj.Email),
    hostname: typeof obj.DeviceName === "string" ? obj.DeviceName : undefined,
    action: act || undefined,
    fields: {
      ...(obj.PolicyName ? { policyName: String(obj.PolicyName).slice(0, 128) } : {}),
      ...(cats.length ? { category: cats.join(",").slice(0, 200) } : {}),
      ...(typeof obj.UserAgent === "string" ? { userAgent: obj.UserAgent.slice(0, 300) } : {}),
      ...(typeof obj.HTTPMethod === "string" ? { httpMethod: obj.HTTPMethod.slice(0, 16) } : {}),
      ...(typeof obj.URL === "string" ? { requestUrl: obj.URL.slice(0, 500) } : {}),
      ...(typeof obj.BlockedFileHash === "string" ? { fileHash: obj.BlockedFileHash.slice(0, 128) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cloudflare-gateway-http",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cloudflare Gateway DNS log (Zero Trust DNS filtering)
//    { "Datetime": "...", "QueryName": "...", "ResolverDecision": "blockedError",
//      "SrcIP": "...", "DstIP": "...", "Action": "block", "Email": "...", "PolicyName": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCloudflareGatewayDns(obj: any): NormalizedLog | null {
  if (!obj?.QueryName || !obj?.ResolverDecision) return null;
  const isBlocked = /block/i.test(obj.Action || obj.ResolverDecision || "");
  return {
    timestamp: obj.Datetime ? vendorTime(obj.Datetime) : new Date(),
    source: "cloudflare-gateway",
    level: isBlocked ? "warn" : "info",
    category: "dns",
    message: `${obj.Action || obj.ResolverDecision} ${obj.QueryType || ""} ${obj.QueryName} user=${obj.Email || ""} policy=${obj.PolicyName || ""}`,
    sourceIp: safeIp(obj.SrcIP),
    destinationIp: safeIp(obj.DstIP),
    user: safeUser(obj.Email),
    action: obj.Action || obj.ResolverDecision,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cloudflare-gateway-dns",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Docker Engine event (docker events --format json / events API)
//    { "status": "start", "id": "...", "from": "nginx:1.25", "Type": "container",
//      "Action": "start", "Actor": { "ID": "...", "Attributes": {...} }, "timeNano": ... }
// ══════════════════════════════════════════════════════════════════════════════
export function parseDockerEngineEvent(obj: any): NormalizedLog | null {
  if (!obj?.Type || !obj?.Action || !obj?.Actor) return null;
  if (obj.timeNano === undefined && obj.scope === undefined) return null;
  const name = obj.Actor?.Attributes?.name || "";
  const image = obj.Actor?.Attributes?.image || obj.from || "";
  const isBad = /die|kill|oom|destroy/i.test(obj.Action);
  return {
    timestamp: typeof obj.time === "number" ? vendorTime(obj.time * 1000) : new Date(),
    source: "docker",
    level: isBad ? "warn" : "info",
    category: "container",
    message: `${obj.Type} ${obj.Action} ${name || String(obj.id || "").slice(0, 12)} image=${image}`,
    hostname: name || undefined,
    action: obj.Action,
    application: image || undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "docker-event",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Barracuda Web Security Gateway (web filter JSON export)
//    { "product": "Barracuda Web Security Gateway", "log_type": "web", "action": "block",
//      "src_ip": "...", "dst_ip": "...", "url": "...", "user": "...", "category": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseBarracudaWebGateway(obj: any): NormalizedLog | null {
  if (!/barracuda/i.test(String(obj?.product ?? ""))) return null;
  if (!obj?.src_ip && !obj?.url) return null;
  const isBlocked = /block|deny/i.test(obj.action || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "barracuda",
    level: isBlocked ? "warn" : "info",
    category: obj.category || obj.log_type || "web_filter",
    message: `${obj.action || ""} ${obj.method || ""} ${obj.url || ""} user=${obj.user || ""} reason=${obj.reason || ""}`,
    sourceIp: safeIp(obj.src_ip),
    destinationIp: safeIp(obj.dst_ip),
    port: safePort(obj.dst_port),
    protocol: safeProto(obj.protocol),
    user: safeUser(obj.user),
    action: obj.action,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "barracuda-web-gateway",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Snort 3 alert_json output
//    { "seconds": ..., "action": "allow", "class": "...", "msg": "...", "gid": 1,
//      "sid": 2100498, "rule": "1:2100498:7", "src_addr": "...", "dst_addr": "...", "proto": "TCP" }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSnort3Alert(obj: any): NormalizedLog | null {
  if (obj?.sid === undefined || obj?.gid === undefined || !obj?.msg) return null;
  if (!obj?.src_addr && !obj?.src_ap) return null;
  const priority = Number(obj.priority ?? 3);
  return {
    timestamp: typeof obj.seconds === "number" ? vendorTime(obj.seconds * 1000) : new Date(),
    source: "snort",
    level: priority <= 1 ? "error" : priority <= 2 ? "warn" : "info",
    // `class` is Snort's own classification taxonomy ("Potentially Bad
    // Traffic"), not ours. Reading it into `category` made Snort 3 the ONE IDS
    // parser of fifteen whose category is not `ids`, so a category filter for
    // intrusion detection matched every other IDS feed and missed this one.
    // The classification is still worth having — it just is not a category.
    category: "ids",
    message: `[${obj.rule || `${obj.gid}:${obj.sid}`}] ${obj.msg} ${obj.src_ap || obj.src_addr || ""} → ${obj.dst_ap || obj.dst_addr || ""}`,
    sourceIp: safeIp(obj.src_addr || String(obj.src_ap || "").split(":")[0]),
    destinationIp: safeIp(obj.dst_addr || String(obj.dst_ap || "").split(":")[0]),
    // dst_ap is "addr:port"; falling back to `src_port` put the SOURCE port in
    // the destination-port column, which is worse than leaving it empty — a
    // port-keyed rule would match the wrong end of the conversation.
    port: safePort(obj.dst_port ?? String(obj.dst_ap ?? "").split(":")[1]),
    protocol: safeProto(obj.proto),
    action: obj.action,
    // The same SID convention the Snort 2 fast-log parser already ships, so a
    // rule pivoting on `application="sid-1:2100498:7"` sees the same detection
    // whichever output format the sensor was configured to write.
    application: obj.rule ? `sid-${obj.rule}` : `sid-${obj.gid}:${obj.sid}`,
    fields: {
      ...(obj.class ? { classification: String(obj.class) } : {}),
      ...(obj.service ? { service: String(obj.service) } : {}),
      ...(obj.src_port != null ? { sourcePort: String(obj.src_port) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "snort3",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ModSecurity audit log (JSON format, SecAuditLogFormat JSON — v2/v3)
//    { "transaction": { "remote_address": "...", "local_address": "...", "request": {...},
//      "response": {...}, "producer": { "modsecurity": "..." }, "messages": [...] } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseModSecurityAudit(obj: any): NormalizedLog | null {
  const tx = obj?.transaction;
  if (!tx || typeof tx !== "object") return null;
  if (!tx.producer?.modsecurity && !(Array.isArray(tx.messages ?? obj.messages) && tx.remote_address)) return null;
  const msgs = tx.messages ?? obj.messages ?? [];
  const firstMsg = Array.isArray(msgs) ? msgs[0] : undefined;
  const httpCode = tx.response?.http_code;
  const sevText = String(firstMsg?.details?.severity ?? "");
  return {
    timestamp: tx.time ? vendorTime(tx.time.replace(/^(\d{2})\/(\w{3})\/(\d{4}):/, "$1 $2 $3 ")) : new Date(),
    source: "modsecurity",
    level: /CRITICAL|EMERGENCY|ALERT/i.test(sevText) ? "error" : firstMsg ? "warn" : "info",
    category: "waf",
    message: `${firstMsg?.message || "audit"} ${tx.request?.request_line || ""} → ${httpCode ?? ""} rule=${firstMsg?.details?.ruleId || ""}`,
    sourceIp: safeIp(tx.remote_address),
    destinationIp: safeIp(tx.local_address),
    port: safePort(tx.local_port),
    action: httpCode >= 400 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "modsecurity-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Caddy structured access log (JSON encoder)
//    { "level": "info", "ts": 1697392833.123, "logger": "http.log.access",
//      "msg": "handled request", "request": { "remote_ip": "...", "remote_port": "..." },
//      "status": 200, "size": ..., "duration": ... }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCaddyAccess(obj: any): NormalizedLog | null {
  if (typeof obj?.logger !== "string" || !obj.logger.startsWith("http.log")) return null;
  if (!obj?.request?.remote_ip && !obj?.request?.client_ip) return null;
  const req = obj.request;
  const status = Number(obj.status ?? 0);
  return {
    timestamp: typeof obj.ts === "number" ? vendorTime(obj.ts * 1000) : new Date(),
    source: "caddy",
    level: status >= 500 || obj.level === "error" ? "error" : status >= 400 || obj.level === "warn" ? "warn" : "info",
    category: "webserver",
    message: `${req.method || "GET"} ${req.host || ""}${req.uri || ""} → ${status}`,
    sourceIp: safeIp(req.remote_ip || req.client_ip),
    port: safePort(req.remote_port),
    protocol: safeProto(req.proto),
    action: status >= 400 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "caddy",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// FireEye / Trellix HX endpoint alert JSON
//    { "msg": "alert.detected", "appliance": "HX-...", "hostName": "...", "primaryIP": "...",
//      "threatType": "exploit", "alert": { "name": "...", "severity": "high" }, "user": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseFireEyeHX(obj: any): NormalizedLog | null {
  if (!obj?.appliance) return null;
  if (typeof obj?.alert !== "object" && !/^alert\./.test(String(obj?.msg ?? ""))) return null;
  const severity = String(obj.alert?.severity ?? obj.severity ?? "medium");
  return {
    timestamp: obj.eventTime || obj.timestamp ? vendorTime(obj.eventTime || obj.timestamp) : new Date(),
    source: "fireeye-hx",
    level: /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info",
    category: "edr",
    message: `${obj.alert?.name || obj.msg || "HX alert"} host=${obj.hostName || ""} process=${obj.process || ""} threat=${obj.threatType || ""}`,
    sourceIp: safeIp(obj.primaryIP),
    hostname: obj.hostName,
    user: safeUser(obj.user),
    action: obj.action || obj.resolution?.toLowerCase() || "detected",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "fireeye-hx",
  };
}

// `_GENERIC_JSON_KEYS` and `_buildGenericJsonResult` moved to
// server/parsers/jsonGenericFallback.ts. The copy that lived here claimed to
// mirror the full reader at the bottom of parseJSON and had stopped doing so,
// which made a record's fields depend on which of the three doors into the
// generic fallback it came through — see that module's header.

// The generic JSON fallbacks passed `obj.category` through verbatim, so a
// vendor's own taxonomy silently became ours: "Medical Devices" (Armis),
// "AuditEvent" (Azure Key Vault), "Enrollment" (Intune), "Firewall Deny"
// (QRadar) all reached storage as ExSIEM categories. `category` is a filter and
// grouping dimension — a value outside the house vocabulary is invisible to
// every category filter in the UI and to every rule that scopes by it, and each
// vendor inventing its own bucket fragments the taxonomy permanently, one
// unclaimed record at a time.
//
// Deliberately a PASS-LIST, not a blocklist: an unrecognised value falls back to
// the caller's default rather than being written through. Case and separators
// are normalised first, so "Account Management" and "account-management" both
// land on the same bucket instead of creating two more.
export const _HOUSE_CATEGORIES = new Set([
  "security", "network", "authentication", "endpoint", "cloud", "vulnerability",
  "system", "firewall", "application", "account_management", "threat", "database",
  "siem", "monitoring", "identity", "compliance", "waf", "policy_change", "email",
  "edr", "mdm", "itsm", "storage", "vpn", "soar", "process", "file_access",
  "privilege", "persistence", "defense_evasion", "raw", "container", "dns",
  "web", "proxy", "wireless", "virtualization", "asset_management", "ot_security",
  "network_security", "application_security", "privilege_management", "audit",
  "backup", "dlp", "iam",
  // Two buckets that dedicated parsers already emit — ten malware parsers and
  // fifteen IDS parsers — and that the pass-list did not carry, so a CEF class
  // id of "Malware" or a generic record naming either fell through to the
  // caller's default and split those feeds across two buckets.
  "malware", "ids",
]);
export function _houseCategory(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const k = v.trim().toLowerCase().replace(/[\s-]+/g, "_");
  return _HOUSE_CATEGORIES.has(k) ? k : undefined;
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 201: Extended IAM — Okta (extended), Azure AD (extended),
//   Ping Identity (extended), ForgeRock (extended), OneLogin (extended)
// ══════════════════════════════════════════════════════════════════════════════

export function parseOktaB201Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("okta") && !line.includes("Okta")) return null;
  if (!line.includes("policy_id=") && !line.includes("risk_score=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Okta",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOktaB201Syslog",
  };
}

export function parseOktaB201Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.eventType || !obj.actor || !obj.risk_score) return null;
    return {
      timestamp: obj.published ?? new Date().toISOString(),
      source: "Okta",
      level: mapSeverity(obj.severity || obj.outcome?.result || "info"),
      category: "security",
      message: obj.displayMessage || obj.eventType || "",
      sourceIp: safeIp(obj.client?.ipAddress || obj.src_ip),
      destinationIp: safeIp(obj.dst_ip),
      // Okta's `actor` is an object on the System Log shape and a bare STRING on
      // several of its webhook shapes; only the object form was read, so the
      // string form left the user column empty on a record that names the
      // principal outright. `actor.id` is deliberately NOT in this chain — an
      // opaque `00u…` identifier is not an account name.
      user: safeUser(obj.actor?.alternateId || obj.actor?.displayName
        || (typeof obj.actor === "string" ? obj.actor : undefined)),
      hostname: obj.client?.device || obj.hostname,
      rawLine: line,
      parserUsed: "parseOktaB201Json",
    };
  } catch { return null; }
}

export function parseAzureADB201Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AzureAD") && !line.includes("azure_ad")) return null;
  if (!line.includes("conditional_access=") && !line.includes("mfa_detail=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure AD",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureADB201Syslog",
  };
}

export function parseAzureADB201Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.conditionalAccessStatus && !obj.mfaDetail) return null;
    if (!obj.userPrincipalName && !obj.userId) return null;
    return {
      timestamp: obj.createdDateTime ?? obj.timestamp ?? new Date().toISOString(),
      source: "Azure AD",
      level: mapSeverity(obj.riskLevelAggregated || obj.severity || "info"),
      category: "security",
      message: obj.operationName || obj.status?.errorCode || obj.description || "",
      sourceIp: safeIp(obj.ipAddress || obj.src_ip),
      user: safeUser(obj.userPrincipalName || obj.userId),
      hostname: obj.deviceDetail?.displayName || obj.hostname,
      rawLine: line,
      parserUsed: "parseAzureADB201Json",
    };
  } catch { return null; }
}

export function parsePingIdentityB201Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("PingIdentity") && !line.includes("pingidentity") && !line.includes("PingOne")) return null;
  if (!line.includes("flow_id=") && !line.includes("policy_name=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Ping Identity",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePingIdentityB201Syslog",
  };
}

export function parsePingIdentityB201Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!obj.flow_id
        && !(obj.policy_name && (obj.pingone || obj.environment_id || obj.actors))) return null;
    if (!obj.ping_product && !obj.pingone_environment_id) return null;
    return {
      timestamp: obj.recordedAt ?? obj.timestamp ?? new Date().toISOString(),
      source: "Ping Identity",
      level: mapSeverity(obj.result || obj.severity || "info"),
      category: "security",
      message: obj.description || obj.action?.type || obj.event_type || "",
      sourceIp: safeIp(obj.ip || obj.client?.userAgent?.ipAddress || obj.src_ip),
      user: safeUser(obj.actor?.id || obj.subject?.user?.id),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePingIdentityB201Json",
    };
  } catch { return null; }
}

export function parseForgeRockB201Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ForgeRock") && !line.includes("openam") && !line.includes("forgerock")) return null;
  if (!line.includes("transactionId=") && !line.includes("realm=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ForgeRock",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseForgeRockB201Syslog",
  };
}

export function parseForgeRockB201Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.transactionId && !obj.realm) return null;
    if (!obj._id && !obj.component) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ForgeRock",
      // ForgeRock nests the request under `http.request` and the outcome under
      // `response`; only the flat spellings were read, so an UNAUTHORIZED
      // self-service attempt carried no principal, no client address and no
      // verdict, under a message that was the bare event name — identical for
      // every one of them.
      level: mapSeverity(String(obj.level ?? obj.severity ?? "info")),
      category: "security",
      message: [obj.message || obj.payload?.message || obj.eventName || "",
                obj.realm ? `realm=${obj.realm}` : "",
                obj.http?.request?.path ? `path=${obj.http.request.path}` : "",
                (obj.result ?? obj.response?.status) ? `result=${obj.result ?? obj.response?.status}` : "",
                obj.response?.statusCode ? `code=${obj.response.statusCode}` : ""].filter(Boolean).join(" "),
      sourceIp: safeIp(obj.client?.ip || obj.src_ip || obj.http?.request?.remoteAddress),
      action: /^(?:FAIL|FAILED|DENIED)$/i.test(String(obj.result ?? obj.response?.status ?? ""))
        ? "fail" : undefined,
      user: safeUser(obj.userId
        ?? (Array.isArray(obj.principal) ? obj.principal[0] : obj.principal)),
      hostname: obj.server?.ip || obj.hostname,
      rawLine: line,
      parserUsed: "parseForgeRockB201Json",
    };
  } catch { return null; }
}

export function parseOneLoginB201Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OneLogin") && !line.includes("onelogin")) return null;
  if (!line.includes("risk_score=") && !line.includes("policy_id=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OneLogin",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOneLoginB201Syslog",
  };
}

export function parseOneLoginB201Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.event_type_id && !obj.type_display_name) return null;
    if (!obj.account_id && !obj.risk_score) return null;
    return {
      timestamp: obj.created_at ?? obj.timestamp ?? new Date().toISOString(),
      source: "OneLogin",
      level: mapSeverity(obj.risk_score > 50 ? "high" : obj.severity || "info"),
      category: "security",
      message: obj.type_display_name || obj.notes || obj.event_type_id || "",
      sourceIp: safeIp(obj.ipaddr || obj.src_ip),
      user: safeUser(obj.user_name || obj.actor_user_name),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOneLoginB201Json",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 202: Extended SIEM — IBM QRadar (extended), Splunk Enterprise (extended),
//   ArcSight (extended), LogRhythm (extended), Securonix (extended)
// ══════════════════════════════════════════════════════════════════════════════

export function parseIBMQRadarB202Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("QRadar") && !line.includes("qradar")) return null;
  if (!line.includes("offense_id=") && !line.includes("flow_source=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IBM QRadar",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIBMQRadarB202Syslog",
  };
}

export function parseIBMQRadarB202Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.offense_id && !obj.flow_source) return null;
    if (!obj.qradar_managed_host && !obj.categories) return null;
    return {
      timestamp: obj.start_time ?? obj.timestamp ?? new Date().toISOString(),
      source: "IBM QRadar",
      level: mapSeverity(obj.severity ? String(obj.severity) : "info"),
      category: "security",
      message: obj.description || obj.offense_name || obj.categories?.[0] || "",
      sourceIp: safeIp(obj.source_address_ids?.[0] || obj.src_ip),
      destinationIp: safeIp(obj.local_destination_address_ids?.[0] || obj.dst_ip),
      user: safeUser(obj.username || obj.user),
      hostname: obj.qradar_managed_host || obj.hostname,
      rawLine: line,
      parserUsed: "parseIBMQRadarB202Json",
    };
  } catch { return null; }
}

export function parseSplunkB202Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Splunk") && !line.includes("splunk")) return null;
  if (!line.includes("search_id=") && !line.includes("savedsearch_name=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Splunk Enterprise",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSplunkB202Syslog",
  };
}

export function parseSplunkB202Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.search_id && !obj.savedsearch_name) return null;
    if (!obj.splunk_server && !obj.index) return null;
    return {
      timestamp: obj._time ?? obj.timestamp ?? new Date().toISOString(),
      source: "Splunk Enterprise",
      level: mapSeverity(obj.severity || obj.urgency || "info"),
      category: "security",
      message: obj.message || obj.search || obj.savedsearch_name || "",
      sourceIp: safeIp(obj.src_ip || obj.src),
      destinationIp: safeIp(obj.dest_ip || obj.dest),
      user: safeUser(obj.user || obj.src_user),
      hostname: obj.splunk_server || obj.host,
      rawLine: line,
      parserUsed: "parseSplunkB202Json",
    };
  } catch { return null; }
}

export function parseArcSightB202Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ArcSight") && !line.includes("arcsight")) return null;
  if (!line.includes("deviceEventClassId=") && !line.includes("correlationId=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ArcSight",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseArcSightB202Syslog",
  };
}

export function parseArcSightB202Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.deviceEventClassId && !obj.correlationId) return null;
    if (!obj.deviceVendor?.toLowerCase().includes("arcsight") && !obj.agentType) return null;
    return {
      timestamp: obj.deviceReceiptTime ?? obj.timestamp ?? new Date().toISOString(),
      source: "ArcSight",
      level: mapSeverity(obj.severity ? String(obj.severity) : "info"),
      category: "security",
      message: obj.name || obj.message || obj.deviceEventClassId || "",
      sourceIp: safeIp(obj.sourceAddress || obj.src_ip),
      destinationIp: safeIp(obj.destinationAddress || obj.dst_ip),
      user: safeUser(obj.sourceUserName || obj.destinationUserName),
      hostname: obj.deviceHostName || obj.hostname,
      rawLine: line,
      parserUsed: "parseArcSightB202Json",
    };
  } catch { return null; }
}

export function parseLogRhythmB202Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("LogRhythm") && !line.includes("logrhythm")) return null;
  if (!line.includes("alarm_id=") && !line.includes("rule_id=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "LogRhythm",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseLogRhythmB202Syslog",
  };
}

export function parseLogRhythmB202Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.alarm_id && !obj.ruleId) return null;
    if (!obj.logRhythmHost && !obj.case_management) return null;
    return {
      timestamp: obj.dateCreated ?? obj.timestamp ?? new Date().toISOString(),
      source: "LogRhythm",
      level: mapSeverity(obj.riskRating || obj.severity || "info"),
      category: "security",
      message: obj.alarmName || obj.briefDescription || obj.ruleId || "",
      sourceIp: safeIp(obj.originHostName || obj.src_ip),
      destinationIp: safeIp(obj.impactedHostName || obj.dst_ip),
      user: safeUser(obj.entityName || obj.user),
      hostname: obj.logRhythmHost || obj.hostname,
      rawLine: line,
      parserUsed: "parseLogRhythmB202Json",
    };
  } catch { return null; }
}

export function parseSecuronixB202Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Securonix") && !line.includes("securonix")) return null;
  if (!line.includes("violationname=") && !line.includes("threatname=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Securonix",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSecuronixB202Syslog",
  };
}

export function parseSecuronixB202Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.violationname && !obj.threatname) return null;
    if (!obj.tenantid && !obj.tenantname) return null;
    return {
      timestamp: obj.datetime ?? obj.timestamp ?? new Date().toISOString(),
      source: "Securonix",
      level: mapSeverity(obj.riskscore > 75 ? "error" : obj.riskscore > 50 ? "high" : "medium"),
      category: "security",
      message: obj.violationname || obj.threatname || obj.policyname || "",
      sourceIp: safeIp(obj.ipaddress || obj.src_ip),
      destinationIp: safeIp(obj.destinationaddress || obj.dst_ip),
      user: safeUser(obj.resourceusername || obj.accountname),
      hostname: obj.resourcehostname || obj.hostname,
      rawLine: line,
      parserUsed: "parseSecuronixB202Json",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 203: Mobile Security — Zimperium zIPS, Lookout Mobile Security,
//   MobileIron (Ivanti), Wandera (Jamf), Ivanti Neurons MDM
// ══════════════════════════════════════════════════════════════════════════════

export function parseZimperiumB203Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Zimperium") && !line.includes("zimperium") && !line.includes("zIPS")) return null;
  if (!line.includes("device_id=") && !line.includes("threat_vector=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Zimperium zIPS",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseZimperiumB203Syslog",
  };
}

export function parseZimperiumB203Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.device_id || !obj.threat_vector) return null;
    if (!obj.platform && !obj.os_version) return null;
    return {
      timestamp: obj.timestamp ?? obj.created_at ?? new Date().toISOString(),
      source: "Zimperium zIPS",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.threat_name || obj.description || obj.threat_vector || "",
      sourceIp: safeIp(obj.device_ip || obj.src_ip),
      user: safeUser(obj.user_email || obj.username),
      hostname: obj.device_name || obj.hostname,
      rawLine: line,
      parserUsed: "parseZimperiumB203Json",
    };
  } catch { return null; }
}

export function parseLookoutMobileSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Lookout") && !line.includes("lookout")) return null;
  if (!line.includes("device_guid=") && !line.includes("protection_enabled=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Lookout Mobile Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseLookoutMobileSyslog",
  };
}

export function parseLookoutMobileJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.device_guid && !obj.protection_enabled) return null;
    if (!obj.lookout_customer_id && !obj.enterprise_id) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Lookout Mobile Security",
      level: mapSeverity(obj.severity || obj.threat_level || "info"),
      category: "security",
      message: obj.threat_name || obj.event_type || obj.description || "",
      sourceIp: safeIp(obj.device_ip || obj.src_ip),
      user: safeUser(obj.user_email || obj.user_id),
      hostname: obj.device_name || obj.hostname,
      rawLine: line,
      parserUsed: "parseLookoutMobileJson",
    };
  } catch { return null; }
}

export function parseMobileIronB203Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("MobileIron") && !line.includes("mobileiron")) return null;
  if (!line.includes("device_space=") && !line.includes("policy_violation=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MobileIron (Ivanti)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMobileIronB203Syslog",
  };
}

export function parseMobileIronB203Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.device_space && !obj.policy_violation) return null;
    if (!obj.mdm_managed && !obj.compliance_state) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "MobileIron (Ivanti)",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.policy_violation || obj.event_type || obj.description || "",
      sourceIp: safeIp(obj.ip_address || obj.src_ip),
      user: safeUser(obj.user_upn || obj.user_email),
      hostname: obj.device_name || obj.hostname,
      rawLine: line,
      parserUsed: "parseMobileIronB203Json",
    };
  } catch { return null; }
}

export function parseWanderaJamfSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Wandera") && !line.includes("wandera") && !line.includes("Jamf Protect")) return null;
  if (!line.includes("threat_category=") && !line.includes("content_category=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Wandera (Jamf)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseWanderaJamfSyslog",
  };
}

export function parseWanderaJamfJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.threat_category && !obj.content_category) return null;
    if (!obj.wandera_version && !obj.jamf_integration) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Wandera (Jamf)",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.threat_name || obj.policy_name || obj.event_type || "",
      sourceIp: safeIp(obj.device_ip || obj.src_ip),
      destinationIp: safeIp(obj.destination_ip || obj.dst_ip),
      user: safeUser(obj.user_email || obj.user_id),
      hostname: obj.device_name || obj.hostname,
      rawLine: line,
      parserUsed: "parseWanderaJamfJson",
    };
  } catch { return null; }
}

export function parseIvantiNeuronsMDMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("IvantiNeurons") && !line.includes("ivanti_neurons") && !line.includes("Neurons MDM")) return null;
  if (!line.includes("enrollment_id=") && !line.includes("mdm_action=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Ivanti Neurons MDM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIvantiNeuronsMDMSyslog",
  };
}

export function parseIvantiNeuronsMDMJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.enrollment_id && !obj.mdm_action) return null;
    if (!obj.ivanti_tenant && !obj.neurons_platform) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Ivanti Neurons MDM",
      level: mapSeverity(obj.severity || obj.risk_score || "info"),
      category: "security",
      message: obj.mdm_action || obj.event_type || obj.description || "",
      sourceIp: safeIp(obj.device_ip || obj.src_ip),
      user: safeUser(obj.user_upn || obj.user_email),
      hostname: obj.device_name || obj.hostname,
      rawLine: line,
      parserUsed: "parseIvantiNeuronsMDMJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 204: Operational Risk / GRC Extended — ServiceNow GRC (extended),
//   MetricStream, RSA Archer (extended), LogicGate, Riskonnect
// ══════════════════════════════════════════════════════════════════════════════

export function parseServiceNowGRCB204Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ServiceNow") && !line.includes("servicenow")) return null;
  if (!line.includes("control_id=") && !line.includes("audit_id=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ServiceNow GRC",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseServiceNowGRCB204Syslog",
  };
}

export function parseServiceNowGRCB204Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.control_id && !obj.audit_id) return null;
    if (!obj.grc_module && !obj.risk_framework) return null;
    return {
      timestamp: obj.sys_created_on ?? obj.timestamp ?? new Date().toISOString(),
      source: "ServiceNow GRC",
      level: mapSeverity(obj.severity || obj.risk_rating || "info"),
      category: "security",
      message: obj.short_description || obj.finding || obj.audit_name || "",
      sourceIp: safeIp(obj.src_ip),
      user: safeUser(obj.assigned_to || obj.opened_by),
      hostname: obj.cmdb_ci || obj.hostname,
      rawLine: line,
      parserUsed: "parseServiceNowGRCB204Json",
    };
  } catch { return null; }
}

export function parseMetricStreamB204Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("MetricStream") && !line.includes("metricstream")) return null;
  if (!line.includes("risk_id=") && !line.includes("compliance_id=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MetricStream",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMetricStreamB204Syslog",
  };
}

export function parseMetricStreamB204Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.risk_id && !obj.compliance_id) return null;
    if (!obj.metricstream_instance && !obj.grc_platform) return null;
    return {
      timestamp: obj.created_date ?? obj.timestamp ?? new Date().toISOString(),
      source: "MetricStream",
      level: mapSeverity(obj.severity || obj.risk_severity || "info"),
      category: "security",
      message: obj.risk_name || obj.finding || obj.compliance_id || "",
      sourceIp: safeIp(obj.src_ip),
      user: safeUser(obj.owner || obj.responsible_person),
      hostname: obj.asset || obj.hostname,
      rawLine: line,
      parserUsed: "parseMetricStreamB204Json",
    };
  } catch { return null; }
}

export function parseRSAArcherB204Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("RSAArcher") && !line.includes("rsa_archer") && !line.includes("Archer GRC")) return null;
  if (!line.includes("record_id=") && !line.includes("application_id=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "RSA Archer",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRSAArcherB204Syslog",
  };
}

export function parseRSAArcherB204Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.record_id || !obj.application_id) return null;
    if (!obj.archer_module && !obj.risk_module) return null;
    return {
      timestamp: obj.create_date ?? obj.timestamp ?? new Date().toISOString(),
      source: "RSA Archer",
      level: mapSeverity(obj.severity || obj.risk_rating || "info"),
      category: "security",
      message: obj.record_name || obj.finding || obj.description || "",
      sourceIp: safeIp(obj.src_ip),
      user: safeUser(obj.record_owner || obj.assigned_to),
      hostname: obj.affected_host || obj.hostname,
      rawLine: line,
      parserUsed: "parseRSAArcherB204Json",
    };
  } catch { return null; }
}

export function parseLogicGateB204Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("LogicGate") && !line.includes("logicgate")) return null;
  if (!line.includes("workflow_id=") && !line.includes("form_id=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "LogicGate",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseLogicGateB204Syslog",
  };
}

export function parseLogicGateB204Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.workflow_id && !obj.form_id) return null;
    if (!obj.logicgate_app && !obj.risk_cloud) return null;
    return {
      timestamp: obj.created_at ?? obj.timestamp ?? new Date().toISOString(),
      source: "LogicGate",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.record_name || obj.event_type || obj.description || "",
      sourceIp: safeIp(obj.src_ip),
      user: safeUser(obj.owner || obj.created_by),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseLogicGateB204Json",
    };
  } catch { return null; }
}

export function parseRiskonnectSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Riskonnect") && !line.includes("riskonnect")) return null;
  if (!line.includes("claim_id=") && !line.includes("risk_event=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Riskonnect",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRiskonnectSyslog",
  };
}

export function parseRiskonnectJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.claim_id && !obj.risk_event) return null;
    if (!obj.riskonnect_org && !obj.program_id) return null;
    return {
      timestamp: obj.event_date ?? obj.timestamp ?? new Date().toISOString(),
      source: "Riskonnect",
      level: mapSeverity(obj.severity || obj.risk_severity || "info"),
      category: "security",
      message: obj.risk_event || obj.claim_description || obj.incident_type || "",
      sourceIp: safeIp(obj.src_ip),
      user: safeUser(obj.reported_by || obj.owner),
      hostname: obj.affected_entity || obj.hostname,
      rawLine: line,
      parserUsed: "parseRiskonnectJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 205: Extended Network Security — Arbor/NETSCOUT DDoS, Radware DefensePro,
//   A10 Networks, F5 AFM (extended), Imperva WAF (extended)
// ══════════════════════════════════════════════════════════════════════════════

export function parseArborDDoSB205Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Arbor") && !line.includes("NETSCOUT") && !line.includes("APS")) return null;
  if (!line.includes("alert_id=") && !line.includes("mitigation_id=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Arbor/NETSCOUT DDoS",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseArborDDoSB205Syslog",
  };
}

export function parseArborDDoSB205Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!obj.mitigation_id
        && !(obj.alert_id && (obj.alert_class || obj.alert_type || obj.arbor || obj.managed_object))) return null;
    if (!obj.arbor_leader && !obj.netscout_sensor) return null;
    return {
      timestamp: obj.start_time ?? obj.timestamp ?? new Date().toISOString(),
      source: "Arbor/NETSCOUT DDoS",
      level: mapSeverity(obj.severity || obj.impact || "high"),
      category: "security",
      message: obj.alert_type || obj.mitigation_name || obj.description || "",
      sourceIp: safeIp(obj.source_cidr || obj.src_ip),
      destinationIp: safeIp(obj.target_cidr || obj.dst_ip),
      hostname: obj.router || obj.hostname,
      rawLine: line,
      parserUsed: "parseArborDDoSB205Json",
    };
  } catch { return null; }
}

export function parseRadwareDefenseProB205Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Radware") && !line.includes("radware") && !line.includes("DefensePro")) return null;
  if (!line.includes("attack_id=") && !line.includes("protection_name=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Radware DefensePro",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRadwareDefenseProB205Syslog",
  };
}

export function parseRadwareDefenseProB205Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.attack_id && !obj.protection_name) return null;
    if (!obj.defensepro_device && !obj.radware_alteon) return null;
    return {
      timestamp: obj.attack_start ?? obj.timestamp ?? new Date().toISOString(),
      source: "Radware DefensePro",
      level: mapSeverity(obj.severity || "high"),
      category: "security",
      message: obj.attack_name || obj.protection_name || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_address),
      destinationIp: safeIp(obj.dst_ip || obj.destination_address),
      protocol: safeProto(obj.protocol),
      hostname: obj.defensepro_device || obj.hostname,
      rawLine: line,
      parserUsed: "parseRadwareDefenseProB205Json",
    };
  } catch { return null; }
}

export function parseA10NetworksB205Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("A10") && !line.includes("Thunder") && !line.includes("ACOS")) return null;
  if (!line.includes("ddos_event=") && !line.includes("slb_event=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "A10 Networks",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseA10NetworksB205Syslog",
  };
}

export function parseA10NetworksB205Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // Thunder emits `a10` as its marker, `log_type`/`event` for the event, and
    // `device` for the appliance — none of the four spellings this gate
    // required. A DDoS zone entering mitigation against a 4.2 Mpps SYN flood
    // was therefore stored entirely unparsed.
    const a10Event = obj.ddos_event ?? obj.slb_event ?? obj.event;
    if (!a10Event && !obj.log_type) return null;
    if (!obj.a10_device && !obj.acos_version && !obj.a10 && !obj.device) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "A10 Networks",
      level: mapSeverity(String(obj.severity ?? obj.level ?? "info")),
      category: "security",
      // A mitigation record is about WHICH zone, WHAT attack and at what rate.
      message: [`A10 ${a10Event ?? obj.log_type}`,
                obj.zone ? `zone=${obj.zone}` : "",
                obj.attack_type ? `attack=${obj.attack_type}` : "",
                obj.pps ? `pps=${obj.pps}` : "",
                obj.bps ? `bps=${obj.bps}` : "",
                obj.action ? `action=${obj.action}` : ""].filter(Boolean).join(" ")
        || String(obj.message ?? ""),
      sourceIp: safeIp(obj.src_ip || obj.source),
      destinationIp: safeIp(obj.dst_ip || obj.dest),
      action: typeof obj.action === "string" ? obj.action : undefined,
      protocol: safeProto(obj.protocol),
      hostname: obj.a10_device || obj.hostname || obj.device,
      rawLine: line,
      parserUsed: "parseA10NetworksB205Json",
    };
  } catch { return null; }
}

export function parseF5AFMB205Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("F5") && !line.includes("BIG-IP AFM") && !line.includes("bigip_afm")) return null;
  if (!line.includes("acl_policy_id=") && !line.includes("rule_name=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "F5 AFM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseF5AFMB205Syslog",
  };
}

export function parseF5AFMB205Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.acl_policy_id && !obj.acl_policy_name) return null;
    if (!obj.bigip_afm && !obj.f5_device_name) return null;
    return {
      timestamp: obj.date_time ?? obj.timestamp ?? new Date().toISOString(),
      source: "F5 AFM",
      // Precedence: === binds tighter than ||, and || tighter than ?:. Without the
      // parens obj.severity was only a truthiness GATE and mapSeverity never saw its
      // value — any severity string collapsed to "high"→"warn" (a critical/emergency
      // downgraded, an info over-escalated). Same class as parseAzureLog/CrowdStrike;
      // matches the correct sibling parser (mapSeverity(obj.severity || (…))).
      level: mapSeverity(obj.severity || (obj.action === "drop" ? "high" : "info")),
      category: "security",
      message: obj.rule_name || obj.acl_policy_name || obj.action || "",
      sourceIp: safeIp(obj.src_ip || obj.src_addr),
      destinationIp: safeIp(obj.dest_ip || obj.dst_addr),
      port: safePort(obj.dest_port ?? obj.dst_port),
      protocol: safeProto(obj.ip_protocol || obj.protocol),
      hostname: obj.f5_device_name || obj.hostname,
      rawLine: line,
      parserUsed: "parseF5AFMB205Json",
    };
  } catch { return null; }
}

export function parseImpervaWAFB205Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Imperva") && !line.includes("imperva") && !line.includes("SecureSphere")) return null;
  if (!line.includes("attack_type=") && !line.includes("violation_type=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Imperva WAF",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseImpervaWAFB205Syslog",
  };
}

export function parseImpervaWAFB205Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.attack_type && !obj.violation_type) return null;
    if (!obj.imperva_waf && !obj.securesphere_gateway) return null;
    return {
      timestamp: obj.start_time ?? obj.timestamp ?? new Date().toISOString(),
      source: "Imperva WAF",
      level: mapSeverity(obj.severity || obj.risk_level || "high"),
      category: "security",
      message: obj.attack_type || obj.violation_type || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.server_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.server_hostname || obj.hostname,
      rawLine: line,
      parserUsed: "parseImpervaWAFB205Json",
    };
  } catch { return null; }
}

// ── Batch 206: Cloud Access Security Extended — Netskope (extended), Skyhigh Security, McAfee MVISION CASB, Symantec CloudSOC, Microsoft Defender for Cloud Apps (extended) ──

export function parseNetskopeB206Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("netskope") && !line.includes("Netskope")) return null;
  if (!line.includes("dlp_profile=") && !line.includes("app_session_id=") && !line.includes("cci=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Netskope",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNetskopeB206Syslog",
  };
}

export function parseNetskopeB206Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.app_session_id && !obj.cci && !obj.dlp_profile) return null;
    if (!obj._id && !obj.netskope_pop) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Netskope",
      level: mapSeverity(obj.severity || obj.alert_type || "info"),
      category: "security",
      message: obj.activity || obj.alert_name || obj.type || "",
      sourceIp: safeIp(obj.srcip || obj.src_ip),
      destinationIp: safeIp(obj.dstip || obj.dst_ip),
      user: safeUser(obj.user || obj.from_user),
      hostname: obj.hostname || obj.device,
      rawLine: line,
      parserUsed: "parseNetskopeB206Json",
    };
  } catch { return null; }
}

export function parseSkyhighSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("skyhigh") && !line.includes("Skyhigh")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Skyhigh Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSkyhighSecuritySyslog",
  };
}

export function parseSkyhighSecurityB206Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.skyhigh_policy && !obj.cloud_service && !obj.skyhigh_tenant) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Skyhigh Security",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.action || obj.policy_name || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.device_name,
      rawLine: line,
      parserUsed: "parseSkyhighSecurityB206Json",
    };
  } catch { return null; }
}

export function parseMcAfeeMvisionCasbSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("mvision") && !line.includes("MVISION") && !line.includes("mcafee.*casb")) return null;
  if (!line.includes("casb_policy=") && !line.includes("cloud_app=") && !line.includes("mvision_casb")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "McAfee MVISION CASB",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMcAfeeMvisionCasbSyslog",
  };
}

export function parseMcAfeeMvisionCasbJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);

    // A cloud-app name plus a policy and a file is the shape of EVERY CASB.
    // Without this, a Symantec CASB quarantine was reported as McAfee MVISION —
    // a product the customer may not even run. A competing vendor's own marker
    // is decisive.
    if (obj.symantec_casb || obj.netskope || obj.bitglass || obj.forcepoint
        || /^(?:symantec|netskope|bitglass|forcepoint|zscaler)$/i.test(String(obj.vendor ?? ""))) return null;
    if (!obj.casb_policy && !obj.cloud_app && !obj.mvision_casb) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "McAfee MVISION CASB",
      level: mapSeverity(obj.severity || obj.risk_score || "info"),
      category: "security",
      // The message was `obj.action || obj.policy_name || obj.threat_name` — a
      // single word. On a CASB the OBJECT and the RECIPIENT are the finding: an
      // external share of Q3-Forecast.xlsx to outside@evil.test came out as
      // "blocked", with the app, the file, the target and the policy all dropped.
      message: [obj.action ? String(obj.action) : "",
                obj.cloud_app ? `app=${obj.cloud_app}` : "",
                obj.fileName || obj.file_name ? `file=${obj.fileName ?? obj.file_name}` : "",
                obj.target ? `target=${obj.target}` : "",
                obj.casb_policy || obj.policy_name ? `policy=${obj.casb_policy ?? obj.policy_name}` : "",
                obj.threat_name ? `threat=${obj.threat_name}` : "",
                obj.actor || obj.user || obj.username ? `user=${obj.actor ?? obj.user ?? obj.username}` : ""]
               .filter(Boolean).join(" ").slice(0, 400) || _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      // THE PERSON THE FILE WAS SHARED WITH. The comment above says the
      // recipient is the finding and puts it in the message — where nothing can
      // filter, group or match a rule on it. On an `AnomalousShare` under an
      // `External Sharing` policy, `target` is the external address by this
      // product's own schema, and it is the entity an analyst pivots on.
      // Guarded, because a type marker is not a shape: see targetPrincipal.
      fields: { ...(targetPrincipal(obj.target) ? { targetUser: targetPrincipal(obj.target)! } : {}) },
      hostname: obj.hostname || obj.device,
      // `action` ("blocked" | "allowed") is built into the message above and
      // was set as no field — so on a CASB feed the one question that matters,
      // "was the external share actually stopped?", could not be asked. The
      // cloud app is the application dimension a CASB is grouped by.
      // Stump Industries, LLC
      action: typeof obj.action === "string" ? obj.action
        : typeof obj.mvision_casb_event === "string" ? obj.mvision_casb_event : undefined,
      application: typeof obj.cloud_app === "string" ? obj.cloud_app
        : typeof obj.service === "string" ? obj.service : undefined,
      rawLine: line,
      parserUsed: "parseMcAfeeMvisionCasbJson",
    };
  } catch { return null; }
}

export function parseSymantecCloudSOCB206Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("cloudsoc") && !line.includes("CloudSOC") && !line.includes("symantec.*cloud")) return null;
  if (!line.includes("elastica") && !line.includes("cloudsoc_alert=") && !line.includes("cloud_app_risk=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Symantec CloudSOC",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSymantecCloudSOCB206Syslog",
  };
}

export function parseSymantecCloudSOCB206Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cloudsoc_alert && !obj.cloud_app_risk && !obj.elastica_event) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Symantec CloudSOC",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.alert_name || obj.activity || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.email),
      hostname: obj.hostname || obj.device,
      rawLine: line,
      parserUsed: "parseSymantecCloudSOCB206Json",
    };
  } catch { return null; }
}

export function parseMicrosoftDefenderCloudAppsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("defender.*cloud") && !line.includes("mcas") && !line.includes("MCAS")) return null;
  if (!line.includes("policy_name=") && !line.includes("app_id=") && !line.includes("mcas_severity=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Microsoft Defender for Cloud Apps",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMicrosoftDefenderCloudAppsSyslog",
  };
}

export function parseMicrosoftDefenderCloudAppsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!obj.app_id
        && !(obj.policy_name && (obj.appName || obj.mcas || obj.saasAppId || obj.alertType))) return null;
    if (!obj.mcas_severity && !obj.defender_cloud_apps && !obj.alert_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Microsoft Defender for Cloud Apps",
      level: mapSeverity(obj.mcas_severity || obj.severity || "info"),
      category: "security",
      message: obj.title || obj.description || obj.policy_name || "",
      sourceIp: safeIp(obj.src_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.upn),
      hostname: obj.hostname || obj.device_name,
      rawLine: line,
      parserUsed: "parseMicrosoftDefenderCloudAppsJson",
    };
  } catch { return null; }
}

// ── Batch 207: Identity Analytics — Gurucul, Securonix UBA (extended), Exabeam (extended), Splunk UBA, Microsoft Entra ID Governance ──

export function parseGurucuB207Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("gurucul") && !line.includes("Gurucul")) return null;
  if (!line.includes("risk_score=") && !line.includes("behavior_id=") && !line.includes("gurucul_alert=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Gurucul",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGurucuB207Syslog",
  };
}

export function parseGurucuB207Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.risk_score && !obj.behavior_id) return null;
    if (!obj.gurucul_tenant && !obj.ml_model && !obj.anomaly_type) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Gurucul",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.alert_name || obj.behavior_name || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.account),
      hostname: obj.hostname || obj.entity,
      rawLine: line,
      parserUsed: "parseGurucuB207Json",
    };
  } catch { return null; }
}

export function parseSecuronixUbaB207Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("securonix") && !line.includes("Securonix")) return null;
  if (!line.includes("spotter") && !line.includes("threatmodel=") && !line.includes("securonix_uba")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Securonix UBA",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSecuronixUbaB207Syslog",
  };
}

export function parseSecuronixUbaB207Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.threatmodel && !obj.violator && !obj.securonix_tenant) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Securonix UBA",
      level: mapSeverity(obj.criticality || obj.severity || "info"),
      category: "security",
      message: obj.policy_name || obj.threat_name || obj.message || "",
      sourceIp: safeIp(obj.src_ip || obj.ipaddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      // Securonix's `violator` is a CATEGORY — "Users", "Resources",
      // "Activity Accounts" — not a principal, and it was read FIRST, so the
      // literal string "Users" landed in the user column ahead of the real
      // account. A fabricated identity is worse than an empty one: every
      // groupBy-user rule then counts unrelated people as one principal.
      user: safeUser(obj.accountname || obj.user || obj.username || obj.employeeid),
      hostname: obj.hostname || obj.devicehostname,
      rawLine: line,
      parserUsed: "parseSecuronixUbaB207Json",
    };
  } catch { return null; }
}

export function parseExabeamB207Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("exabeam") && !line.includes("Exabeam")) return null;
  if (!line.includes("session_id=") && !line.includes("risk_reason=") && !line.includes("exabeam_smart_timeline")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Exabeam",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseExabeamB207Syslog",
  };
}

export function parseExabeamB207Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!obj.risk_reason
        && !(obj.session_id && (obj.risk_score !== undefined || obj.exabeam || obj.rule_id))) return null;
    if (!obj.exabeam_tenant && !obj.smart_timeline && !obj.rule_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Exabeam",
      level: mapSeverity(obj.severity || obj.risk_score || "info"),
      category: "security",
      message: obj.rule_name || obj.alert_description || obj.message || "",
      sourceIp: safeIp(obj.src_ip || obj.source_address),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.src_host,
      rawLine: line,
      parserUsed: "parseExabeamB207Json",
    };
  } catch { return null; }
}

export function parseSplunkUbaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("splunk.*uba") && !line.includes("SplunkUBA") && !line.includes("splunk_uba")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Splunk UBA",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSplunkUbaSyslog",
  };
}

export function parseSplunkUbaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `threat_name` alone let this claim any record naming a threat, and
    // `risk_score` alone let the second guard pass on the same records — so
    // between them the two guards identified no vendor. `anomaly_type` and
    // `uba_version` are Splunk UBA's own vocabulary; `threat_name` is now read
    // for its VALUE but no longer sufficient on its own to claim a record.
    if (!obj.splunk_uba && !obj.anomaly_type && !obj.uba_version) return null;
    if (!obj.anomaly_type && !obj.risk_score && !obj.uba_version && !obj.threat_name) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Splunk UBA",
      level: mapSeverity(obj.severity || obj.urgency || "info"),
      category: "security",
      message: obj.threat_name || obj.description || obj.rule_name || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSplunkUbaJson",
    };
  } catch { return null; }
}

export function parseMicrosoftEntraIdGovSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("entra") && !line.includes("Entra")) return null;
  if (!line.includes("access_review=") && !line.includes("entitlement_mgmt=") && !line.includes("identity_governance")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Microsoft Entra ID Governance",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMicrosoftEntraIdGovSyslog",
  };
}

export function parseMicrosoftEntraIdGovJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.access_review && !obj.entitlement_mgmt && !obj.identity_governance) return null;
    return {
      timestamp: obj.timestamp ?? obj.createdDateTime ?? new Date().toISOString(),
      source: "Microsoft Entra ID Governance",
      level: mapSeverity(obj.severity || "info"),
      category: "security",
      message: obj.decision || obj.activity || obj.operationName || "",
      sourceIp: safeIp(obj.src_ip || obj.ipAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.reviewedBy || obj.requestedBy || obj.user),
      hostname: obj.hostname || obj.deviceDetail,
      rawLine: line,
      parserUsed: "parseMicrosoftEntraIdGovJson",
    };
  } catch { return null; }
}

// ── Batch 208: Fraud Detection — TransUnion TruValidate, NICE Actimize, SAS Fraud Management, Featurespace ARIC, BioCatch ──

export function parseTransUnionTruValidateSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("truvalidate") && !line.includes("TruValidate") && !line.includes("transunion")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "TransUnion TruValidate",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTransUnionTruValidateSyslog",
  };
}

export function parseTransUnionTruValidateJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.truvalidate && !obj.fraud_score && !obj.device_risk) return null;
    if (!obj.transaction_id && !obj.session_token) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "TransUnion TruValidate",
      level: mapSeverity(obj.risk_level || obj.severity || "info"),
      category: "security",
      message: obj.fraud_type || obj.decision || obj.reason || "",
      sourceIp: safeIp(obj.src_ip || obj.ip_address),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user_id || obj.consumer_id),
      hostname: obj.hostname || obj.device_id,
      rawLine: line,
      parserUsed: "parseTransUnionTruValidateJson",
    };
  } catch { return null; }
}

export function parseNiceActimizeB208Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("actimize") && !line.includes("Actimize") && !line.includes("NICE.*fraud")) return null;
  if (!line.includes("case_id=") && !line.includes("alert_score=") && !line.includes("actimize_model=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "NICE Actimize",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNiceActimizeB208Syslog",
  };
}

export function parseNiceActimizeB208Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.case_id && !obj.alert_score && !obj.actimize_model) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "NICE Actimize",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.alert_type || obj.fraud_scenario || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.ip_address),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.customer_id || obj.user_id),
      hostname: obj.hostname || obj.channel,
      rawLine: line,
      parserUsed: "parseNiceActimizeB208Json",
    };
  } catch { return null; }
}

export function parseSasFraudMgmtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("sas.*fraud") && !line.includes("SAS.*fraud") && !line.includes("sas_fraud")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SAS Fraud Management",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSasFraudMgmtSyslog",
  };
}

export function parseSasFraudMgmtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sas_fraud && !obj.fraud_network && !obj.sas_model_score) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SAS Fraud Management",
      level: mapSeverity(obj.severity || obj.fraud_risk || "info"),
      category: "security",
      message: obj.fraud_type || obj.rule_name || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.ip_address),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.account_id || obj.customer_id),
      hostname: obj.hostname || obj.channel,
      rawLine: line,
      parserUsed: "parseSasFraudMgmtJson",
    };
  } catch { return null; }
}

export function parseFeaturespaceAricSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("featurespace") && !line.includes("Featurespace")) return null;
  if (!line.includes("aric") && !line.includes("ARIC") && !line.includes("adaptive_behavioral")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Featurespace ARIC",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseFeaturespaceAricSyslog",
  };
}

export function parseFeaturespaceAricJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.aric_score && !obj.adaptive_behavioral && !obj.featurespace_model) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Featurespace ARIC",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.alert_type || obj.fraud_scenario || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.ip_address),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.customer_id || obj.entity_id),
      hostname: obj.hostname || obj.device_id,
      rawLine: line,
      parserUsed: "parseFeaturespaceAricJson",
    };
  } catch { return null; }
}

export function parseBioCatchB208Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("biocatch") && !line.includes("BioCatch")) return null;
  if (!line.includes("behavioral_biometrics=") && !line.includes("bc_risk_score=") && !line.includes("biocatch_session=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BioCatch",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBioCatchB208Syslog",
  };
}

export function parseBioCatchB208Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.behavioral_biometrics && !obj.bc_risk_score && !obj.biocatch_session) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BioCatch",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.fraud_type || obj.behavioral_pattern || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.ip_address),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.customer_id || obj.session_id),
      hostname: obj.hostname || obj.device_id,
      rawLine: line,
      parserUsed: "parseBioCatchB208Json",
    };
  } catch { return null; }
}

// ── Batch 209: Industrial IoT / OT Extended — Honeywell Forge (extended), Yokogawa OpreX, ABB Ability, Emerson DeltaV, Schneider EcoStruxure (extended) ──

export function parseHoneywellForgeB209Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("honeywell") && !line.includes("Honeywell")) return null;
  if (!line.includes("forge") && !line.includes("Forge") && !line.includes("hf_alert=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Honeywell Forge",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseHoneywellForgeB209Syslog",
  };
}

export function parseHoneywellForgeB209Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.hf_alert && !obj.honeywell_forge && !obj.ot_asset) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Honeywell Forge",
      level: mapSeverity(obj.severity || obj.criticality || "info"),
      category: "security",
      message: obj.alert_type || obj.event_name || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.device_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.operator),
      hostname: obj.hostname || obj.asset_name,
      rawLine: line,
      parserUsed: "parseHoneywellForgeB209Json",
    };
  } catch { return null; }
}

export function parseYokogawaOpreXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("yokogawa") && !line.includes("Yokogawa")) return null;
  if (!line.includes("oprex") && !line.includes("OpreX") && !line.includes(" yokogawa_oprex")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Yokogawa OpreX",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseYokogawaOpreXSyslog",
  };
}

export function parseYokogawaOpreXJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.oprex_event && !obj.yokogawa_oprex && !obj.dcs_tag) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Yokogawa OpreX",
      level: mapSeverity(obj.severity || obj.alarm_priority || "info"),
      category: "security",
      message: obj.event_description || obj.alarm_message || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.device_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.operator),
      hostname: obj.hostname || obj.controller_name,
      rawLine: line,
      parserUsed: "parseYokogawaOpreXJson",
    };
  } catch { return null; }
}

export function parseAbbAbilitySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("abb.*ability") && !line.includes("ABB.*Ability") && !line.includes("abb_ability")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ABB Ability",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAbbAbilitySyslog",
  };
}

export function parseAbbAbilityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.abb_ability && !obj.edge_device && !obj.abb_asset_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ABB Ability",
      level: mapSeverity(obj.severity || obj.alarm_level || "info"),
      category: "security",
      message: obj.event_type || obj.alarm_description || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.device_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.engineer),
      hostname: obj.hostname || obj.device_name,
      rawLine: line,
      parserUsed: "parseAbbAbilityJson",
    };
  } catch { return null; }
}

export function parseEmersonDeltaVB209Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("emerson") && !line.includes("Emerson")) return null;
  if (!line.includes("deltav") && !line.includes("DeltaV") && !line.includes("emerson_deltav")) return null;
  if (!line.includes("controller_id=") && !line.includes("module_tag=") && !line.includes("process_alarm=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Emerson DeltaV",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseEmersonDeltaVB209Syslog",
  };
}

export function parseEmersonDeltaVB209Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.controller_id && !obj.module_tag && !obj.process_alarm) return null;
    if (!obj.emerson_deltav && !obj.dcs_system) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Emerson DeltaV",
      level: mapSeverity(obj.severity || obj.alarm_priority || "info"),
      category: "security",
      message: obj.alarm_description || obj.event_description || obj.message || "",
      sourceIp: safeIp(obj.src_ip || obj.device_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.operator),
      hostname: obj.hostname || obj.workstation_name,
      rawLine: line,
      parserUsed: "parseEmersonDeltaVB209Json",
    };
  } catch { return null; }
}

export function parseSchneiderEcoStruxureB209Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("schneider") && !line.includes("Schneider")) return null;
  if (!line.includes("ecostruxure") && !line.includes("EcoStruxure")) return null;
  if (!line.includes("power_event=") && !line.includes("building_mgmt=") && !line.includes("se_alert_id=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Schneider EcoStruxure",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSchneiderEcoStruxureB209Syslog",
  };
}

export function parseSchneiderEcoStruxureB209Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.power_event && !obj.building_mgmt && !obj.se_alert_id) return null;
    if (!obj.ecostruxure && !obj.schneider_electric) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Schneider EcoStruxure",
      level: mapSeverity(obj.severity || obj.alarm_level || "info"),
      category: "security",
      message: obj.event_name || obj.alarm_message || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.device_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.technician),
      hostname: obj.hostname || obj.gateway_name,
      rawLine: line,
      parserUsed: "parseSchneiderEcoStruxureB209Json",
    };
  } catch { return null; }
}

// ── Batch 210: Container Runtime Security — Falco (extended), Aqua Runtime, Sysdig Falco, NeuVector, StackRox (extended) ──

export function parseFalcoB210Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("falco") && !line.includes("Falco")) return null;
  if (!line.includes("k8s_namespace=") && !line.includes("container_runtime=") && !line.includes("falco_rule_b210=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Falco",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseFalcoB210Syslog",
  };
}

export function parseFalcoB210Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!(obj.rule && (obj.priority || obj.output_fields || obj.output))) return null;
    if (!obj.k8s_namespace && !obj.container_runtime && !obj.falco_version_b210) return null;
    return {
      timestamp: obj.time ?? obj.timestamp ?? new Date().toISOString(),
      source: "Falco",
      level: mapSeverity(obj.priority || obj.severity || "info"),
      category: "security",
      message: obj.output || obj.rule || obj.message || "",
      sourceIp: safeIp(obj.src_ip || obj.fd_cip),
      destinationIp: safeIp(obj.dst_ip || obj.fd_sip),
      user: safeUser(obj.user_name || obj.ka_user_name),
      hostname: obj.hostname || obj.output_fields?.k8s_node_name,
      rawLine: line,
      parserUsed: "parseFalcoB210Json",
    };
  } catch { return null; }
}

export function parseAquaRuntimeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("aquasec") && !line.includes("Aqua") && !line.includes("aqua.*runtime")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Aqua Runtime",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAquaRuntimeSyslog",
  };
}

export function parseAquaRuntimeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.aqua_server && !obj.container_name && !obj.image_name) return null;
    if (!obj.runtime_policy && !obj.aqua_score) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Aqua Runtime",
      // Aqua names it `vendor_severity` (and `aqua_severity` on some feeds);
      // neither `severity` nor `threat_level` appears in a vulnerability
      // record, so CVE-2024-3094 — the xz backdoor, marked critical — was
      // graded `info` and sat below every alerting threshold.
      // Stump Industries, LLC
      level: mapSeverity(obj.severity || obj.vendor_severity || obj.aqua_severity
        || obj.threat_level || "info"),
      category: "security",
      // The message was the description alone, so a vulnerability finding read
      // "Malicious code was discovered in the upstream tarballs of xz…" and
      // never named the CVE, the image or the package — the three things a
      // finding has to carry to be triaged, deduplicated against the next scan
      // or matched by a rule keyed on an identifier. That record is
      // CVE-2024-3094, the XZ backdoor, in liblzma5 on docker.io/library/nginx.
      message: [obj.name && /^CVE-/i.test(String(obj.name)) ? String(obj.name) : "",
                obj.category || obj.type || obj.description || "",
                obj.resource?.name
                  ? `package=${obj.resource.name}${obj.resource.version ? `@${obj.resource.version}` : ""}` : "",
                obj.image_name ? `image=${obj.image_name}` : "",
                obj.vendor_severity || obj.aqua_severity
                  ? `severity=${obj.vendor_severity ?? obj.aqua_severity}` : ""].filter(Boolean).join(" "),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.node_name,
      application: typeof obj.image_name === "string" ? obj.image_name : undefined,
      fields: {
        ...(obj.name ? { findingType: String(obj.name).slice(0, 96) } : {}),
        ...(obj.image_name ? { targetObject: String(obj.image_name).slice(0, 256) } : {}),
        ...(obj.resource?.name
          ? { packageName: `${obj.resource.name}${obj.resource.version ? `@${obj.resource.version}` : ""}`.slice(0, 128) } : {}),
        ...(obj.vendor_severity || obj.aqua_severity
          ? { vendorSeverity: String(obj.vendor_severity ?? obj.aqua_severity).slice(0, 16) } : {}),
        ...(obj.aqua_score !== undefined ? { riskScore: Number(obj.aqua_score) } : {}),
        ...(obj.registry ? { registry: String(obj.registry).slice(0, 96) } : {}),
      },
      rawLine: line,
      parserUsed: "parseAquaRuntimeJson",
    };
  } catch { return null; }
}

export function parseSysdigFalcoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("sysdig") && !line.includes("Sysdig")) return null;
  if (!line.includes("falco") && !line.includes("sysdig_falco")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sysdig Falco",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSysdigFalcoSyslog",
  };
}

export function parseSysdigFalcoJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sysdig_falco && !obj.sysdig_team && !obj.sysdig_agent) return null;
    if (!obj.rule && !obj.labels) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Sysdig Falco",
      level: mapSeverity(obj.severity || obj.priority || "info"),
      category: "security",
      message: obj.output || obj.rule || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.network?.clientIp),
      destinationIp: safeIp(obj.dst_ip || obj.network?.serverIp),
      user: safeUser(obj.user || obj.labels?.user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSysdigFalcoJson",
    };
  } catch { return null; }
}

export function parseNeuVectorB210Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("neuvector") && !line.includes("NeuVector")) return null;
  if (!line.includes("network_policy=") && !line.includes("dlp_sensor=") && !line.includes("neuvector_enforcer=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "NeuVector",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNeuVectorB210Syslog",
  };
}

export function parseNeuVectorB210Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.network_policy && !obj.dlp_sensor && !obj.neuvector_enforcer) return null;
    return {
      timestamp: obj.reported_at ?? obj.timestamp ?? new Date().toISOString(),
      source: "NeuVector",
      level: mapSeverity(obj.level || obj.severity || "info"),
      category: "security",
      message: obj.message || obj.name || obj.description || "",
      sourceIp: safeIp(obj.client_ip || obj.src_ip),
      destinationIp: safeIp(obj.server_ip || obj.dst_ip),
      user: safeUser(obj.user || obj.reported_by),
      hostname: obj.host_name || obj.hostname,
      rawLine: line,
      parserUsed: "parseNeuVectorB210Json",
    };
  } catch { return null; }
}

export function parseStackRoxB210Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("stackrox") && !line.includes("StackRox") && !line.includes("rhacs")) return null;
  if (!line.includes("deployment_id=") && !line.includes("policy_id=") && !line.includes("stackrox_cluster=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "StackRox",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseStackRoxB210Syslog",
  };
}

export function parseStackRoxB210Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `policy_id` is the most universal word in security telemetry — Jamf Pro
    // (MDM), Qualys Policy Compliance and Vormetric/CipherTrust each carry it
    // and each was claimed and re-sourced to StackRox, putting a managed Mac
    // and an encryption appliance into the Kubernetes workload inventory.
    // Require StackRox's own cluster marker or its ACS violation vocabulary.
    if (!obj.stackrox_cluster && !obj.stackrox
        && !((obj.deployment_id || obj.policy_id)
             && (obj.deployment_namespace || obj.policy_severity || obj.lifecycle_stage
                 || obj.image_full_name || obj.violation || obj.cluster_id))) return null;
    return {
      timestamp: obj.time ?? obj.timestamp ?? new Date().toISOString(),
      source: "StackRox",
      level: mapSeverity(obj.severity || obj.policy_severity || "info"),
      category: "security",
      message: obj.policy_name || obj.description || obj.message || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.deployment_namespace),
      hostname: obj.hostname || obj.node,
      rawLine: line,
      parserUsed: "parseStackRoxB210Json",
    };
  } catch { return null; }
}
