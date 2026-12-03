// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack17-batch-15-json-parsers).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { defenderNetworkEnds } from "./defenderNetworkEnds";
import {
  _kvq, _kvZoneSuffix,
  NormalizedLog, _isIdsAlertLine, _flexibleEventTime, _isJsonDoc, _mispIndicators, _twistlockAudit, _twistlockCommand, _twistlockPeerIp, extractHashIocs,
  extractIPs, normalizeLevel, safeIp, safePort, safeProto, safeUser, mapSeverity, worstLevel, vendorTime } from "./common";


// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 15 JSON parsers ─────────────────────────────────────────────────────

// Trend Micro Vision One / XDR alert JSON
//   { "id": "...", "severity": "critical|high|medium|low", "alertProvider": "...", "model": "...", "indicators": [...] }
export function parseTrendMicroXDR(obj: any): NormalizedLog | null {
  if (!obj?.alertProvider || !obj?.severity || !obj?.model) return null;
  if (!/trend|trendmicro|visionone/i.test(String(obj.alertProvider || ""))) return null;
  const sev = String(obj.severity).toLowerCase();
  return {
    timestamp: obj.createdDateTime ? vendorTime(obj.createdDateTime) : new Date(),
    source: "trendmicro-xdr",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "edr",
    message: `[${obj.alertProvider}] ${obj.model || obj.description || ""} sev=${obj.severity}`,
    sourceIp: safeIp((obj.indicators || []).find((i: any) => i.type === "ip")?.value),
    user: safeUser((obj.indicators || []).find((i: any) => i.type === "user")?.value),
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "trendmicro-xdr",
  };
}

// Microsoft Defender XDR / 365 Defender alert JSON
//   { "id": "...", "alertType": "...", "title": "...", "severity": "High|Medium|Low|Informational",
//     "serviceSource": "microsoftDefenderForEndpoint|...", "category": "..." }
export function parseMSDefenderXDR(obj: any): NormalizedLog | null {
  if (!obj?.alertType || !obj?.serviceSource || !obj?.title) return null;
  if (!/microsoft|Defender|Endpoint|Office365|CloudAppSecurity/i.test(obj.serviceSource)) return null;
  if (obj.severity === undefined && !obj.status) return null;
  const sev = String(obj.severity || "").toLowerCase();
  return {
    timestamp: obj.createdDateTime ? vendorTime(obj.createdDateTime) : new Date(),
    source: "ms-defender-xdr",
    level: /high|critical/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: obj.category || "threat-detection",
    message: `[${obj.serviceSource}] ${obj.title} sev=${obj.severity || "?"}`,
    sourceIp: safeIp(obj.evidence?.find((e: any) => e["@odata.type"]?.includes("ip"))?.ipAddress),
    user: safeUser(obj.evidence?.find((e: any) => e["@odata.type"]?.includes("user"))?.userPrincipalName),
    action: /high|critical/.test(sev) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "ms-defender-xdr",
  };
}

// Deep Instinct prevention platform JSON
//   { "type": "STATIC_ANALYSIS|BEHAVIORAL", "threat_severity": "VERY_HIGH|HIGH|...",
//     "file_name": "...", "device_name": "...", "status": "PREVENTED|DETECTED" }
export function parseDeepInstinct(obj: any): NormalizedLog | null {
  if (!obj?.threat_severity || !obj?.file_name || !obj?.device_name) return null;
  if (!/STATIC_ANALYSIS|BEHAVIORAL|RANSOMWARE|EXPLOIT/i.test(obj.type || obj.threat_type || "")) return null;
  const sev = String(obj.threat_severity).toUpperCase();
  const isPrevented = /PREVENTED|BLOCKED/i.test(obj.status || "");
  return {
    timestamp: obj.timestamp || obj.insertion_timestamp ? vendorTime(obj.timestamp || obj.insertion_timestamp) : new Date(),
    source: "deep-instinct",
    level: /VERY_HIGH|HIGH/.test(sev) ? "error" : /MEDIUM/.test(sev) ? "warn" : "info",
    category: "endpoint-security",
    message: `[DeepInstinct] ${obj.type || obj.threat_type || ""} file=${obj.file_name} device=${obj.device_name} status=${obj.status || "?"}`,
    hostname: obj.device_name,
    user: safeUser(obj.user_name),
    action: isPrevented ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "deep-instinct",
  };
}

// IBM QRadar SIEM REST API offense JSON
//   { "id": N, "description": "...", "offense_type": N, "severity": N, "magnitude": N,
//     "source_address_ids": [...], "status": "OPEN|CLOSED" }
export function parseQRadarJson(obj: any): NormalizedLog | null {
  if (!obj?.offense_type || obj?.severity === undefined || !obj?.description) return null;
  if (typeof obj.offense_type !== "number" || typeof obj.severity !== "number") return null;
  const sev = obj.severity || 0;
  return {
    timestamp: obj.start_time ? vendorTime(obj.start_time) : new Date(),
    source: "qradar",
    level: sev >= 8 ? "error" : sev >= 5 ? "warn" : "info",
    category: "siem",
    message: `[QRadar] offense#${obj.id || "?"} sev=${sev} mag=${obj.magnitude || "?"}: ${obj.description.substring(0, 200)}`,
    action: sev >= 7 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "qradar-json",
  };
}

// Nessus / Tenable.sc vulnerability scan JSON
//   { "plugin_id": N, "severity": N(0-4), "plugin_name": "...", "host": { "hostname": "...", "ip": "..." } }
export function parseNessusScan(obj: any): NormalizedLog | null {
  if (!obj?.plugin_id || typeof obj?.severity !== "number" || !obj?.plugin_name) return null;
  if (!obj?.host?.ip && !obj?.host?.hostname) return null;
  const sevMap: Record<number, "error"|"warn"|"info"> = { 4: "error", 3: "error", 2: "warn", 1: "info", 0: "info" };
  return {
    timestamp: obj.first_found || obj.last_found ? vendorTime(obj.first_found || obj.last_found) : new Date(),
    source: "nessus",
    level: sevMap[obj.severity] || "info",
    category: "vulnerability",
    message: `[Nessus] plugin=${obj.plugin_id} "${obj.plugin_name}" sev=${obj.severity} host=${obj.host.ip || obj.host.hostname}`,
    // The SCANNED host was filed as the source. A Nessus finding says "this
    // asset has this weakness" — the host is the subject, never the origin of
    // traffic — so every scanned box in the estate appeared in source-IP
    // aggregation as though it had originated something. The Dragos, nmap and
    // Asimily parsers in this repo already refuse the same inversion.
    destinationIp: safeIp(obj.host?.ip),
    hostname: obj.host?.hostname,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    // The affected service was in the line and dropped, so a finding could not
    // be joined to the listener it is about — the same gap already fixed in
    // parseTenableCloud, in the other Nessus shape. `state` (ACTIVE / FIXED /
    // REOPENED) is what separates a live finding from a closed one.
    // Stump Industries, LLC
    port: safePort(obj.port),
    protocol: typeof obj.protocol === "string" ? obj.protocol.toLowerCase() : undefined,
    fields: typeof obj.state === "string" ? { findingState: obj.state } : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nessus",
  };
}

// WithSecure (F-Secure) Elements JSON
//   { "engine": "epProtection|epDetection|epResponse", "severity": "critical|high|...",
//     "device": { "name": "...", "id": "..." }, "details": { "reason": "...", "filePath": "..." } }
export function parseWithSecure(obj: any): NormalizedLog | null {
  if (!obj?.engine || !obj?.severity || !obj?.device) return null;
  // Elements detections also report per-engine names (deepGuard /
  // fileScanning / webTrafficScanning / amsi) alongside the ep* families.
  if (!/epProtection|epDetection|epResponse|SecurityEvent|EPP|EDR|deepGuard|fileScanning|webTrafficScanning|amsi|dataGuard/i.test(obj.engine)) return null;
  const sev = String(obj.severity).toLowerCase();
  return {
    timestamp: obj.timestamp || obj.created ? vendorTime(obj.timestamp || obj.created) : new Date(),
    source: "withsecure",
    level: /critical|high/.test(sev) ? "error" : /medium|warning/.test(sev) ? "warn" : "info",
    category: "endpoint-security",
    // details.threatName is WHAT WithSecure found and details.filePath is where.
    // Only the generic display name ("Suspicious application blocked") was
    // surfaced, so a Trojan.GenericKD.44521 detection carried no threat name
    // for intel matching and no path for the responder.
    message: `[WithSecure] ${obj.engine} sev=${obj.severity} device=${obj.device?.name || ""} ${obj.details?.reason || obj.details?.name || ""}`
      + (obj.details?.threatName ? ` threat=${obj.details.threatName}` : "")
      + (obj.details?.filePath ? ` file=${obj.details.filePath}` : "")
      + (obj.detectionType ? ` type=${obj.detectionType}` : "")
      + (obj.details?.action ? ` action=${obj.details.action}` : ""),
    hostname: obj.device?.name,
    sourceIp: safeIp(obj.device?.ip),
    user: safeUser(obj.user?.name || obj.details?.userName),
    action: /block|prevented/i.test(obj.action || obj.details?.action || "") ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "withsecure",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 14 JSON parsers ─────────────────────────────────────────────────────

// Sophos XG / SFOS JSON (UTM events via Sophos Central API)
//   { "type": "Event::Firewall::Allowed", "source_ip": "...", "destination_ip": "...", "date": "..." }
export function parseSophosXGJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.date) return null;
  if (!/^Event::(?:Firewall|Network|Web|Application|Email|ATP|IPS|VPN|Policy|System)/i.test(obj.type)) return null;
  const isDeny = /Blocked|Denied|Rejected|Dropped/i.test(obj.type);
  return {
    timestamp: vendorTime(obj.date),
    source: "sophos-xg",
    level: /ATP|IPS|Malware/i.test(obj.type) ? "error" : isDeny ? "warn" : "info",
    category: /ATP|IPS/i.test(obj.type) ? "threat" : "firewall",
    message: `[${obj.type}] src=${obj.source_ip || ""} dst=${obj.destination_ip || ""} user=${obj.user || ""}`,
    sourceIp: safeIp(obj.source_ip),
    destinationIp: safeIp(obj.destination_ip),
    user: safeUser(obj.user),
    action: isDeny ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sophos-xg-json",
  };
}

// ExtraHop Reveal(x) / ECTD JSON alert
//   { "id": "...", "risk_score": 85, "categories": [...], "participants": [...], "title": "..." }
export function parseExtraHopJson(obj: any): NormalizedLog | null {
  if (!obj?.risk_score || !obj?.participants || !obj?.categories) return null;
  if (!Array.isArray(obj.participants) || !Array.isArray(obj.categories)) return null;
  const srcPart = obj.participants.find((p: any) => p.role === "offender" || p.role === "client");
  const src = srcPart?.object_value || srcPart?.ipaddr || "";
  return {
    timestamp: obj.update_time ? vendorTime(obj.update_time) : new Date(),
    source: "extrahop",
    level: obj.risk_score >= 80 ? "error" : obj.risk_score >= 50 ? "warn" : "info",
    category: "ndr",
    message: `${obj.title || obj.detection_type || "detection"} risk=${obj.risk_score} cats=${obj.categories.join(",")}`,
    sourceIp: safeIp(src),
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "extrahop-json",
  };
}

// Vectra AI JSON detection
//   { "type": "host", "threat": 85, "certainty": 72, "src_ip": "...", "category": "..." }
export function parseVectraJson(obj: any): NormalizedLog | null {
  if (obj?.threat === undefined || obj?.certainty === undefined) return null;
  if (!obj?.src_ip && !obj?.account_name && !obj?.host_name) return null;
  if (typeof obj.threat !== "number") return null;
  return {
    timestamp: obj.last_detection_timestamp ? vendorTime(obj.last_detection_timestamp) : new Date(),
    source: "vectra",
    level: obj.threat >= 80 ? "error" : obj.threat >= 50 ? "warn" : "info",
    category: "ndr",
    message: `[${obj.type || "detection"}] ${obj.name || obj.detection_type || ""} threat=${obj.threat} certainty=${obj.certainty} src=${obj.src_ip || obj.account_name || ""}`,
    sourceIp: safeIp(obj.src_ip),
    user: safeUser(obj.account_name),
    hostname: obj.host_name,
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "vectra-json",
  };
}

// ThreatLocker application control JSON
//   { "type": "ApplicationBlocked|FileBlocked|NetworkBlocked", "computer": "...", "user": "...", "application": "..." }
export function parseThreatLocker(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.computer || !obj?.application) return null;
  if (!/Blocked|Allowed|Denied|Ringfenced/i.test(obj.type)) return null;
  const isBlock = /Blocked|Denied/i.test(obj.type);
  return {
    timestamp: obj.timestamp || obj.date ? vendorTime(obj.timestamp || obj.date) : new Date(),
    source: "threatlocker",
    level: isBlock ? "warn" : "info",
    category: "application-control",
    message: `[${obj.type}] app=${obj.application} computer=${obj.computer} user=${obj.user || ""}`,
    user: safeUser(obj.user),
    hostname: obj.computer,
    action: isBlock ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "threatlocker",
  };
}

// Cyberark PAS / Vault JSON (audit)
//   { "Type": "CyberArk", "Reason": "...", "Username": "...", "SourceType": "...", "Address": "..." }
export function parseCyberArkJson(obj: any): NormalizedLog | null {
  if (obj?.Type !== "CyberArk" && !obj?.PAMActionID) return null;
  if (!obj?.Username && !obj?.User) return null;
  const user = obj.Username || obj.User;
  const reason = obj.Reason || obj.ActionType || obj.FailureReason || "";
  const isFailure = /fail|error|reject/i.test(reason);
  return {
    timestamp: obj.Timestamp || obj.RequestorAddress ? vendorTime(obj.Timestamp || Date.now()) : new Date(),
    source: "cyberark",
    level: isFailure ? "warn" : "info",
    category: "pam",
    message: `[CyberArk] ${reason} user=${user} src=${obj.Address || obj.ClientAddress || ""}`,
    sourceIp: safeIp(obj.Address || obj.ClientAddress),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cyberark-json",
  };
}

// Deception technology — Attivo Networks / Smokescreen JSON
//   { "alert_type": "...", "attacker_ip": "...", "victim_ip": "...", "severity": "critical|high|..." }
export function parseDeception(obj: any): NormalizedLog | null {
  if (!obj?.attacker_ip || !obj?.alert_type) return null;
  if (!obj?.severity && !obj?.confidence) return null;
  const sev = String(obj.severity || "").toLowerCase();
  return {
    timestamp: obj.timestamp || obj.event_time ? vendorTime(obj.timestamp || obj.event_time) : new Date(),
    source: obj.product || "deception",
    level: /critical|high/i.test(sev) ? "error" : /medium/i.test(sev) ? "warn" : "info",
    category: "deception",
    // `victim=${obj.victim_ip || ""}` printed an empty clause on every alert
    // that named no victim — which is most of them, because the thing touched
    // is a DECOY and the platform names it as one. The decoy's own name was
    // dropped entirely, so `[Lateral Movement] attacker=10.0.0.55 victim= sev=high`
    // carried nothing to say the target was a decoy at all: an analyst reading
    // the message, and a rule matching on it, both had to take the parser's
    // `category: "deception"` on trust. Name the decoy; drop the clause the
    // record cannot fill.
    message: [`[${obj.alert_type}] attacker=${obj.attacker_ip}`,
              obj.victim_ip ? `victim=${obj.victim_ip}` : "",
              (obj.decoy || obj.decoy_name || obj.decoy_host)
                ? `decoy=${String(obj.decoy || obj.decoy_name || obj.decoy_host).slice(0, 80)}` : "",
              `sev=${obj.severity || "?"}`,
             ].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.attacker_ip),
    destinationIp: safeIp(obj.victim_ip),
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "deception",
  };
}

// Sumo Logic CSE (Cloud SIEM Enterprise) signal / insight JSON
//   { "signalId": "...", "ruleId": "...", "severity": 5, "timestamp": "...", "entities": [...] }
export function parseSumoCSE(obj: any): NormalizedLog | null {
  if (!obj?.signalId || !obj?.ruleId || obj?.severity === undefined) return null;
  if (typeof obj.severity !== "number") return null;
  const entity = (obj.entities || [])[0];
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "sumo-cse",
    level: obj.severity >= 4 ? "error" : obj.severity >= 2 ? "warn" : "info",
    category: "siem",
    message: `[${obj.ruleId}] ${obj.name || obj.signalId} sev=${obj.severity} entity=${entity?.value || ""}`,
    sourceIp: safeIp(entity?.type === "ip" ? entity.value : undefined),
    user: safeUser(entity?.type === "username" ? entity.value : undefined),
    // NO action. A SIEM signal is a detection, not an enforcement decision;
    // a verdict computed from its severity is a fact the product never stated.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sumo-cse",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 13 JSON parsers ─────────────────────────────────────────────────────

// AWS CloudWatch Logs Insights / CWL API JSON
//   { "@logGroup": "...", "@logStream": "...", "@message": "...", "@timestamp": "..." }
//   or  { "logGroup": "...", "logStream": "...", "message": "...", "timestamp": "..." }
export function parseCloudWatchJson(obj: any): NormalizedLog | null {
  const lg = obj?.["@logGroup"] || obj?.logGroup;
  const msg = obj?.["@message"] || obj?.message;
  if (!lg || typeof msg !== "string") return null;
  if (!/^\//.test(lg) && !/aws|lambda|ecs|eks|vpc|rds|cloudtrail/i.test(lg)) return null;
  const ts = obj["@timestamp"] || obj.timestamp || obj.time;
  return {
    timestamp: ts ? vendorTime(ts) : new Date(),
    source: "aws-cloudwatch",
    level: normalizeLevel(obj.level || obj.severity || (msg.toLowerCase().includes("error") ? "error" : "info")),
    category: /security|guardduty|cloudtrail|waf/i.test(lg) ? "security" : "application",
    message: msg.substring(0, 500),
    sourceIp: safeIp(obj.sourceIPAddress || obj.srcIp || obj.client_ip),
    user: safeUser(obj.userIdentity?.userName || obj.user),
    hostname: obj.hostname || obj.host,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-cloudwatch-json",
  };
}

// GitHub Actions workflow / CI audit JSON
//   { "action": "workflow_run.requested", "repository": "...", "actor": "...", "created_at": "..." }
export function parseGitHubActions(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.repository || !obj?.created_at) return null;
  if (!/workflow_run|workflow_job|check_run|deployment|pull_request|push|release/i.test(obj.action)) return null;
  const repo = typeof obj.repository === "string" ? obj.repository : obj.repository?.full_name || "";
  const actor = typeof obj.actor === "string" ? obj.actor : obj.actor?.login || "";
  const conclusion = obj.workflow_run?.conclusion || obj.workflow_job?.conclusion || "";
  return {
    timestamp: vendorTime(obj.created_at),
    source: "github-actions",
    level: /failure|cancelled/i.test(conclusion) ? "warn" : "info",
    category: "devops",
    message: `${obj.action} repo=${repo} actor=${actor} conclusion=${conclusion}`,
    user: safeUser(actor),
    action: /failure|cancelled/i.test(conclusion) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "github-actions",
  };
}

// ArgoCD GitOps audit JSON
//   { "level": "info", "msg": "...", "project": "...", "user": "...", "action": "sync", "time": "..." }
//   or  { "type": "ApplicationSynced|ApplicationDeployed", "user": "...", "app": "...", "time": "..." }
export function parseArgoCD(obj: any): NormalizedLog | null {
  const project = obj?.project || obj?.dest_namespace;
  const app = obj?.app || obj?.application;
  const argomsg = obj?.msg || obj?.message;
  if ((!project && !app) || !argomsg) return null;
  if (!/argo|argocd/i.test(argomsg) && !obj?.argoProject && !/ApplicationSync|AppDeployed/i.test(obj?.type || "")) return null;
  const action = obj.action || obj.type || "event";
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "argocd",
    level: normalizeLevel(obj.level || (obj.err ? "error" : "info")),
    category: "devops",
    message: `[${action}] app=${app || project} user=${obj.user || ""} ${argomsg.substring(0, 200)}`,
    user: safeUser(obj.user || obj.actor),
    action: /sync|deploy/i.test(action) ? "allow" : (/fail|error/i.test(action) ? "deny" : "allow"),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "argocd",
  };
}

// Sysdig Secure / Falco cloud JSON (policy event)
//   { "output": "...", "priority": "WARNING|ERROR|CRITICAL", "rule": "...",
//     "hostname": "...", "time": "...", "source": "syscall|k8s_audit" }
export function parseSysdigSecure(obj: any): NormalizedLog | null {
  if (!obj?.rule || !obj?.priority || !obj?.output) return null;
  if (typeof obj.source !== "string" || !/syscall|k8s_audit|cloudtrail|okta/i.test(obj.source)) {
    if (!obj.hostname && !obj.container) return null;
  }
  const fields = obj.output_fields || obj.fields || {};
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "sysdig-secure",
    level: /CRITICAL|EMERGENCY/i.test(obj.priority) ? "error" : /WARNING|ERROR/i.test(obj.priority) ? "warn" : "info",
    category: "container-security",
    message: `[${obj.rule}] ${obj.output.substring(0, 300)}`,
    sourceIp: safeIp(fields["fd.sip"] || fields["ka.source_ip"]),
    user: safeUser(fields["user.name"] || fields["ka.user.name"]),
    hostname: obj.hostname || fields["container.name"],
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sysdig-secure",
  };
}

// Panther SIEM (cloud-native detection) JSON
//   { "p_log_type": "...", "p_rule_id": "...", "p_severity": "HIGH|MEDIUM|LOW",
//     "p_alert_id": "...", "p_event_time": "..." }
export function parsePantherSIEM(obj: any): NormalizedLog | null {
  if (!obj?.p_log_type || !obj?.p_severity || !obj?.p_rule_id) return null;
  const sevMap: Record<string, "error"|"warn"|"info"> = { CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info", INFO: "info" };
  return {
    timestamp: obj.p_event_time ? vendorTime(obj.p_event_time) : new Date(),
    source: "panther-siem",
    level: sevMap[(obj.p_severity || "").toUpperCase()] || "info",
    category: "siem",
    message: `[${obj.p_rule_id}] ${obj.p_log_type} sev=${obj.p_severity}`,
    sourceIp: safeIp(obj.sourceIPAddress || obj.p_any_ip_addresses?.[0] || obj.src_ip),
    user: safeUser(obj.p_any_usernames?.[0] || obj.actor || obj.user),
    // NO action — a Panther alert is a detection, not an enforcement decision.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "panther-siem",
  };
}

// ── Batch 19 text parsers ─────────────────────────────────────────────────────

// OpenVAS / GVM vulnerability scan (text export)

// Prometheus alerting (text format from Alertmanager)
//   alertmanager: alert=... state=firing|resolved labels=... annotations=...
export function parsePrometheusAlert(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/prometheus|alertmanager|Alertmanager/i.test(line)) return null;
  if (!/alert=|alertname=|state=/i.test(line)) return null;
  const alertName = line.match(/\balert(?:name)?="?([^"\s,]+)"?/i)?.[1];
  const state = line.match(/\bstate="?(\S+)"?/i)?.[1];
  const sev = line.match(/\bseverity="?(\S+)"?/i)?.[1];
  const inst = line.match(/\binstance="?([^"\s,]+)"?/i)?.[1];
  const isFiring = /firing/i.test(state || "");
  return {
    timestamp: new Date(),
    source: "prometheus",
    level: /critical/i.test(sev || "") && isFiring ? "error" : /warning/i.test(sev || "") || isFiring ? "warn" : "info",
    category: "monitoring",
    message: `[Prometheus] ${alertName || "alert"} state=${state || ""} sev=${sev || ""} instance=${inst || ""}`,
    hostname: inst,
    // NO action. This is an alerting rule firing; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: line,
    parserUsed: "prometheus-alert",
  };
}

// Tripwire Enterprise FIM syslog
//   tripwire: ObjectName=... RuleAction=... Severity=... ElementType=...
export function parseTripwireSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/tripwire|Tripwire Enterprise/i.test(line)) return null;
  const obj = line.match(/\bObjectName="?([^"\s,]+)"?/i)?.[1] || line.match(/\bobject=([^\s,]+)/i)?.[1];
  const action = line.match(/\bRuleAction=(\S+)/i)?.[1] || line.match(/\baction=(\S+)/i)?.[1];
  const sev = line.match(/\bSeverity=(\S+)/i)?.[1];
  const elem = line.match(/\bElementType=(\S+)/i)?.[1];
  const isChange = /modified|changed|deleted/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "tripwire",
    level: isChange ? "warn" : "info",
    category: "fim",
    message: `[Tripwire] ${action || "event"} object=${obj || ""} elem=${elem || ""} sev=${sev || ""}`,
    // NO action. This is file-integrity monitoring — it detects change, it does not prevent it; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: line,
    parserUsed: "tripwire-syslog",
  };
}

// Carbon Black Response (EDR) syslog (legacy on-prem)
//   cb_response: type=ingress|sensor_events watchlist_hit=... process_name=... md5=...
export function parseCarbonBlackResponse(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/carbon.?black|carbonblack|cb.response|CB Response/i.test(line)) return null;
  if (/CEF:|CloudSOC/i.test(line)) return null;
  const cbType = line.match(/\btype=([^\s,]+)/i)?.[1];
  const proc = line.match(/\bprocess_name=([^\s,]+)/i)?.[1];
  const md5 = line.match(/\bmd5=([0-9a-fA-F]+)/)?.[1];
  const hostname = line.match(/\bhostname=([^\s,]+)/i)?.[1];
  const alert = line.match(/\bwatchlist_hit=([^\s,]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "carbon-black",
    level: alert ? "warn" : "info",
    category: "edr",
    message: `[CB Response] ${cbType || "event"} proc=${proc || ""} md5=${md5 || ""} host=${hostname || ""} watchlist=${alert || ""}`,
    hostname,
    action: alert ? "deny" : "allow",
    rawLine: line,
    parserUsed: "carbon-black-response",
  };
}

// Elastic Endpoint (formerly Endgame) EDR syslog
//   elastic_endpoint: type=alert rule=... host=... severity=...
export function parseElasticEndpoint(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/elastic.endpoint|Elastic Endpoint|endgame|Endgame/i.test(line)) return null;
  const rule = _kvq(line, "rule") || _kvq(line, "rule_name");
  const host = line.match(/\bhost(?:\.name)?=([^\s,]+)/i)?.[1];
  const sev = line.match(/\bseverity=(\d+)/i)?.[1];
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const sevNum = parseInt(sev || "0");
  return {
    timestamp: new Date(),
    source: "elastic-endpoint",
    level: sevNum >= 70 ? "error" : sevNum >= 47 ? "warn" : "info",
    category: "edr",
    message: `[ElasticEDR] rule=${rule || "alert"} host=${host || ""} sev=${sev || ""} action=${action || ""}`,
    hostname: host,
    action: /block|prevent/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "elastic-endpoint",
  };
}

// Trellix ePolicy Orchestrator (ePO) / McAfee ePO syslog
//   TrellixEPO: ProductID=... ComputerName=... EventID=... ThreatName=...
export function parseTrellixEPO(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/McAfee.*ePolicy|Trellix.*ePO|TrellixEPO|McAfeeEPO/i.test(line)) return null;
  // ePO emits BOTH `Key=value` and `Key: value` depending on the forwarder's
  // format template. Only the `=` spelling was matched, so a colon-separated
  // record produced "[ePO] EventID=? threat=none action= host=" — every field
  // reported as absent when all of them were present on the line.
  const fld = (name: string, valPat = "[^\\s,]+") =>
    line.match(new RegExp(`\\b${name}\\s*[=:]\\s*(${valPat})`, "i"))?.[1];
  const eventId = fld("EventID", "\\d+");
  const threat = fld("ThreatName");
  const threatType = fld("ThreatType");
  const method = fld("AnalyzerDetectionMethod", "[^\\s]+(?:\\s[A-Z][^\\s]*)*");
  // NXLog's im_msvistalog — the most common Windows log shipper — emits
  // `Hostname`, not `Computer`. Reading only the latter left `hostname` NULL on
  // every Sysmon, logon, process-create, service-install and scheduled-task
  // event from an NXLog-shipped estate. `hostname` is a GROUPING entity: a
  // threshold rule counting per host cannot fill a window whose group key is
  // null, so those rules were enabled and could not fire. The PowerShell 4104
  // parser was given this spelling already; its siblings were not.
  const computer = fld("ComputerName") ?? fld("SourceHostName") ?? fld("TargetHostName") ?? fld("Hostname");
  const user = fld("SourceUserName") ?? fld("TargetUserName");
  const targetFile = fld("TargetFileName");
  const srcIp = fld("SourceIPV4", "[0-9.]+") ?? fld("SourceIP", "[0-9.]+");
  const action = fld("ThreatActionTaken") ?? fld("Action");
  const isBlock = /quarantine|delete|clean|block|remove|denied/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "trellix-epo",
    level: threat ? "error" : isBlock ? "warn" : "info",
    category: "endpoint-security",
    message: `[ePO] EventID=${eventId || "?"} threat=${threat || "none"}`
      + (threatType ? ` type=${threatType}` : "")
      + ` action=${action || ""} host=${computer || ""}`
      + (user ? ` user=${user}` : "")
      + (targetFile ? ` file=${targetFile}` : "")
      + (method ? ` method=${method}` : ""),
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    hostname: computer,
    action: isBlock ? "deny" : "allow",
    iocs: extractHashIocs(line),
    rawLine: line,
    parserUsed: "trellix-epo",
  };
}

// ── Batch 18 text parsers ─────────────────────────────────────────────────────

// BlackBerry CylancePROTECT / Optics syslog (text)
//   cylance: ThreatName=... SHA256=... Status=Allowed|Quarantined|Removed DeviceName=...
export function parseCylanceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cylance|Cylance|BlackBerry Protect|CylancePROTECT/i.test(line)) return null;
  const threat = line.match(/\bThreatName=([^\s,]+)/i)?.[1];
  const status = line.match(/\bStatus=([^\s,]+)/i)?.[1];
  const device = line.match(/\bDeviceName=([^\s,]+)/i)?.[1] || line.match(/\bdevice=([^\s,]+)/i)?.[1];
  const isBlock = /quarantine|remove|kill|block/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "cylance",
    level: threat ? "error" : isBlock ? "warn" : "info",
    category: "endpoint-security",
    message: `[Cylance] threat=${threat || "none"} status=${status || ""} device=${device || ""}`,
    hostname: device,
    action: isBlock ? "deny" : "allow",
    iocs: extractHashIocs(line),
    rawLine: line,
    parserUsed: "cylance",
  };
}

// Qualys VMDR vulnerability text export (syslog)
//   qualys: IP=... QID=... CVE=... Severity=... Title=...
export function parseQualysSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/qualys|Qualys|VMDR|qualysvulnerability/i.test(line)) return null;
  const qid = line.match(/\bQID=(\d+)/i)?.[1];
  const ip = line.match(/\bIP=([0-9.]+)/)?.[1];
  const cve = line.match(/\bCVE=(CVE-[^\s,]+)/i)?.[1];
  const sev = line.match(/\bSeverity=(\d)/i)?.[1];
  const title = line.match(/\bTitle="?([^"\n]+)"?/i)?.[1];
  const sevNum = parseInt(sev || "0");
  return {
    timestamp: new Date(),
    source: "qualys",
    level: sevNum >= 4 ? "error" : sevNum >= 3 ? "warn" : "info",
    category: "vulnerability",
    message: `[Qualys] QID=${qid || "?"} ${cve || ""} sev=${sev || "?"} host=${ip || ""} ${title || ""}`.substring(0, 300),
    sourceIp: safeIp(ip),
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: line,
    parserUsed: "qualys",
  };
}

// Rapid7 AppSpider / InsightAppSec web app scan syslog
//   appsec: vulnerability=... severity=... url=... parameter=...
export function parseInsightAppSec(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/appsider|AppSpider|insightappsec|InsightAppSec/i.test(line)) return null;
  const vuln = line.match(/\bvulnerability=([^\s,]+)/i)?.[1] || line.match(/\bvuln=([^\s,]+)/i)?.[1];
  const sev = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const url = _kvq(line, "url");
  return {
    timestamp: new Date(),
    source: "insightappsec",
    level: /critical|high/i.test(sev || "") ? "error" : /medium/i.test(sev || "") ? "warn" : "info",
    category: "dast",
    message: `[AppSec] ${vuln || "finding"} sev=${sev || "?"} url=${url || ""}`,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: line,
    parserUsed: "insightappsec",
  };
}

// Burp Suite enterprise web app scan syslog
//   burpsuite: issue_type=... severity=... confidence=... url=...
export function parseBurpSuite(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/burpsuite|BurpSuite|Burp Suite|burp\.enterprise/i.test(line)) return null;
  const issue = line.match(/\bissue_type=([^\s,]+)/i)?.[1] || line.match(/\bissue=([^\s,]+)/i)?.[1];
  const sev = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const url = _kvq(line, "url");
  return {
    timestamp: new Date(),
    source: "burpsuite",
    level: /high|critical/i.test(sev || "") ? "error" : /medium/i.test(sev || "") ? "warn" : "info",
    category: "dast",
    message: `[Burp] ${issue || "finding"} sev=${sev || "?"} url=${url || ""}`,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: line,
    parserUsed: "burpsuite",
  };
}

// Cisco ISE (Identity Services Engine) syslog — already covered by existing parser;
// this is the TACACS accounting / device admin variant
//   CISE_TACACS_Accounting: user=... device=... cmd=... priv-lvl=...
export function parseCiscoISETACACS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/CISE_TACACS|ISE.*TACACS|cisco.*tacacs/i.test(line)) return null;
  const user = line.match(/\bUserName=([^\s,]+)/i)?.[1] || line.match(/\buser=([^\s,]+)/i)?.[1];
  const device = line.match(/\bDeviceIP=([0-9.]+)/i)?.[1] || line.match(/\bNAS-IP-Address=([0-9.]+)/i)?.[1];
  const cmd = line.match(/\bCommand=([^\s,]+)/i)?.[1] || line.match(/\bcmd=([^\s,]+)/i)?.[1];
  const priv = line.match(/\bPrivilege-Level=(\d+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "cisco-ise-tacacs",
    level: "info",
    category: "privileged-access",
    message: `[ISE TACACS] user=${user || ""} device=${device || ""} cmd=${cmd || ""} priv=${priv || "?"}`,
    sourceIp: safeIp(device),
    user: safeUser(user),
    action: "allow",
    rawLine: line,
    parserUsed: "cisco-ise-tacacs",
  };
}

// NetBox IPAM / DCIM audit syslog
//   netbox: action=created|updated|deleted object_type=... object=... user=...
export function parseNetBox(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/netbox|NetBox/i.test(line)) return null;
  if (!/action=|object_type=|object=/i.test(line)) return null;
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const objType = line.match(/\bobject_type=([^\s,]+)/i)?.[1];
  const obj = line.match(/\bobject=([^\s,]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const isDel = /delete|destroy/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "netbox",
    level: isDel ? "warn" : "info",
    category: "cmdb",
    message: `[NetBox] ${action || "event"} type=${objType || ""} object=${obj || ""} user=${user || ""}`,
    user: safeUser(user),
    // NO action. This is an IPAM/DCIM change record; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: line,
    parserUsed: "netbox",
  };
}

// Rapid7 Metasploit / AttackerKB syslog (pentest)
//   metasploit: module=... target=... result=success|failure port=...
export function parseMetasploit(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // The gate was a bare `msf` substring, which claimed any line containing those
  // three letters — `cp /opt/etl/transforms/msf-mapping.yaml /etc/etl/` became a
  // Metasploit record. That is worse than a mis-parse: the message below is
  // FABRICATED from the parser's own template, so two exploitation rules then
  // fired on `[Metasploit] module target= result=` — a sentence no device wrote.
  // A rule cannot defend itself against a parser that invents its evidence.
  //
  // The product names stand on their own; bare `msf` now has to be accompanied
  // by this parser's actual field syntax.
  // An IDS alert that NAMES Metasploit is not a Metasploit log: "ET TROJAN
  // Possible Metasploit Payload Common Construct Bind_API" is Suricata telling
  // you it saw the payload on the wire. Claiming it replaced a Priority-1
  // detection with this parser's own composed sentence, graded it `info`, and
  // set sourceIp from a `target=` the alert never carried — the same
  // fabricated-evidence failure the bare-`msf` gate above was tightened for.
  if (_isIdsAlertLine(line)) return null;
  const named = /\bmetasploit\b|\bmsfconsole\b|\bmsfvenom\b|\bmeterpreter\b/i.test(line);
  if (!named && !/\bmsf\b[^\n]{0,40}\b(module|target|RHOSTS|payload|result)\s*=/i.test(line)) return null;
  const module = line.match(/\bmodule=([^\s,]+)/i)?.[1] || line.match(/\buse\s+(\S+)/)?.[1];
  const target = line.match(/\btarget=([^\s,]+)/i)?.[1] || line.match(/\bRHOSTS=([^\s,]+)/i)?.[1];
  const result = line.match(/\bresult=(\S+)/i)?.[1];
  // Extracted nothing AND the product is not named: decline rather than emit a
  // record whose every field is empty and whose message asserts an intrusion.
  if (!named && !module && !target && !result) return null;
  const isSuccess = /success|exploit/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "metasploit",
    level: isSuccess ? "warn" : "info",
    category: "pentest",
    message: `[Metasploit] ${module || "module"} target=${target || ""} result=${result || ""}`,
    sourceIp: safeIp(target),
    // NO action. This is offensive tooling — and inverted: a SUCCESSFUL exploit read `deny`; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: line,
    parserUsed: "metasploit",
  };
}

// ── Batch 17 text parsers ─────────────────────────────────────────────────────

// Cisco Meraki syslog (non-CEF, MX/MR/MS/MV events)
//   <PRI>1 ts fw_src flows src=... dst=... proto=... decision=allow|drop
export function parseCiscoMeraki(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/meraki|Meraki/i.test(line)) return null;
  if (!/\bflows\b|\bsecurity_event\b|\bvpn_connectivity_change\b/i.test(line)) return null;
  const src = line.match(/\bsrc=([0-9a-fA-F.:]+)/)?.[1];
  const dst = line.match(/\bdst=([0-9a-fA-F.:]+)/)?.[1];
  const proto = line.match(/\bproto=(\S+)/)?.[1];
  const decision = line.match(/\bdecision=(\S+)/)?.[1] || line.match(/\btype=(\S+)/)?.[1];
  const isDeny = /deny|drop|block/i.test(decision || "");
  return {
    timestamp: new Date(),
    source: "cisco-meraki",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[Meraki] ${decision || "flow"} src=${src || ""} dst=${dst || ""} proto=${proto || ""}`,
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    protocol: safeProto(proto),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cisco-meraki",
  };
}

// Ubiquiti UniFi controller syslog (text/iptables)
//   kernel: IN=... OUT=... SRC=... DST=... PROTO=... [ACCEPT|DROP]
export function parseUniFiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ubiquiti|UniFi|unifi|ubnt/i.test(line) &&
      !(/\bkernel:.*\bIN=.*\bSRC=/i.test(line) && /ubnt/i.test(line))) return null;
  const src = line.match(/\bSRC=([0-9a-fA-F.:]+)/)?.[1];
  const dst = line.match(/\bDST=([0-9a-fA-F.:]+)/)?.[1];
  const proto = line.match(/\bPROTO=(\S+)/)?.[1];
  const inIf = line.match(/\bIN=(\S*)/)?.[1];
  const isDrop = /\bDROP\b|\bREJECT\b/i.test(line);
  return {
    timestamp: new Date(),
    source: "unifi",
    level: isDrop ? "warn" : "info",
    category: "firewall",
    message: `[UniFi] ${isDrop ? "DROP" : "ACCEPT"} IN=${inIf || ""} src=${src || ""} dst=${dst || ""} proto=${proto || ""}`,
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    protocol: safeProto(proto),
    action: isDrop ? "deny" : "allow",
    rawLine: line,
    parserUsed: "unifi",
  };
}

// Azure Active Directory / Entra ID sign-in syslog
//   AzureAD: UPN=user@domain Operation=Sign-in Status=Success|Failure IP=... AppName=...
export function parseAzureADSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/AzureAD|Azure AD|Entra ID|AAD\b/i.test(line)) return null;
  if (!/Sign-in|signin|UserLoggedIn|PasswordReset|RoleAssigned/i.test(line)) return null;
  const upn = line.match(/\bUPN=([^\s,]+)/)?.[1] || line.match(/\buser(?:PrincipalName)?=([^\s,]+)/i)?.[1];
  const ip = line.match(/\bIP=([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bclientIp=([0-9a-fA-F.:]+)/i)?.[1];
  const status = line.match(/\bStatus=(\S+)/)?.[1] || line.match(/\bresult=(\S+)/i)?.[1];
  const app = line.match(/\bAppName=([^\s,]+)/)?.[1] || line.match(/\bapp=([^\s,]+)/i)?.[1];
  const isFailure = /fail|error|blocked/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "azure-ad",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `[AzureAD] signin user=${upn || ""} app=${app || ""} status=${status || ""} ip=${ip || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(upn),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "azure-ad-syslog",
  };
}

// Keeper Security PAM syslog
//   keeper: type=audit action=login|share|delete user=... ip=...
export function parseKeeperSecurity(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // `\bkeeper\b`, BECAUSE `gatekeeper` CONTAINS `keeper`. The detector was the bare
  // token with no boundary, so this parser claimed records belonging to two widely
  // deployed products and flattened each to a message with every field empty —
  // every scrap of content destroyed at ingest, for every rule downstream:
  //
  //   com.apple.syspolicy: Gatekeeper rejected application /Applications/x.app,
  //   no valid Developer ID signature
  //     -> [Keeper] event user= record_type= ip=    category pam
  //
  //   kube-apiserver: admission webhook "validation.gatekeeper.sh" is not ready,
  //   request admitted without policy evaluation for pod default/nginx-exploit
  //     -> [Keeper] event user= record_type= ip=    category pam
  //
  // The first is why `macOS Gatekeeper or SIP Disabled` sits at UNTESTED: an
  // unsigned application being refused is a real security event and the rule was
  // never going to see one. The second loses the pod, the webhook and the fact that
  // policy evaluation was SKIPPED — a Kubernetes admission bypass, read as a
  // password-manager audit event.
  //
  // This is the same defect the rule-collision audit exists for — a short token
  // with no boundary — living in a PARSER, where the audit does not look. There is
  // no word boundary inside `gatekeeper`, so `\bkeeper\b` refuses both while still
  // matching Keeper's own `keeper:` program name and `keeper-gw` host label.
  if (!/\bkeeper\b|Keeper\s?Security|KeeperPAM/i.test(line)) return null;
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1] || line.match(/\busername=([^\s,]+)/i)?.[1];
  const ip = line.match(/\bip=([0-9a-fA-F.:]+)/)?.[1];
  const recordType = line.match(/\brecord_type=([^\s,]+)/i)?.[1];
  const isDeny = /deny|fail|block|delete|remove/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "keeper-security",
    level: isDeny ? "warn" : "info",
    category: "pam",
    message: `[Keeper] ${action || "event"} user=${user || ""} record_type=${recordType || ""} ip=${ip || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "keeper-security",
  };
}

// ManageEngine ADAudit Plus / ADManager syslog
//   ADAudit: EventID=... Domain=... Username=... Status=Success|Failure From=... On=...
export function parseManageEngineAD(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ADAudit|ADManager|ManageEngine.*AD|ADAP/i.test(line)) return null;
  const eventId = line.match(/\bEventID=(\d+)/i)?.[1];
  const domain = line.match(/\bDomain=([^\s,]+)/i)?.[1];
  const user = line.match(/\bUsername=([^\s,]+)/i)?.[1] || line.match(/\buser=([^\s,]+)/i)?.[1];
  const status = line.match(/\bStatus=(\S+)/i)?.[1];
  const from = line.match(/\bFrom=([0-9a-fA-F.:]+)/i)?.[1];
  const isFailure = /fail|error|denied/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "manageengine-ad",
    level: isFailure ? "warn" : "info",
    category: "iam",
    message: `[ADAudit] EventID=${eventId || "?"} domain=${domain || ""} user=${user || ""} status=${status || ""}`,
    sourceIp: safeIp(from),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "manageengine-ad",
  };
}

// BigFix / HCL BigFix endpoint management syslog
//   BigFix: action=... site=... computer=... message=...
export function parseBigFix(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/bigfix|BigFix|HCL BigFix|BESAPI/i.test(line)) return null;
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const computer = line.match(/\bcomputer=([^\s,]+)/i)?.[1] || line.match(/\bdevice=([^\s,]+)/i)?.[1];
  const msg = line.match(/\bmessage="?([^"\n]+)"?/i)?.[1];
  const isErr = /fail|error|warning/i.test(line);
  return {
    timestamp: new Date(),
    source: "bigfix",
    level: isErr ? "warn" : "info",
    category: "endpoint-management",
    message: `[BigFix] ${action || "event"} host=${computer || ""} ${msg || ""}`.substring(0, 300),
    hostname: computer,
    action: "allow",
    rawLine: line,
    parserUsed: "bigfix",
  };
}

// Telos Automated Information Systems (AISAP) / XACTA syslog
//   telos: control=... status=compliant|non-compliant system=... date=...
export function parseTelos(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/telos|Telos|xacta|XACTA/i.test(line)) return null;
  const control = line.match(/\bcontrol=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const system = line.match(/\bsystem=([^\s,]+)/i)?.[1];
  const isNonCompliant = /non-compliant|noncompliant|fail/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "telos",
    level: isNonCompliant ? "warn" : "info",
    category: "compliance",
    message: `[Telos] control=${control || ""} status=${status || ""} system=${system || ""}`,
    // NO action. This is a compliance report; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: line,
    parserUsed: "telos",
  };
}

// IronNet IronDefense NDR syslog
//   ironnet: alert_name=... severity=... src_ip=... dst_ip=... confidence=...
export function parseIronNet(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ironnet|IronNet|IronDefense/i.test(line)) return null;
  // `analytic=` is IronDefense's own name for what fired — BeaconDetection,
  // DomainGeneration — and it was not in the name chain at all, so a record
  // that says exactly which behaviour was detected rendered as "alert".
  const alertName = line.match(/\balert_name=([^\s,]+)/i)?.[1]
    || line.match(/\banalytic=([^\s,]+)/i)?.[1]
    || line.match(/\balert="?([^"\n]+)"?/i)?.[1];
  const sev = line.match(/\bseverity=(\S+)/i)?.[1];
  const src = line.match(/\bsrc_ip=([0-9a-fA-F.:]+)/)?.[1];
  const dst = line.match(/\bdst_ip=([0-9a-fA-F.:]+)/)?.[1];
  const confidence = line.match(/\bconfidence=([0-9.]+)/i)?.[1];
  const alertId = line.match(/\balert_id=([^\s,]+)/i)?.[1];
  // The ladder only ever matched the WORDS critical/high/medium, and
  // IronDefense scores its alerts as a NUMBER — so `severity=90` matched
  // nothing and every numeric alert, however severe, rendered `info`, below
  // every alerting threshold. A number is banded on a 0-100 reading, which is
  // the scale a value of 90 alongside `confidence=0.93` implies; a scale this
  // parser does not recognise must still never come out informational, because
  // an NDR alert is by construction not routine, so the numeric branch floors
  // at `warn` rather than falling through.
  const sevNum = sev !== undefined && /^\d+(?:\.\d+)?$/.test(sev) ? Number(sev) : undefined;
  const level: "error" | "warn" | "info" = sevNum !== undefined
    ? (sevNum >= 70 ? "error" : "warn")
    : /critical|high/i.test(sev || "") ? "error"
    : /medium/i.test(sev || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "ironnet",
    level,
    category: "ndr",
    message: `[IronNet] ${alertName || "alert"} sev=${sev || "?"} src=${src || ""} dst=${dst || ""}`
      + (confidence ? ` confidence=${confidence}` : ""),
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    // IronDefense is an out-of-band NDR — it analyses a network tap and
    // detects. It has no enforcement path, so it renders no verdict.
    fields: {
      ...(alertName ? { alertType: alertName.slice(0, 128) } : {}),
      ...(sev ? { vendorSeverity: sev.slice(0, 8) } : {}),
      ...(confidence ? { confidence: confidence.slice(0, 8) } : {}),
      ...(alertId ? { detectionId: alertId.slice(0, 64) } : {}),
    },
    rawLine: line,
    parserUsed: "ironnet",
  };
}

// ── Batch 16 text parsers ─────────────────────────────────────────────────────

// Cloudflare Access / Zero Trust syslog
//   Cloudflare Access: timestamp=... user_email=... app_domain=... action=allow|deny ...
export function parseCloudflareAccess(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cloudflare.access|Cloudflare Access|cf-access|cf_access/i.test(line)) return null;
  const user = line.match(/\buser_email=([^\s,]+)/i)?.[1] || line.match(/\bemail=([^\s,]+)/i)?.[1];
  const app = line.match(/\bapp_domain=([^\s,]+)/i)?.[1] || line.match(/\bapp=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const ip = line.match(/\bip=([0-9a-fA-F.:]+)/)?.[1];
  const isDeny = /deny|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "cloudflare-access",
    level: isDeny ? "warn" : "info",
    category: "zero-trust",
    message: `[CF Access] user=${user || ""} app=${app || ""} action=${action || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(user),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cloudflare-access",
  };
}

// Cloudflare WAF / Firewall Events syslog
//   cloudflare: RayID=... rule=... action=block|challenge src=... uri=...
export function parseCloudflareWAF(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cloudflare|Cloudflare/i.test(line)) return null;
  if (!/rule=|RayID=|cf-ray|waf/i.test(line)) return null;
  if (/cloudflare.access|cf-access/i.test(line)) return null;
  const ray = line.match(/RayID=([^\s,]+)/)?.[1] || line.match(/\bcf.ray[=:]\s*([^\s,]+)/i)?.[1];
  const rule = line.match(/\brule(?:ID)?=([^\s,]+)/i)?.[1];
  const src = line.match(/\bsrc=([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bip=([0-9a-fA-F.:]+)/)?.[1];
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const uri = _kvq(line, "uri");
  const isBlock = /block|challenge|jschallenge/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "cloudflare-waf",
    level: isBlock ? "warn" : "info",
    category: "waf",
    message: `[CF WAF] ray=${ray || ""} rule=${rule || ""} action=${action || ""} src=${src || ""} uri=${uri || ""}`,
    sourceIp: safeIp(src),
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "cloudflare-waf",
  };
}

// HashiCorp Boundary (zero trust network access) syslog
//   boundary: event_type=auth.token.lookup|session.connect addr=... user_id=... target_id=...
export function parseBoundary(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bboundary\b|hashicorp.boundary/i.test(line)) return null;
  if (!/event_type=|session|target/i.test(line)) return null;
  const eventType = line.match(/\bevent_type=(\S+)/i)?.[1];
  const user = line.match(/\buser_id=([^\s,]+)/i)?.[1] || line.match(/\buser[=:]\s*([^\s,]+)/i)?.[1];
  const target = line.match(/\btarget_id=([^\s,]+)/i)?.[1];
  const addr = line.match(/\baddr=([0-9a-fA-F.:]+)/)?.[1];
  const isErr = /error|fail|denied/i.test(eventType || line);
  return {
    timestamp: new Date(),
    source: "boundary",
    level: isErr ? "warn" : "info",
    category: "zero-trust",
    message: `[Boundary] ${eventType || "event"} user=${user || ""} target=${target || ""} addr=${addr || ""}`,
    sourceIp: safeIp(addr),
    user: safeUser(user),
    action: isErr ? "deny" : "allow",
    rawLine: line,
    parserUsed: "boundary",
  };
}

// AWS GuardDuty syslog-style alert (text export)
//   guardduty: Finding: type=... severity=... accountId=... region=... resource=...
export function parseGuardDutySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/guardduty|GuardDuty|guard.duty/i.test(line)) return null;
  // v13 QA #13: real GuardDuty syslog exports come in two flavours:
  //   Structured: "guardduty: type=Recon:EC2/Portscan severity=8.0 accountId=…"
  //   Inline:     "GuardDuty ALERT: TorIPCaller — instance i-abc123 from 1.2.3.4"
  // The parser only handled the structured shape. Inline alerts fell through
  // and scored 0. Now we try the structured kv extractors first, then fall
  // back to inline matching for the finding type / instance / IP.
  let type    = line.match(/\btype=([^\s,]+)/i)?.[1] || line.match(/Finding.*type:\s*([^\s,]+)/i)?.[1];
  const sev   = line.match(/\bseverity=([0-9.]+)/i)?.[1];
  const account = line.match(/\baccountId=([^\s,]+)/i)?.[1] || line.match(/\baccount[=:]\s*([^\s,]+)/i)?.[1];
  const region  = line.match(/\bregion=([^\s,]+)/i)?.[1];

  // Inline-text extraction
  if (!type) {
    // Capture words like "TorIPCaller", "Recon:EC2/Portscan", "CryptoCurrency:EC2/BitcoinTool.B"
    type = line.match(/(?:ALERT[:\s]+|Finding[:\s]+|GuardDuty[:\s]+)([A-Za-z][\w./:-]+)/)?.[1];
  }
  const instance = line.match(/\b(i-[0-9a-f]{8,})\b/)?.[1];
  const ip = line.match(/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/)?.[1];

  const sevNum = parseFloat(sev || "0");
  // Infer severity from inline-text alert keywords when severity= absent
  const inferredHigh = !sev && /\b(critical|high|exfiltration|backdoor|cryptocurrency|tor|c2|command.and.control)\b/i.test(line);
  // A finding's own title and its repeat count were both dropped. The count is
  // GuardDuty's own aggregation of how many times the behaviour recurred —
  // one failed SSH login and forty-two are not the same finding.
  const title = line.match(/\btitle=["']([^"']+)["']/i)?.[1];
  const count = line.match(/\bcount=(\d+)\b/i)?.[1];

  return {
    timestamp: new Date(),
    source: "guardduty",
    level: sevNum >= 7 || inferredHigh ? "error" : sevNum >= 4 ? "warn" : "info",
    category: "cloud-security",
    message: `[GuardDuty] ${type || "finding"}${sev ? ` sev=${sev}` : ""}${account ? ` account=${account}` : ""}${region ? ` region=${region}` : ""}${instance ? ` instance=${instance}` : ""}${ip ? ` ip=${ip}` : ""}`
      + (title ? ` — ${title}` : "") + (count ? ` count=${count}` : ""),
    sourceIp: safeIp(ip),
    // GuardDuty is a DETECTION service. It reads CloudTrail, VPC flow logs and
    // DNS logs and produces findings; it has no data path and blocks nothing.
    // `deny` credited AWS with stopping an SSH brute force it only watched,
    // and the instance is still being brute-forced while the record says the
    // matter is closed.
    fields: {
      ...(type ? { findingType: type.slice(0, 128) } : {}),
      ...(sev ? { vendorSeverity: sev.slice(0, 8) } : {}),
      ...(account ? { accountId: account.slice(0, 32) } : {}),
      ...(region ? { cloudRegion: region.slice(0, 32) } : {}),
      ...(instance ? { targetObject: instance.slice(0, 64) } : {}),
      ...(count ? { findingCount: parseInt(count) } : {}),
    },
    rawLine: line,
    parserUsed: "guardduty-syslog",
  };
}

// AWS Config compliance syslog
//   aws-config: configurationItem rule=... complianceType=COMPLIANT|NON_COMPLIANT resource=...
export function parseAWSConfig(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/aws.config|AWS Config|configurationItem/i.test(line)) return null;
  const rule = _kvq(line, "rule");
  const compliance = line.match(/\bcomplianceType=([^\s,]+)/i)?.[1] || line.match(/\bcompliance[=:]\s*([^\s,]+)/i)?.[1];
  const resource = line.match(/\bresource(?:Id)?=([^\s,]+)/i)?.[1];
  const isNonCompliant = /NON_COMPLIANT|noncompliant/i.test(compliance || "");
  return {
    timestamp: new Date(),
    source: "aws-config",
    level: isNonCompliant ? "warn" : "info",
    category: "compliance",
    message: `[AWS Config] rule=${rule || ""} compliance=${compliance || ""} resource=${resource || ""}`,
    // NO action. This is a posture check; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: line,
    parserUsed: "aws-config",
  };
}

// GCP Cloud Audit Logs syslog/structured text
//   protoPayload: methodName=... principalEmail=... resourceName=...
export function parseGCPAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/protoPayload|GCP|google.cloud|cloudaudit/i.test(line)) return null;
  if (!/methodName=|principalEmail=|resourceName=/i.test(line)) return null;
  const method = line.match(/methodName=([^\s,]+)/)?.[1];
  const email = line.match(/principalEmail=([^\s,]+)/)?.[1];
  const resource = line.match(/resourceName=([^\s,]+)/)?.[1];
  const ip = line.match(/callerIp=([0-9a-fA-F.:]+)/)?.[1];
  const isWrite = /create|delete|update|insert|patch/i.test(method || "");
  return {
    timestamp: new Date(),
    source: "gcp-audit",
    level: /delete|destroy|iam\.(grant|revoke)/i.test(method || "") ? "warn" : "info",
    category: "cloud-audit",
    message: `[GCP Audit] ${method || "event"} principal=${email || ""} resource=${resource || ""}`,
    sourceIp: safeIp(ip),
    user: safeUser(email),
    action: isWrite ? "deny" : "allow",
    rawLine: line,
    parserUsed: "gcp-audit-syslog",
  };
}

// Elastic Stack (Logstash / Beats) pipeline syslog
//   logstash: [INFO] ... | elastic-agent: ... | filebeat: ...
export function parseElasticStack(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/logstash|Logstash|filebeat|Filebeat|metricbeat|elastic.agent|elasticagent/i.test(line)) return null;
  if (!/\[(INFO|WARN|ERROR|DEBUG|FATAL)\]|level=|msg=/i.test(line)) return null;
  const levelStr = line.match(/\[(INFO|WARN|ERROR|DEBUG|FATAL)\]/i)?.[1] || line.match(/\blevel=(\w+)/i)?.[1];
  const msg = line.match(/\bmsg="([^"]+)"/)?.[1] || line.replace(/^\S+\s+\S+\s+/, "").substring(0, 200);
  const component = /logstash/i.test(line) ? "logstash" : /filebeat/i.test(line) ? "filebeat" : /metricbeat/i.test(line) ? "metricbeat" : "elastic-agent";
  return {
    timestamp: new Date(),
    source: component,
    level: normalizeLevel(levelStr || "info"),
    category: "log-pipeline",
    message: msg.substring(0, 300),
    rawLine: line,
    parserUsed: "elastic-stack",
  };
}

// Graylog (GELF source identifier — text export)
//   graylog: source=... message=... level=... facility=...
export function parseGraylogSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bgraylog\b|Graylog/i.test(line)) return null;
  if (!/message=|facility=|full_message=/i.test(line)) return null;
  const msg = line.match(/\bmessage="([^"]+)"/)?.[1] || line.match(/\bfull_message="([^"]+)"/)?.[1];
  const src = line.match(/\bsource=([^\s,]+)/)?.[1];
  const lvl = line.match(/\blevel=(\d+)/)?.[1];
  const lvlNum = parseInt(lvl || "6");
  const levelMap: Record<number, "error"|"warn"|"info"|"debug"> = { 0:"error",1:"error",2:"error",3:"error",4:"warn",5:"warn",6:"info",7:"debug" };
  return {
    timestamp: new Date(),
    source: src || "graylog",
    level: levelMap[lvlNum] || "info",
    category: "siem",
    message: (msg || line).substring(0, 300),
    rawLine: line,
    parserUsed: "graylog-syslog",
  };
}

// ── Batch 15 text parsers ─────────────────────────────────────────────────────

// Mimecast email security syslog (non-JSON)
//   MTA accept/reject log: Mon DD HH:MM:SS mta1 mimecast[PID]: ... from=<...> to=<...> status=...
export function parseMimecastSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/mimecast|MIMECAST|MC_LOG/i.test(line)) return null;
  const from = line.match(/\bfrom=<([^>]+)>/)?.[1] || line.match(/\bsender=([^\s,]+)/i)?.[1];
  // `rcpt=` is the third spelling Mimecast uses for the recipient and it was not
  // read, so a record written that way arrived with an EMPTY identity column and the
  // message printed `to=`.
  const to = line.match(/\bto=<([^>]+)>/)?.[1] || line.match(/\b(?:recipient|rcpt)=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=(\S+)/)?.[1];
  const act = line.match(/\baction=(\S+)/i)?.[1];
  const isBlock = /reject|block|quarantine|hold|spam|virus/i.test(status || act || "");
  // THE FOUR FACTS A PHISHING ALERT IS MADE OF were all being composed away: the
  // SUBJECT (which is how a reply-chain attack is recognised at all), the ATTACHMENT
  // NAME (an `.svg` or `.html` attachment is a delivery vector in its own right), the
  // SENDER'S ADDRESS, and the SPF/DKIM/DMARC verdicts the gateway had already
  // computed. Measured, a Mimecast record reading
  //   subject="RE: Q3 contract review" sender=jdoe@corp.example senderIp=203.0.113.9
  //   spf=fail dkim=none dmarc=fail attachment="scan.svg" route=inbound
  // composed to `[mimecast] from=jdoe@corp.example to= status=` — everything that
  // distinguishes it from ordinary mail survived only in the raw line, and the
  // responder's alert named none of it.
  const subject = _kvq(line, "subject");
  const attachment = _kvq(line, "attachment", "attachmentName", "filename");
  const senderIp = line.match(/\bsender_?ip=([0-9a-fA-F:.]+)/i)?.[1];
  const route = line.match(/\broute=([^\s,]+)/i)?.[1];
  const auth = ["spf", "dkim", "dmarc"]
    .map((k) => { const v = line.match(new RegExp("\\b" + k + "=([a-z]+)", "i"))?.[1]; return v ? `${k}=${v.toLowerCase()}` : ""; })
    .filter(Boolean).join(" ");
  return {
    timestamp: new Date(),
    source: "mimecast",
    level: isBlock ? "warn" : "info",
    category: "email-security",
    message: [`[mimecast]`, `from=${from || ""}`, `to=${to || ""}`,
              `status=${status || act || ""}`,
              subject ? `subject="${subject.slice(0, 200)}"` : "",
              attachment ? `attachment="${attachment.slice(0, 200)}"` : "",
              route ? `route=${route}` : "", auth].filter(Boolean).join(" "),
    sourceIp: safeIp(senderIp),
    // The recipient is the tenant's mailbox; on a rejected, held or
    // virus-flagged message the sender is the counterparty. `to` was already
    // extracted and printed and then dropped from the identity column.
    user: safeUser(to ?? from),
    ...(from ? { fields: { senderAddress: String(from).slice(0, 320) } } : {}),
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "mimecast-syslog",
  };
}

// Forcepoint Web / DLP syslog
//   forcepoint: user=... category=... action=permitted|denied url=...
export function parseForcepointWeb(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/forcepoint|Forcepoint|websense|WEBSENSE/i.test(line)) return null;
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const url = _kvq(line, "url") || line.match(/\bURI=([^\s,]+)/)?.[1];
  const cat = line.match(/\bcategory="?([^"\s,]+)"?/i)?.[1];
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const isDeny = /denied|blocked|quarantine/i.test(action || "");
  // The POLICY NAME is the whole content of a Forcepoint DLP record and this
  // template was dropping it. Measured on a real blocked upload —
  //   forcepoint: user=jdoe@… action=blocked policy="PCI - Credit Card Numbers"
  //   severity=high destination=webmail transaction=upload incidents=1
  // — the composed message read `[forcepoint] user=jdoe@… url= cat= action=blocked`,
  // so the one fact a responder needs (what was stopped, and why) survived only in
  // the raw line, and the record reached no card rule: `policy=` precedes `PCI` in
  // the text, and the card rule's ordered pattern had nothing to match. Carrying the
  // policy and the transaction forward costs nothing and makes the alert readable.
  // `_kvq` and nothing else: it takes a quoted value whole and a bare one to the
  // next whitespace, and a hand-rolled `([^\s,]+)` fallback beside it is the exact
  // defect gate 3dx exists for — `policy="PCI - Credit Card Numbers"` captured as
  // `"PCI`, which is not a shortened policy name but a different one. The gate
  // caught the fallback the moment it was written.
  const policy = _kvq(line, "policy");
  const transaction = _kvq(line, "transaction");
  const destination = _kvq(line, "destination");
  const dlpBits = [
    policy && policy.toLowerCase() !== "none" ? `policy="${policy}"` : "",
    transaction ? `transaction=${transaction}` : "",
    destination ? `destination=${destination}` : "",
  ].filter(Boolean).join(" ");
  return {
    timestamp: new Date(),
    source: "forcepoint",
    level: isDeny ? "warn" : "info",
    category: "web-security",
    message: `[forcepoint] user=${user || ""} url=${url || ""} cat=${cat || ""} action=${action || ""}${dlpBits ? " " + dlpBits : ""}`,
    user: safeUser(user),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "forcepoint",
  };
}

// Symantec Endpoint Protection (SEP) syslog
//   Symantec Endpoint: Site: ... Server: ... Risk name: ... File: ...
export function parseSymantecSEP(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // `SEP\b` under /i matched `Sep` — the MONTH. Every RFC-3164 line dated in
  // September satisfied this guard, and unlike the same defect in
  // parseSymantecEP there is no dispatch pre-filter above this one to contain
  // it: measured over the corpus, 75 of the 302 records that name another month
  // are claimed here once re-dated to September, taken from Proofpoint TAP,
  // CyberArk PAS, Cisco ASA, ESET, Cofense, HarfangLab, Windows Defender,
  // strongSwan and Snare among others. For one month a year an estate's syslog
  // arrives as Symantec Endpoint Protection under category `endpoint-security`,
  // and because the message below is composed from this parser's own template
  // the record then ASSERTS a risk verdict — `[SEP] risk=none file= action=` —
  // that no device wrote.
  //
  // The product abbreviation is upper-case; the month is not. Requiring the
  // case, and rejecting a following day-of-month, keeps `SEP client` and drops
  // `Sep  9`.
  if (!/symantec.endpoint|Symantec Endpoint|norton.*endpoint/i.test(line)
      && !/\bSEP\b(?!\s+\d{1,2}\b)/.test(line)) return null;
  const risk = line.match(/Risk name:\s*([^,\n]+)/)?.[1]?.trim();
  const file = line.match(/File:\s*([^,\n]+)/)?.[1]?.trim();
  // NXLog writes `Hostname:` where the native channel writes `Computer:`.
  const computer = line.match(/(?:Computer|Hostname):\s*([^\s,\n]+)/)?.[1];
  const action = line.match(/\bAction:\s*(\S+)/)?.[1] || line.match(/\baction=(\S+)/i)?.[1];
  const isBlock = /block|quarantine|delete/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "symantec-sep",
    level: risk ? "error" : isBlock ? "warn" : "info",
    category: "endpoint-security",
    message: `[SEP] risk=${risk || "none"} file=${file || ""} action=${action || ""} host=${computer || ""}`,
    hostname: computer,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "symantec-sep",
  };
}

// Trend Micro Deep Security / Apex One syslog (text/non-CEF)
//   Plain syslog with TM_OPP, DS_ event codes
export function parseTrendMicroSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // `DS_` is Deep Security's event-code prefix, but the test was
  // case-INSENSITIVE and unanchored — so the letters "ds_" ANYWHERE claimed the
  // line. A Cisco Meraki IDS alert (`type=ids_alerted`) for an SMB remote-code
  // execution attempt was reported as a Trend Micro endpoint event that had
  // ALLOWED something, at level info. The prefix is uppercase and starts a
  // token; require both.
  if (!/trend.?micro|TrendMicro|Deep Security|Apex One/i.test(line)
      && !/\b(?:DS|TM)_[A-Z]/.test(line)) return null;
  if (/CEF:/i.test(line)) return null;
  const eventCode = line.match(/\bDS_[A-Z_]+\b/)?.[0] || line.match(/\bTM_[A-Z_]+\b/)?.[0];
  const host = line.match(/\bhost(?:name)?=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const threat = line.match(/\bthreat(?:_name)?=([^\s,]+)/i)?.[1];
  const isBlock = /block|quarantine|clean|deny/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "trendmicro",
    level: threat ? "error" : isBlock ? "warn" : "info",
    category: "endpoint-security",
    message: `[TrendMicro] ${eventCode || "event"} threat=${threat || "none"} action=${action || ""} host=${host || ""}`,
    hostname: host,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "trendmicro",
  };
}

// ESET endpoint security syslog (text)
//   ESET: Threat detected: ... / User: ... / Object: ...
export function parseESETSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\beset\b|nod32/i.test(line)) return null;
  // `\bthreat[=:]` requires `threat` to be followed immediately by = or :, and
  // ESET PROTECT writes `threat_name=Win32/Agent.ABC` — the underscore made it
  // miss. The message then asserted `threat=none`, which is not an absence but
  // a CLAIM: a Trojan detection reported that there was no threat, and `level`
  // is derived from the same variable, so it also filed at `info`.
  const threat = line.match(/Threat detected:\s*([^,\n]+)/)?.[1]?.trim()
    || line.match(/\bthreat_name[=:]\s*"([^"]{1,200})"/i)?.[1]
    || line.match(/\bthreat_name[=:]\s*([^\s,]{1,200})/i)?.[1]
    || line.match(/\bthreat[=:]\s*([^\s,]+)/i)?.[1];
  const threatType = line.match(/\bthreat_type[=:]\s*"?([^"\s,]{1,64})/i)?.[1];
  // Same shape for the object: ESET names it `object_uri`, and only a bare
  // `file=` was looked for, so the path the threat was found at was dropped and
  // the message ended in an empty `object=`.
  const object = line.match(/Object:\s*([^,\n]+)/)?.[1]?.trim()
    || line.match(/\bobject_uri[=:]\s*"([^"]{1,400})"/i)?.[1]
    || line.match(/\bobject_uri[=:]\s*([^\s,]{1,400})/i)?.[1]
    || line.match(/\bfile[=:]\s*([^\s,]+)/i)?.[1];
  // ERA/PROTECT syslog is quoted KV: user="DOMAIN\jdoe" account="jdoe"
  // hostname="EP-01" ipv4="10.0.0.5" — strip the quotes when capturing.
  const user = line.match(/User:\s*([^\s,\n]+)/)?.[1]
    || line.match(/\buser[=:]\s*"?([^"\s,]+)/i)?.[1]
    || line.match(/\baccount[=:]\s*"?([^"\s,]+)/i)?.[1];
  const action = line.match(/Action:\s*(\S+)/)?.[1]
    || line.match(/\baction(?:_taken)?[=:]\s*"?([^",]+)/i)?.[1];
  const hostname = line.match(/\bhostname[=:]\s*"?([^"\s,]+)/i)?.[1];
  const srcIp = line.match(/\b(?:ipv4|source_address)[=:]\s*"?([0-9a-fA-F.:]+)/i)?.[1];
  const isBlock = /block|quarantine|delete|clean/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "eset",
    level: threat ? "error" : "info",
    category: "endpoint-security",
    // Every clause was appended unconditionally, so an absent object or action
    // rendered as `object= action=` — read as blank rather than absent — and
    // `threat=none` stated an outcome the record never made.
    message: ["[ESET]",
              threat ? `threat=${threat}` : "",
              threatType ? `type=${threatType}` : "",
              object ? `object=${object}` : "",
              action ? `action=${action}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    sourceIp: safeIp(srcIp || extractIPs(line)[0]),
    hostname,
    // `isBlock ? "deny" : "allow"` asserted ALLOW whenever the action was
    // unreadable — on an anti-malware product, a statement that the threat was
    // permitted to run. ESET states its containment in `action_taken`; when it
    // says nothing, neither does this.
    action: isBlock ? "deny"
      : /^(?:no action|not cleaned|cleaning failed|error)/i.test(action || "") ? "allow"
      : undefined,
    fields: {
      ...(threat ? { threatName: threat.slice(0, 200) } : {}),
      ...(threatType ? { threatType: threatType.slice(0, 64) } : {}),
      ...(object ? { filePath: object.slice(0, 400) } : {}),
      ...(action ? { disposition: action.slice(0, 128) } : {}),
    },
    rawLine: line,
    parserUsed: "eset",
  };
}

// IBM QRadar SIEM syslog (native, non-LEEF events)
//   QRadar: qid=... category=... sourceIP=... destinationIP=... username=...
export function parseQRadarSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/qradar|QRadar|IBM QRadar/i.test(line) && !/\bqid=\d+/i.test(line)) return null;
  if (/LEEF:/i.test(line)) return null;
  const qid = line.match(/\bqid=(\d+)/i)?.[1];
  const src = line.match(/\bsourceIP=([0-9a-fA-F.:]+)/i)?.[1];
  const dst = line.match(/\bdestinationIP=([0-9a-fA-F.:]+)/i)?.[1];
  const cat = line.match(/\bcategory=([^\s,]+)/i)?.[1];
  const user = line.match(/\busername=([^\s,]+)/i)?.[1];
  const sev = line.match(/\bseverity=(\d+)/i)?.[1];
  const sevNum = parseInt(sev || "0");
  return {
    timestamp: new Date(),
    source: "qradar",
    level: sevNum >= 8 ? "error" : sevNum >= 5 ? "warn" : "info",
    category: "siem",
    message: `[QRadar] qid=${qid || "?"} cat=${cat || ""} src=${src || ""} dst=${dst || ""}`,
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    user: safeUser(user),
    rawLine: line,
    parserUsed: "qradar-syslog",
  };
}

// Claroty / Dragos ICS/OT text syslog (newer format)
//   claroty: asset=... protocol=... alert_type=... severity=...
export function parseClarotyDragosSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Dragos names its records `detection_id=` and classes them by `quad=`, and
  // neither word appears in the old alert|threat|anomaly|policy list — so a
  // Dragos detection carrying `severity=critical` matched the vendor gate,
  // failed this one, and fell through to the generic key=value parser, which
  // filed a critical OT detection as `info`/`general`. Widened with Dragos's
  // and Claroty's own record-shape keys.
  //
  // The line above used to say this was "ANDed with the vendor test above, so
  // nothing else can reach this parser" — and there was no vendor test above.
  // It lived only in the dispatch pre-filter in logParsers.ts, so the parser's
  // own guard was nothing more than "does the line contain the word alert,
  // threat, policy or asset". Probed directly, it claimed records from 241 other
  // labelled vendors in the corpus: GCP Cloud Armor, F5 ASM, Defender, Cisco
  // ESA, Trellix ePO. Dispatch order was the only thing keeping it off them, and
  // this tree has already had an Orca finding claimed by exactly this parser.
  // A guard that exists in one of the two places is a landmine, not a guard.
  if (!/claroty|dragos/i.test(line)) return null;
  if (!/alert|threat|anomaly|policy|detection|\bquad=|\balert.?type=|\basset=/i.test(line)) return null;
  const asset = line.match(/\basset[=:]\s*([^\s,]+)/i)?.[1] || line.match(/\bdevice[=:]\s*([^\s,]+)/i)?.[1];
  const proto = line.match(/\bprotocol[=:]\s*([^\s,]+)/i)?.[1];
  const alertType = line.match(/\balert.?type[=:]\s*"?([^"\s,]+)"?/i)?.[1]
    || line.match(/\bquad[=:]\s*"?([^"\s,]+)"?/i)?.[1];
  const sev = line.match(/\bseverity[=:]\s*"?(\w+)"?/i)?.[1];
  // The addresses were never read at all — an OT record naming which station
  // wrote to which controller is the whole finding, and both ends were dropped.
  const src = line.match(/\bsrc_ip[=:]\s*([0-9a-fA-F.:]+)/i)?.[1];
  const dst = line.match(/\bdst_ip[=:]\s*([0-9a-fA-F.:]+)/i)?.[1];
  const site = line.match(/\bsite[=:]\s*"?([^"\s,]+)"?/i)?.[1];
  const detId = line.match(/\bdetection_id[=:]\s*"?([^"\s,]+)"?/i)?.[1];
  const desc = line.match(/\bdescription[=:]\s*"([^"]+)"/i)?.[1];
  return {
    timestamp: new Date(),
    source: "ot-security",
    level: /critical|high/i.test(sev || "") ? "error" : /medium/i.test(sev || "") ? "warn" : "info",
    category: "ot-security",
    message: `[OT] ${alertType || "alert"} asset=${asset || ""} protocol=${proto || ""} sev=${sev || "?"}`
      + (desc ? ` — ${desc}` : ""),
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    // Claroty CTD and Dragos Platform are PASSIVE OT monitors. They sit on a
    // span port precisely because an ICS network cannot tolerate an inline
    // device, so they observe an unauthorized write — they do not stop it.
    // `deny` said the write was prevented. On a plant floor that is the
    // difference between an incident closed and a controller still holding an
    // attacker's value.
    fields: {
      ...(alertType ? { alertType: alertType.slice(0, 64) } : {}),
      ...(asset ? { targetObject: asset.slice(0, 64) } : {}),
      ...(proto ? { otProtocol: proto.slice(0, 32) } : {}),
      ...(site ? { site: site.slice(0, 64) } : {}),
      ...(detId ? { detectionId: detId.slice(0, 64) } : {}),
    },
    rawLine: line,
    parserUsed: "ot-security-syslog",
  };
}

// Rapid7 InsightVM / Nexpose vulnerability syslog
//   r7-insight|nexpose: scan_start|scan_end|vulnerability_found asset=... vuln=...
export function parseInsightVMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/insightvm|InsightVM|nexpose|Nexpose|rapid7.*scan/i.test(line)) return null;
  const asset = line.match(/\basset[=:]\s*([^\s,]+)/i)?.[1] || line.match(/\bhost[=:]\s*([^\s,]+)/i)?.[1];
  const vuln = line.match(/\bvuln(?:erability)?[=:]\s*"?([^"\s,]+)"?/i)?.[1];
  const sev = line.match(/\bseverity[=:]\s*"?(\w+)"?/i)?.[1] || line.match(/\briskscore[=:]\s*(\d+)/i)?.[1];
  const sevNum = parseFloat(sev || "0");
  return {
    timestamp: new Date(),
    source: "insightvm",
    level: sevNum >= 7 || /critical|high/i.test(sev || "") ? "error" : sevNum >= 4 || /medium/i.test(sev || "") ? "warn" : "info",
    category: "vulnerability",
    message: `[InsightVM] vuln=${vuln || "scan event"} asset=${asset || ""} sev=${sev || "?"}`,
    hostname: asset,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: line,
    parserUsed: "insightvm",
  };
}

// ── Batch 14 text parsers ─────────────────────────────────────────────────────

// Sophos XG / SFOS firewall syslog
//   device="SFW" date=... log_type="Firewall" log_component="Firewall Rule" ...
export function parseSophosXG(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/device="SFW"|sophos.*xg|SFOS|SophosFirewall/i.test(line)) return null;
  const ts = line.match(/date=(\d{4}-\d{2}-\d{2})\s+time=(\d{2}:\d{2}:\d{2})/);
  const logType = line.match(/log_type="([^"]+)"/)?.[1];
  // IPS/IDP events carry the verdict in log_subtype="Drop" rather than action=.
  const action = line.match(/\baction="?(\w+)"?/i)?.[1]
    || line.match(/\bstatus="?(\w+)"?/i)?.[1]
    || line.match(/\blog_subtype="?(\w+)"?/i)?.[1];
  const src = line.match(/\bsrc_ip=([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bsrcip=([0-9a-fA-F.:]+)/)?.[1]
    || line.match(/\bsourceip=([0-9a-fA-F.:]+)/i)?.[1];
  const dst = line.match(/\bdst_ip=([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bdstip=([0-9a-fA-F.:]+)/)?.[1]
    || line.match(/\bdestinationip=([0-9a-fA-F.:]+)/i)?.[1];
  const dstPort = line.match(/\bdst_port=(\d+)/)?.[1] || line.match(/\bdstport=(\d+)/)?.[1];
  const proto = line.match(/\bprotocol="?(\w+)"?/i)?.[1] || line.match(/\bproto="?(\w+)"?/i)?.[1];
  // Sophos XG/SFOS emits the authenticated user as `user_name=` (with the
  // underscore) across firewall, web-filter, and auth logs — e.g.
  //   ... fw_rule_id=12 user_name="john.doe" user_gp="Sales" ...
  // The prior `user(?:name)?=` alternation matched `user=`/`username=` but NOT
  // the real `user_name=` field, so every authenticated Sophos XG event lost
  // its user attribution. Accept the optional underscore; `user_gp=` etc. still
  // don't match (they lack the `name`/`=` that follows).
  const user = line.match(/\buser(?:_?name)?="?([^"\s]+)"?/i)?.[1];
  const sigMsg = line.match(/\bsignature_msg="([^"]+)"/)?.[1];
  // Sophos states the rule that fired and where the traffic came from, and the
  // fallback message used neither: a denied inbound RDP attempt from Russia
  // rendered as the two words "Firewall Deny". Everything below is already
  // parsed or one match away, and none of it was shown.
  const fwRule = line.match(/\bfw_rule_id=(\d+)/i)?.[1];
  const srcCountry = line.match(/\bsrc_country_code="?([A-Z0-9]{2,4})"?/)?.[1];
  const inIface = line.match(/\bin_interface="([^"]+)"/i)?.[1];
  const srcPortXg = line.match(/\bsrc_port=(\d+)/i)?.[1];
  const msg = line.match(/\bmessage="([^"]+)"/)?.[1]
    || [`${logType || "event"} ${action || ""}`.trim(),
        sigMsg ? `: ${sigMsg}` : "",
        src && dst ? ` ${src}${srcPortXg ? ":" + srcPortXg : ""} → ${dst}${dstPort ? ":" + dstPort : ""}` : "",
        proto ? ` ${proto}` : "",
        srcCountry && srcCountry !== "R1" ? ` src_country=${srcCountry}` : "",
        inIface ? ` in=${inIface}` : "",
        fwRule && fwRule !== "0" ? ` rule=${fwRule}` : ""].filter(Boolean).join("");
  const isDeny = /deny|drop|block/i.test(action || "");
  // An admin or user sign-in is `log_type="Event"` with log_subtype Admin or
  // Authentication and a `status`. With no firewall verdict on it, a failed
  // Web Admin Console login came out as an allowed, informational firewall event.
  const xgStatus = line.match(/\bstatus="?([A-Za-z]{2,16})"?/)?.[1] ?? "";
  const xgAuth = /\blog_type="?Event"?/.test(line) && /\blog_subtype="?(?:Admin|Authentication)"?/.test(line) && /^(?:Failed|Successful|Success)$/i.test(xgStatus)
    && /\blog(?:ged)? ?(?:in|out)\b|\bauthenticat/i.test(msg);
  const xgAuthFailed = xgAuth && /^Failed$/i.test(xgStatus);
  return {
    timestamp: ts ? vendorTime(`${ts[1]}T${ts[2]}${_kvZoneSuffix(line)}`) : new Date(),
    source: "sophos-xg",
    level: isDeny || xgAuthFailed ? "warn" : "info",
    category: xgAuth ? "authentication" : /threat|malware|intrusion|ips|idp/i.test(logType || "") ? "threat" : "firewall",
    message: msg.substring(0, 300),
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    port: safePort(dstPort ? parseInt(dstPort) : undefined),
    protocol: safeProto(proto),
    user: safeUser(user),
    action: xgAuth ? (xgAuthFailed ? "login_failed" : "login") : isDeny ? "deny" : "allow",
    fields: {
      ...(fwRule && fwRule !== "0" ? { ruleName: fwRule.slice(0, 32) } : {}),
      ...(srcCountry && srcCountry !== "R1" ? { sourceCountry: srcCountry.slice(0, 4) } : {}),
      ...(inIface ? { interface: inIface.slice(0, 32) } : {}),
      ...(srcPortXg ? { sourcePort: srcPortXg.slice(0, 6) } : {}),
    },
    rawLine: line,
    parserUsed: "sophos-xg",
  };
}

// Sophos UTM / SG syslog (id="0001" severity="warn" sys="SecureWeb" sub="http" ...)
export function parseSophosUTM(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Accept the classic UTM cues (id="0001" / sys="Secure...") plus the
  // Sophos Email Gateway form: a sophos-tagged syslog line with sys="Email"
  // sub="smtp" srcip="..." action="accept|reject" kv fields.
  const isSophosKv = /sophos/i.test(line) && /\bsys="/.test(line) && /\bsrcip="/.test(line);
  if (!/sophos.utm|sophos-utm/i.test(line) && !/\bid="0001"\b|\bsys="Secure/i.test(line) && !isSophosKv) return null;
  if (!/sys=|sub=|srcip=|dstip=/i.test(line)) return null;
  const sys = line.match(/\bsys="([^"]+)"/)?.[1] || line.match(/\bsys=(\S+)/)?.[1];
  const sub = line.match(/\bsub="([^"]+)"/)?.[1] || line.match(/\bsub=(\S+)/)?.[1];
  const src = line.match(/\bsrcip="?([0-9a-fA-F.:]+)"?/)?.[1];
  const dst = line.match(/\bdstip="?([0-9a-fA-F.:]+)"?/)?.[1];
  const req = line.match(/\brequest="([^"]+)"/)?.[1];
  const reason = line.match(/\breason="([^"]+)"/)?.[1];
  const cat = line.match(/\bcategoryname="([^"]+)"/)?.[1];
  const sev = line.match(/\bseverity="?(\w+)"?/)?.[1];
  const actionAttr = line.match(/\baction="([^"]+)"/)?.[1];
  // Sophos states what the event IS in `name=` — "email passed", "Packet
  // dropped", "Web request blocked" — and it reached neither the message nor a
  // field, so the record said which subsystem spoke and not what it said.
  const nameAttr = line.match(/\bname="([^"]+)"/)?.[1];
  const from = line.match(/\bfrom="([^"]+)"/)?.[1];
  // packetfilter events carry proto as the IP protocol number plus
  // srcport/dstport kv fields.
  const protoRaw = line.match(/\bproto="?(\w+)"?/)?.[1];
  const proto = protoRaw === "6" ? "tcp" : protoRaw === "17" ? "udp" : protoRaw === "1" ? "icmp" : protoRaw;
  const dstPort = line.match(/\bdstport="?(\d+)"?/)?.[1] ?? line.match(/\bsrcport="?(\d+)"?/)?.[1];
  const isEmail = /email/i.test(sys || "") || /smtp|pop3|imap/i.test(sub || "");
  const isDeny = /block|deny|drop|reject|quarantine|403/i.test((actionAttr || "") + (reason || ""));
  const msg = req
    ? `[Sophos UTM] ${sys || ""}/${sub || ""} request="${req}"${reason ? ` reason="${reason}"` : ""}${cat ? ` category=${cat}` : ""}`
    // `dst=` rendered empty on every record that carries no destination — an
    // email-gateway record has a sender and a recipient, not a destination
    // address — and the gateway's own `name=` ("email passed", "Packet
    // dropped"), which is what the event SAYS, reached nothing.
    : [`[Sophos UTM] ${sys || ""}/${sub || ""}`.replace(/\/$/, ""),
       nameAttr ? `name="${nameAttr}"` : "",
       src ? `src=${src}` : "",
       dst ? `dst=${dst}` : "",
       reason ? `reason="${reason}"` : ""].filter(Boolean).join(" ");
  return {
    timestamp: new Date(),
    source: isEmail ? "sophos-email" : "sophos-utm",
    level: /warn|error|critical/i.test(sev || "") || isDeny ? "warn" : "info",
    category: isEmail ? "email" : /web|http/i.test(sub || "") ? "web_filtering" : "firewall",
    message: msg.substring(0, 300),
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    port: safePort(dstPort),
    protocol: safeProto(proto),
    user: safeUser(from),
    action: actionAttr ?? (isDeny ? "deny" : "allow"),
    rawLine: line,
    parserUsed: "sophos-utm",
  };
}

// Check Point syslog (native, non-CEF)
//   action="Accept" src: 10.0.0.1 dst: 192.168.1.1 proto: TCP ...
export function parseCheckPointSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // `action="Drop"` is not a Check Point marker — Radware, Fortinet, PAN-OS and
  // F5 all quote the same verdict words. On its own it claimed a Radware
  // DefensePro DDoS mitigation and rendered it as "CheckPoint action=drop src=
  // dst= rule=" with every field empty, because none of Check Point's field
  // spellings were present. Pair it with Check Point's own native syntax — the
  // colon-delimited `src:`/`dst:` form this parser exists to read.
  if (!/check.?point|CheckPoint|SmartCenter|fw_mgmt/i.test(line)
      && !(/\baction="(?:Accept|Drop|Reject|Block)"/i.test(line)
           && /\b(?:src|dst|orig|proto):\s/.test(line))) return null;
  if (/CEF:|LEEF:/i.test(line)) return null;
  // Both kv (action="Drop") and the classic colon-separated SmartLog form
  // ('src: 1.2.3.4; dst: ...; proto: tcp; s_port: 44231; service: 443;
  //   action: drop;') are accepted.
  const action = line.match(/\baction[=:]\s*"?(\w+)"?/i)?.[1];
  const src = line.match(/\bsrc:\s*([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bsrc=([0-9a-fA-F.:]+)/)?.[1];
  const dst = line.match(/\bdst:\s*([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bdst=([0-9a-fA-F.:]+)/)?.[1];
  const proto = line.match(/\bproto[=:]\s*"?(\w+)"?/i)?.[1];
  const svcPort = line.match(/\bservice[=:]\s*"?(\d+)"?/i)?.[1] || line.match(/\bs_port[=:]\s*"?(\d+)"?/i)?.[1];
  const rule = line.match(/\brule(?:name|_name|num)?[=:]\s*"?([^"\s,;]+)"?/i)?.[1];
  const user = line.match(/\b(?:user|src_user_name)[=:]\s*"?([^"\s,;]+)"?/i)?.[1];
  const product = line.match(/\bproduct[=:]\s*"?([^"\s,;]+)"?/i)?.[1] || "CheckPoint";
  const isDeny = /drop|reject|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "checkpoint",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `${product} action=${action || "unknown"} src=${src || ""} dst=${dst || ""} rule=${rule || ""}`,
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    port: safePort(svcPort ? parseInt(svcPort) : undefined),
    protocol: safeProto(proto),
    user: safeUser(user),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "checkpoint-syslog",
  };
}

// Fortinet FortiProxy / FortiManager syslog
//   devname="FortiProxy" type=traffic subtype=forward action=accept srcip=...
export function parseFortiProxy(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/FortiProxy|fortiproxy|FortiManager|fortimanager|FortiAnalyzer/i.test(line)) return null;
  const ts = line.match(/date=(\d{4}-\d{2}-\d{2})\s+time=(\d{2}:\d{2}:\d{2})/);
  const action = line.match(/\baction=(\S+)/i)?.[1];
  const src = line.match(/\bsrcip=([0-9a-fA-F.:]+)/)?.[1];
  const dst = line.match(/\bdstip=([0-9a-fA-F.:]+)/)?.[1];
  const user = line.match(/\buser="?([^"\s]+)"?/i)?.[1];
  const dtype = line.match(/\btype=(\S+)/i)?.[1];
  const isDeny = /deny|block|drop/i.test(action || "");
  return {
    timestamp: ts ? vendorTime(`${ts[1]}T${ts[2]}${_kvZoneSuffix(line)}`) : new Date(),
    source: "fortiproxy",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[${dtype || "event"}] action=${action || ""} src=${src || ""} dst=${dst || ""} user=${user || ""}`,
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    user: safeUser(user),
    action: isDeny ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fortiproxy",
  };
}

// F5 BIG-IP ASM / WAF syslog
//   unit_hostname=... management_ip_address=... policy_name=... violations=...
export function parseF5ASM(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/unit_hostname=.*policy_name=|ASM:|f5.*asm|bigip.*asm/i.test(line)) return null;
  const host = line.match(/\bunit_hostname=([^\s,]+)/)?.[1];
  const policy = _kvq(line, "policy_name");
  const src = line.match(/\bclient_ip=([0-9a-fA-F.:]+)/)?.[1];
  const violations = line.match(/\bviolations="?([^",]+)"?/i)?.[1];
  const requestStatus = line.match(/\brequest_status="?([^",\s]+)"?/i)?.[1];
  const isBlock = /blocked|reject/i.test(requestStatus || "");
  return {
    timestamp: new Date(),
    source: "f5-asm",
    level: violations ? "warn" : "info",
    category: "waf",
    message: `[ASM] policy=${policy || ""} violations=${violations || "none"} status=${requestStatus || ""} src=${src || ""}`,
    sourceIp: safeIp(src),
    hostname: host,
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "f5-asm",
  };
}

// ExtraHop Reveal(x) network detection (syslog/text)
//   ExtraHop: alert_id=... type=... title=... src_addr=...
export function parseExtraHopSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/extrahop|ExtraHop|reveal.?x/i.test(line)) return null;
  const title = line.match(/\btitle="?([^"\n]+)"?/i)?.[1] || line.match(/\bdetection="?([^"\n]+)"?/i)?.[1];
  const src = line.match(/\bsrc_addr=([0-9a-fA-F.:]+)/)?.[1] || line.match(/\bsrc[=:]([0-9a-fA-F.:]+)/)?.[1];
  const risk = line.match(/\brisk_score=(\d+)/i)?.[1];
  const sevStr = line.match(/\bseverity="?(\w+)"?/i)?.[1];
  const riskNum = parseInt(risk || "0");
  return {
    timestamp: new Date(),
    source: "extrahop",
    level: riskNum >= 80 || /critical|high/i.test(sevStr || "") ? "error" : riskNum >= 50 || /medium/i.test(sevStr || "") ? "warn" : "info",
    category: "ndr",
    // `risk=?` and a trailing `src=` were printed whether or not the record
    // carried either.
    message: [title || "detection",
              risk ? `risk=${risk}` : "",
              src ? `src=${src}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(src),
    // `action: "deny"` was hardcoded. ExtraHop is an out-of-band NDR — it
    // detects and does not block — so every detection claimed an enforcement
    // the product never performed, and a rule asking "what did we actually
    // stop" counted them all.
    action: undefined,
    rawLine: line,
    parserUsed: "extrahop",
  };
}

// Vectra AI network threat detection (syslog/text)
//   vectra: threat=... certainty=... src_ip=... account=... category=...
export function parseVectraSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/vectra|Vectra|cognito.*detect/i.test(line)) return null;
  const threat = line.match(/\bthreat=(\d+)/i)?.[1];
  const certainty = line.match(/\bcertainty=(\d+)/i)?.[1];
  const src = line.match(/\bsrc_ip=([0-9a-fA-F.:]+)/)?.[1];
  const cat = line.match(/\bcategory="?([^"\s,]+)"?/i)?.[1];
  const name = line.match(/\bname="?([^"\n]+)"?/i)?.[1] || line.match(/\bdetection_type="?([^"\n]+)"?/i)?.[1];
  const tScore = parseInt(threat || "0");
  return {
    timestamp: new Date(),
    source: "vectra",
    level: tScore >= 80 ? "error" : tScore >= 50 ? "warn" : "info",
    category: "ndr",
    message: `${name || "detection"} threat=${threat || "?"} certainty=${certainty || "?"} cat=${cat || ""} src=${src || ""}`,
    sourceIp: safeIp(src),
    action: "deny",
    rawLine: line,
    parserUsed: "vectra",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// GELF — Graylog Extended Log Format
//    { "version": "1.1", "host": "...", "short_message": "...", "level": 1-7 }
// ══════════════════════════════════════════════════════════════════════════════
export function parseGELF(obj: any): NormalizedLog | null {
  if (!obj?.version || !obj?.short_message || !obj?.host) return null;
  return {
    timestamp: typeof obj.timestamp === "number" ? vendorTime(obj.timestamp * 1000) : new Date(),
    source: obj.host,
    // GELF `level` is the SYSLOG severity number, where LOWER IS MORE SEVERE
    // (0 Emergency … 7 Debug). normalizeLevel reads numbers the other way round
    // — its numeric arms are CEF/ArcSight severity, where 10 is the worst — so
    // feeding a GELF level through it INVERTED every record: Emergency(0) and
    // Alert(1) came out "debug", Critical(2) and Error(3) came out "info",
    // while Debug(7) came out "warn". The most urgent records in the format
    // were filed at the lowest severity, and the least urgent at the highest.
    // normalizeLevel is right for CEF and must not change; map syslog here.
    level: (() => {
      const n = Number(obj.level);
      if (Number.isFinite(n) && n >= 0 && n <= 7) {
        return n <= 3 ? "error" : n === 4 ? "warn" : n <= 6 ? "info" : "debug";
      }
      return normalizeLevel(String(obj.level ?? 6));
    })(),
    category: obj._category || obj._facility || "application",
    message: (obj.full_message || obj.short_message).substring(0, 500),
    // GELF has no standard field for a peer or a principal; applications carry
    // them as additional (underscore) fields under a handful of common names.
    sourceIp: safeIp(obj._src_ip || obj._source_ip || obj._remote_addr || obj._client_ip || extractIPs(obj.short_message)[0]),
    user: safeUser(obj._user || obj._username || obj._user_name || obj._user_id),
    // GELF is a transport: an application's failed sign-in arrives as a
    // sentence in short_message with nothing structured to say what it is.
    // Left as prose, it is invisible to every rule that asks in columns — the
    // brute-force rules among them. The sentence is read once, here.
    ...(/\b(?:failed|invalid|incorrect)\s+(?:login|logon|sign-?in|auth\w*|password)\b|\b(?:login|logon|sign-?in|authentication)\s+(?:failed|failure|denied)\b/i.test(String(obj.short_message))
      ? { action: "login_failed", fields: { outcome: "failure" } } : {}),
    hostname: obj.host,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gelf",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Umbrella DNS Security — JSON from Reporting API
//    { "timestamp": "...", "action": "BLOCKED", "domain": "...", "internalIp": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoUmbrella(obj: any): NormalizedLog | null {
  // A domain plus a blocked/allowed verdict is what EVERY DNS-security product
  // emits, so this claimed an Akamai ETP record — a blocked Emotet C2 lookup —
  // and reported it as Cisco Umbrella. A competing vendor's own marker wins.
  if (obj?.akamai_etp || obj?.akamai || obj?.bluecat || obj?.infoblox
      || /^(?:akamai|bluecat|infoblox|quad9|cloudflare)$/i.test(String(obj?.vendor ?? ""))) return null;
  if ((!obj?.domain && !obj?.identities) || obj?.action === undefined) return null;
  if (!["BLOCKED", "ALLOWED", "PROXIED"].includes(String(obj.action).toUpperCase())) return null;
  const isBlocked = /block/i.test(obj.action);
  const identities = Array.isArray(obj.identities) ? obj.identities.map((i: any) => i.label).join(", ") : "";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "cisco-umbrella",
    level: isBlocked ? "warn" : "info",
    category: "dns",
    message: `${obj.action} ${obj.domain} categories=${(obj.categories || []).join(",")} ${identities}`,
    sourceIp: safeIp(obj.internalIp || obj.externalIp),
    action: isBlocked ? "blocked" : "allowed",
    user: safeUser(identities || undefined),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-umbrella",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Secure Endpoint / AMP for Endpoints
//    { "date": "...", "event_type": "Threat Detected", "computer": {}, "file": {} }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoAMP(obj: any): NormalizedLog | null {
  // The v1 event stream (webhook and /v1/events) nests addresses as
  // computer.network_addresses[{ip,mac}] — ip_addresses[] appears only in some
  // export tools. Demanding ip_addresses made the vendor's own shape
  // unreachable here: it fell through to the OneLogin parser on its numeric
  // event_type_id and a "Threat Detected" rendered as an authentication event.
  const ampIp = obj?.computer?.ip_addresses?.[0] ?? obj?.computer?.network_addresses?.[0]?.ip;
  if (!obj?.event_type || !obj?.computer?.hostname || !ampIp) return null;
  if (!obj?.file && !obj?.threat_name && !obj?.event_type) return null;
  const isAlert = /threat|malware|quarantine|blocked|exploit|trojan|ransomware/i.test(obj.event_type);
  // v1 events name the verdict in `detection` ("W32.Ransom…"), not threat_name.
  const ampSha = obj.file?.identity?.sha256;
  return {
    timestamp: obj.date ? vendorTime(obj.date) : new Date(),
    source: "cisco-amp",
    level: isAlert ? "error" : "info",
    category: "malware",
    // The file name won the `||` chain, so the MALWARE FAMILY was dropped
    // whenever both were present — which is every real detection. "Threat
    // Quarantined: invoice_scan.exe" says a file was stopped; the record also
    // said it was W32.Ransom.Conti, and the family is what a ransomware rule,
    // a campaign pivot and an analyst all key on. The file name is the
    // instance; the family is the finding. Both, not either.
    // The basename alone says the file was stopped; the DIRECTORY says whether
    // it came out of Downloads or was already resident in System32, which is
    // the question an analyst opens the alert to answer.
    message: [`${obj.event_type}:`,
              obj.file?.file_name || "",
              obj.file?.file_path ? `path=${String(obj.file.file_path).slice(0, 300)}` : "",
              (obj.threat_name || obj.detection)
                ? `threat=${obj.threat_name || obj.detection}` : "",
              `on ${obj.computer.hostname}`].filter(Boolean).join(" "),
    sourceIp: safeIp(ampIp),
    // "Threat Detected" says the file was seen, not that it was stopped —
    // "Threat Quarantined" and "…Blocked" are the events that say that. An
    // event that is not about a threat (a scan, an install) has no verdict.
    action: /quarantine failure/i.test(obj.event_type) ? "quarantine_failed"
      : /quarantin|blocked|prevented|removed/i.test(obj.event_type) ? "blocked"
      : isAlert ? "detected" : undefined,
    hostname: obj.computer.hostname,
    // Secure Endpoint names the logged-on user under `computer.user`, as
    // name@DOMAIN.
    user: safeUser(obj.user?.username
      ?? (typeof obj.computer.user === "string" ? obj.computer.user.replace(/^([^@\s]+)@[A-Z0-9-]+$/, "$1") : undefined)),
    fields: {
      ...(obj.file?.file_name ? { fileName: String(obj.file.file_name).slice(0, 300) } : {}),
      ...((obj.threat_name || obj.detection)
        ? { findingType: String(obj.threat_name || obj.detection).slice(0, 128) } : {}),
    },
    iocs: typeof ampSha === "string" && /^[0-9a-f]{64}$/i.test(ampSha) ? [`sha256:${ampSha.toLowerCase()}`] : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-amp",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Cortex XDR
//    { "event_type": "PROCESS", "endpoint_name": "...", "actor_process_image_name": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCortexXDR(obj: any): NormalizedLog | null {
  // Two shapes: endpoint telemetry (endpoint_id + event_type +
  // actor_process_image_name) and the alert/incident export (alert_id +
  // actor_process_image_name + host_name — no endpoint_id/event_type).
  const isTelemetry = obj?.endpoint_id && obj?.event_type && obj?.actor_process_image_name;
  const isAlert = obj?.alert_id && obj?.actor_process_image_name && (obj?.host_name || obj?.endpoint_name);
  if (!isTelemetry && !isAlert) return null;
  return {
    timestamp: obj.event_timestamp ? vendorTime(obj.event_timestamp)
             : obj.detection_timestamp ? vendorTime(obj.detection_timestamp) : new Date(),
    source: "cortex-xdr",
    level: /alert|malware|exploit|ransomware|critical|high/i.test(obj.alert_category || obj.category || obj.severity || obj.event_type || "") ? "error" : "warn",
    category: "edr",
    // The alert NAME is the detection — "Suspicious process injection" — and it
    // was never read, so the message said only `[Malware] winword.exe`: the
    // process that happened to be involved, not what Cortex found. Two different
    // detections on the same process produced the same line, and the MITRE
    // technique the alert carries went with it.
    message: (() => {
      const label = obj.name || obj.alert_name || obj.description || "";
      const mitre = Array.isArray(obj.mitre_technique_id_and_name)
        ? obj.mitre_technique_id_and_name.slice(0, 2).join(",")
        : (obj.mitre_technique_id_and_name ?? "");
      return (`[${obj.event_type || obj.category || obj.alert_category || "alert"}] `
        + `${label ? label + " — " : ""}`
        + `${obj.actor_process_image_name ?? ""} ${obj.actor_process_command_line || ""}`
        + `${mitre ? ` MITRE=${String(mitre).slice(0, 60)}` : ""}`).replace(/\s+/g, " ").trim().substring(0, 400);
    })(),
    // sourceIp is IP-typed; do NOT fall back to actor_primary_username (a USERNAME).
    // On the alert-export shape (alert_id + actor_process_image_name + host_name, no
    // action_remote_ip) that fallback stuffed a username like "CORP\\jdoe" into
    // sourceIp, corrupting IP-based correlation / GeoIP / threat-intel enrichment. The
    // identity is already captured on `user` below; leave sourceIp undefined when no IP.
    // host_ip is IP-typed and REPEATED — the Cortex alert export emits
    // `"host_ip":["10.44.2.117"]`. It was not read at all, so a BLOCKED
    // WildFire alert (the alert-export shape carries no action_remote_ip)
    // reached the database with no address, and safeIp would have rejected the
    // array anyway. Unwrapping happens before safeIp, not after. This keeps the
    // constraint above: every fallback here names an IP-typed field, never a
    // username and never a hash. Stump Industries, LLC
    sourceIp: safeIp(obj.action_remote_ip)
      ?? safeIp(Array.isArray(obj.host_ip) ? obj.host_ip[0] : obj.host_ip),
    hostname: obj.endpoint_name || obj.host_name,
    // The alerts API returns user_name and host_ip as LISTS (`["CORP\\mreyes"]`);
    // a list is not a user name, so the alert named nobody.
    user: safeUser(obj.actor_effective_username
      || (Array.isArray(obj.user_name) ? obj.user_name.find((u: unknown) => typeof u === "string" && u) : obj.user_name)),
    // `alert_category || action` SHORT-CIRCUITS: alert_category is "Malware" on a
    // blocked malware alert, which is truthy, so obj.action ("BLOCKED") was never
    // consulted and the event was not marked blocked. Test BOTH — the verdict is
    // the field a "was it stopped?" rule keys on, and reading it as undefined
    // turns a prevented attack into one that looks like it succeeded.
    action: /alert|block|prevent|denied/i.test(`${obj.action ?? ""} ${obj.alert_category ?? ""}`) ? "blocked" : undefined,
    iocs: extractHashIocs(JSON.stringify(obj)),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cortex-xdr",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cylance / BlackBerry Protect
//    { "Message": "threat_classification_result", "DeviceName": "...", "Classification": "Malware" }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCylance(obj: any): NormalizedLog | null {
  // The Cylance syslog-to-JSON forwarder emits space-separated keys
  // ("Device Name" / "IP Address" / "Zone Names" / "Cylance Score") —
  // accept those alongside the compact API form (DeviceName / FilePath).
  const device = obj?.DeviceName ?? obj?.["Device Name"];
  if (!device || (!obj?.Classification && !obj?.EventType && !obj?.Message)) return null;
  if (!obj?.SHA256 && !obj?.FilePath && !obj?.Path && !obj?.Status && !obj?.Action
      && !obj?.["Zone Names"] && !obj?.["Cylance Score"]) return null;
  const status = obj.Status || obj.Action || "";
  const isMalware = /malware|threat|exploit|quarantine|block|detect/i.test(obj.Classification || status || obj.EventType || "");
  // Cylance's memory-protection / detection events describe a BEHAVIOUR, not a
  // file on disk: the payload carries "Detection Rule", "Process Name" and
  // "Command Line", and none of the three were read. A real credential-dumping
  // detection therefore normalised to `DetectionEvent file= device=CYL-OPT-06
  // status=Detected` — an empty `file=` and nothing else — while the record it
  // came from said `procdump.exe -ma lsass.exe out.dmp`.
  //
  // That single omission silently disabled seven shipped rules on this product
  // (every LSASS, Mimikatz and credential-dumping rule), because conditions read
  // log.message and the command line is where the evidence lives.
  const fileName = obj.FileName || obj["File Name"] || obj.FilePath || obj.Path
    || obj["Process Name"] || obj.ProcessName || "";
  const detectionRule = obj["Detection Rule"] || obj.DetectionRule || obj.RuleName || "";
  const cmdLine = obj["Command Line"] || obj.CommandLine || "";
  const severity = obj.Severity || obj["Threat Severity"] || "";
  return {
    timestamp: obj.Created || obj.DateTime ? vendorTime(obj.Created || obj.DateTime) : new Date(),
    source: "cylance",
    level: isMalware ? "error" : "info",
    category: "malware",
    // SHA256 is the file hash of the detected threat and the ONLY field a
    // threat-intel feed or a retro-hunt can join on. It reached neither the
    // message nor iocs[], so a Cylance quarantine was un-pivotable: the
    // platform knew the hash and could not tell anyone. Status is the sensor's
    // verdict ("Quarantined") and belongs in the message next to it.
    // `file=` is now emitted only when there IS one. It used to print
    // unconditionally, so a behavioural detection carried a blank `file=` —
    // which reads as a populated field holding nothing rather than as an absent
    // one, and is exactly the shape that makes a reader trust an empty answer.
    message: `${obj.Classification || obj.EventType || obj.Message}`
      + (detectionRule ? ` rule=${detectionRule}` : "")
      + (fileName ? ` file=${fileName}` : "")
      + ` device=${device}`
      + (status ? ` status=${status}` : "")
      + (severity ? ` severity=${severity}` : "")
      + (cmdLine ? ` cmd=${String(cmdLine).slice(0, 400)}` : "")
      + (obj.SHA256 ? ` sha256=${obj.SHA256}` : "")
      + (obj.MD5 ? ` md5=${obj.MD5}` : ""),
    hostname: device,
    sourceIp: safeIp(obj["IP Address"] || obj.IpAddress),
    user: safeUser(obj.UserName || obj["User Name"]),
    action: /quarantine|block|deny/i.test(status || obj.Classification || "") ? "blocked" : "detected",
    iocs: extractHashIocs(JSON.stringify(obj)),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cylance",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cybereason EDR
//    { "malopId": "...", "suspicion": "malware", "rootCauseElements": [...] }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCybereason(obj: any): NormalizedLog | null {
  // API export uses malopId + suspicion/rootCauseElements; the streaming
  // Malop JSON flattens to malopType + machineName + rootCauseElementName.
  const isApiShape = (obj?.malopId || obj?.investigationId) && (obj?.suspicion || obj?.rootCauseElements);
  const isStreamShape = obj?.malopType && obj?.machineName && (obj?.rootCauseElementName || obj?.decisionFeature || obj?.detectionType);
  if (!isApiShape && !isStreamShape) return null;
  const suspect = obj.suspicion || obj.decisionFeature || obj.detectionType || "unknown";
  const procs = (obj.rootCauseElements || []).map((e: any) => e.name).join(", ") || obj.rootCauseElementName || "";
  const users = (obj.affectedUsers || []).map((u: any) => u.username).join(", ") || obj.userName || "";
  return {
    timestamp: obj.creationTime ? vendorTime(obj.creationTime) : new Date(),
    source: "cybereason",
    level: "error",
    category: "edr",
    message: `Malop ${obj.malopId || obj.malopType}: ${suspect} — processes: ${procs}`,
    hostname: obj.machineName || undefined,
    sourceIp: safeIp(obj.internalIpAddress || undefined),
    user: safeUser(users || undefined),
    action: "detected",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cybereason",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Malwarebytes
//    { "actionType": "malware_detected", "threatName": "...", "computerName": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseMalwarebytes(obj: any): NormalizedLog | null {
  // Nebula/OneView API shape: computerName + threatName/actionType.
  // The endpoint-agent detection feed uses snake_case: event_type=
  // threat_detected + endpoint + threat_name + scan_type.
  const isApiShape = obj?.computerName && (obj?.threatName || obj?.actionType)
    && (obj?.detectionType || obj?.quarantineStatus || obj?.actionType);
  const isAgentShape = obj?.endpoint && obj?.threat_name && (obj?.scan_type || /^threat_/i.test(obj?.event_type ?? ""));
  if (!isApiShape && !isAgentShape) return null;
  // The agent feed states its verdict in `action` ("quarantined", "blocked",
  // "allowed", "deleted"). Collapsing it to a boolean and re-emitting "blocked"
  // erased the distinction between a file CONTAINED and an action REFUSED —
  // and reported "blocked" for an allow. Pass the vendor's own word through;
  // normalizeAction folds it into the canonical bucket.
  const mbVerdict: string | undefined = obj.action ?? obj.quarantineStatus ?? obj.actionTaken;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "malwarebytes",
    level: "error",
    category: "malware",
    message: `${obj.actionType || obj.event_type || "detection"}: ${obj.threatName || obj.threat_name || ""} on ${obj.computerName || obj.endpoint}`
      + (mbVerdict ? ` action=${mbVerdict}` : "")
      + (obj.path ? ` file=${obj.path}` : ""),
    hostname: obj.computerName || obj.endpoint,
    sourceIp: safeIp(obj.ip_address),
    user: safeUser(obj.userName || obj.user),
    action: (typeof mbVerdict === "string" && mbVerdict.trim()) ? mbVerdict : "detected",
    rawLine: JSON.stringify(obj).substring(0, 500),
    iocs: extractHashIocs(JSON.stringify(obj)),
    parserUsed: "malwarebytes",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Tenable / Nessus Vulnerability Scanner
//    { "pluginID": "...", "pluginName": "...", "severity": {}, "ip": "...", "port": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseTenable(obj: any): NormalizedLog | null {
  if (!obj?.pluginID && !obj?.pluginId) return null;
  if (!obj?.ip && !obj?.asset?.ipv4) return null;
  const sevId = typeof obj.severity === "object" ? obj.severity?.id : parseInt(obj.severity || "0");
  // ipv4 may be a string OR an array of strings depending on the export.
  // We must store a scalar; pick the first element of an array.
  const rawIp = obj.ip || obj.asset?.ipv4;
  const ip = Array.isArray(rawIp) ? rawIp[0] : rawIp;
  return {
    timestamp: obj.lastDetected || obj.firstFound ? vendorTime(obj.lastDetected || obj.firstFound) : new Date(),
    source: "tenable",
    level: sevId >= 4 ? "error" : sevId >= 3 ? "warn" : "info",
    category: "vulnerability",
    // Both spellings of the finding's name can be absent, and neither was
    // guarded, so the message read `[Sev-0] undefined — 10.0.0.5:`. The plugin
    // id is what Tenable itself keys on and is worth more than the word
    // "undefined" to whoever reads the row.
    message: `[${obj.severity?.name || `Sev-${sevId}`}] ${obj.pluginName || obj.name || (obj.pluginID != null ? `plugin ${obj.pluginID}` : "finding")} — ${ip}:${obj.port || ""}`,
    sourceIp: safeIp(typeof ip === "string" ? ip : undefined),
    port: safePort(obj.port),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "tenable",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Qualys VMDR
//    { "QID": 12345, "Title": "...", "Severity": 5, "IP": "...", "Port": "...", "CVE": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseQualys(obj: any): NormalizedLog | null {
  if (!obj?.QID || !obj?.Title || !obj?.IP) return null;
  const sev = parseInt(obj.Severity || 0);
  return {
    timestamp: obj.LastDetected ? vendorTime(obj.LastDetected) : new Date(),
    source: "qualys",
    level: sev >= 4 ? "error" : sev >= 3 ? "warn" : "info",
    category: "vulnerability",
    message: `[Sev-${sev}] QID-${obj.QID}: ${obj.Title} — ${obj.IP}:${obj.Port || ""}${obj.CVE ? ` (${obj.CVE})` : ""}`,
    sourceIp: safeIp(obj.IP),
    port: safePort(obj.Port ? parseInt(obj.Port) : undefined),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "qualys",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Rapid7 InsightVM / Nexpose
//    { "assetId": "...", "ipAddress": "...", "vulnerabilityId": "...", "riskScore": 9.8 }
// ══════════════════════════════════════════════════════════════════════════════
export function parseRapid7(obj: any): NormalizedLog | null {
  if (!obj?.vulnerabilityId || !obj?.ipAddress) return null;
  const risk = parseFloat(obj.riskScore || 0);
  return {
    timestamp: obj.lastFound || obj.since ? vendorTime(obj.lastFound || obj.since) : new Date(),
    source: "rapid7-insightvm",
    level: risk >= 8 ? "error" : risk >= 5 ? "warn" : "info",
    category: "vulnerability",
    message: `[Risk-${risk}] ${obj.title || obj.vulnerabilityId} on ${obj.assetName || obj.ipAddress}${obj.cves?.length ? ` (${obj.cves.slice(0,3).join(",")})` : ""}`,
    sourceIp: safeIp(obj.ipAddress),
    hostname: obj.assetName,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "rapid7",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 1Password Events API — sign-in attempts and item usage
//   { "uuid", "session_uuid", "timestamp", "category", "type", "country",
//     "target_user": { "uuid", "email", "name" },
//     "client": { "app_name", "app_version", "ip_address", "os_name",
//                 "platform_name" } }
//
// A password manager had no parser, so its sign-in stream reached the generic
// JSON handler: an MFA failure from another country arrived at `info` with no
// user and no address, though `target_user.email` and `client.ip_address` are
// both right there. `category` is 1Password's own outcome vocabulary —
// `success`, `credentials_failed`, `mfa_failed`, `firewall_failed` — and
// nothing downstream can read a value it has never been told about.
// ══════════════════════════════════════════════════════════════════════════════
export function parseOnePasswordEvent(obj: any): NormalizedLog | null {
  // `target_user` + `category` together are the Events API's own shape;
  // `session_uuid` is its own spelling. Requiring the pair keeps this from
  // claiming any JSON with a category.
  const tu = obj?.target_user;
  if (!tu || typeof obj?.category !== "string") return null;
  if (typeof tu.email !== "string" && typeof tu.uuid !== "string") return null;
  const cat = obj.category.toLowerCase();
  const failed = /failed|blocked|denied/.test(cat);
  const client = obj.client ?? {};
  return {
    timestamp: _flexibleEventTime(obj.timestamp) ?? new Date(),
    // An MFA failure on the vault that holds every other credential is not the
    // same as a mistyped password, and neither is routine.
    level: /mfa_failed|firewall/.test(cat) || /mfa/.test(String(obj.type ?? "")) ? "error"
      : failed ? "warn" : "info",
    source: "1password",
    category: "authentication",
    message: [obj.category,
              obj.type && obj.type !== obj.category ? `type=${obj.type}` : "",
              tu.email ? `user=${tu.email}` : "",
              obj.country ? `country=${obj.country}` : "",
              client.app_name ? `client=${client.app_name}` : "",
              client.os_name ? `os=${client.os_name}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(client.ip_address),
    user: safeUser(tu.email ?? tu.name),
    // Sign-in is one of the few event classes where allow/deny genuinely IS the
    // outcome — the attempt either authenticated or it did not. `deny` and
    // `block` are the same canonical verdict downstream (normalizeAction folds
    // deny into block), so the enforced-block case is carried by `level`, not
    // by a second verdict word that cannot survive normalization.
    action: failed ? "deny" : "allow",
    fields: {
      outcome: failed ? "failure" : "success",
      ...(obj.type ? { operation: String(obj.type).slice(0, 64) } : {}),
      ...(obj.country ? { sourceCountry: String(obj.country).slice(0, 8) } : {}),
      ...(obj.session_uuid ? { sessionId: String(obj.session_uuid).slice(0, 64) } : {}),
      ...(client.user_agent ? { userAgent: String(client.user_agent).slice(0, 300) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "1password",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// LastPass Enterprise reporting API
//   { "Time": "yyyy-MM-dd HH:mm:ss", "Username": "...", "IP_Address": "...",
//     "Action": "...", "Data": "..." }
//
// Also unparsed, and the column names are the whole giveaway: `IP_Address` and
// `Username` in PascalCase-with-underscore appear nowhere else. A shared-folder
// item being removed — the record that says a stored credential left a
// collection — arrived as anonymous JSON.
// ══════════════════════════════════════════════════════════════════════════════
export function parseLastPassReport(obj: any): NormalizedLog | null {
  if (typeof obj?.Action !== "string") return null;
  if (typeof obj?.Username !== "string" && typeof obj?.IP_Address !== "string") return null;
  if (obj?.Time === undefined && obj?.Timestamp === undefined) return null;
  const act = obj.Action;
  // LastPass writes its administrative actions in plain English. The ones that
  // move or expose a stored secret are the ones worth separating from a login.
  const sensitive = /shared folder|share|export|master password|deleted|removed|disabled|policy|admin|impersonat|super admin/i.test(act);
  const failed = /fail|denied|invalid|blocked/i.test(act);
  return {
    timestamp: _flexibleEventTime(obj.Time ?? obj.Timestamp) ?? new Date(),
    source: "lastpass",
    level: failed ? "warn" : sensitive ? "warn" : "info",
    category: /login|log in|master password|multifactor|mfa/i.test(act) ? "authentication" : "identity",
    message: [act,
              obj.Username ? `user=${obj.Username}` : "",
              obj.Data ? `data="${String(obj.Data).slice(0, 200)}"` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.IP_Address ?? obj.IP),
    user: safeUser(obj.Username),
    // `Action` is a free-text administrative verb — "Removed item from Shared
    // Folder", "Created group". Copying that sentence into the verdict column
    // makes an audit record read as an enforcement decision it never was, and
    // the column stops being groupable at all. Only a login outcome, which IS a
    // verdict, renders one; the verb itself belongs in `operation`.
    action: failed ? "deny" : /^log ?in$/i.test(act.trim()) ? "allow" : undefined,
    fields: {
      operation: act.slice(0, 96),
      ...(obj.Data ? { targetObject: String(obj.Data).slice(0, 200) } : {}),
      ...(failed ? { outcome: "failure" } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "lastpass",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ExtraHop RevealX NDR
//    { "type": "DETECTION", "title": "...", "risk_score": 85, "participants": [...] }
// ══════════════════════════════════════════════════════════════════════════════
export function parseExtraHop(obj: any): NormalizedLog | null {
  if (!obj?.risk_score || !obj?.categories || !obj?.title) return null;
  const offender = (obj.participants || []).find((p: any) => p.role === "offender") || {};
  const victim = (obj.participants || []).find((p: any) => p.role === "victim") || {};
  // Detections API participants carry the address as object_value with
  // object_type "ipaddr" (ip_addr is the older webhook shape).
  // The Detections API spells it `ipaddr`, with no underscore, on every
  // participant — and only the older webhook's `ip_addr` was read, so a
  // ransomware detection knew which host was the offender and which the victim
  // and could put neither address in a column. One character.
  // …and `object_type` is not always `ipaddr`. ExtraHop also emits `device`
  // participants whose `object_value` IS the address, so a detection naming
  // both ends by device carried neither: an SMB brute force arrived with no
  // offender and no victim. Accept the value whenever it parses as an
  // address — safeIp is the arbiter, so a device named by hostname still
  // yields nothing rather than a fabricated one.
  const IPISH = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{3,45})$/i;
  const partIp = (p: any) => p.ipaddr ?? p.ip_addr
    ?? (typeof p.object_value === "string" && IPISH.test(p.object_value)
          ? p.object_value : undefined);
  // `mitre_tactics` is an array of OBJECTS on the Detections API
  // (`{tactic_id, name, url}`), not of strings. Joining it stringified each
  // element as "[object Object]", so both the message and the `mitreTactic`
  // field named the literal text `[object Object]` instead of `TA0040` —
  // a technique column that cannot be grouped, filtered or mapped to ATT&CK.
  const tacticIds: string[] = (Array.isArray(obj.mitre_tactics) ? obj.mitre_tactics : [])
    .map((t: any) => typeof t === "string" ? t : (t?.tactic_id ?? t?.id ?? t?.name))
    .filter((t: any) => typeof t === "string" && t.length > 0)
    .map((t: string) => t.slice(0, 32));
  return {
    // `start_time` is MILLISECONDS on the Detections API, and multiplying it by
    // a thousand put every detection tens of thousands of years in the future —
    // outside every retention window and every correlation window at once.
    // Decide by magnitude rather than by assumption.
    timestamp: (() => {
      const t = Number(obj.start_time);
      if (!Number.isFinite(t) || t <= 0) return new Date();
      return vendorTime(t > 1e12 ? t : t * 1000);
    })(),
    source: "extrahop",
    level: obj.risk_score >= 70 ? "error" : obj.risk_score >= 40 ? "warn" : "info",
    category: "ndr",
    message: [`[Risk ${obj.risk_score}] ${obj.title}`,
               obj.type ? `type=${obj.type}` : "",
               offender.hostname || partIp(offender)
                 ? `offender=${offender.hostname ?? partIp(offender)}` : "",
               victim.hostname || partIp(victim)
                 ? `victim=${victim.hostname ?? partIp(victim)}` : "",
               tacticIds.length ? `mitre=${tacticIds.join(",")}` : "",
               `— ${obj.categories.join(", ")}`].filter(Boolean).join(" "),
    sourceIp: safeIp(partIp(offender)),
    destinationIp: safeIp(partIp(victim)),
    hostname: offender.hostname,
    // ExtraHop is an NDR: it DETECTS. It sits out of band and permits and
    // denies nothing, so no verdict is invented for it.
    fields: {
      riskScore: Number(obj.risk_score),
      ...(obj.type ? { alertType: String(obj.type).slice(0, 128) } : {}),
      ...(victim.hostname ? { targetObject: String(victim.hostname).slice(0, 128) } : {}),
      ...(tacticIds.length ? { mitreTactic: tacticIds[0] } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "extrahop",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Darktrace AI Security
//    { "pbid": 123, "score": 0.85, "device": {}, "threat": { "name": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseDarktrace(obj: any): NormalizedLog | null {
  if (!obj?.pbid || obj?.score === undefined || !obj?.device) return null;
  const score = parseFloat(obj.score);
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "darktrace",
    level: score >= 0.8 ? "error" : score >= 0.5 ? "warn" : "info",
    category: "ndr",
    // The /modelbreaches API carries the model under model.then / model.now —
    // NOT under `threat` and not as `model_name`. Reading only those two meant
    // the fallback literal "anomaly" was emitted for every breach, so
    // "Compromise / Beaconing to Rare Endpoint" and "Device / Anomalous SMB
    // Session" produced byte-identical messages. The model name IS Darktrace's
    // detection identity — what an analyst triages on and what every correlation
    // or suppression rule keys on — so without it Darktrace contributed a score
    // and a device and nothing else.
    message: [`[Score ${score}]`,
              // …and `model.name` — the plain spelling, which is what the API
              // returns for a breach that is not a then/now transition — was
              // missing from this chain, so a record carrying
              // model.name="Compromise / SMB Session Bruteforce" still fell
              // through to the literal "anomaly" this comment was written
              // about. Fixed for `then`/`now`, missed for the direct form.
              obj.model?.then?.name || obj.model?.now?.name || obj.model?.name
                || obj.threat?.name || obj.modelName || obj.model_name || "anomaly",
              `— device ${obj.device?.hostname || obj.device?.ip || ""}`,
              obj.destinationIp || obj.destination_ip || obj.destination
                ? `dst=${obj.destinationIp || obj.destination_ip || obj.destination}` : "",
              obj.threatLevel ? `threat=${obj.threatLevel}` : "",
              typeof obj.action === "string" ? `response="${obj.action}"` : "",
              Array.isArray(obj.triggeredComponents) && obj.triggeredComponents[0]?.metric?.name
                ? `metric=${obj.triggeredComponents[0].metric.name}` : ""].filter(Boolean).join(" ").substring(0, 500),
    sourceIp: safeIp(obj.device?.ip),
    // The breach's destination was never emitted, so no IOC match or
    // destination-pivot hunt could run on a Darktrace model breach.
    destinationIp: safeIp(obj.destinationIp || obj.destination_ip || obj.destination),
    hostname: obj.device?.hostname,
    // On an ANTIGENA breach the model name is a description, not a verdict —
    // the verdict is `action` ("Block matching connections") with
    // `actionStatus`. Neither was read, so an autonomous response that actively
    // BLOCKED a connection reported no verdict at all, and a rule keying on
    // block could not see Darktrace's own enforcement.
    //
    // …and the fallback contradicted that sentence. Without ANTIGENA, Darktrace
    // OBSERVES: it permits and refuses nothing, so the model name was standing
    // in for a verdict that does not exist — "Compromise / SMB Session
    // Bruteforce" as an action is a value nothing can group or compare, and it
    // is already carried by `findingType` below. Same adjudication as the
    // Talos, Macie and Nessus verdicts removed earlier: no enforcement, no
    // action.
    // ANTIGENA states its response as a SENTENCE — "Block matching connections"
    // — so passing it through left the same ungroupable prose in the verdict
    // column that this fix removes everywhere else. Map it to the canonical
    // vocabulary and keep the wording in the message, where it already goes.
    action: (typeof obj.action === "string" && /block|quarantin|terminat|enforc/i.test(obj.action))
      ? (/quarantin/i.test(obj.action) ? "quarantine" : "block")
      : undefined,
    fields: {
      ...((obj.model?.then?.name || obj.model?.now?.name || obj.model?.name
           || obj.modelName || obj.model_name)
        ? { findingType: String(obj.model?.then?.name || obj.model?.now?.name
              || obj.model?.name || obj.modelName || obj.model_name).slice(0, 128) } : {}),
      ...(typeof obj.score === "number" ? { riskScore: obj.score } : {}),
      ...(Array.isArray(obj.triggeredComponents) && obj.triggeredComponents[0]?.metric?.name
        ? { detectionSource: String(obj.triggeredComponents[0].metric.name).slice(0, 64) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "darktrace",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Netskope CASB / SSE
//    { "timestamp": epoch, "type": "application", "app": "...", "action": "blocked", "user": "..." }
// ══════════════════════════════════════════════════════════════════════════════
// ══════════════════════════════════════════════════════════════════════════════
// Auth0 tenant log
//   { "date": "...", "type": "fp", "description": "Wrong email or password.",
//     "connection": "...", "client_name": "...", "ip": "...", "user_name": "...",
//     "user_agent": "...", "log_id": "..." }
//
// Auth0 had no parser at all, so a tenant's authentication stream reached the
// generic JSON fallback: a failed password attempt arrived at `info` with no
// action, and the message was the record printed back as JSON. Auth0 states the
// event in `type`, a short code — `fp` is "failed login: wrong password",
// `limit_wc` is "blocked account, too many attempts from this IP" — and nothing
// downstream can read a two-letter code it has never been told about, so
// credential stuffing against the tenant was indistinguishable from ordinary
// traffic on every field a rule keys on.
// ══════════════════════════════════════════════════════════════════════════════
const AUTH0_TYPE: Record<string, string> = {
  s: "success login", ssa: "success silent auth", seacft: "success exchange authorization code",
  slo: "success logout", sepft: "success passwordless login", scoa: "success cross-origin auth",
  sapi: "success API operation", sdu: "success delete user", signup: "success signup",
  f: "failed login", fp: "failed login — wrong password", fu: "failed login — invalid user",
  fc: "failed by connector", fco: "failed cross-origin request", fcoa: "failed cross-origin auth",
  feacft: "failed exchange authorization code", fepft: "failed passwordless login",
  fapi: "failed API operation", fsa: "failed silent auth",
  limit_wc: "blocked account — too many attempts from this IP",
  limit_ui: "blocked account — too many failed logins for this user",
  limit_mu: "blocked IP address — suspicious traffic",
  limit_sul: "blocked account — suspicious login",
  pwd_leak: "breached password used", w: "warning", depnote: "deprecation notice",
};
export function parseAuth0TenantLog(obj: any): NormalizedLog | null {
  const t = typeof obj?.type === "string" ? obj.type : undefined;
  if (!t || !AUTH0_TYPE[t]) return null;
  if (obj?.date === undefined) return null;
  // A two-letter `type` is common enough on its own that the code alone would
  // be an over-broad gate. Require it alongside a field only Auth0's tenant log
  // carries under these names.
  if (typeof obj?.log_id !== "string"
      && typeof obj?.client_name !== "string" && typeof obj?.client_id !== "string"
      && typeof obj?.connection !== "string") return null;
  // `limit_*` means Auth0 STOPPED serving this principal or address — the state
  // an abuse rule exists to find — and `pwd_leak` means the credential is known
  // breached. Both are above an ordinary failure.
  const blocked = t.startsWith("limit_") || t === "pwd_leak";
  const failed = t.startsWith("f") || t === "w";
  return {
    timestamp: _flexibleEventTime(obj.date) ?? new Date(),
    source: "auth0",
    level: blocked ? "error" : failed ? "warn" : "info",
    category: "authentication",
    message: [AUTH0_TYPE[t],
              typeof obj.description === "string" && obj.description ? `"${obj.description}"` : "",
              obj.user_name ? `user=${obj.user_name}` : "",
              obj.client_name ? `client=${obj.client_name}` : "",
              obj.connection ? `connection=${obj.connection}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.ip),
    // Authentication is one of the few event classes where allow/deny genuinely
    // IS the outcome — the attempt either authenticated or it did not.
    action: blocked ? "block" : failed ? "deny" : "allow",
    user: safeUser(obj.user_name ?? obj.user_id),
    hostname: typeof obj.hostname === "string" ? obj.hostname : undefined,
    fields: {
      auth0Type: t,
      outcome: failed || blocked ? "failure" : "success",
      ...(typeof obj.connection === "string" ? { connection: obj.connection.slice(0, 128) } : {}),
      ...(typeof obj.client_name === "string" ? { clientName: obj.client_name.slice(0, 128) } : {}),
      ...(typeof obj.user_agent === "string" ? { userAgent: obj.user_agent.slice(0, 300) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "auth0",
  };
}

export function parseNetskope(obj: any): NormalizedLog | null {
  // risk_level_id is only present on enriched events — the REST v2 event
  // stream carries app + appcategory (Netskope-specific spelling) instead.
  //
  // An ALERT record carries neither. It is identified by Netskope's own alert
  // vocabulary: `alert_type`, `ccl` (Cloud Confidence Level — a Netskope
  // coinage), `dlp_incident_id`, `access_method`, `traffic_type`. Requiring
  // only the first two spellings meant a DLP alert — a blocked upload of a
  // customer export, with the rule, the incident id and the source address all
  // present — was declined here and picked up further down the chain by the
  // Skyhigh CASB parser, which named a DIFFERENT VENDOR as the source and
  // dropped `srcip` entirely. Every name below is Netskope's own, not a marker
  // invented to make a probe record match.
  const nsMarker = obj?.risk_level_id !== undefined || obj?.appcategory !== undefined
    || obj?.ccl !== undefined || obj?.alert_type !== undefined
    || obj?.dlp_incident_id !== undefined || obj?.access_method !== undefined
    || obj?.traffic_type !== undefined;
  if (!obj?.app || !nsMarker) return null;
  if (!obj?.type || !["application", "alert", "page", "audit", "network", "nspolicy", "infrastructure"].includes(obj.type)) return null;
  const isBlocked = /block/i.test(obj.action || "");
  return {
    timestamp: typeof obj.timestamp === "number" ? vendorTime(obj.timestamp * 1000) : new Date(),
    source: "netskope",
    // Netskope states `severity` (low | medium | high | critical) on alert
    // events and it was ignored entirely — level came only from whether the
    // action was a block and from risk_level_id, which alert records do not
    // carry. So a CRITICAL malware detection on a downloaded executable
    // arrived as `info`, because Netskope had merely alerted rather than
    // blocked it.
    level: worstLevel(isBlocked || obj.risk_level_id >= 3 ? "warn" : "info",
      mapSeverity(String(obj.severity ?? obj.alert_severity ?? "info"))),
    category: "casb",
    // A DLP block names three things the message dropped: the ACTIVITY
    // (Upload vs Download vs Share — the difference between data leaving and
    // data arriving), the OBJECT that was moved, and the DLP RULE that fired.
    // Without them a blocked upload of customer_list.csv under a PII-SSN rule
    // read as "block Dropbox by jrivera via  policy=…", which says only that
    // something involving Dropbox was stopped.
    message: [`${obj.action || "access"}`, obj.activity || "", obj.app,
              `by ${obj.user || ""}`,
              obj.object ? `object=${obj.object}` : "",
              obj.url ? `via ${obj.url}` : "",
              obj.dlp_rule || obj.dlp_profile ? `dlp=${obj.dlp_rule || obj.dlp_profile}` : "",
              obj.malware_name ? `malware=${obj.malware_name}` : "",
              // The ALERT'S OWN NAME — "DLP-CreditCard" — is what the Netskope
              // console, its dashboards and any rule written against the tenant
              // refer to, and it reached nothing. The policy that enforced it is
              // a different string ("Block-CreditCard-Upload") and was no
              // substitute.
              obj.alert_name ? `alert=${obj.alert_name}` : "",
              obj.policy ? `policy=${obj.policy}` : ""].filter(Boolean).join(" "),
    fields: {
      ...(obj.alert_name || obj.alert_type
        ? { findingType: String(obj.alert_name || obj.alert_type).slice(0, 128) } : {}),
      ...(obj.severity ? { vendorSeverity: String(obj.severity).slice(0, 16) } : {}),
      ...(obj.object ? { fileName: String(obj.object).slice(0, 300) } : {}),
    },
    sourceIp: safeIp(obj.srcip),
    destinationIp: safeIp(obj.dstip),
    user: safeUser(obj.user),
    // The device the user was on. Netskope names it; it was not read, so a DLP
    // block could not be tied to a machine.
    hostname: typeof obj.hostname === "string" && obj.hostname ? obj.hostname.slice(0, 255) : undefined,
    action: obj.action,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "netskope",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// GitLab Audit Log
//    { "severity": "INFO", "time": "...", "author_name": "...", "action": "...", "ip_address": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseGitLabAudit(obj: any): NormalizedLog | null {
  // audit_events API rows put the verb in details.custom_message (or only
  // identify the object via target_type) rather than a top-level action.
  // The REST API (GET /audit_events — the only route on gitlab.com SaaS, where
  // audit_json.log does not exist) nests everything under `details`, and the gate
  // read only the top level, so every such record failed here and fell through to
  // the generic JSON parser: no user, no action, no repo, no level, and the whole
  // blob as the message. Read either shape.
  const d = obj?.details && typeof obj.details === "object" ? obj.details : {};
  const authorName = obj?.author_name || d.author_name;
  const entityType = obj?.entity_type || d.entity_type || d.target_type;
  // `change`/`from`/`to` is the triple that says WHAT changed, and it was dropped
  // entirely — so "visibility_level Private→Public" (a repo made public) and
  // "access_level Developer→Owner" (a privilege escalation) both collapsed to the
  // constant strings "Project change" and "User change", indistinguishable from
  // an archive, a rename or a description edit.
  const change = obj?.change ?? d.change;
  const from = obj?.from ?? d.from;
  const to = obj?.to ?? d.to;
  const action = obj?.action || d.custom_message || obj?.details?.custom_message
    || (change ? `${change} change` : "")
    || ((obj?.target_type || d.target_type) ? `${obj?.target_type || d.target_type} change` : "");
  if (!authorName || !entityType || !action) return null;
  if (!obj?.ip_address && !d.ip_address && !obj?.author_id) return null;
  // target_details / entity_path name the object; entity_id alone is a bare
  // number where a name belongs (`Project=77` is actually user bob), which
  // breaks entity pivoting and enrichment.
  const targetName = obj?.target_details || d.target_details
    || obj?.entity_path || d.entity_path
    || `${entityType}=${obj?.target_id ?? d.target_id ?? obj?.entity_id ?? d.entity_id}`;
  // Making a repo public and promoting a member to Owner/Maintainer are the two
  // highest-value GitLab detections; neither should sit at level info.
  const escalation = /^(?:visibility|visibility_level)$/i.test(String(change ?? "")) && /public/i.test(String(to ?? ""))
    || /^access_level$/i.test(String(change ?? "")) && /owner|maintainer|admin/i.test(String(to ?? ""));
  return {
    timestamp: obj.time || obj.created_at ? vendorTime(obj.time || obj.created_at) : new Date(),
    source: "gitlab",
    level: /fail|error|deny|blocked/i.test(action) ? "warn" : escalation ? "warn" : "info",
    category: "devops",
    message: [`${action} ${entityType}=${targetName}`,
              change ? `change=${change}` : "",
              from !== undefined || to !== undefined ? `${from ?? ""}->${to ?? ""}` : "",
              `by ${authorName}`].filter(Boolean).join(" ").substring(0, 400),
    sourceIp: safeIp(obj.ip_address || d.ip_address),
    // The audit log carries the account name beside the display name
    // (`meta.user` / `author_username`); "Maria Reyes" joins with nothing.
    user: safeUser(obj?.["meta.user"] || obj?.author_username || d.author_username || authorName),
    // `action` held GitLab's own sentence — "Personal access token created" —
    // which is a per-event string with no shared prefix, so nothing could group
    // or filter on it and "show me every deletion" could not be written. The
    // Zoom and ServiceNow parsers in this repo already normalise their event
    // vocabulary to a verb; do the same from GitLab's own words, and keep the
    // full sentence where it was already going, in the message and findingType.
    action: /\b(?:created|added|generated)\b/i.test(action) ? "create"
      : /\b(?:deleted|removed|revoked|destroyed)\b/i.test(action) ? "delete"
      : /\b(?:failed|denied|blocked)\b/i.test(action) ? "deny"
      : /\b(?:changed|updated|modified|renamed|change|enabled|disabled)\b/i.test(action) ? "modify"
      : undefined,
    fields: {
      ...(action ? { findingType: String(action).slice(0, 128) } : {}),
      ...(change ? { changedProperty: String(change) } : {}),
      ...(from !== undefined ? { previousValue: String(from).slice(0, 200) } : {}),
      ...(to !== undefined ? { newValue: String(to).slice(0, 200) } : {}),
      ...(targetName ? { targetObject: String(targetName).slice(0, 300) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gitlab",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// PingOne audit activity (Ping Identity cloud)
//    { "recordedAt": "...", "action": { "type": "USER.AUTHENTICATION.SIGN_ON" },
//      "actors": { "user": { "name": "..." } }, "result": { "status": "SUCCESS" },
//      "client": { "ip": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parsePingOneAudit(obj: any): NormalizedLog | null {
  if (!obj?.recordedAt || typeof obj?.action?.type !== "string" || !obj?.actors) return null;
  const actionType = obj.action.type;
  const user = obj.actors?.user?.name || obj.actors?.user?.id || obj.actors?.client?.name;
  const status = obj.result?.status || "";
  const isFailure = /fail|denied|error/i.test(status + " " + actionType);
  return {
    timestamp: vendorTime(obj.recordedAt),
    source: "pingone",
    level: isFailure ? "warn" : "info",
    category: /AUTHENTICATION|SIGN_ON|SESSION|PASSWORD|MFA/i.test(actionType) ? "authentication" : "iam",
    message: `${actionType} user=${user || ""} status=${status}${obj.result?.description ? ` — ${obj.result.description}` : ""}`.substring(0, 400),
    sourceIp: safeIp(obj.client?.ip),
    action: actionType,
    user: safeUser(user),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "pingone",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// PingFederate / Ping Identity
//    { "subject": "...", "ip": "...", "status": "success|failure", "event_type": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parsePingFederate(obj: any): NormalizedLog | null {
  if (!obj?.event_type || !obj?.subject) return null;
  if (!["AUTHN_REQUEST", "AUTHN_ATTEMPT", "AUTHN_SESSION_CREATED", "SAML_RESPONSE", "OAUTH_TOKEN", "LOGOUT", "AUTHN_FAILURE", "PASSWORD_CHANGE"].includes(obj.event_type)) return null;
  const isFailure = /fail|error|reject/i.test(obj.status || obj.result || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "pingfederate",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `${obj.event_type} subject=${obj.subject} status=${obj.status || obj.result || ""}`,
    sourceIp: safeIp(obj.ip || obj.ip_address || obj.client_ip),
    action: isFailure ? "deny" : "allow",
    user: safeUser(obj.subject),
    protocol: safeProto(obj.protocol || obj.authn_protocol),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "pingfederate",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// PingFederate audit.log (the product's own default layout, over syslog)
//   2026-08-20 14:38:00,114| tracking-id:9f2b| subject:jrivera| ip:203.0.113.90|
//   app:SP-Salesforce| connectionid:acme:sp| protocol:SAML20| role:IdP|
//   status:failure| adapterid:HTMLForm| description:Authentication failed
//
// Only the JSON shape had a parser, and audit.log is what PingFederate actually
// writes — the JSON form exists only where someone has configured a structured
// appender. So the default deployment's federated-authentication trail reached
// generic syslog: a FAILED SSO assertion for a named subject, from a named
// address, against a named service provider, arrived with no user, no verdict
// and no level. The fields are `key:value` separated by `| `, and `subject`
// and `status` are the two that matter.
// ══════════════════════════════════════════════════════════════════════════════
export function parsePingFederateAudit(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bPingFederate\b|\bpf-audit\b/i.test(line)) return null;
  // `subject:` and `status:` together are audit.log's own shape. Requiring both
  // keeps this from claiming any pipe-separated line that mentions the product.
  const kv: Record<string, string> = {};
  for (const part of line.split("|")) {
    const m = /^\s*([a-z][a-z0-9_-]{1,32})\s*:\s*(.*?)\s*$/i.exec(part);
    if (m) kv[m[1].toLowerCase()] = m[2];
  }
  if (kv.subject === undefined || kv.status === undefined) return null;
  const failed = /fail|error|denied|reject/i.test(kv.status);
  return {
    // audit.log leads with its own `yyyy-MM-dd HH:mm:ss,SSS` stamp; the syslog
    // envelope's time is the relay's, not the event's.
    timestamp: _flexibleEventTime(line.match(/\b(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})(?:[.,]\d{1,6})?/)?.[1]) ?? new Date(),
    source: "pingfederate",
    level: failed ? "warn" : "info",
    category: "authentication",
    message: [`${kv.role || "SSO"} ${kv.status}`,
              kv.subject ? `subject=${kv.subject}` : "",
              kv.app ? `app=${kv.app}` : "",
              kv.protocol ? `protocol=${kv.protocol}` : "",
              kv.connectionid ? `connection=${kv.connectionid}` : "",
              kv.adapterid ? `adapter=${kv.adapterid}` : "",
              kv.description ? `— ${kv.description.slice(0, 200)}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(kv.ip),
    // Federated authentication is one of the event classes where allow/deny
    // genuinely IS the outcome.
    action: failed ? "deny" : "allow",
    user: safeUser(kv.subject),
    protocol: safeProto(kv.protocol),
    application: kv.app,
    fields: {
      outcome: failed ? "failure" : "success",
      ...(kv.protocol ? { authProtocol: kv.protocol.slice(0, 32) } : {}),
      ...(kv.connectionid ? { targetObject: kv.connectionid.slice(0, 128) } : {}),
      ...(kv.adapterid ? { operation: kv.adapterid.slice(0, 64) } : {}),
      ...(kv["tracking-id"] ? { sessionId: kv["tracking-id"].slice(0, 64) } : {}),
    },
    rawLine: line,
    parserUsed: "pingfederate-audit",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Snyk issue / webhook payload
//   { "project": { "name", "origin" }, "org": { "name" },
//     "newIssues": [{ "pkgName", "pkgVersions", "priorityScore",
//       "issueData": { "title", "severity", "cvssScore",
//                      "identifiers": { "CVE": [...] }, "exploitMaturity" } }] }
//
// Snyk had no parser, so a dependency finding reached the generic JSON fallback
// with its own severity unread: a CRITICAL prototype-pollution CVE at CVSS 9.8
// with `exploitMaturity: "mature"` — a working public exploit — arrived at
// `info`, indistinguishable from any other JSON document.
// ══════════════════════════════════════════════════════════════════════════════
export function parseSnykIssue(obj: any): NormalizedLog | null {
  const issues: any[] = Array.isArray(obj?.newIssues) ? obj.newIssues
    : Array.isArray(obj?.issues) ? obj.issues
    : obj?.issueData ? [obj] : [];
  const first = issues[0];
  const d = first?.issueData ?? first;
  if (!d || typeof d?.severity !== "string") return null;
  // `issueData` alongside a Snyk project or org is Snyk's own shape; the
  // `SNYK-` identifier prefix is its own too. Requiring one of them keeps this
  // from claiming any JSON that happens to carry a severity.
  const looksSnyk = obj?.project !== undefined || obj?.org !== undefined
    || /^SNYK-/i.test(String(d?.id ?? first?.id ?? ""));
  if (!looksSnyk) return null;
  const sev = d.severity.toLowerCase();
  const cve: string | undefined = Array.isArray(d?.identifiers?.CVE) ? d.identifiers.CVE[0] : undefined;
  const cvss = typeof d?.cvssScore === "number" ? d.cvssScore : undefined;
  // Snyk states whether a working exploit exists, which is the difference
  // between a finding to schedule and one to act on today.
  const mature = /mature|proof of concept/i.test(String(d?.exploitMaturity ?? ""));
  return {
    timestamp: _flexibleEventTime(obj?.timestamp ?? d?.disclosureTime ?? d?.publicationTime) ?? new Date(),
    source: "snyk",
    level: sev === "critical" || sev === "high" ? "error" : sev === "medium" ? "warn" : "info",
    category: "vulnerability",
    message: [d.title ?? "issue",
              cve ? `${cve}` : "",
              `severity=${sev}`,
              cvss !== undefined ? `cvss=${cvss}` : "",
              first?.pkgName ? `pkg=${first.pkgName}${Array.isArray(first.pkgVersions) && first.pkgVersions[0] ? "@" + first.pkgVersions[0] : ""}` : "",
              obj?.project?.name ? `project=${obj.project.name}` : "",
              mature ? `exploit=${d.exploitMaturity}` : "",
              issues.length > 1 ? `(+${issues.length - 1} more)` : ""].filter(Boolean).join(" "),
    // A scanner REPORTS a finding; it permits and denies nothing, so no verdict
    // is invented for it.
    hostname: typeof obj?.project?.name === "string" ? obj.project.name : undefined,
    fields: {
      statedSeverity: sev.slice(0, 16),
      ...(cve ? { cveId: cve.slice(0, 32) } : {}),
      ...(cvss !== undefined ? { cvssScore: cvss } : {}),
      ...(first?.pkgName ? { targetObject: String(first.pkgName).slice(0, 200) } : {}),
      ...(d?.exploitMaturity ? { exploitMaturity: String(d.exploitMaturity).slice(0, 64) } : {}),
      ...(issues.length ? { findingCount: issues.length } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "snyk",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Rapid7 InsightIDR alert / investigation
//   { "alert_type": "...", "title": "...", "priority": "HIGH", "created_at": "...",
//     "actors": [{ "type": "USER", "name": "..." }], "source_ip": "...",
//     "target_asset": "...", "rrn": "rrn:idr:…" }
//
// InsightIDR had no parser, so its alerts reached the generic JSON fallback and
// its own `priority` — the whole of its triage — went unread. An "Ingress From
// Disallowed Country" alert at HIGH arrived at `info` with no user and no
// action, indistinguishable from any other JSON document.
// ══════════════════════════════════════════════════════════════════════════════
export function parseInsightIDRAlert(obj: any): NormalizedLog | null {
  if (typeof obj?.title !== "string") return null;
  // `rrn:` is Rapid7's own resource-name scheme; `alert_type` + `priority`
  // together are the alert shape. Either identifies the product without
  // relying on a marker no record sends.
  const isRrn = typeof obj?.rrn === "string" && /^rrn:/.test(obj.rrn);
  if (!isRrn && !(typeof obj?.alert_type === "string" && obj?.priority !== undefined)) return null;
  const prio = String(obj.priority ?? "").toUpperCase();
  const actors: any[] = Array.isArray(obj.actors) ? obj.actors : [];
  const userActor = actors.find((a) => typeof a?.name === "string"
    && (a?.type === undefined || /user|account|principal/i.test(String(a.type))));
  return {
    timestamp: _flexibleEventTime(obj.created_at ?? obj.detected_at ?? obj.timestamp) ?? new Date(),
    source: "insightidr",
    // InsightIDR's documented priority set is LOW | MEDIUM | HIGH | CRITICAL.
    level: prio === "CRITICAL" || prio === "HIGH" ? "error" : prio === "MEDIUM" ? "warn" : "info",
    category: "threat",
    message: [obj.title,
              obj.alert_type ? `type=${obj.alert_type}` : "",
              prio ? `priority=${prio}` : "",
              userActor?.name ? `actor=${userActor.name}` : "",
              obj.target_asset ? `asset=${obj.target_asset}` : "",
              // `disposition` is the analyst's verdict, not the product's, so it
              // is reported as what it is rather than promoted to `action`.
              obj.disposition && obj.disposition !== "UNDECIDED" ? `disposition=${obj.disposition}` : ""]
             .filter(Boolean).join(" "),
    sourceIp: safeIp(obj.source_ip ?? obj.src_ip),
    destinationIp: safeIp(obj.destination_ip ?? obj.dest_ip),
    user: safeUser(userActor?.name),
    hostname: typeof obj.target_asset === "string" ? obj.target_asset : undefined,
    // A detection product REPORTS; it does not permit or deny. Naming an
    // allow/deny here would state an enforcement decision InsightIDR never made.
    fields: {
      ...(obj.alert_type ? { alertType: String(obj.alert_type).slice(0, 128) } : {}),
      ...(prio ? { statedSeverity: prio.toLowerCase().slice(0, 16) } : {}),
      ...(obj.disposition ? { disposition: String(obj.disposition).slice(0, 64) } : {}),
      ...(typeof obj.rrn === "string" ? { alertId: obj.rrn.slice(0, 200) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "insightidr",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// JumpCloud Cloud Directory
//    { "service": "directory", "event_type": "admin_login_attempt", "username": "...", "ip": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseJumpCloud(obj: any): NormalizedLog | null {
  // Directory Insights names the acting principal `initiated_by.email` on
  // admin-console events; requiring `.username` meant every admin login — including
  // the FAILED ones — fell through to the generic JSON parser, where a failure and a
  // success normalise identically. password_manager (vault item reads) was missing
  // from the service list for the same reason.
  const jcUser = obj?.username || obj?.initiated_by?.username || obj?.initiated_by?.email;
  if (!obj?.service || !obj?.event_type || !jcUser) return null;
  if (!["directory", "sso", "radius", "ldap", "systems", "mdm",
        "password_manager", "software", "admin"].includes(obj.service)) return null;
  const isFailure = obj.success === false || /fail|deny/i.test(obj.event_type);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "jumpcloud",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    // JumpCloud sends its OWN summary in `message` and its reason in `error`,
    // and both were discarded — a failed LDAP bind read `bind user=svc-app
    // service=ldap result=failure`, which does not say why it failed. "invalid
    // credentials" (a wrong password, worth counting toward a spray) and a
    // lockout or an unknown account are different events, and the record
    // distinguishes them.
    message: [obj.event_type, `user=${jcUser}`, `service=${obj.service}`,
              obj.success === false ? "result=failure" : "",
              typeof obj.message === "string" && obj.message.trim() ? `— ${obj.message.trim()}` : "",
              typeof obj.error === "string" && obj.error.trim() ? `error="${obj.error.trim()}"` : "",
             ].filter(Boolean).join(" ").slice(0, 500),
    sourceIp: safeIp(obj.ip || obj.source_ip || obj.client_ip),
    action: isFailure ? "deny" : "allow",
    user: safeUser(jcUser),
    fields: (obj.error || isFailure) ? {
      ...(typeof obj.error === "string" && obj.error.trim()
        ? { failureReason: obj.error.trim().slice(0, 96) } : {}),
      ...(isFailure ? { outcome: "failure" } : {}),
    } : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "jumpcloud",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// AWS Security Hub (ASFF — Amazon Security Finding Format)
//    { "SchemaVersion": "2018-10-08", "Title": "...", "Severity": { "Label": "HIGH" } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseAWSSecurityHub(obj: any): NormalizedLog | null {
  if (obj?.SchemaVersion !== "2018-10-08" || !obj?.Title) return null;
  const sev = obj.Severity?.Label || obj.Severity?.Normalized || "INFORMATIONAL";
  const resource = (obj.Resources || [])[0] || {};
  return {
    timestamp: obj.CreatedAt ? vendorTime(obj.CreatedAt) : new Date(),
    source: "aws-security-hub",
    level: /CRITICAL|HIGH/i.test(String(sev)) ? "error" : /MEDIUM/i.test(String(sev)) ? "warn" : "info",
    category: "cloud_security",
    message: `[${sev}] ${obj.Title}: ${(obj.Description || "").substring(0, 200)}`,
    sourceIp: safeIp(resource.Id?.match(/\d+\.\d+\.\d+\.\d+/)?.[0]),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-security-hub",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Azure Firewall (Azure Diagnostic Logs)
//    { "category": "AzureFirewallNetworkRule", "properties": { "SourceIP": "...", "Action": "Deny" } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseAzureFirewall(obj: any): NormalizedLog | null {
  if (!obj?.category || !["AzureFirewallNetworkRule", "AzureFirewallApplicationRule", "AzureFirewallDnsProxy"].includes(obj.category)) return null;
  const p = obj.properties || {};
  const isBlocked = /deny|block/i.test(p.Action || p.action || "");
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "azure-firewall",
    level: isBlocked ? "warn" : "info",
    category: "firewall",
    message: `${p.Action || "access"} ${p.Protocol || ""} ${p.SourceIP}:${p.SourcePort} -> ${p.DestinationIP || p.TargetFqdn || ""}:${p.DestinationPort || ""}`,
    sourceIp: safeIp(p.SourceIP),
    destinationIp: safeIp(p.DestinationIP),
    port: safePort(p.DestinationPort ? parseInt(p.DestinationPort) : undefined),
    protocol: safeProto(p.Protocol),
    action: (p.Action || p.action || "").toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-firewall",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// GCP Security Command Center
//    { "name": "organizations/.../findings/...", "category": "MALWARE", "severity": "HIGH" }
// ══════════════════════════════════════════════════════════════════════════════
export function parseGCPSCC(obj: any): NormalizedLog | null {
  if (!obj?.category || !obj?.state || !(typeof obj?.name === "string" && obj.name.includes("findings"))) return null;
  const sev = obj.severity || "LOW";
  return {
    timestamp: obj.createTime ? vendorTime(obj.createTime) : new Date(),
    source: "gcp-scc",
    level: /CRITICAL|HIGH/i.test(sev) ? "error" : /MEDIUM/i.test(sev) ? "warn" : "info",
    category: "cloud_security",
    message: `[${sev}] ${obj.category} state=${obj.state} resource=${obj.resourceName || ""}`,
    // A PERSISTENCE_IAM_ANOMALOUS_GRANT finding is ABOUT a principal, and SCC
    // puts it in sourceProperties.principalEmail — read by nothing, so the one
    // field the finding exists to report was absent. The affected project is
    // the application dimension SCC findings are grouped by.
    // Stump Industries, LLC
    user: safeUser(obj.sourceProperties?.principalEmail ?? obj.access?.principalEmail
      ?? obj.sourceProperties?.principal_email),
    application: typeof obj.resourceName === "string"
      ? obj.resourceName.split("/").filter(Boolean).pop() : undefined,
    action: typeof obj.state === "string" ? obj.state : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gcp-scc",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto Prisma Cloud (CSPM/CWPP)
//    { "id": "...", "name": "...", "severity": "high", "status": "open", "accountId": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parsePrismaCloud(obj: any): NormalizedLog | null {
  if (!obj?.alertRuleId && !obj?.resourceType) return null;
  if (!obj?.severity || !obj?.status || !obj?.accountId) return null;
  return {
    timestamp: obj.firstSeen ? vendorTime(obj.firstSeen) : new Date(),
    source: "prisma-cloud",
    level: /critical|high/i.test(obj.severity) ? "error" : /medium/i.test(obj.severity) ? "warn" : "info",
    category: "cloud_security",
    message: `[${obj.severity}] ${obj.name || obj.policyName || obj.alertRuleId} — ${obj.resourceType || ""} in ${obj.accountId}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "prisma-cloud",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Dragos Platform (OT/ICS Security)
//    { "asset": { "ip": "...", "name": "..." }, "alert": { "type": "...", "severity": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseDragos(obj: any): NormalizedLog | null {
  if (!obj?.asset?.ip || !obj?.alert?.type) return null;
  const sev = obj.alert.severity || obj.severity || "medium";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "dragos",
    level: /critical|high/i.test(sev) ? "error" : /medium/i.test(sev) ? "warn" : "info",
    category: "ot_security",
    // `protocol=${… || ""}` rendered a bare `protocol=` on every record that
    // does not carry one, and Dragos's own `summary` — which is where the alert
    // says what actually happened — reached nothing. On the corpus record the
    // summary is "First-seen Modbus write to PLC-LINE4-07 from engineering
    // workstation 10.80.4.19": the originating workstation appears ONLY there.
    message: [`[${sev}]`, obj.alert.type,
              `asset=${obj.asset.name || obj.asset.ip}`,
              obj.alert.protocol ? `protocol=${obj.alert.protocol}` : "",
              obj.alert.summary ? `— ${String(obj.alert.summary).slice(0, 400)}` : "",
             ].filter(Boolean).join(" ").slice(0, 600),
    // The monitored ASSET was filed as the source. In Dragos the asset is the OT
    // device the alert is ABOUT — here the PLC that was written to — and the
    // record's own summary says the write came from elsewhere. Calling it the
    // source inverts the direction and makes the victim look like the attacker,
    // which the PowerShell 4104 parser in this repo already refuses to do for
    // exactly this reason. An explicit `src` still wins; the asset falls back to
    // the destination, never the source.
    sourceIp: safeIp(obj.src?.ip),
    destinationIp: safeIp(obj.dst?.ip || obj.asset?.ip),
    fields: {
      ...(obj.asset?.name ? { targetObject: String(obj.asset.name).slice(0, 128) } : {}),
      ...(obj.alert?.type ? { findingType: String(obj.alert.type).slice(0, 96) } : {}),
      ...(sev ? { vendorSeverity: String(sev).slice(0, 16) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "dragos",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Claroty OT/ICS Security Platform
//    { "severity": "High", "type": "Alert", "description": "...", "src_ip": "...", "dst_ip": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseClaroty(obj: any): NormalizedLog | null {
  if (!obj?.description || !obj?.type || !(obj?.src_ip || obj?.dst_ip)) return null;
  if (!["Alert", "Event", "Vulnerability", "Baseline Deviation"].includes(obj.type)) return null;
  const sev = obj.severity || "medium";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "claroty",
    level: /high|critical/i.test(sev) ? "error" : /medium/i.test(sev) ? "warn" : "info",
    category: "ot_security",
    message: `[${sev}] ${obj.description.substring(0, 200)}`,
    sourceIp: safeIp(obj.src_ip),
    destinationIp: safeIp(obj.dst_ip),
    protocol: safeProto(obj.protocol),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "claroty",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Nozomi Networks (OT/ICS NDR)
//    { "name": "Network Anomaly", "severity": "high", "src": { "ip": "..." }, "dst": { "ip": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseNozomi(obj: any): NormalizedLog | null {
  if (!obj?.name || !(obj?.src?.ip || obj?.dst?.ip)) return null;
  if (!obj?.severity && !obj?.protocol) return null;
  const sev = obj.severity || "medium";
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "nozomi",
    level: /high|critical/i.test(sev) ? "error" : /medium/i.test(sev) ? "warn" : "info",
    category: "ot_security",
    message: `[${sev}] ${obj.name} src=${obj.src?.ip || ""} dst=${obj.dst?.ip || ""} proto=${obj.protocol || ""}`,
    sourceIp: safeIp(obj.src?.ip),
    destinationIp: safeIp(obj.dst?.ip),
    protocol: safeProto(obj.protocol),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nozomi",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// GitHub Enterprise Audit Log
//    { "@timestamp": "...", "action": "repo.push", "actor": "...", "actor_ip": "...", "repo": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseGitHubAudit(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.actor || !(obj?.actor_ip || obj?.["@timestamp"])) return null;
  if (!obj?.repo && !obj?.org && !obj?.business) return null;
  return {
    timestamp: obj["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "github-enterprise",
    // Dismissing a secret-scanning or code-scanning alert, and disabling a
    // branch protection or a security feature, are the actions taken to make a
    // finding go away rather than to fix it. None matched the verb list above,
    // so `secret_scanning_alert.resolve` — a leaked credential marked
    // "false_positive" — sat at `info` alongside routine repository traffic.
    level: /fail|error|deny|block|suspended|remove|delete|destroy|transfer/i.test(obj.action)
      || /(?:secret_scanning|code_scanning|dependabot)_alert\.(?:resolve|dismiss|close)/i.test(String(obj.action))
      || /\b(?:protection|security|2fa|sso|audit_log)\b.*\b(?:disable|destroy|off)\b/i.test(String(obj.action))
      || /^remove$/i.test(String(obj.operation_type ?? "")) ? "warn" : "info",
    category: "devops",
    // How an alert was dismissed is the whole content of a dismissal record,
    // and the runner group tells a self-hosted job apart from a GitHub-hosted
    // one. Both were dropped.
    message: [`${obj.action} by ${obj.actor} on ${obj.repo || obj.org || ""}`,
              obj.resolution ? `resolution=${obj.resolution}` : "",
              obj.runner_group_name ? `runner_group=${obj.runner_group_name}` : "",
              obj.branch ? `branch=${obj.branch}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.actor_ip || obj.user_agent),
    user: safeUser(obj.actor),
    action: obj.action,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "github-enterprise",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Azure DevOps Audit Log
//    { "actorDisplayName": "...", "ipAddress": "...", "category": "git", "operationType": "read" }
// ══════════════════════════════════════════════════════════════════════════════
export function parseAzureDevOps(obj: any): NormalizedLog | null {
  // The audit log's own schema names the operation `actionId` ("Git.RefUpdatePoliciesBypassed",
  // "Security.ModifyPermission") and describes it in `details`. This parser
  // required `operationType`, a field that export does not have, so every real
  // record was refused and stored as generic JSON: no actor, no action. A
  // branch-policy bypass on main read as an anonymous application event.
  const op = obj?.actionId || obj?.operationType;
  if (!obj?.actorDisplayName || !obj?.category || !op) return null;
  if (!obj?.ipAddress && !obj?.actorUPN) return null;
  if (obj.actionId && !(obj.scopeType || obj.area || obj.actorCUID || obj.scopeDisplayName)) return null;
  const text = String(obj.details || obj.eventDisplayName || op);
  const risky = /delete|destroy|remove|fail|error|bypass|ModifyPermission|RemovePermission|PolicyConfigRemoved|TokenCreate|PatCreate|SshCreate|Disable/i;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "azure-devops",
    level: risky.test(String(op) + " " + text) ? "warn" : "info",
    category: "devops",
    message: `${text.slice(0, 400)} by ${obj.actorUPN || obj.actorDisplayName} [${obj.category}]`,
    sourceIp: safeIp(obj.ipAddress),
    user: safeUser(obj.actorUPN || obj.actorDisplayName),
    action: String(op),
    ...(obj.actionId ? {
      fields: {
        ...(obj.area ? { area: String(obj.area).slice(0, 64) } : {}),
        ...(obj.projectName ? { project: String(obj.projectName).slice(0, 128) } : {}),
        ...(obj.scopeDisplayName ? { organization: String(obj.scopeDisplayName).slice(0, 128) } : {}),
        ...(obj.authenticationMechanism ? { authMethod: String(obj.authenticationMechanism).slice(0, 64) } : {}),
      },
    } : {}),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-devops",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Azure Application Gateway — the diagnostic export, as it is written.
//   category ApplicationGatewayFirewallLog: properties.{clientIp, requestUri,
//     ruleId, message, action, hostname, details.{message,data}}
//   category ApplicationGatewayAccessLog:   properties.{clientIP, httpMethod,
//     requestUri, httpStatus, host, userAgent}
// These reached the general Azure diagnostic parser, which knows neither
// `properties.clientIp` nor `properties.action`: a WAF block had no source
// address and its action read "ApplicationGatewayFirewall". The text-format
// reader for this product (`ruleId=… clientIP=…`) never sees a JSON document.
// ══════════════════════════════════════════════════════════════════════════════
export function parseAzureAppGwJson(obj: any): NormalizedLog | null {
  const cat = String(obj?.category ?? "");
  const p = obj?.properties;
  if (!p || typeof p !== "object") return null;
  const host = (() => {
    const segs = String(obj.resourceId ?? "").split("/").filter(Boolean);
    return segs.length >= 2 ? segs[segs.length - 1] : undefined;
  })();
  if (cat === "ApplicationGatewayFirewallLog") {
    const verdict = String(p.action ?? "");
    const blocked = /^block/i.test(verdict);
    return {
      timestamp: (obj.time || obj.timeStamp) ? vendorTime(obj.time || obj.timeStamp) : new Date(),
      source: "azure-appgw",
      level: blocked ? "warn" : /^(detected|matched)/i.test(verdict) ? "warn" : "info",
      category: "waf",
      message: `${verdict || "WAF"} rule ${p.ruleId ?? ""}: ${String(p.message ?? "").slice(0, 200)} ${p.hostname ?? ""}${String(p.requestUri ?? "").slice(0, 200)}`.replace(/\s+/g, " ").trim(),
      sourceIp: safeIp(p.clientIp ?? p.clientIP),
      hostname: host,
      action: blocked ? "block" : verdict ? verdict.toLowerCase() : undefined,
      fields: {
        ...(p.ruleId ? { ruleId: String(p.ruleId).slice(0, 32) } : {}),
        ...(p.ruleSetType ? { ruleSet: `${p.ruleSetType} ${p.ruleSetVersion ?? ""}`.trim().slice(0, 64) } : {}),
        ...(p.hostname ? { httpHost: String(p.hostname).slice(0, 253) } : {}),
        ...(p.requestUri ? { urlPath: String(p.requestUri).slice(0, 400) } : {}),
        ...(p.details?.data ? { matchedData: String(p.details.data).slice(0, 300) } : {}),
      },
      rawLine: JSON.stringify(obj),
      parserUsed: "azure-appgw",
    };
  }
  if (cat === "ApplicationGatewayAccessLog") {
    const status = Number(p.httpStatus);
    return {
      timestamp: (obj.time || obj.timeStamp) ? vendorTime(obj.time || obj.timeStamp) : new Date(),
      source: "azure-appgw",
      level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
      category: "web",
      message: `${p.httpMethod ?? ""} ${p.host ?? p.originalHost ?? ""}${String(p.requestUri ?? "").slice(0, 200)} ${Number.isFinite(status) ? status : ""}`.replace(/\s+/g, " ").trim(),
      sourceIp: safeIp(p.clientIP ?? p.clientIp),
      hostname: host,
      fields: {
        ...(Number.isFinite(status) ? { httpStatus: status } : {}),
        ...(p.httpMethod ? { httpMethod: String(p.httpMethod).slice(0, 16) } : {}),
        ...(p.host ? { httpHost: String(p.host).slice(0, 253) } : {}),
        ...(p.requestUri ? { urlPath: String(p.requestUri).slice(0, 400) } : {}),
        ...(p.userAgent ? { userAgent: String(p.userAgent).slice(0, 300) } : {}),
      },
      rawLine: JSON.stringify(obj),
      parserUsed: "azure-appgw",
    };
  }
  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft Defender XDR / Defender for Endpoint — raw telemetry streamed to an
// Event Hub or storage account (the "Streaming API"). One envelope per event:
//   { "time", "tenantId", "operationName":"Publish",
//     "category":"AdvancedHunting-DeviceProcessEvents",
//     "properties": { …the Advanced Hunting row… } }
// The alert API was parsed; this, the stream that carries every process start,
// network connection, logon and file write the sensor sees, was not — each
// record fell to the generic JSON reader with no device, account or action.
// Covers the Device*, Alert*, Email*, Identity* and CloudAppEvents tables by
// the columns Advanced Hunting documents for them.
// ══════════════════════════════════════════════════════════════════════════════
export function parseDefenderAdvancedHunting(obj: any): NormalizedLog | null {
  const cat = typeof obj?.category === "string" ? obj.category : "";
  const p = obj?.properties;
  if (!cat.startsWith("AdvancedHunting-") || !p || typeof p !== "object") return null;
  const table = cat.slice("AdvancedHunting-".length);
  const s = (v: unknown, n = 300) => (v === undefined || v === null || v === "" ? undefined : String(v).slice(0, n));
  const actionType = s(p.ActionType, 96);
  const failed = /Failed|Blocked|Denied/i.test(actionType ?? "");
  const blocked = /Blocked|Prevented|Quarantin|Remediat/i.test(actionType ?? "") || /^(Block|Blocked)$/i.test(String(p.DeliveryAction ?? ""));
  const isLogon = table === "DeviceLogonEvents" || table === "IdentityLogonEvents";
  const isAlert = /^Alert(Info|Evidence)$/.test(table) || table === "DeviceAlertEvents";
  const sev = String(p.Severity ?? "").toLowerCase();
  const category = isLogon ? "authentication"
    : table === "DeviceProcessEvents" || table === "DeviceImageLoadEvents" ? "process"
    : table === "DeviceNetworkEvents" ? "network"
    : table === "DeviceFileEvents" ? "file"
    : table === "DeviceRegistryEvents" ? "registry"
    : table.startsWith("Email") || table === "UrlClickEvents" ? "email"
    : table === "CloudAppEvents" ? "cloud"
    : table.startsWith("Identity") ? "identity"
    : isAlert ? "edr" : "endpoint";
  const account = p.AccountUpn ?? (p.AccountName
      ? (p.AccountDomain ? `${p.AccountDomain}\\${p.AccountName}` : p.AccountName)
      : p.InitiatingProcessAccountUpn ?? (p.InitiatingProcessAccountName
        ? (p.InitiatingProcessAccountDomain ? `${p.InitiatingProcessAccountDomain}\\${p.InitiatingProcessAccountName}` : p.InitiatingProcessAccountName)
        : p.RecipientEmailAddress));
  const net = defenderNetworkEnds(p);
  const what = s(p.ProcessCommandLine ?? p.Title ?? p.RemoteUrl ?? p.FolderPath ?? p.RegistryKey ?? p.Subject ?? p.FileName, 300);
  return {
    timestamp: (p.Timestamp || obj.time) ? vendorTime(p.Timestamp || obj.time) : new Date(),
    source: "ms-defender-endpoint",
    level: isAlert ? (sev === "high" || sev === "critical" ? "error" : sev === "informational" ? "info" : "warn")
      : failed || blocked ? "warn" : "info",
    category,
    message: `${table}${actionType ? ` ${actionType}` : ""}${p.DeviceName ? ` on ${p.DeviceName}` : ""}${what ? `: ${what}` : ""}`.slice(0, 600),
    // For a logon the remote end is where the logon came FROM. For a network
    // event the ActionType says which end connected (defenderNetworkEnds):
    // outbound, the device is the source; InboundConnectionAccepted, the remote.
    sourceIp: safeIp(isLogon ? (p.RemoteIP ?? p.IPAddress) : (net.src ?? p.SenderIPv4 ?? p.IPAddress)),
    destinationIp: safeIp(isLogon ? undefined : net.dst),
    port: safePort(isLogon ? undefined : net.port),
    protocol: table === "DeviceNetworkEvents" ? safeProto(String(p.Protocol ?? "").replace(/^(Tcp|Udp|Icmp).*$/i, "$1").toLowerCase() || undefined) : undefined,
    user: safeUser(account),
    hostname: s(p.DeviceName, 255),
    action: isLogon ? (failed ? "login_failed" : /Success/i.test(actionType ?? "") ? "login" : actionType)
      : blocked && !actionType ? "block" : actionType,
    fields: {
      table,
      ...(isLogon && actionType ? { outcome: failed ? "failure" : "success" } : {}),
      ...(s(p.FileName) ? { processName: s(p.FileName, 255)! } : {}),
      ...(s(p.ProcessCommandLine) ? { commandLine: s(p.ProcessCommandLine, 1000)! } : {}),
      ...(s(p.InitiatingProcessFileName) ? { parentProcessName: s(p.InitiatingProcessFileName, 255)! } : {}),
      ...(s(p.InitiatingProcessCommandLine) ? { parentCommandLine: s(p.InitiatingProcessCommandLine, 1000)! } : {}),
      ...(s(p.FolderPath) ? { filePath: s(p.FolderPath, 400)! } : {}),
      ...(s(p.SHA256) ? { sha256: s(p.SHA256, 64)! } : {}),
      ...(s(p.RemoteUrl) ? { url: s(p.RemoteUrl, 400)! } : {}),
      ...(s(p.LogonType) ? { logonType: s(p.LogonType, 32)! } : {}),
      ...(s(p.RegistryKey) ? { registryKey: s(p.RegistryKey, 400)! } : {}),
      ...(s(p.AlertId) ? { alertId: s(p.AlertId, 96)! } : {}),
      ...(s(p.AttackTechniques) ? { mitreTechniques: s(p.AttackTechniques, 300)! } : {}),
      ...(s(p.DeviceId) ? { deviceId: s(p.DeviceId, 64)! } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "ms-defender-endpoint",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// HashiCorp Nomad audit device (Enterprise) — one JSON event per API request:
//   { "event_type":"audit", "payload": { "stage":"OperationComplete",
//     "auth": { "accessor_id", "name" }, "request": { "operation", "endpoint",
//     "namespace": {"id"}, "request_meta": {"remote_address"} },
//     "response": { "status_code" } } }
// The document does not contain the word "nomad". It carries
// `"event_type":"audit"`, which the Suricata IDS Audit reader accepted on its
// own — so every Nomad API call was filed as an IDS event from a product that
// has no such event type, with the token, the endpoint and the caller dropped.
// ══════════════════════════════════════════════════════════════════════════════
export function parseNomadAuditEvent(obj: any): NormalizedLog | null {
  const pl = obj?.payload;
  if (obj?.event_type !== "audit" || !pl || typeof pl !== "object") return null;
  const req = pl.request;
  if (!req || typeof req !== "object" || typeof req.endpoint !== "string" || !req.request_meta) return null;
  const status = Number(pl.response?.status_code);
  const failed = Number.isFinite(status) && status >= 400;
  const remote = String(req.request_meta?.remote_address ?? "").replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
  const node = String(req.node_meta?.ip ?? "").replace(/:\d+$/, "");
  const op = String(req.operation ?? "");
  return {
    timestamp: (pl.timestamp || obj.created_at) ? vendorTime(pl.timestamp || obj.created_at) : new Date(),
    source: "nomad",
    level: failed ? "warn" : /^(PUT|POST|DELETE)$/i.test(op) && /\/acl\/|\/operator\/|\/sentinel\//.test(req.endpoint) ? "warn" : "info",
    category: "audit",
    message: `Nomad ${op} ${req.endpoint}${Number.isFinite(status) ? ` → ${status}` : ""}${pl.auth?.name ? ` token=${pl.auth.name}` : ""}`.slice(0, 400),
    sourceIp: safeIp(remote),
    destinationIp: safeIp(node),
    user: safeUser(pl.auth?.name),
    action: `${op} ${req.endpoint}`.trim().slice(0, 200),
    fields: {
      ...(Number.isFinite(status) ? { httpStatus: status, outcome: failed ? "failure" : "success" } : {}),
      ...(pl.stage ? { stage: String(pl.stage).slice(0, 32) } : {}),
      ...(req.namespace?.id ? { namespace: String(req.namespace.id).slice(0, 128) } : {}),
      ...(pl.auth?.accessor_id ? { tokenAccessor: String(pl.auth.accessor_id).slice(0, 64) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "nomad",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft Intune (MDM / Endpoint Management)
//    { "auditEventType": "...", "actorUserPrincipalName": "...", "activityResult": "Success" }
// ══════════════════════════════════════════════════════════════════════════════
export function parseMicrosoftIntune(obj: any): NormalizedLog | null {
  if (!obj?.auditEventType || !obj?.activityResult) return null;
  if (!obj?.actorUserPrincipalName && !obj?.actorUserId) return null;
  const isFailure = /fail|error/i.test(obj.activityResult);
  const resource = (obj.resources || [])[0] || {};
  return {
    timestamp: obj.activityDateTime ? vendorTime(obj.activityDateTime) : new Date(),
    source: "microsoft-intune",
    level: isFailure ? "warn" : "info",
    category: "mdm",
    message: `${obj.auditEventType}: ${obj.activityType || ""} result=${obj.activityResult} device=${resource.displayName || ""}`,
    user: safeUser(obj.actorUserPrincipalName),
    action: (obj.activityType || "").toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "microsoft-intune",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Jamf Pro (macOS MDM)
//    { "component": "JAMF_MDM", "action": "PolicyCompleted", "computer": {}, "user": {} }
// ══════════════════════════════════════════════════════════════════════════════
export function parseJamf(obj: any): NormalizedLog | null {
  if (!obj?.component || !obj?.action) return null;
  if (!obj?.computer && !obj?.device && !obj?.username) return null;
  if (!/jamf|JAMF|MDM/i.test(obj.component)) return null;
  // Jamf sends `computer` as an OBJECT on the MDM webhook and as a bare device
  // NAME on several report exports. Only the object form was read, so the
  // string form left the hostname column empty — on an MDM feed, where the
  // device is the entire subject of the record.
  const deviceName = typeof obj.computer === "string" ? obj.computer
    : typeof obj.device === "string" ? obj.device : undefined;
  const device = (typeof obj.computer === "object" && obj.computer)
    || (typeof obj.device === "object" && obj.device) || {};
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "jamf-pro",
    level: /fail|error|remove|wipe/i.test(obj.action) ? "warn" : "info",
    category: "mdm",
    message: [obj.action,
               device.name || device.serialNumber || deviceName
                 ? `device=${device.name || device.serialNumber || deviceName}` : "",
               obj.user?.username || obj.username
                 ? `user=${obj.user?.username || obj.username}` : ""].filter(Boolean).join(" "),
    user: safeUser(obj.user?.username || obj.username),
    action: (obj.action || "").toLowerCase(),
    hostname: device.name ?? device.serialNumber ?? deviceName,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "jamf",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Kong API Gateway (JSON access log)
//    { "client_ip": "...", "request": { "method": "...", "url": "..." }, "response": { "status": 200 } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseKongGateway(obj: any): NormalizedLog | null {
  // Kong's http-log plugin emits `request.uri`; only `request.url` was accepted,
  // so a 401 on /api/v1/keys — an unauthenticated attempt at a key-management
  // endpoint — reached no parser at all.
  if (!(obj?.request?.url || obj?.request?.uri) || !obj?.response?.status
      || !(obj?.service?.name || obj?.route?.id)) return null;
  const status = parseInt(obj.response.status);
  return {
    timestamp: obj.started_at ? vendorTime(obj.started_at) : new Date(),
    source: "kong",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "webserver",
    message: [`${obj.request.method || "GET"}`,
              `${obj.request.url ?? obj.request.uri ?? ""}`,
              `→ ${status}`,
              obj.service?.name ? `service=${obj.service.name}` : "",
              obj.consumer?.username ? `consumer=${obj.consumer.username}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.client_ip),
    protocol: "http",
    action: status >= 400 ? "deny" : "allow",
    user: safeUser(obj.authenticated_entity?.id),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "kong",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Bitdefender GravityZone (endpoint protection)
//    { "module": "antimalware|atc|firewall", "computer_name": "...", "threat_name": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseBitdefender(obj: any): NormalizedLog | null {
  if (!obj?.computer_name || !obj?.module) return null;
  // 'hd' is GravityZone's short module code for HyperDetect;
  // network-attack-defense is the network attack module.
  // GravityZone's event push service names its modules by short code: `av`
  // (Antimalware), `avc` (Advanced Threat Control), `fw`, `aph` (Antiphishing),
  // `dp` (Data Protection), `hd` (HyperDetect), `uc` (User Control). Only the
  // long names were listed, so the antimalware event — the one every customer
  // forwards — was left to the generic JSON reader.
  if (!/antimalware|atc|firewall|anti-exploit|patch|encryption|control|network-attack|hyperdetect|ransomware|sandbox|^(?:hd|av|avc|fw|aph|dp|uc)$/i.test(obj.module)) return null;
  const threat = obj.threat_name || obj.malware_name || obj.detection_name || obj.attack_type || obj.file_path || "";
  const action = obj.final_status || obj.action_taken || obj.action || obj.status || "detected";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "bitdefender",
    level: /blocked|quarantined|deleted/i.test(action) ? "warn" : "error",
    category: "malware",
    // WHAT was quarantined. The family and the host were named and the file was
    // not, so "Gen:Variant.Ursu.774411 on GZ-EP-27" gave an analyst nothing to
    // look at and no message-keyed rule could see the path — Downloads versus
    // System32 being most of what an AV detection is about.
    message: [`[${obj.module}] ${threat}`,
              `on ${obj.computer_name}`,
              // `path=`, not `file=`: with `file=` the segment landed directly
              // after the hostname, and "GZ-EP-91 file" satisfies the
              // `\d{2,}\s*files?` clause of the Ransomware Mass Rename rule —
              // manufacturing a match out of a hostname suffix. Same spelling
              // as the Cisco AMP path segment either way.
              obj.file_path ? `path=${String(obj.file_path).slice(0, 300)}` : "",
              `action=${action}`].filter(Boolean).join(" "),
    // The push service sends `user` as an object: {name, sid}.
    user: safeUser(obj.user_name || (obj.user && typeof obj.user === "object" ? obj.user.name : obj.user)),
    hostname: obj.computer_name,
    // Network Attack Defense records the offending peer in attacker_ip;
    // endpoint modules only know the device's own address.
    sourceIp: safeIp(obj.attacker_ip || obj.computer_ip),
    action: action.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "bitdefender",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Vectra AI NDR
//    { "type": "detection|threat_intelligence|audit", "src_ip": "...", "threat": N, "certainty": N }
// ══════════════════════════════════════════════════════════════════════════════
export function parseVectra(obj: any): NormalizedLog | null {
  if (!obj?.threat || obj?.certainty === undefined) return null;
  // The Detect v2 detection object has no top-level `src_ip` at all — the
  // source is nested under `src_host: { id, ip, name }`, and `dst_ips` is an
  // array beside it. Requiring the flat spellings meant the documented shape
  // was declined here and by the sibling parser both, so a COMMAND & CONTROL
  // detection at threat 88 / certainty 92 reached the generic JSON handler and
  // sat at `info` with neither endpoint.
  if (!obj?.src_ip && !obj?.host_ip && !obj?.dst_ip
      && !obj?.src_host?.ip && !obj?.src_host?.name) return null;
  if (!obj?.detection_type && !obj?.type) return null;
  const threat = parseInt(obj.threat) || 0;
  const certainty = parseInt(obj.certainty) || 0;
  // The Detect v2 detection object exposes destinations ONLY under
  // grouped_details[].dst_ips / dst_ports — there is no top-level dst_ip. For the
  // detection classes where Vectra matters most (Hidden HTTPS/DNS Tunnel,
  // External Remote Access, Data Smuggler, Suspicious Admin) that external
  // destination IS the pivot IOC, and it landed in no structured field and did
  // not even appear in the message text, so a regex fallback could not recover it
  // either. Bytes sent/received — the exfiltration-volume signal — went with it.
  const gd = Array.isArray(obj.grouped_details) ? obj.grouped_details : [];
  const dstIp = obj.dst_ip
    ?? gd.map((g: any) => Array.isArray(g?.dst_ips) ? g.dst_ips[0] : g?.dst_ip).find(Boolean);
  const dstPort = obj.dst_port
    ?? gd.map((g: any) => Array.isArray(g?.dst_ports) ? g.dst_ports[0] : g?.dst_port).find((p: any) => p != null);
  // `dst_ips` also sits at the top level and under `summary` on the v2 object,
  // not only inside grouped_details.
  const topDst: string[] = Array.isArray(obj.dst_ips) ? obj.dst_ips
    : Array.isArray(obj.summary?.dst_ips) ? obj.summary.dst_ips : [];
  const allDst = Array.from(new Set([
    ...gd.flatMap((g: any) => Array.isArray(g?.dst_ips) ? g.dst_ips : []),
    ...topDst,
  ])).slice(0, 8);
  const srcIpV2 = obj.src_ip || obj.host_ip || obj.src_host?.ip;
  const sent = gd.reduce((a: number, g: any) => a + (Number(g?.bytes_sent) || 0), 0);
  const recv = gd.reduce((a: number, g: any) => a + (Number(g?.bytes_received) || 0), 0);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "vectra-ai",
    level: threat >= 70 || certainty >= 70 ? "error" : threat >= 40 ? "warn" : "info",
    category: "network_detection",
    message: [`[T:${threat}/C:${certainty}]`,
              String(obj.detection_type || obj.type),
              srcIpV2 ? `src=${srcIpV2}` : "",
              `dst=${allDst.length ? allDst.join(",") : (dstIp ?? "")}`,
              dstPort != null ? `dport=${dstPort}` : "",
              obj.src_host?.name ? `host=${obj.src_host.name}` : "",
              sent ? `bytes_sent=${sent}` : "",
              recv ? `bytes_received=${recv}` : ""].filter(Boolean).join(" ").substring(0, 500),
    sourceIp: safeIp(srcIpV2),
    destinationIp: safeIp(dstIp ?? topDst[0]),
    port: safePort(dstPort),
    hostname: obj.src_host?.name,
    // The account, when Vectra attributes the detection to one rather than to a
    // host, is the principal — and it was never read.
    user: safeUser(obj.src_account?.name ?? obj.account_name),
    fields: {
      threatScore: threat,
      certaintyScore: certainty,
      ...(obj.detection_category ? { category: String(obj.detection_category).slice(0, 64) } : {}),
      ...(obj.state ? { disposition: String(obj.state).slice(0, 32) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "vectra",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Lacework CSPM / Cloud Security
//    { "ALERT_ID": "...", "SEVERITY": N, "ALERT_TYPE": "...", "SOURCE": "CloudTrailCns" }
// ══════════════════════════════════════════════════════════════════════════════
export function parseLacework(obj: any): NormalizedLog | null {
  if (!obj?.ALERT_ID || !obj?.ALERT_TYPE || obj?.SEVERITY === undefined) return null;
  const sev = parseInt(obj.SEVERITY) || 0;
  return {
    timestamp: obj.START_TIME ? vendorTime(obj.START_TIME) : new Date(),
    source: "lacework",
    level: sev >= 9 ? "error" : sev >= 7 ? "warn" : "info",
    category: "cloud_security",
    message: `[sev:${sev}] ${obj.ALERT_TYPE}: ${obj.ALERT_NAME || ""} account=${obj.ACCOUNT || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "lacework",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Aqua Security / Trivy (container/image scanning)
//    { "image": "...", "vulnerability_id": "...", "severity": "CRITICAL|HIGH|..." }
//    OR Aqua runtime: { "type": "alert", "category": "drift", "container_id": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseAqua(obj: any): NormalizedLog | null {
  if (obj?.vulnerability_id && obj?.severity && (obj?.image || obj?.artifact)) {
    const sev = String(obj.severity).toUpperCase();
    return {
      timestamp: obj.first_found ? vendorTime(obj.first_found) : new Date(),
      source: "aqua-security",
      level: /CRITICAL|HIGH/.test(sev) ? "error" : /MEDIUM/.test(sev) ? "warn" : "info",
      category: "vulnerability",
      message: `[${sev}] ${obj.vulnerability_id} in ${obj.image || obj.artifact}: ${obj.title || obj.description || ""}`,
      // The scanned image is the ONLY dimension a container-vulnerability feed
      // can be grouped or deduplicated by, and it was message-only. It is filed
      // as `application`, not `process`: an image is not a running process, and
      // a rule that treats it as one would never match a real execution event.
      // Stump Industries, LLC
      application: String(obj.image || obj.artifact) || undefined,
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "aqua",
    };
  }
  if (obj?.type === "alert" && obj?.category && obj?.container_id) {
    return {
      timestamp: obj.time ? vendorTime(obj.time) : new Date(),
      source: "aqua-security",
      level: /block|denied|critical/i.test(obj.action || "") ? "error" : "warn",
      category: "container_security",
      message: `[${obj.category}] ${obj.message || ""} container=${obj.container_id} image=${obj.image || ""}`,
      sourceIp: safeIp(obj.host_ip),
      hostname: obj.host,
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "aqua",
    };
  }
  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// Snyk (code/dependency/container vulnerability scanning)
//    { "type": "vulnerability", "id": "SNYK-...", "severity": "critical|high|...", "packageName": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSnyk(obj: any): NormalizedLog | null {
  if (!obj?.id || !String(obj.id).startsWith("SNYK-")) return null;
  if (!obj?.severity || !obj?.packageName) return null;
  const sev = String(obj.severity).toLowerCase();
  return {
    timestamp: obj.disclosureTime ? vendorTime(obj.disclosureTime) : new Date(),
    source: "snyk",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "vulnerability",
    message: `[${sev}] ${obj.id} in ${obj.packageName}@${obj.version || ""}: ${obj.title || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "snyk",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Tanium (endpoint management / Threat Response)
//    { "event_type": "...", "computer_name": "...", "user_name": "...", "intel_type": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseTanium(obj: any): NormalizedLog | null {
  if (!obj?.computer_name || !obj?.event_type) return null;
  if (!obj?.intel_type && !obj?.finding_type && !obj?.event_category) return null;
  const category = obj.intel_type || obj.finding_type || obj.event_category || "endpoint";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "tanium",
    level: /high|critical|malware|threat/i.test(obj.severity || obj.event_type) ? "error" : "warn",
    category: "endpoint",
    message: `[${obj.event_type}] ${category} host=${obj.computer_name} user=${obj.user_name || ""}`,
    user: safeUser(obj.user_name),
    hostname: obj.computer_name,
    sourceIp: safeIp(obj.src_address),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "tanium",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Illumio Adaptive Security Platform (microsegmentation)
//    { "pce_fqdn": "...", "event_type": "...", "severity": "...", "src": { "ip": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseIllumio(obj: any): NormalizedLog | null {
  // `pce_fqdn` appears on the SIEM-export shape only. Illumio's auditable-events
  // API — the one a webhook or a poller receives — identifies itself with an
  // `href` under `/orgs/`, and carries the actor in `created_by.user.username`.
  // Requiring the export-only field meant a segmentation-POLICY change reached
  // no Illumio parser at all: the rule set that was edited, who edited it and
  // from where were all dropped on the control plane for the estate's
  // east-west enforcement.
  const isApiEvent = typeof obj?.href === "string" && /^\/orgs\//.test(obj.href);
  if ((!obj?.pce_fqdn && !isApiEvent) || !obj?.event_type) return null;
  const isBlocked = /blocked|violation|deny/i.test(obj.event_type + (typeof obj.action === "string" ? obj.action : ""));
  // A change to the security policy is not traffic; it is who changed the rules.
  const isPolicyChange = /^sec_policy\./.test(String(obj.event_type));
  const apiActor = obj?.created_by?.user?.username ?? obj?.created_by?.agent?.hostname
    ?? obj?.created_by?.system;
  const ruleSet = Array.isArray(obj?.resource_changes)
    ? obj.resource_changes.map((c: any) => c?.resource?.rule_set?.name).filter((n: any) => typeof n === "string")[0]
    : undefined;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "illumio",
    level: isBlocked || isPolicyChange ? "warn" : "info",
    category: "microsegmentation",
    message: isApiEvent
      ? [obj.event_type,
         apiActor ? `by ${apiActor}` : "",
         ruleSet ? `rule_set=${ruleSet}` : "",
         obj.status ? `status=${obj.status}` : "",
         obj.action?.api_method && obj.action?.api_endpoint
           ? `${obj.action.api_method} ${obj.action.api_endpoint}` : "",
         obj.action?.src_ip ? `from=${obj.action.src_ip}` : ""].filter(Boolean).join(" ")
      : [obj.event_type,
         obj.src?.ip && obj.dst?.ip ? `src=${obj.src.ip} dst=${obj.dst.ip}` : "",
         obj.network_traffic?.proto ? `proto=${obj.network_traffic.proto}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.src?.ip ?? obj?.action?.src_ip),
    destinationIp: safeIp(obj.dst?.ip),
    protocol: safeProto(obj.network_traffic?.proto),
    user: safeUser(apiActor),
    // On the API shape `action` is an OBJECT (the HTTP call), not a verdict —
    // handing it to a string field would have written "[object Object]" into
    // the outcome column.
    action: typeof obj.action === "string" ? obj.action
      : isApiEvent ? (isPolicyChange ? "modify" : undefined)
      : (isBlocked ? "deny" : "allow"),
    fields: {
      ...(ruleSet ? { policyName: String(ruleSet).slice(0, 128) } : {}),
      ...(obj.status ? { outcome: String(obj.status) === "success" ? "success" : "failure" } : {}),
      ...(obj?.action?.api_endpoint ? { requestUrl: String(obj.action.api_endpoint).slice(0, 300) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "illumio",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// SailPoint IdentityNow / IIQ
//    { "type": "audit", "action": "...", "target": { "name": "..." }, "created": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSailPoint(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.created) return null;
  if (!obj?.target?.name && !obj?.actor?.name) return null;
  if (!obj?.source && !/sailpoint|identitynow|iiq/i.test(JSON.stringify(obj).substring(0, 200))) return null;
  return {
    timestamp: vendorTime(obj.created),
    source: "sailpoint",
    level: /failed|denied|error|violation/i.test(obj.action) ? "warn" : "info",
    category: "iam",
    message: `${obj.action}: ${obj.target?.name || ""} by ${obj.actor?.name || "system"}`,
    user: safeUser(obj.actor?.name),
    action: obj.action.toLowerCase(),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sailpoint",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Corelight Sensor (Zeek-derived JSON, network traffic)
//    { "_path": "conn|dns|http|ssl|files|notice", "_system_name": "...", "uid": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCorelight(obj: any): NormalizedLog | null {
  // _system_name is a Corelight sensor addition; open-source Zeek's own JSON
  // notice.log carries only _path/uid, so the alert-bearing log type was
  // excluded from its own parser. `_path === "notice"` together with a `note`
  // is unmistakably Zeek and claimed by nothing else.
  if (!obj?._path || !obj?.uid) return null;
  if (!obj?._system_name && !(obj._path === "notice" && obj.note)) return null;
  const path = obj._path;
  // notice.log does not use the id.orig_h/id.resp_h connection tuple — Zeek
  // flattens the endpoints to `src`/`dst` there, so the alert-bearing records
  // came out with no source and no destination at all.
  const srcIp = obj.id?.orig_h || obj["id.orig_h"] || obj.src_ip || obj.src;
  const dstIp = obj.id?.resp_h || obj["id.resp_h"] || obj.dst_ip || obj.dst;
  const isAlert = path === "notice" || /conn_closed|failed/i.test(obj.conn_state || "");
  return {
    timestamp: obj.ts ? vendorTime(parseFloat(obj.ts) * 1000) : new Date(),
    source: "corelight",
    level: isAlert ? "warn" : "info",
    category: "network_detection",
    // notice.log IS the alert-bearing Zeek/Corelight log type — Intel::Notice,
    // Scan::Port_Scan, SSL::Invalid_Server_Cert, TeamCymru…::Match,
    // Traceroute::Detected — and the template referenced neither `note` (the
    // notice NAME) nor `msg` (the description, which carries the intel indicator
    // that actually hit). Every notice therefore produced the same message text,
    // so no rule, dedup key or triage query could tell one from another.
    // Zeek's per-log-type payload is where the detection value lives, and none of
    // it reached the message. An `ssl` record came out as
    // "[ssl] 10.4.2.15 -> 45.77.12.9 proto=" — dropping the JA3 hash (the TLS
    // client fingerprint malware families are tracked by), the SNI (the C2 domain
    // the connection actually asked for) and validation_status ("self signed
    // certificate", the classic C2 indicator). A `dns` record dropped the query,
    // an `http` record the host and URI, and `files` the hash and filename.
    message: [`[${path}]`,
              obj.note ? String(obj.note) : "",
              `${srcIp || ""} -> ${dstIp || ""}`,
              // …and this one entry was NOT conditional like its neighbours, so a
              // Zeek notice — which carries no transport proto — rendered a bare
              // `proto=` in the middle of an otherwise composed message.
              obj.proto ? `proto=${obj.proto}` : "",
              obj.service ? String(obj.service) : "",
              // ssl / x509
              obj.server_name ? `sni=${String(obj.server_name).slice(0, 253)}` : "",
              obj.ja3 ? `ja3=${String(obj.ja3).slice(0, 64)}` : "",
              obj.ja3s ? `ja3s=${String(obj.ja3s).slice(0, 64)}` : "",
              obj.validation_status ? `validation=${String(obj.validation_status).slice(0, 120)}` : "",
              obj.issuer ? `issuer=${String(obj.issuer).slice(0, 200)}` : "",
              // dns
              obj.query ? `query=${String(obj.query).slice(0, 253)}` : "",
              obj.qtype_name ? `qtype=${String(obj.qtype_name).slice(0, 16)}` : "",
              obj.rcode_name ? `rcode=${String(obj.rcode_name).slice(0, 16)}` : "",
              // http
              obj.host ? `host=${String(obj.host).slice(0, 253)}` : "",
              obj.uri ? `uri=${String(obj.uri).slice(0, 300)}` : "",
              obj.method ? `method=${String(obj.method).slice(0, 12)}` : "",
              obj.status_code !== undefined ? `status=${obj.status_code}` : "",
              obj.user_agent ? `ua=${String(obj.user_agent).slice(0, 200)}` : "",
              // files
              obj.filename ? `filename=${String(obj.filename).slice(0, 255)}` : "",
              obj.md5 ? `md5=${String(obj.md5)}` : "",
              obj.sha256 ? `sha256=${String(obj.sha256)}` : "",
              obj.mime_type ? `mime=${String(obj.mime_type).slice(0, 100)}` : "",
              obj.msg ? `msg=${String(obj.msg).slice(0, 300)}` : "",
              obj.sub ? `sub=${String(obj.sub).slice(0, 200)}` : ""].filter(Boolean).join(" ").substring(0, 700),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(obj.id?.resp_p || obj["id.resp_p"] || obj.p),
    protocol: safeProto(obj.proto),
    // conn records: conn_state (SF/REJ/…) is the connection outcome;
    // notice records list the responses taken in actions[]. But Zeek populates
    // actions[] with the constant Notice::ACTION_LOG on essentially EVERY notice,
    // so putting it ahead of `note` made the notice name unreachable in practice
    // and collapsed every alert to the same action value. On a notice the name is
    // the identity; ACTION_LOG is only meaningful when there is nothing better.
    action: obj.conn_state
      || (path === "notice" ? obj.note : undefined)
      || (Array.isArray(obj.actions) ? obj.actions[0] : undefined)
      || obj.note,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "corelight",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Secureworks Taegis XDR
//    { "alert_type": "...", "severity": "...", "sensor_types": [...], "entities": [...] }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSecureworks(obj: any): NormalizedLog | null {
  if (!obj?.alert_type || !obj?.sensor_types) return null;
  if (!Array.isArray(obj.sensor_types)) return null;
  const sev = String(obj.severity || "medium").toLowerCase();
  const srcIp = (obj.entities || []).find((e: any) => e.type === "ip_address")?.value;
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "secureworks",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "threat_detection",
    message: `[${sev}] ${obj.alert_type}: ${obj.title || obj.description || ""}`,
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "secureworks",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Exabeam SIEM / Analytics
//    { "eventType": "...", "user": "...", "riskScore": N, "sessionId": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseExabeam(obj: any): NormalizedLog | null {
  if (!obj?.eventType || obj?.riskScore === undefined) return null;
  if (!obj?.sessionId && !obj?.user) return null;
  const risk = parseInt(obj.riskScore) || 0;
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "exabeam",
    level: risk >= 70 ? "error" : risk >= 40 ? "warn" : "info",
    category: "ueba",
    message: `[risk:${risk}] ${obj.eventType} user=${obj.user || ""} session=${obj.sessionId || ""}`,
    sourceIp: safeIp(obj.sourceIp || obj.src_ip),
    user: safeUser(obj.user),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "exabeam",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Stamus Networks Security Suite (IDS/NDR)
//    { "alert": { "signature": "...", "severity": N, "category": "..." }, "src_ip": "...", "proto": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseStamus(obj: any): NormalizedLog | null {
  if (!obj?.alert?.signature || !obj?.src_ip || !obj?.event_type) return null;
  if (!obj?.dest_ip && !obj?.proto) return null;
  if (obj.event_type !== "alert") return null;
  const sev = parseInt(obj.alert.severity) || 3;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "stamus-networks",
    level: sev <= 1 ? "error" : sev <= 2 ? "warn" : "info",
    category: "network_detection",
    message: `[sev:${sev}] ${obj.alert.signature} (${obj.alert.category}) ${obj.src_ip}:${obj.src_port || ""} -> ${obj.dest_ip || ""}:${obj.dest_port || ""}`,
    sourceIp: safeIp(obj.src_ip),
    destinationIp: safeIp(obj.dest_ip),
    port: safePort(obj.dest_port),
    protocol: safeProto(obj.proto),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "stamus",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Falco (JSON format — commonly used with Falcosidekick or k8s output)
//    { "rule": "...", "priority": "Critical|Error|Warning|...", "output": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseFalcoJson(obj: any): NormalizedLog | null {
  if (!obj?.rule || !obj?.priority || !obj?.output) return null;
  if (!obj?.output_fields && !obj?.time) return null;
  const fields = obj.output_fields || {};
  // Falco's k8saudit plugin — the primary Kubernetes runtime detection source
  // (Create Privileged Pod, Attach/Exec Pod, K8s Secret Get, ClusterRole With
  // Wildcard Created) — names its actor under `ka.*`, and none of it was read.
  // Every one of those alerts was stored as "a privileged pod was created
  // somewhere by someone": it could not be pivoted to an identity, joined to
  // the audit trail, or scoped to a namespace.
  const kaUser = fields["ka.user.name"];
  const ns = fields["k8s.ns.name"] ?? fields["ka.target.namespace"];
  const pod = fields["k8s.pod.name"] ?? (fields["ka.target.resource"] === "pods" ? fields["ka.target.name"] : undefined);
  const containerName = fields["container.name"];
  const containerId = fields["container.id"];
  const cmdline = fields["proc.cmdline"];
  const procName = fields["proc.name"];
  // fd.sip is the LOCAL socket address and fd.rip/fd.sip's peer is the REMOTE
  // one. Reading fd.rip into sourceIp inverted an outbound connection: the C2
  // address was stored as the source of the event, so a hunt for "who talked to
  // this IP" found nothing and the container's own address was never recorded.
  // Falco's C2 / unexpected-outbound rules are the container network-detection
  // workhorse, and threat-intel enrichment and egress correlation key on
  // destinationIp — which was never populated at all.
  const isOutbound = /connect/i.test(String(fields["evt.type"] ?? ""));
  const localIp = fields["fd.sip"] ?? fields["fd.cip"];
  const remoteIp = fields["fd.rip"] ?? fields["fd.sip"];
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "falco",
    level: normalizeLevel(obj.priority),
    category: "container_security",
    message: [`[${obj.rule}] ${(obj.output || "").substring(0, 250)}`,
              kaUser ? `actor=${kaUser}` : "",
              ns ? `ns=${ns}` : "",
              pod ? `pod=${pod}` : "",
              containerName ? `container=${containerName}` : "",
              fields["ka.verb"] ? `verb=${fields["ka.verb"]}` : "",
              fields["ka.target.resource"] ? `resource=${fields["ka.target.resource"]}` : "",
              cmdline ? `cmdline=${String(cmdline).slice(0, 300)}` : ""].filter(Boolean).join(" ").substring(0, 600),
    sourceIp: safeIp(isOutbound ? localIp : (fields["fd.cip"] ?? fields["ka.source_ip"] ?? localIp)),
    destinationIp: safeIp(isOutbound ? remoteIp : undefined),
    port: safePort(isOutbound ? fields["fd.rport"] : undefined),
    protocol: safeProto(fields["fd.proto"]),
    // The k8saudit actor is an identity as much as a syscall user is; without it
    // the highest-value k8s alerts had no principal at all.
    user: safeUser(fields["user.name"] || fields["proc.loginname"] || kaUser),
    // hostname was set to the CONTAINER name, so asset correlation and UEBA bound
    // the alert to a host that does not exist and per-node baselining was wrong.
    // The node is k8s.node.name, or the envelope hostname the Falco agent stamps.
    hostname: fields["k8s.node.name"] || obj.hostname || containerName,
    fields: {
      ...(cmdline ? { commandLine: String(cmdline).slice(0, 500) } : {}),
      ...(procName ? { processName: String(procName).slice(0, 300) } : {}),
      ...(containerId ? { containerId: String(containerId).slice(0, 128) } : {}),
      ...(containerName ? { containerName: String(containerName).slice(0, 128) } : {}),
      ...(ns ? { namespace: String(ns).slice(0, 128) } : {}),
      ...(pod ? { podName: String(pod).slice(0, 253) } : {}),
      ...(kaUser ? { targetUser: String(kaUser).slice(0, 128) } : {}),
      ...(Array.isArray(obj.tags)
        ? ((t: any) => (t ? { mitreTechniqueId: String(t) } : {}))(
            obj.tags.find((x: any) => /^T\d{4}(?:\.\d{3})?$/.test(String(x))))
        : {}) as Record<string, string>,
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "falco",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Sysdig Secure (container security / cloud detection)
//    { "type": "policy_event", "policyName": "...", "severity": N, "containerId": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSysdig(obj: any): NormalizedLog | null {
  if (!obj?.policyName || obj?.severity === undefined) return null;
  if (!obj?.containerId && !obj?.hostName) return null;
  const sev = parseInt(obj.severity) || 5;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "sysdig",
    level: sev <= 2 ? "error" : sev <= 4 ? "warn" : "info",
    category: "container_security",
    message: `[${obj.policyName}] ${obj.output || obj.ruleName || ""} container=${obj.containerId || ""} host=${obj.hostName || ""}`,
    hostname: obj.hostName,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sysdig",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Twistlock / Prisma Cloud Compute (container workload protection)
//    { "type": "incident", "category": "runtime", "severity": "...", "attackTechniques": [...] }
// ══════════════════════════════════════════════════════════════════════════════
export function parseTwistlock(obj: any): NormalizedLog | null {
  if (!obj?.category || !obj?.attackTechniques) return null;
  if (!Array.isArray(obj.attackTechniques)) return null;
  const sev = String(obj.severity || "medium").toLowerCase();
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "twistlock",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "container_security",
    // obj.msg is PROSE ("nc spawned a shell with a socket attached to…"); the
    // literal command line lives in audits[].command. For a reverseShell
    // incident that command is the single most actionable field in the record,
    // and a rule matching on process arguments had nothing to match.
    message: `[${sev}] ${obj.category}: ${obj.type || ""} ${obj.msg || ""}${_twistlockCommand(obj) ? ` command=${_twistlockCommand(obj)}` : ""} techniques=${obj.attackTechniques.join(",")}`,
    hostname: obj.hostname,
    // The audit entry that triggered the incident names the account (`root`)
    // and the binary; both were dropped, so "which container ran a reverse
    // shell as root" needed a substring search of the message. The peer address
    // in the command is where the shell CONNECTED OUT to — a destination, and
    // the only network indicator this record carries.
    // Stump Industries, LLC
    user: safeUser(_twistlockAudit(obj)?.user),
    destinationIp: _twistlockPeerIp(obj),
    application: typeof obj.imageName === "string" ? obj.imageName : undefined,
    action: typeof _twistlockAudit(obj)?.effect === "string" ? _twistlockAudit(obj).effect : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "twistlock",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// OPA / Gatekeeper policy violations
//    { "decision_id": "...", "input": {...}, "result": {...}, "msg": "..." }
//    Gatekeeper audit: { "apiVersion": "...", "violatingResource": { "kind": "..." } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseOPAGatekeeper(obj: any): NormalizedLog | null {
  if (obj?.decision_id && obj?.input && obj?.result !== undefined) {
    const allowed = obj.result === true || obj.result?.allow === true;
    return {
      timestamp: new Date(),
      source: "opa",
      level: allowed ? "info" : "warn",
      category: "policy",
      message: `OPA decision=${allowed ? "allow" : "deny"} id=${obj.decision_id}`,
      // allow/deny is the ENTIRE content of a policy decision and was rendered
      // into text only, so an admission-control feed could not be filtered to
      // the denials. Stump Industries, LLC
      action: allowed ? "allow" : "deny",
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "opa",
    };
  }
  if (obj?.violatingResource?.kind && obj?.constraint) {
    return {
      timestamp: new Date(),
      source: "gatekeeper",
      level: "warn",
      category: "policy",
      message: `Gatekeeper violation: ${obj.constraint} resource=${obj.violatingResource.kind}/${obj.violatingResource.name || ""}`,
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "opa",
    };
  }
  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// Salesforce Event Monitoring
//    { "EVENT_TYPE": "Login|ApiUsage|Report|...", "USER_ID": "...", "CLIENT_IP": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSalesforce(obj: any): NormalizedLog | null {
  if (!obj?.EVENT_TYPE || !obj?.USER_ID) return null;
  if (!obj?.CLIENT_IP && !obj?.SESSION_KEY) return null;
  // Salesforce's SUCCESS value is the string "LOGIN_NO_ERROR" — which contains
  // "ERROR". A substring test therefore classified every SUCCESSFUL login as a
  // failure, so success and failure were both warn/deny and neither a successful
  // login nor a failed one could be told from the other. Match the explicit
  // success sentinels first.
  const sfStatus = String(obj.LOGIN_STATUS || obj.STATUS || "");
  const isSuccess = /^(?:LOGIN_NO_ERROR|SUCCESS|OK)$/i.test(sfStatus.trim());
  const isFailure = !isSuccess && /fail|error|denied|invalid|lock/i.test(sfStatus);
  // A ReportExport/DataExport pulling six figures of rows is the Salesforce
  // exfil shape; it carried no status and filed at info.
  // `ROWS_PROCESSED` is the Bulk API's spelling; a ReportExport carries
  // `NUMBER_OF_ROWS`. Reading only the first meant the row threshold never
  // fired on report exports at all, so 42,100 contacts leaving in one export
  // was filed at `info` — the single event this test exists to catch.
  const bulkRows = Number(obj.NUMBER_OF_ROWS ?? obj.ROWS_PROCESSED ?? 0);
  // `BulkApi` was missing beside `BulkApiRequest`, and it is the COMMONER of
  // the two: `BulkApiRequest` is Bulk API 2.0's event type, `BulkApi` is
  // 1.0's — still fully supported, and what an org that has not migrated
  // emits. So a 482,137-row query of the Account object filed at `info` on the
  // classic API and at `warn` on the new one, for the identical export. The
  // comment above calls six figures of rows "the Salesforce exfil shape"; it
  // was reading only half the orgs.
  const isBulkExport = /^(ReportExport|DataExport|BulkApi|BulkApiRequest)$/i.test(String(obj.EVENT_TYPE))
    && bulkRows >= 10000;
  // An administrator opening a session AS another user is a privileged
  // impersonation, and it read at `info` — the same level as that user's own
  // ordinary login. It is a supported and often legitimate operation, so this
  // is `warn` and not higher; the point is that it is distinguishable at all.
  // Requiring the delegated account keeps an ordinary `Login` untouched.
  const isImpersonation = /^LoginAs$/i.test(String(obj.EVENT_TYPE ?? ""))
    && Boolean(obj.DELEGATED_USER_NAME || obj.DELEGATED_USER_ID);
  return {
    // TIMESTAMP_DERIVED is the ISO form and TIMESTAMP the compact
    // yyyyMMddHHmmss.SSS one; an EventLogFile export carries either, and only
    // the first was read — so half the exports were stamped with ingest time.
    // Stump Industries, LLC
    timestamp: _flexibleEventTime(obj.TIMESTAMP_DERIVED) ?? _flexibleEventTime(obj.TIMESTAMP) ?? new Date(),
    source: "salesforce",
    level: isFailure || isBulkExport || isImpersonation ? "warn" : "info",
    category: "application",
    // The ROW COUNT is the exfiltration signal — 42,100 contacts leaving is a
    // different event from one — and it was printed only when `isBulkExport`
    // matched, on the `ROWS_PROCESSED` spelling alone. A ReportExport carries
    // `NUMBER_OF_ROWS`, so the number that matters was absent from exactly the
    // event where it matters most.
    message: [`${obj.EVENT_TYPE}`,
              `user=${obj.USER_NAME || obj.USER_ID}`,
              // `|| "ok"` used to sit here. A ReportExport carries no status
              // field at all, so every export — including one that failed —
              // asserted `status=ok`: an outcome the record never stated,
              // written as fact. An absent status is absent.
              obj.LOGIN_STATUS || obj.STATUS ? `status=${obj.LOGIN_STATUS || obj.STATUS}` : "",
              // LoginAs is an administrator authenticating AS another user, and
              // the account being impersonated is the whole content of the
              // event. Without it every LoginAs in the org is the identical
              // string, and "who was the CEO's session opened by, and as whom"
              // is unanswerable from these records.
              obj.DELEGATED_USER_NAME || obj.DELEGATED_USER_ID
                ? `as=${obj.DELEGATED_USER_NAME ?? obj.DELEGATED_USER_ID}` : "",
              (obj.NUMBER_OF_ROWS ?? obj.ROWS_PROCESSED) !== undefined
                ? `rows=${obj.NUMBER_OF_ROWS ?? obj.ROWS_PROCESSED}` : "",
              obj.REPORT_NAME || obj.REPORT_DESCRIPTION
                ? `report="${obj.REPORT_NAME ?? obj.REPORT_DESCRIPTION}"` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.CLIENT_IP || obj.SOURCE_IP),
    user: safeUser(obj.USER_NAME || obj.USER_ID),
    // `targetUser` is the established key for the object of an action, and it
    // is what lets a rule group by "whose account was entered" rather than only
    // by who did the entering. The operator stays in the `user` column.
    fields: obj.DELEGATED_USER_NAME || obj.DELEGATED_USER_ID
      ? { targetUser: String(obj.DELEGATED_USER_NAME ?? obj.DELEGATED_USER_ID).slice(0, 128) }
      : undefined,
    // Event-type aware. For a LOGIN, allow/deny genuinely IS the outcome — the
    // attempt either authenticated or it did not — and an earlier invariant
    // rightly pins that. For everything else "allow" says nothing a rule can
    // use and hides the operation: a ReportExport of 42,100 rows reported
    // `action: allow`, so a rule looking for a bulk export could not see it.
    action: isFailure ? "deny"
      : /^(?:Login|LoginAs|Logout)$/i.test(String(obj.EVENT_TYPE ?? "")) ? "allow"
      : (typeof obj.EVENT_TYPE === "string" ? obj.EVENT_TYPE
         : typeof obj.eventType === "string" ? obj.eventType : undefined),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "salesforce",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// IBM QRadar SIEM offense / event (JSON export)
//    { "offense_id": N, "description": "...", "severity": N, "magnitude": N }
// ══════════════════════════════════════════════════════════════════════════════
export function parseQRadar(obj: any): NormalizedLog | null {
  if (obj?.offense_id === undefined || !obj?.description) return null;
  if (obj?.magnitude === undefined && obj?.severity === undefined) return null;
  const sev = parseInt(obj.severity || obj.magnitude) || 0;
  return {
    timestamp: obj.start_time ? vendorTime(parseInt(obj.start_time)) : new Date(),
    source: "qradar",
    level: sev >= 8 ? "error" : sev >= 5 ? "warn" : "info",
    category: "threat_detection",
    message: `[sev:${sev}] Offense #${obj.offense_id}: ${(obj.description || "").substring(0, 200)}`,
    sourceIp: safeIp(obj.source_address_ids?.[0] || obj.remote_destination_ip),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "qradar",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Securonix UEBA / SIEM
//    { "policyname": "...", "resourceusername": "...", "ipaddress": "...", "riskscore": N }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSecuronix(obj: any): NormalizedLog | null {
  if (!obj?.policyname || obj?.riskscore === undefined) return null;
  if (!obj?.resourceusername && !obj?.userid) return null;
  const risk = parseFloat(String(obj.riskscore)) || 0;
  return {
    timestamp: obj.datetime ? vendorTime(obj.datetime) : new Date(),
    source: "securonix",
    level: risk >= 70 ? "error" : risk >= 40 ? "warn" : "info",
    category: "ueba",
    message: `[risk:${risk}] ${obj.policyname} user=${obj.resourceusername || obj.userid || ""}`,
    sourceIp: safeIp(obj.ipaddress),
    user: safeUser(obj.resourceusername || obj.userid),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "securonix",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Snowflake Security (access_history / login_history / query_history)
//    { "USER_NAME": "...", "EVENT_TYPE": "LOGIN|QUERY|...", "IS_SUCCESS": "YES|NO" }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSnowflake(obj: any): NormalizedLog | null {
  if (!obj?.USER_NAME || !obj?.EVENT_TYPE) return null;
  if (!obj?.IS_SUCCESS && !obj?.DIRECT_OBJECTS_ACCESSED) return null;
  const isFailure = obj.IS_SUCCESS === "NO" || obj.IS_SUCCESS === false;
  return {
    timestamp: obj.QUERY_START_TIME ? vendorTime(obj.QUERY_START_TIME) : obj.LOGIN_TIME ? vendorTime(obj.LOGIN_TIME) : new Date(),
    source: "snowflake",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: [String(obj.EVENT_TYPE),
              `user=${obj.USER_NAME}`,
              `success=${obj.IS_SUCCESS || "YES"}`,
              obj.ROLE_NAME ? `role=${obj.ROLE_NAME}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.CLIENT_IP),
    user: safeUser(obj.USER_NAME),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "snowflake",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// MISP (Malware Information Sharing Platform) — threat intelligence events
//    { "Event": { "id": "...", "info": "...", "threat_level_id": "1|2|3|4" } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseMISP(obj: any): NormalizedLog | null {
  const ev = obj?.Event;
  if (!ev?.id || !ev?.info || !ev?.threat_level_id) return null;
  const threatLevelMap: Record<string, string> = { "1": "error", "2": "warn", "3": "info", "4": "info" };
  const sev = threatLevelMap[String(ev.threat_level_id)] || "info";
  return {
    timestamp: ev.date ? vendorTime(ev.date) : new Date(),
    source: "misp",
    level: sev,
    category: "threat_intelligence",
    message: `[threat_level:${ev.threat_level_id}] Event #${ev.id}: ${ev.info}`,
    // The indicators are the entire point of a MISP event and they lived only
    // in Event.Attribute[], rendered nowhere and keyed nowhere — so an imported
    // "Emotet C2 IPs" event could not be joined against a single observed
    // connection. MISP's own attribute types carry the direction (`ip-src` vs
    // `ip-dst`), so it is honoured rather than dumping both into sourceIp.
    // Stump Industries, LLC
    ...(_mispIndicators(ev)),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "misp",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Teleport (JSON audit log format from Teleport server)
//    { "event": "session.start|auth|exec|...", "user": "...", "addr.remote": "...", "namespace": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseTeleportJson(obj: any): NormalizedLog | null {
  if (!obj?.event || !obj?.user) return null;
  if (!obj?.["addr.remote"] && !obj?.server_id && !obj?.namespace && !obj?.server_hostname) return null;
  // Teleport states the outcome itself: `success: false`, and an event code
  // ending in W or E (T1000W is a failed login). The error TEXT need not contain
  // a failure word — "invalid username, password or second factor" has none.
  const isFailure = obj.success === false || /^[A-Z]{1,3}\d{3,4}[WE]$/.test(String(obj.code ?? ""))
    || /error|fail|denied|disconnect/i.test(obj.event + (obj.error || ""));

  // session.exec / session.command / scp events carry the actual command the
  // user ran on the target host. Dropping it made a privileged Teleport session
  // (login=root running `cat /etc/shadow`) match ZERO command-content rules —
  // the parser is the only place that text can enter the pipeline.
  const argv = Array.isArray(obj.argv) ? obj.argv.filter((a: any) => typeof a === "string").join(" ") : "";
  const cmdline = [obj.command, obj.program || obj.path, argv]
    .filter((v) => typeof v === "string" && v.trim())
    .join(" ")
    .trim();
  const isExec = /exec|command|scp|subsystem/i.test(String(obj.event));

  const parts = [
    `${obj.event} user=${obj.user}`,
    obj.login ? `login=${obj.login}` : "",
    obj.server_hostname ? `host=${obj.server_hostname}` : "",
    obj["addr.remote"] ? `remote=${obj["addr.remote"]}` : "",
    cmdline ? `command=${cmdline}` : "",
    obj.exitCode !== undefined && obj.exitCode !== null ? `exitCode=${obj.exitCode}` : "",
    obj.error ? `error=${obj.error}` : "",
  ].filter(Boolean);

  // These three were the only keys in the whole `fields` vocabulary that split a
  // concept across two spellings: 166 of the 180 keys the corpus produces are
  // camelCase, and `commandLine` (26 records, sysmon/falco/windows) and
  // `targetUser` (37, azure/windows) are the canonical homes — written here in
  // snake_case, so Teleport's records were the ones nothing reading those keys
  // could see.
  //
  // Teleport is a bastion: its `exec` event is a command run on a server through
  // it, as a login that is usually not the operator's own. The corpus record is
  // `mallory` running `cat /etc/shadow` as `root` on prod-db-01 — precisely the
  // shape a credential-access query goes looking for, and it was filed under a
  // key no such query reads.
  const fields: Record<string, string | number> = {};
  if (cmdline) fields.commandLine = cmdline.substring(0, 1000);
  if (obj.program || obj.path) fields.processName = String(obj.program || obj.path).substring(0, 260);
  if (obj.login) fields.targetUser = String(obj.login).substring(0, 128);

  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "teleport",
    level: isFailure ? "warn" : "info",
    category: isExec && cmdline ? "process" : "authentication",
    message: parts.join(" "),
    sourceIp: safeIp((obj["addr.remote"] || "").split(":")[0] || undefined),
    user: safeUser(obj.user),
    hostname: typeof obj.server_hostname === "string" ? obj.server_hostname.substring(0, 253) : undefined,
    action: obj.event === "user.login" ? (isFailure ? "login_failed" : "login") : isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "teleport",
    fields: Object.keys(fields).length ? fields : undefined,
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Osquery result / differential log (JSON)
//    { "name": "query_name", "action": "added|removed", "hostIdentifier": "...", "columns": {...} }
// ══════════════════════════════════════════════════════════════════════════════
export function parseOsqueryJson(obj: any): NormalizedLog | null {
  if (!obj?.name || !obj?.action || !obj?.hostIdentifier) return null;
  if (obj.action !== "added" && obj.action !== "removed") return null;
  const cols = obj.columns || {};
  // A decorator query adds the logged-in user to every result as
  // decorations.username; it names a person when the row itself does not.
  const user = cols.username || cols.user || cols.uid
    || (typeof obj.decorations?.username === "string" ? obj.decorations.username : undefined);
  const pid = cols.pid;
  // `path || cmdline` meant the command line was reported ONLY when the
  // executable path was absent — and process_events almost always carries the
  // path, so in practice cmdline was never seen. The arguments are where the
  // behaviour lives: `path=/usr/bin/nc` is a utility present on most hosts,
  // while `nc -e /bin/bash 185.220.101.7 4444` is a reverse shell. Three shipped
  // detections key on the arguments and could not fire on any osquery
  // process_event at all — "Reverse Shell Detection", "Reverse Shell Detected on
  // Linux", "Reverse Shell via Netcat".
  //
  // Both are emitted now, and cmd= is omitted when it adds nothing over path=,
  // so a bare execution does not gain a duplicate field. Appended after the
  // existing tokens so anything already matching this message keeps matching.
  const path = cols.path || cols.cmdline;
  const rawCmd = typeof cols.cmdline === "string" ? cols.cmdline : "";
  // Capped: a command line is attacker-controlled and unbounded, and this string
  // is fed to ~1750 rule regexes on the hot path.
  const cmd = rawCmd && rawCmd !== path ? ` cmd=${rawCmd.slice(0, 300)}` : "";
  return {
    timestamp: obj.unixTime ? vendorTime(parseInt(obj.unixTime) * 1000) : new Date(),
    source: "osquery",
    level: obj.action === "removed" ? "info" : "warn",
    category: "endpoint",
    // A pack row carries only the columns its query selected: a launchd
    // persistence result has a path and program arguments and no user or pid
    // at all, and printed `user= pid=` for both.
    message: [`[${obj.name}] ${obj.action} on ${obj.hostIdentifier}`,
              user ? `user=${user}` : "",
              pid ? `pid=${pid}` : "",
              path ? `path=${path}` : ""].filter(Boolean).join(" ") + cmd,
    user: safeUser(user),
    hostname: obj.hostIdentifier,
    // socket_events rows carry a more specific verb (connect/bind) in
    // columns.action; the top-level added/removed is the differential state.
    action: cols.action || obj.action,
    sourceIp: safeIp(cols.local_address),
    destinationIp: safeIp(cols.remote_address),
    port: safePort(cols.remote_port),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "osquery",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Carbon Black Cloud / Carbon Black Enterprise EDR (JSON)
//    { "type": "WATCHLIST_HIT|ALERT_CREATED|...", "device_name": "...", "threat_id": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseCarbonBlackCloud(obj: any): NormalizedLog | null {
  if (!obj?.device_name || !obj?.type) return null;
  if (!obj?.threat_id && !obj?.alert_id && !obj?.policy_name) return null;
  const sev = String(obj.severity || obj.reason_code || "medium").toLowerCase();
  return {
    timestamp: obj.backend_timestamp ? vendorTime(obj.backend_timestamp) : new Date(),
    source: "carbonblack-cloud",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "endpoint",
    message: `[${obj.type}] ${obj.threat_name || obj.reason || ""} device=${obj.device_name} user=${obj.device_username || ""}`,
    user: safeUser(obj.device_username),
    hostname: obj.device_name,
    sourceIp: safeIp(obj.device_internal_ip),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "carbonblack-cloud",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Rapid7 InsightIDR (SIEM alerts)
//    { "id": "...", "title": "...", "priority": "CRITICAL|HIGH|...", "investigation": {...} }
// ══════════════════════════════════════════════════════════════════════════════
export function parseInsightIDR(obj: any): NormalizedLog | null {
  if (!obj?.title || !obj?.priority) return null;
  if (!obj?.investigation && !obj?.alert_sources) return null;
  const sev = String(obj.priority).toLowerCase();
  return {
    timestamp: obj.created_time ? vendorTime(obj.created_time) : new Date(),
    source: "insightidr",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "threat_detection",
    message: `[${sev}] ${obj.title}: ${(obj.description || "").substring(0, 200)}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "insightidr",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// StrongDM (infrastructure access platform)
//    { "type": "query|command|session|auth", "datasource_name": "...", "actor": {...} }
// ══════════════════════════════════════════════════════════════════════════════
export function parseStrongDM(obj: any): NormalizedLog | null {
  if (!obj?.datasource_name || !obj?.actor?.email) return null;
  if (!obj?.type && !obj?.query_category) return null;
  const isFailure = /fail|denied|error/i.test(obj.result || obj.status || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "strongdm",
    level: isFailure ? "warn" : "info",
    category: "privileged_access",
    message: `${obj.type || "access"} user=${obj.actor?.email || ""} resource=${obj.datasource_name}`,
    sourceIp: safeIp(obj.actor?.ip_address || obj.client_ip),
    user: safeUser(obj.actor?.email),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "strongdm",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Terraform Cloud / Enterprise (audit trail)
//    { "type": "audit_trail_event", "attributes": { "action": { "type": "..." }, "actor": {...} } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseTerraformCloud(obj: any): NormalizedLog | null {
  // The gate expected a JSON:API `attributes` wrapper. Terraform Cloud's audit
  // trail returns elements of the documented shape
  //   { id, type, timestamp, auth: {…}, request: {…}, resource: { id, type, action, meta } }
  // and nothing here read it, so the whole trail reached the generic JSON
  // fallback: a workspace flipped from remote to LOCAL execution — which moves
  // every subsequent plan and apply, and the credentials they use, off the
  // platform — arrived with no actor, no action and no resource.
  const hasElem = obj?.resource?.action !== undefined && obj?.auth !== undefined;
  if (obj?.type !== "audit_trail_event" && !obj?.attributes?.action?.type && !hasElem) return null;
  if (!obj?.attributes?.actor && !hasElem) return null;
  const attrs = obj.attributes || {};
  const action = attrs.action?.type
    ?? (hasElem ? `${obj.resource.type ?? "resource"}.${obj.resource.action}` : "event");
  // `auth.description` is the token's own name — the closest thing an audit
  // element has to a principal, since a Team Token has no email.
  const actor = attrs.actor?.email || attrs.actor?.name
    || (hasElem ? (obj.auth.description ?? obj.auth.accessor_id ?? "") : "");
  const ip = attrs.actor?.ip_address ?? obj?.auth?.ip_address;
  const meta = hasElem ? (obj.resource.meta ?? {}) : {};
  return {
    timestamp: _flexibleEventTime(attrs.timestamp ?? obj?.timestamp) ?? new Date(),
    source: "terraform-cloud",
    // Moving a workspace to LOCAL execution takes the plan, the apply and the
    // credentials off the platform — a supply-chain change, not a setting.
    level: /destroy|delete|error|fail/i.test(action)
      || (String(meta.attribute ?? "") === "execution_mode" && /local/i.test(String(meta.new_value ?? "")))
      ? "warn" : "info",
    category: "devops",
    message: [action,
              actor ? `by ${actor}` : "",
              obj?.auth?.type ? `via ${obj.auth.type}` : "",
              hasElem && obj.resource?.id ? `resource=${obj.resource.id}` : "",
              meta.attribute ? `${meta.attribute}: ${meta.old_value ?? "?"} → ${meta.new_value ?? "?"}` : "",
              attrs.organization?.name || obj?.auth?.organization_id
                ? `org=${attrs.organization?.name ?? obj.auth.organization_id}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(ip),
    user: safeUser(actor),
    action: action.toLowerCase(),
    fields: {
      ...(hasElem && obj.resource?.id ? { targetObject: String(obj.resource.id).slice(0, 200) } : {}),
      ...(obj?.auth?.type ? { authPackage: String(obj.auth.type).slice(0, 64) } : {}),
      ...(meta.attribute ? { operation: String(meta.attribute).slice(0, 64) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "terraform-cloud",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Sumo Logic (SaaS log platform — scheduled search alert results)
//    { "ResultCount": N, "AggregateResultCount": N, "GroupBy": {...}, "AlertName": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSumoLogic(obj: any): NormalizedLog | null {
  if (!obj?.AlertName || obj?.ResultCount === undefined) return null;
  if (!obj?.AlertCondition && !obj?.MonitorType) return null;
  return {
    timestamp: obj.TriggerTime ? vendorTime(obj.TriggerTime) : new Date(),
    source: "sumologic",
    level: /critical|high/i.test(obj.AlertCondition || "") ? "error" : /warning/i.test(obj.AlertCondition || "") ? "warn" : "info",
    category: "monitoring",
    message: `${obj.AlertName}: results=${obj.ResultCount} condition=${obj.AlertCondition || "triggered"}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sumologic",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Huntress (managed EDR / MDR)
//    { "type": "incident|report", "headline": "...", "account_name": "...", "severity": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseHuntress(obj: any): NormalizedLog | null {
  if (!obj?.headline || !obj?.account_name) return null;
  if (!obj?.severity && !obj?.status && !obj?.organization_name) return null;
  const sev = String(obj.severity || "medium").toLowerCase();
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "huntress",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "endpoint",
    message: `[${sev}] ${obj.headline} account=${obj.account_name}`,
    // `account_name` is the principal a Huntress detection names.
    user: safeUser(obj.account_name ?? obj.accountName ?? obj.user),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "huntress",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Wiz Security (cloud CSPM / vulnerability management)
//    { "id": "...", "severity": "CRITICAL|HIGH|...", "type": "...", "status": "OPEN|RESOLVED", "resource": {...} }
// ══════════════════════════════════════════════════════════════════════════════
export function parseWiz(obj: any): NormalizedLog | null {
  if (!obj?.severity || !obj?.status || !obj?.resource) return null;
  if (!obj?.type && !obj?.control?.name) return null;
  if (obj?.status !== "OPEN" && obj?.status !== "RESOLVED" && obj?.status !== "IN_PROGRESS") return null;
  const sev = String(obj.severity).toLowerCase();
  const resource = obj.resource?.name || obj.resource?.cloudPlatform || "";
  return {
    timestamp: obj.createdAt ? vendorTime(obj.createdAt) : new Date(),
    source: "wiz",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "cloud_security",
    message: `[${sev}] ${obj.type || obj.control?.name || "finding"} resource=${resource} status=${obj.status}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "wiz",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Orca Security (cloud attack surface / CSPM)
//    { "state": { "alert_severity": "critical|high|...", "alert_labels": [...] }, "asset": {...} }
// ══════════════════════════════════════════════════════════════════════════════
export function parseOrca(obj: any): NormalizedLog | null {
  if (!obj?.state?.alert_severity || !obj?.asset) return null;
  if (!obj?.subject && !obj?.title && !obj?.model) return null;
  const sev = String(obj.state.alert_severity).toLowerCase();
  return {
    timestamp: obj.state?.created_at ? vendorTime(obj.state.created_at) : new Date(),
    source: "orca",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "cloud_security",
    // Orca's `details` names the FILE. The title is a category — "Malware found
    // on compute instance" — and the details read "invoice_scan.exe sha256
    // 7f83b165… flagged by 14 engines". Without them the record says malware was
    // found and not what was found, so there is nothing to pivot on and nothing
    // to deduplicate against the next scan. (The hash Orca prints here is
    // already elided by the vendor, so it is not an indicator either way — the
    // filename is what survives.)
    message: [`[${sev}]`, `${obj.title || obj.subject || obj.model}:`,
              obj.asset?.name ? `asset=${obj.asset.name}` : "",
              obj.asset?.cloud_account ? `account=${obj.asset.cloud_account}` : "",
              obj.details ? `— ${String(obj.details).slice(0, 300)}` : "",
             ].filter(Boolean).join(" ").slice(0, 600),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "orca",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Slack Enterprise Audit (Enterprise Grid)
//    { "id": "...", "action": "...", "actor": { "type": "user", "user": {...} }, "entity": {...} }
// ══════════════════════════════════════════════════════════════════════════════
export function parseSlackAudit(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.actor?.type) return null;
  if (!obj?.entity?.type && !obj?.context?.ip_address) return null;
  if (!obj?.actor?.user?.email && !obj?.actor?.admin) return null;
  // `anomaly` is Slack's own compromised-credential signal (impossible ASN/IP
  // change, session token reuse) and `session_fingerprint_updated`/`user_
  // session_reset_by_admin` are its aftermath — all were filed at "info".
  const isRisky = /anomaly|session_fingerprint|session_reset|member_left|channel_deleted|admin|role_change|app_install|bulk_export|email_change|password_change|_failed|login_failed|mfa_disable|file_public_link/i.test(obj.action);
  return {
    timestamp: obj.date_create ? vendorTime(parseInt(obj.date_create) * 1000) : new Date(),
    source: "slack-enterprise",
    level: isRisky ? "warn" : "info",
    category: "application",
    // "entity=file" says a file was involved; WHICH file is the entire content
    // of a download record. Q4-financials.xlsx leaving the workspace read the
    // same as any other download, and the channel or workspace it came from
    // was absent too.
    message: [`${obj.action}:`,
              obj.entity?.file?.name ? `file=${obj.entity.file.name}`
                : obj.entity?.channel?.name ? `channel=${obj.entity.channel.name}`
                : obj.entity?.app?.name ? `app=${obj.entity.app.name}`
                : obj.entity?.user?.email ? `target=${obj.entity.user.email}`
                : `entity=${obj.entity?.type || ""}`,
              `user=${obj.actor?.user?.email || obj.actor?.user?.name || ""}`,
              obj.context?.location?.name ? `workspace=${obj.context.location.name}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.context?.ip_address),
    user: safeUser(obj.actor?.user?.email || obj.actor?.user?.name),
    action: obj.action,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "slack-enterprise",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Box Events (cloud storage audit)
//    { "type": "event", "event_type": "LOGIN|UPLOAD|DOWNLOAD|...", "created_by": {...}, "ip_address": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseBoxEvents(obj: any): NormalizedLog | null {
  if (obj?.type !== "event" || !obj?.event_type) return null;
  if (!obj?.created_by?.login && !obj?.ip_address) return null;
  const isRisky = /FAILED|SHIELD_ALERT|ABNORMAL|malware|UPLOAD_MALWARE|policy_violation|LOGIN_FAILURE/i.test(obj.event_type);
  // Box names a FILE or FOLDER in source.item_name; only a USER source object has
  // .name. Reading .name alone meant every SHARE / DOWNLOAD / UPLOAD / DELETE
  // arrived with an empty slot where the file belongs — on the service where the
  // file IS the finding, you could see that jane@contoso.com shared something and
  // never what. (The FAILED_LOGIN control worked, which is what hid it: its
  // source is a user object.)
  //
  // …but a `source` whose own type is "user" is a PRINCIPAL, not an item, and
  // reading `.name` off it filed a person as the file that was touched: a Box
  // Shield alert about Jane Smith arrived with fileName="Jane Smith". The
  // comment above already says only a user object has `.name`; the code then
  // used it as the item anyway.
  const srcIsUser = String(obj.source?.type ?? "") === "user";
  const itemName = obj.source?.item_name || (srcIsUser ? undefined : obj.source?.name);
  const itemType = obj.source?.item_type || obj.source?.type;
  const parent = obj.source?.parent?.name;
  // On an ordinary Box event `created_by` is the person who acted. On a
  // SHIELD_ALERT it is Box Shield itself — the service account that raised the
  // alert — and the user the alert is ABOUT sits in `source`. Reading
  // created_by there attributed every Shield alert in the tenant to the same
  // robot, so "who is exfiltrating" returned the detector, and the alerted
  // user's login reached no field at all.
  const isShield = /SHIELD_ALERT/i.test(String(obj.event_type));
  const principal = (isShield && srcIsUser ? obj.source?.login : undefined) || obj.created_by?.login;
  const shield = obj.additional_details?.shield_alert ?? obj.additional_details?.shield;
  // `SHIELD_ALERT` is the envelope type. What the alert IS — "Anomalous
  // Download", "Suspicious Location" — lives in rule_category, and it reached
  // neither the message nor a field, so every Shield alert read identically.
  const shieldRule = shield?.rule_category ?? shield?.rule_name ?? shield?.alert_type;
  const shieldScore = shield?.risk_score ?? shield?.riskScore;
  // An "open" shared link is a public, unauthenticated URL to the object.
  const linkAccess = obj.additional_details?.shared_link?.access
    ?? obj.additional_details?.shared_link_access;
  const publicLink = /^(?:open|company)$/i.test(String(linkAccess ?? "")) && /SHARE|SHARED_LINK/i.test(obj.event_type);
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "box",
    level: isRisky ? "warn" : publicLink ? "warn" : "info",
    category: "application",
    message: [`${obj.event_type}:`,
              shieldRule ? `${shieldRule}` : "",
              itemName || "",
              parent ? `in ${parent}` : "",
              principal ? `user=${principal}` : "",
              shieldScore !== undefined && shieldScore !== null ? `risk_score=${shieldScore}` : "",
              linkAccess ? `shared_link_access=${linkAccess}` : ""].filter(Boolean).join(" ").substring(0, 400),
    sourceIp: safeIp(obj.ip_address),
    user: safeUser(principal),
    // The Slack and Dropbox parsers keep the event type as the action; this one
    // overwrote it with allow/deny, so no rule could key on the SHARE itself and
    // an open public link to Q3-Forecast-FINAL.xlsx was field-for-field identical
    // to a routine preview.
    action: obj.event_type,
    fields: {
      ...(itemName ? { fileName: String(itemName).slice(0, 300) } : {}),
      ...(itemType ? { targetClass: String(itemType) } : {}),
      ...(linkAccess ? { sharedLinkAccess: String(linkAccess) } : {}),
      ...(shieldRule ? { findingType: String(shieldRule).slice(0, 96) } : {}),
      ...(shieldScore !== undefined && shieldScore !== null ? { riskScore: String(shieldScore) } : {}),
      outcome: isRisky ? "failure" : "success",
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "box",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Kubernetes Audit Log (k8s API server audit)
//    { "kind": "Event", "apiVersion": "audit.k8s.io/v1", "verb": "...", "user": {...} }
// ══════════════════════════════════════════════════════════════════════════════
export function parseK8sAudit(obj: any): NormalizedLog | null {
  if (obj?.kind !== "Event") return null;
  if (!(typeof obj?.apiVersion === "string" && obj.apiVersion.includes("audit.k8s.io"))) return null;
  if (!obj?.verb || !obj?.user?.username) return null;
  const isFailure = obj.responseStatus?.code >= 400;
  const resource = obj.objectRef?.resource || "";
  // objectRef.subresource is what separates a routine API call from the dangerous
  // one. `kubectl exec` into a pod is verb=create on pods/EXEC, port-forward is
  // pods/PORTFORWARD, and a ServiceAccount token mint is serviceaccounts/TOKEN —
  // all of which came out as a plain "create pods/web-0", byte-identical to
  // creating a pod. Dropping it makes the highest-signal Kubernetes detections
  // (interactive shell into a production container, token theft) unwritable.
  const sub = obj.objectRef?.subresource;
  const ns = obj.objectRef?.namespace;
  // Impersonation is a privilege-escalation primitive: the request is AUTHORISED as
  // impersonatedUser, not as user. Surfacing only `user` showed jdoe@corp.com
  // reading a kube-system secret and hid that the read was performed as
  // system:masters. Both principals must be visible, and the event must be
  // attributable to the human who initiated it.
  const imp = obj.impersonatedUser?.username;
  const impGroups = Array.isArray(obj.impersonatedUser?.groups) ? obj.impersonatedUser.groups : [];
  // A shell into a container, a token mint, or any impersonated call is worth more
  // than info even when it succeeds — success is exactly the interesting case.
  const sensitive = /^(?:exec|attach|portforward|proxy|token)$/i.test(String(sub ?? ""))
    || !!imp;
  // What makes a pod a finding is in its spec, which a RequestResponse-level
  // audit event carries as requestObject: a privileged container, the host's
  // network, PID or IPC namespace, a hostPath mount. None of it reached the
  // message, so "privileged pod created in production" read the same as any
  // other pod create. Named the way the manifest names them.
  const _spec = obj.requestObject?.spec?.template?.spec ?? obj.requestObject?.spec;
  const _ctrs = [...(Array.isArray(_spec?.containers) ? _spec.containers : []), ...(Array.isArray(_spec?.initContainers) ? _spec.initContainers : [])];
  const specBits = [
    _ctrs.some((c: any) => c?.securityContext?.privileged === true) ? "privileged=true" : "",
    _spec?.hostNetwork === true ? "hostNetwork=true" : "",
    _spec?.hostPID === true ? "hostPID=true" : "",
    _spec?.hostIPC === true ? "hostIPC=true" : "",
    Array.isArray(_spec?.volumes) && _spec.volumes.some((v: any) => v?.hostPath?.path) ? `hostPath=${String(_spec.volumes.find((v: any) => v?.hostPath?.path).hostPath.path).slice(0, 120)}` : "",
  ].filter(Boolean).join(" ");
  // Two more facts the record states and the line dropped: the command an exec
  // ran (repeated `command=` parameters on the request URI) and the images a
  // created workload runs.
  let execCmd = "";
  if (/^(?:exec|attach)$/i.test(String(sub ?? "")) && typeof obj.requestURI === "string") {
    const parts: string[] = [];
    for (const kv of (obj.requestURI.split("?")[1] ?? "").split("&").slice(0, 60)) {
      if (!kv.startsWith("command=")) continue;
      try { parts.push(decodeURIComponent(kv.slice(8).replace(/\+/g, " "))); } catch { parts.push(kv.slice(8)); }
    }
    execCmd = parts.join(" ").replace(/[\r\n"]/g, " ").slice(0, 300);
  }
  const images = [...new Set(_ctrs.map((c: any) => typeof c?.image === "string" ? c.image : "").filter(Boolean))].slice(0, 4).join(",").slice(0, 300);
  return {
    timestamp: obj.requestReceivedTimestamp ? vendorTime(obj.requestReceivedTimestamp) : new Date(),
    source: "k8s-audit",
    level: isFailure ? "warn" : sensitive || specBits ? "warn" : "info",
    category: "kubernetes",
    message: [`${obj.verb} ${resource}${sub ? "/" + sub : ""}/${obj.objectRef?.name || ""}`,
              ns ? `ns=${ns}` : "",
              `by ${obj.user?.username}`,
              imp ? `impersonating=${imp}` : "",
              impGroups.length ? `impersonatedGroups=${impGroups.join(",")}` : "",
              `code=${obj.responseStatus?.code || ""}`, specBits,
              execCmd ? `command="${execCmd}"` : "", images ? `image=${images}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.sourceIPs?.[0]),
    // Keep the ORIGINATING principal on `user` — that is who to hold accountable —
    // with the impersonated identity in the message rather than overwriting it.
    user: safeUser(obj.user?.username),
    action: isFailure ? "deny" : sub ? `${obj.verb}:${sub}` : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "k8s-audit",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft Defender for Identity (MDI / ATA)
//    { "Category": "SuspiciousActivity", "Severity": "High|Medium|Low", "ExternalId": N }
// ══════════════════════════════════════════════════════════════════════════════
export function parseDefenderIdentity(obj: any): NormalizedLog | null {
  if (!obj?.Category || !obj?.ExternalId || !obj?.Severity) return null;
  if (!obj?.Entities && !obj?.DetectionTime) return null;
  const sev = String(obj.Severity).toLowerCase();
  const src = (obj.Entities || []).find((e: any) => e.Type === "Ip")?.Address;
  const user = (obj.Entities || []).find((e: any) => e.Type === "User")?.Name;
  return {
    timestamp: obj.DetectionTime ? vendorTime(obj.DetectionTime) : new Date(),
    source: "defender-identity",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "identity_threat",
    message: `[${sev}] ${obj.Title || obj.Category}: ${(obj.Description || "").substring(0, 200)}`,
    sourceIp: safeIp(src),
    user: safeUser(user),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "defender-identity",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Azure Sentinel (Microsoft Sentinel) incident
//    { "id": "...", "properties": { "severity": "High|Medium|Low", "title": "...", "status": "New|Active|Closed" } }
// ══════════════════════════════════════════════════════════════════════════════
export function parseAzureSentinel(obj: any): NormalizedLog | null {
  const p = obj?.properties;
  if (!p?.severity || !p?.title || !p?.status) return null;
  if (!p?.incidentNumber && !p?.alertIds) return null;
  const sev = String(p.severity).toLowerCase();
  return {
    timestamp: p.createdTimeUtc ? vendorTime(p.createdTimeUtc) : new Date(),
    source: "azure-sentinel",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "threat_detection",
    message: `[${sev}] Incident #${p.incidentNumber}: ${p.title} status=${p.status}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-sentinel",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Zscaler Private Access (ZPA) — different from Zscaler Internet Access
//    { "SessionStatus": "ZPN_STATUS_...", "User": "...", "ClientPublicIp": "...", "AppName": "..." }
// ══════════════════════════════════════════════════════════════════════════════
export function parseZscalerZPA(obj: any): NormalizedLog | null {
  if (!obj?.SessionStatus || !obj?.User || !obj?.AppName) return null;
  if (!obj?.ClientPublicIp && !obj?.ZENCountry) return null;
  const isFailure = /CLOSED|FAILED|TIMEOUT/i.test(obj.SessionStatus);
  return {
    timestamp: obj.LogTimestamp ? vendorTime(parseInt(obj.LogTimestamp) * 1000) : new Date(),
    source: "zscaler-zpa",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `${obj.SessionStatus} user=${obj.User} app=${obj.AppName} ip=${obj.ClientPublicIp || ""}`,
    sourceIp: safeIp(obj.ClientPublicIp),
    user: safeUser(obj.User),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "zscaler-zpa",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cortex XSOAR / Demisto (SOAR platform audit log — JSON)
//    { "Type": "playbook|task|incident", "ID": "...", "Status": "...", "Labels": [...] }
// ══════════════════════════════════════════════════════════════════════════════
export function parseXSOARJson(obj: any): NormalizedLog | null {
  if (!obj?.Type || !obj?.Status) return null;
  if (!["playbook", "task", "incident", "task_result"].includes((obj.Type || "").toLowerCase())) return null;
  if (!obj?.Labels && !obj?.ID) return null;
  const isError = /error|failed|FAILED/i.test(obj.Status);
  return {
    timestamp: obj.Created ? vendorTime(obj.Created) : new Date(),
    source: "xsoar",
    level: isError ? "error" : "info",
    category: "soar",
    message: `[${obj.Type}] ${obj.Name || obj.ID || ""} status=${obj.Status}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "xsoar",
  };
}
