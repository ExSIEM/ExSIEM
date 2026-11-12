// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack16-batch-33-json-parsers-email-security-pam-ide).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { winJsonDetail } from "./vendorForms2";
import { NormalizedLog, _hashIocs, _iocUrl, _lokiEmbeddedPeers, extractHashIocs, safeIp, safePort, safeProto, safeUser, vendorTime } from "./common";
import { WIN_EVENT_MAP } from "./pack01-cef";


// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 33 JSON parsers — Email Security, PAM, Identity, Cloud Security ────

// Proofpoint TAP SIEM API JSON
//   { "messagesDelivered": [...] } or single event:
//   { "GUID": "...", "threatType": "...", "classification": "...", "sender": "...", "recipient": [...] }
// Proofpoint's own TAP console. A `threatUrl` here is a deep link into the
// dashboard, not the link the user was sent — see the two shapes in
// parseProofpointTAP below.
const _PP_CONSOLE_HOST = /(?:^|\.)proofpoint\.com$/i;

export function parseProofpointTAPJson(obj: any): NormalizedLog | null {
  // A PER-MESSAGE TAP record carries neither a top-level threatType nor a
  // classification — its verdict lives in threatsInfoMap[] — so this gate
  // rejected the very objects the envelope branch below recurses into, and the
  // whole response fell through to the generic JSON parser.
  if (!obj?.threatType && !obj?.classification && !obj?.messagesDelivered && !obj?.messagesBlocked
      && !Array.isArray(obj?.threatsInfoMap)) return null;
  // threatType/classification alone are generic threat-JSON vocabulary
  // (FireEye HX also emits threatType) — demand an email-shaped marker
  // (sender / recipient(s) / GUID) alongside them.
  if (!obj?.messagesDelivered && !obj?.messagesBlocked
      && !obj?.sender && !obj?.recipients && !obj?.recipient && !obj?.GUID) return null;
  if (obj?.messagesDelivered || obj?.messagesBlocked || obj?.clicksBlocked || obj?.clicksPermitted) {
    // `messagesDelivered ?? messagesBlocked` picks messagesDelivered whenever the
    // key is PRESENT — and the SIEM API response always sends all four keys, so a
    // response carrying blocked messages and an empty `messagesDelivered: []`
    // resolved to the empty array, took arr[0] === undefined and returned null.
    // The whole envelope — the documented, most common integration, POSTed
    // verbatim by a shipper — then fell through to the generic JSON parser, and
    // sender, every recipient, subject, senderIP, the malware verdict and the
    // attachment hashes were stored only as an opaque string under category
    // "application", where no phishing or malware-delivery rule can reach them.
    // Take the first NON-EMPTY collection instead.
    const arr = [obj.messagesBlocked, obj.messagesDelivered, obj.clicksBlocked, obj.clicksPermitted]
      .find((a: any) => Array.isArray(a) ? a.length > 0 : !!a);
    const first = Array.isArray(arr) ? arr[0] : arr;
    if (!first) return null;
    const inner = parseProofpointTAPJson(first);
    // The envelope says which collection the message came from — i.e. whether
    // Proofpoint BLOCKED it or let it through, which the per-message record does
    // not state anywhere.
    if (inner && Array.isArray(obj.messagesBlocked) && obj.messagesBlocked.length) {
      return { ...inner, action: "blocked", level: "error" };
    }
    if (inner && Array.isArray(obj.messagesDelivered) && obj.messagesDelivered.length) {
      return { ...inner, action: "delivered" };
    }
    return inner;
  }
  if (!obj?.sender && !obj?.threatType) return null;
  // A per-message record names its verdict in threatsInfoMap[], not at the top level.
  const tim = Array.isArray(obj.threatsInfoMap) ? obj.threatsInfoMap : [];
  const threatType = String(obj.threatType ?? obj.classification
    ?? tim[0]?.classification ?? tim[0]?.threatType ?? "email");
  // …and on the SIAP per-message shape both live at the top level, where the
  // `??` chain above reaches `threatType` first and the classification is never
  // read at all. On the corpus record `threatType="url"` and
  // `classification="phish"`, so the message said "url", the word *phish*
  // appeared nowhere, "Phishing Email Detected" could not match the very record
  // Proofpoint quarantined into a folder named Phish — and the level test below
  // (/malware|phish|ransom/) saw "url" and filed an active, confirmed phishing
  // threat at `warn`.
  //
  // The vector and the classification are two different facts: "phish,
  // delivered as a link" and "phish, delivered as an attachment" call for
  // different response. Carry both.
  const ppVector = String(obj.threatType ?? tim[0]?.threatType ?? "");
  const ppClass = String(obj.classification ?? tim[0]?.classification ?? "");
  const ppDescriptor =
    Array.from(new Set([ppClass, ppVector].filter(Boolean))).join("/") || threatType;
  const sender = String(obj.sender ?? "unknown");
  const recipList: string[] = Array.isArray(obj.recipients ?? obj.recipient)
    ? (obj.recipients ?? obj.recipient) : [obj.recipients ?? obj.recipient].filter(Boolean);
  const recipients = recipList.join(", ");
  const disposition = String(obj.disposition ?? obj.spamScore ?? "");
  const subject = String(obj.subject ?? "");
  // The attachment/URL hashes are the pivot for "who else received this", and the
  // post-parse IOC sweep only scans `message`, where they never appeared.
  // Prefer the ATTACHED part over messageParts[0]: Proofpoint lists the inline
  // body first, so [0] is normally the "text.txt" body part. On the sample
  // corpus record that reported fileName="text.txt" for a message whose actual
  // malicious attachment was "Invoice_88213.pdf" — the wrong name handed to an
  // analyst pivoting on it, with nothing indicating the substitution.
  const ppParts: any[] = Array.isArray(obj.messageParts) ? obj.messageParts : [];
  const ppAttachedPart =
    ppParts.find((p: any) => String(p?.disposition ?? "").toLowerCase() === "attached" && p?.filename)
    ?? ppParts.find((p: any) => p?.filename);
  const ppAttachedName = ppAttachedPart?.filename ? String(ppAttachedPart.filename).slice(0, 300) : "";
  const ppIocs: string[] = [];
  for (const t of [...tim, ...ppParts].slice(0, 20)) {
    for (const h of [t?.threat, t?.sha256, t?.md5]) {
      if (typeof h === "string" && /^[0-9a-f]{64}$/i.test(h)) ppIocs.push(`sha256:${h.toLowerCase()}`);
      else if (typeof h === "string" && /^[0-9a-f]{32}$/i.test(h)) ppIocs.push(`md5:${h.toLowerCase()}`);
    }
    // `threatUrl` carries two different things depending on the shape, and both
    // reach this parser. On the documented threatsInfoMap[] entry it is a link
    // to the entry about this threat on the TAP Dashboard —
    // `https://threatinsight.proofpoint.com/#/<customer>/threat/u/<id>` — while
    // the observable is `threat`, which this loop only ever hash-tested. On the
    // flatter per-message shape there is no `threat` and `threatUrl` IS the
    // malicious link. Reading the field name alone gets one of the two wrong
    // whichever way it is read, so discriminate on the HOST: a threatUrl on
    // Proofpoint's own domain is by construction a console deep link and not
    // the thing that was clicked. Publishing it put `proofpoint.com` into the
    // column that gets matched against threat intel and pivoted on.
    for (const cand of [t?.threat, t?.threatUrl]) {
      const u = _iocUrl(cand);
      if (u && !_PP_CONSOLE_HOST.test(new URL(u).hostname)) ppIocs.push(`url:${u}`);
    }
  }
  // The same field sits at the TOP level on the per-message shape, and this loop
  // walked only threatsInfoMap[] and messageParts[] — so a record whose whole
  // content is one malicious link reached storage with an empty `iocs`. The URL
  // is the pivot for "who else was sent this", and it was in the record.
  for (const cand of [obj.threat, obj.threatUrl]) {
    const u = _iocUrl(cand);
    if (u && !_PP_CONSOLE_HOST.test(new URL(u).hostname)) ppIocs.push(`url:${u}`);
  }
  return {
    timestamp: vendorTime(obj.messageTime ?? obj.eventTime ?? Date.now()),
    source: "proofpoint-tap",
    level: /malware|phish|ransom/i.test(ppDescriptor) ? "error" : "warn",
    category: "email_security",
    message: [`Proofpoint TAP: ${ppDescriptor} from ${sender}`,
              recipients ? `to=${recipList.slice(0, 5).join(",")}` : "",
              subject ? `— ${subject}` : "",
              disposition ? `[${disposition}]` : "",
              obj.senderIP ? `senderIP=${obj.senderIP}` : "",
              tim[0]?.threatStatus ? `threatStatus=${tim[0].threatStatus}` : ""].filter(Boolean).join(" ").substring(0, 600),
    // The connecting MTA is the exfiltration/delivery source and was dropped.
    sourceIp: safeIp(obj.senderIP),
    user: safeUser(recipList[0] || undefined),
    iocs: ppIocs.length ? Array.from(new Set(ppIocs)) : undefined,
    fields: {
      ...(sender && sender !== "unknown" ? { senderAddress: sender.slice(0, 320) } : {}),
      ...(recipients ? { recipients: recipients.slice(0, 400) } : {}),
      ...(subject ? { subject: subject.slice(0, 300) } : {}),
      // The ATTACHED part, not messageParts[0]. Proofpoint lists the inline body
      // first, so [0] is normally the "text.txt" body part — on the sample
      // corpus record this reported fileName="text.txt" for a message whose
      // actual malicious attachment was "Invoice_88213.pdf". An analyst pivoting
      // on the filename, or a responder pulling the file to detonate it, was
      // handed the wrong name with nothing indicating it.
      ...(ppAttachedName ? { fileName: ppAttachedName } : {}),
      // The VECTOR (attachment / url / messageText) is a different fact from the
      // classification (malware / phish / spam), and only the classification was
      // kept: threatsInfoMap[].threatType sat last in the fallback chain behind
      // .classification, so it was never reached. "malware, delivered as an
      // attachment" and "malware, delivered as a link" call for different
      // response, and the record distinguishes them.
      // Read from the top level as well — on the per-message shape neither of
      // these lives in threatsInfoMap[], so both columns were empty on exactly
      // the records that name them.
      ...(ppVector ? { threatVector: ppVector.slice(0, 60) } : {}),
      ...(ppClass ? { threatClassification: ppClass.slice(0, 60) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "proofpoint-tap-json",
  };
}


// BeyondTrust Password Safe / Privilege Management JSON
//   { "session_id": "...", "policy_name": "...", "status": "...", "user": "...", "application": "..." }
export function parseBeyondTrustJson(obj: any): NormalizedLog | null {
  // Each alternative here is a key many other parsers also read, so the gate
  // reduced to "claim any JSON carrying one of them". Require the vendor's own
  // marker alongside the generic one.
  if (!((obj?.policy_name || obj?.PolicyName)
        && (obj?.session_id || obj?.SessionId || obj?.beyondtrust || obj?.application || obj?.Application
            || obj?.elevation_type || obj?.program))) return null;
  if (!obj?.session_id && !obj?.SessionId && !obj?.status && !obj?.Status) return null;
  const policy = String(obj.policy_name ?? obj.PolicyName ?? "");
  const status = String(obj.status ?? obj.Status ?? "");
  // A record with no user got the literal string "unknown" as its principal —
  // not undefined, and never passed through safeUser — which collapses every
  // such event onto one synthetic entity in UEBA and entity search.
  const user = obj.user ?? obj.User ?? obj.username ?? obj.UserName;
  const app = String(obj.application ?? obj.Application ?? obj.program ?? "");
  const srcIp = String(obj.source_ip ?? obj.SourceIp ?? obj.ClientIp ?? "");
  // BeyondTrust writes "Denied", and /deny/ does not match "denied" — deny vs
  // deni. So the one event class an EPM integration is deployed to surface, a
  // policy-BLOCKED privileged launch, was indexed at level info with no action
  // field at all: below every severity threshold and matching no rule filtering
  // on action=deny/block.
  const isDenied = /den(?:y|ied|ies)|block|reject|fail|refus|prevent/i.test(status);
  const isElevated = /allow|elevat|permit|approv|success/i.test(status);
  return {
    timestamp: vendorTime(obj.timestamp ?? obj.EventTime ?? Date.now()),
    source: "beyondtrust-pm",
    level: isDenied ? "warn" : "info",
    category: "privileged_access",
    message: `BeyondTrust: ${status || "event"} — policy "${policy}"${app ? ` for ${app}` : ""} by ${user ?? "?"}`,
    sourceIp: safeIp(srcIp || undefined),
    user: safeUser(user),
    action: isDenied ? "deny" : isElevated ? "allow" : (status || undefined),
    fields: {
      ...(app ? { processName: app.slice(0, 300) } : {}),
      ...(policy ? { policyName: policy.slice(0, 300) } : {}),
      outcome: isDenied ? "failure" : "success",
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "beyondtrust-pm-json",
  };
}

// GCP Security Command Center (SCC) JSON
//   { "finding": { "name": "...", "category": "...", "severity": "...", "state": "...", "resourceName": "..." } }
export function parseGCPSecurityCommandCenter(obj: any): NormalizedLog | null {
  const finding = obj?.finding ?? obj;
  if (!finding?.category || !finding?.severity) return null;
  // Require a GCP-specific identifier. A bare `name` isn't enough — it collides
  // with generic {category, severity, name, description} JSON. Real SCC findings
  // carry a `resourceName`, or a `name` in the .../findings/... path (same
  // convention parseGCPSCC / parseGCPSCCFinding enforce).
  const hasResource = typeof finding?.resourceName === "string" && finding.resourceName.length > 0;
  const hasFindingName = typeof finding?.name === "string" && finding.name.includes("findings/");
  if (!hasResource && !hasFindingName) return null;
  const category = String(finding.category ?? "");
  const severity = String(finding.severity ?? "LOW").toUpperCase();
  const state = String(finding.state ?? "ACTIVE");
  const resource = String(finding.resourceName ?? finding.name ?? "");
  const projectId = resource.match(/projects\/([^/]+)/)?.[1] ?? "";
  const levelMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(finding.createTime ?? finding.eventTime ?? obj.eventTime ?? Date.now()),
    source: "gcp-scc",
    level: levelMap[severity] ?? "info",
    category: "cloud_security",
    // `resource` was computed and then used ONLY to mine a project id out of
    // it, so a finding said "OPEN_FIREWALL — HIGH ACTIVE in project acme-prod"
    // and never named the instance it was open on. The resource is the object
    // of the finding: without it the record cannot be assigned, deduplicated
    // against the next scan, or checked as fixed.
    message: `GCP SCC: ${category} — ${severity} ${state}${projectId ? ` in project ${projectId}` : ""}`
      + (finding.resourceName ? ` resource=${finding.resourceName}` : ""),
    fields: {
      ...(finding.resourceName ? { targetObject: String(finding.resourceName).slice(0, 256) } : {}),
      ...(category ? { findingType: category.slice(0, 128) } : {}),
      ...(finding.severity ? { vendorSeverity: severity.slice(0, 16) } : {}),
      ...(finding.state ? { outcome: state.slice(0, 32) } : {}),
      ...(projectId ? { accountId: projectId.slice(0, 64) } : {}),
      ...(typeof finding.name === "string" && finding.name.includes("findings/")
        ? { detectionId: finding.name.split("findings/").pop()!.slice(0, 64) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "gcp-scc-json",
  };
}

// Ping Identity / PingFederate JSON audit log
//   { "event": { "type": "...", "result": "...", "subject": "...", "client": "..." } }
export function parsePingIdentityJson(obj: any): NormalizedLog | null {
  const event = obj?.event ?? obj;
  if (!event?.type && !event?.eventType) return null;
  if (!event?.result && !event?.status) return null;
  if (!event?.subject && !event?.client && !event?.trackingId) return null;
  const type = String(event.type ?? event.eventType ?? "");
  const result = String(event.result ?? event.status ?? "");
  const subject = String(event.subject ?? event.userId ?? "");
  const client = String(event.client?.clientId ?? event.client ?? event.clientId ?? "");
  const srcIp = String(event.ipAddress ?? event.ip ?? "");
  const isFail = /fail|error|denied|rejected/i.test(result);
  return {
    timestamp: vendorTime(event.timestamp ?? event.time ?? obj.timestamp ?? Date.now()),
    source: "ping-identity",
    level: isFail ? "warn" : "info",
    category: "authentication",
    message: `PingFederate: ${type} — ${result} for ${subject || client || "unknown"}`,
    sourceIp: safeIp(srcIp || undefined),
    user: safeUser(subject || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "ping-identity-json",
  };
}

// OneLogin JSON event
//   { "event_type_id": 5, "user_name": "...", "ipaddr": "...", "app_name": "...", "policy_name": "..." }
export function parseOneLoginJson(obj: any): NormalizedLog | null {
  // OneLogin's identifier fields are always numeric (event_type_id,
  // actor_user_id, etc.). Auth0 / many other tools use string IDs
  // ('auth0|abc'), so require numbers here to avoid stealing them.
  const isNum = (v: unknown) => typeof v === "number" || (typeof v === "string" && /^\d+$/.test(v));
  if (!isNum(obj?.event_type_id) && !isNum(obj?.actor_user_id)
      && !isNum(obj?.user_id) && !isNum(obj?.subject_user_id)
      && !isNum(obj?.app_id) && !isNum(obj?.account_id)) {
    return null;
  }
  if (!obj?.user_name && !obj?.actor_user_name) return null;
  const typeId = Number(obj.event_type_id ?? 0);
  const typeName = String(obj.event_type ?? obj.type ?? `event_${typeId}`);
  const user = String(obj.user_name ?? obj.actor_user_name ?? "unknown");
  const ipAddr = String(obj.ipaddr ?? obj.ip_addr ?? "");
  const appName = String(obj.app_name ?? obj.service_directory_id ?? "");
  const policyName = String(obj.policy_name ?? "");
  // OneLogin event_type_id: 5=login_success, 6=login_failed, 8=logout
  const isFail = typeId === 6 || /fail|denied|error/i.test(typeName);
  return {
    timestamp: vendorTime(obj.created_at ?? obj.timestamp ?? Date.now()),
    source: "onelogin",
    level: isFail ? "warn" : "info",
    category: "authentication",
    message: `OneLogin: ${typeName} by ${user}${appName ? ` on ${appName}` : ""}${policyName ? ` [${policyName}]` : ""}`,
    sourceIp: safeIp(ipAddr || undefined),
    user: safeUser(user),
    rawLine: JSON.stringify(obj),
    parserUsed: "onelogin-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 32 JSON parsers — SOAR, Threat Intelligence, Dark Web Monitoring ───

// Siemplify / Chronicle SOAR case/alert JSON
//   { "caseId": 12345, "severity": "Critical", "ruleName": "...", "environment": "...",
//     "status": "InProgress", "assignedUser": "...", "alerts": [...] }
export function parseSiemplifyJson(obj: any): NormalizedLog | null {
  // `alertId` + `severity` + `status` + `title` is universal alerting
  // vocabulary, not Siemplify's. It claimed the vendor-documented Armis Centrix
  // alert — an OT/medical device security platform — and rendered it as
  // "Siemplify SOAR: case=… rule=…", putting an unmanaged-device finding into
  // the SOAR case view under the wrong product. Siemplify names a CASE; an
  // alert id alone is every product's.
  if (!obj?.caseId && !obj?.case_id
      && !(obj?.alertId && (obj?.environment || obj?.siemplify || obj?.displayId
                            || obj?.playbookName || obj?.assignedUser || obj?.stage
                            || obj?.workflowName))) return null;
  if (!obj?.severity || !obj?.status) return null;
  if (!obj?.ruleName && !obj?.rule_name && !obj?.title && !obj?.displayId) return null;
  const caseId = obj.caseId ?? obj.case_id ?? obj.alertId;
  const severity = obj.severity;
  const ruleName = obj.ruleName ?? obj.rule_name ?? obj.title;
  const status = obj.status;
  const analyst = obj.assignedUser ?? obj.assigned_user ?? obj.analyst;
  const environment = obj.environment;
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.creationTime ? vendorTime(obj.creationTime) : new Date(),
    source: "siemplify",
    level,
    category: "security",
    message: `Siemplify SOAR: case=${caseId} rule="${ruleName}" [${severity}] status=${status}${analyst ? ` analyst=${analyst}` : ""}${environment ? ` env=${environment}` : ""}`,
    user: safeUser(analyst),
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "siemplify-json",
  };
}

// Torq security automation workflow execution JSON
//   { "workflow_id": "...", "workflow_name": "Block IP", "trigger": "alert", "status": "success",
//     "actions_taken": ["...", "..."], "entity": "...", "run_time_ms": 120 }
export function parseTorqJson(obj: any): NormalizedLog | null {
  if (!obj?.workflow_id && !obj?.workflow_name) return null;
  if (!obj?.trigger && !obj?.status) return null;
  if (!obj?.actions_taken && !obj?.entity && !obj?.steps) return null;
  const workflowName = obj.workflow_name;
  const trigger = obj.trigger;
  const status = obj.status;
  const actions = Array.isArray(obj.actions_taken) ? obj.actions_taken.slice(0, 3).join(", ") : "";
  const entity = obj.entity;
  const isFailed = /failed|error/i.test(status ?? "");
  return {
    timestamp: obj.started_at ? vendorTime(obj.started_at) : new Date(),
    source: "torq",
    level: isFailed ? "warn" : "info",
    category: "security",
    message: `Torq: ${workflowName ?? "workflow"} trigger=${trigger ?? "?"} status=${status ?? "?"}${actions ? ` actions=${actions}` : ""}${entity ? ` entity=${entity}` : ""}`,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "torq-json",
  };
}

// IBM Resilient (IBM Security QRadar SOAR) incident JSON
//   { "id": 1234, "name": "...", "severity_code": { "name": "High" }, "status": { "name": "Active" },
//     "incident_type_ids": [22], "owner_id": "...", "description": "..." }
export function parseIBMResilientJson(obj: any): NormalizedLog | null {
  if (typeof obj?.id !== "number" || !obj?.name) return null;
  if (!obj?.severity_code && !obj?.severity) return null;
  if (!obj?.status && !obj?.phase_id) return null;
  const incidentId = obj.id;
  const name = obj.name;
  const severity = obj.severity_code?.name ?? obj.severity ?? "Medium";
  const status = obj.status?.name ?? obj.status ?? "Active";
  const owner = obj.owner_id ?? obj.owner?.name;
  const plan_status = obj.plan_status ?? obj.phase_id;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.create_date ? vendorTime(obj.create_date) : new Date(),
    source: "ibm-resilient",
    level,
    category: "security",
    message: `IBM Resilient SOAR: incident #${incidentId} "${name}" [${severity}] status=${status}${owner ? ` owner=${owner}` : ""}`,
    user: safeUser(owner),
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "ibm-resilient-json",
  };
}

// Flashpoint threat intelligence API alert JSON
//   { "id": "...", "alert_type": "search_alert", "sources": [{ "site_title": "...", "category": "Forums" }],
//     "highlight_text": "...", "severity": "high", "created_at": "..." }
export function parseFlashpointJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_type && !obj?.indicator_type) return null;
  // `site` is a generic field — every asset, OT and medical-device platform
  // names one — so with a bare `alert_type` this claimed an Asimily
  // medical-device alert once the parsers ahead of it stopped taking it. A
  // threat-intelligence record identifies itself by its sources.
  if (!obj?.sources && !obj?.community
      && !(obj?.site && (obj?.flashpoint || obj?.indicator_type || obj?.highlight_text
           || /^flashpoint$/i.test(String(obj?.vendor ?? ""))))) return null;
  if (!obj?.severity && !obj?.confidence && !obj?.created_at) return null;
  const alertType = obj.alert_type ?? obj.type;
  const severity = obj.severity ?? obj.criticality ?? "medium";
  const sources = Array.isArray(obj.sources) ? obj.sources[0]?.site_title ?? obj.sources[0]?.name : obj.community ?? obj.site;
  const highlight = obj.highlight_text ?? obj.value ?? obj.indicator ?? "";
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "flashpoint",
    level,
    category: "threat_intel",
    message: `Flashpoint: ${alertType ?? "alert"} [${severity}] source="${sources ?? "?"}" text="${highlight.substring(0, 80)}"`,
    action: alertType,
    rawLine: JSON.stringify(obj),
    parserUsed: "flashpoint-json",
  };
}

// Cybersixgill dark web intelligence API alert JSON
//   { "id": "...", "alert_name": "...", "actor": "...", "site": "...", "severity": "HIGH",
//     "threat_type": "...", "keyword": "...", "created_at": "..." }
export function parseCybersixgillJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_name || !obj?.threat_type) return null;
  if (!obj?.site && !obj?.community_name) return null;
  if (!obj?.severity && !obj?.confidence) return null;
  const alertName = obj.alert_name;
  const threatType = obj.threat_type;
  const actor = obj.actor ?? obj.actor_handle;
  const site = obj.site ?? obj.community_name;
  const severity = obj.severity ?? "MEDIUM";
  const keyword = obj.keyword ?? obj.matched_term;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "cybersixgill",
    level,
    category: "threat_intel",
    message: `Cybersixgill: ${alertName} [${severity}] type=${threatType} site=${site}${actor ? ` actor=${actor}` : ""}${keyword ? ` keyword=${keyword}` : ""}`,
    action: threatType,
    rawLine: JSON.stringify(obj),
    parserUsed: "cybersixgill-json",
  };
}

// Anomali ThreatStream observable/intelligence JSON
//   { "itype": "mal_ip", "value": "1.2.3.4", "confidence": 75, "severity": "high",
//     "tlp": "red", "source": "...", "status": "active", "modified_ts": "..." }
export function parseAnomaliJson(obj: any): NormalizedLog | null {
  if (!obj?.itype && !obj?.indicator_type) return null;
  if (!obj?.value && !obj?.indicator) return null;
  if (typeof obj?.confidence !== "number" && !obj?.severity) return null;
  const itype = obj.itype ?? obj.indicator_type;
  const value = obj.value ?? obj.indicator;
  const confidence = obj.confidence ?? 50;
  const severity = obj.severity ?? (confidence >= 75 ? "high" : confidence >= 50 ? "medium" : "low");
  const tlp = obj.tlp ?? obj.classification;
  const source = obj.source ?? obj.feed_name;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.modified_ts ? vendorTime(obj.modified_ts) : new Date(),
    source: "anomali",
    level,
    category: "threat_intel",
    message: `Anomali ThreatStream: ${itype} ${value} confidence=${confidence} [${severity}]${tlp ? ` TLP=${tlp}` : ""}${source ? ` src=${source}` : ""}`,
    // The observable itself was rendered into the message and set as no field,
    // so an imported ThreatStream feed could not be joined against traffic.
    // ThreatStream's itype encodes the observable kind (mal_ip, scan_ip, c2_ip,
    // bot_ip, apt_ip …); only the *_ip family is promoted, so a mal_domain or
    // mal_url value is never mistaken for an address. Indicator IPs go in
    // sourceIp, matching parseAbuseIPDB.
    // Stump Industries, LLC
    sourceIp: /(^|_)ip$/i.test(String(itype)) ? safeIp(value) : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "anomali-json",
  };
}

// ThreatQ intelligence platform indicator/event JSON
//   { "type": "IP Address", "value": "1.2.3.4", "score": 8.5, "status": "Active",
//     "sources": [{ "name": "..." }], "attributes": [...], "related_incidents": [...] }
export function parseThreatQJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.value) return null;
  if (typeof obj?.score !== "number" && !obj?.status) return null;
  if (!obj?.sources && !obj?.attributes && !obj?.related_incidents) return null;
  const indicatorType = obj.type;
  const value = obj.value;
  const score = obj.score ?? 0;
  const status = obj.status ?? "Active";
  const sources = Array.isArray(obj.sources) ? obj.sources.map((s: any) => s.name).join(",") : "";
  const level: "error" | "warn" | "info" = score >= 8 ? "error" : score >= 5 ? "warn" : "info";
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "threatq",
    level,
    category: "threat_intel",
    message: `ThreatQ: ${indicatorType} ${value} score=${score} status=${status}${sources ? ` sources=${sources}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "threatq-json",
  };
}

// ZeroFox social media threat detection JSON
//   { "alert_id": 12345, "entity_name": "...", "entity_term": "...", "severity": 5,
//     "network": "twitter", "status": "alert_sent", "alert_type": "...", "offending_content_url": "..." }
export function parseZeroFoxJson(obj: any): NormalizedLog | null {
  if (typeof obj?.alert_id !== "number") return null;
  if (!obj?.entity_name && !obj?.entity_term) return null;
  if (!obj?.network && !obj?.alert_type) return null;
  const alertId = obj.alert_id;
  const entityName = obj.entity_name ?? obj.entity_term;
  const alertType = obj.alert_type ?? obj.type;
  const severity = obj.severity ?? 3;
  const network = obj.network ?? obj.platform;
  const status = obj.status ?? obj.assignee_status;
  const url = obj.offending_content_url ?? obj.url;
  const level: "error" | "warn" | "info" = severity >= 7 ? "error" : severity >= 4 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "zerofox",
    level,
    category: "threat_intel",
    message: `ZeroFox: ${alertType ?? "alert"} [#${alertId}] entity="${entityName}" network=${network ?? "?"} severity=${severity} status=${status ?? "?"}`,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "zerofox-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 31 JSON parsers — IoT/OT Security, NAC, Breach Simulation, Mandiant ─

// Armis Asset Intelligence API alert JSON
//   { "title": "...", "severity": "High", "device": { "name": "...", "type": "Camera", "ipAddress": "..." },
//     "category": "...", "status": "Unresolved" }
export function parseArmisJson(obj: any): NormalizedLog | null {
  if (!obj?.title || !obj?.severity) return null;
  // Armis alerts do not carry a nested `device` object. The Alerts API returns
  // `deviceIds: [165722, 532]` alongside `alertId`, `activityUUIDs` and
  // `connectionIds` — the device is a REFERENCE, resolved separately. Demanding
  // `device.name`/`device.ipAddress` made this parser unreachable for the shape
  // Armis actually emits, so a real alert fell through and was picked up by
  // whatever generic gate matched next. Accept the reference form too.
  if (!obj?.device?.name && !obj?.device?.ipAddress
      && !(Array.isArray(obj?.deviceIds) && obj.deviceIds.length)
      && !obj?.armis && !obj?.activityUUIDs && !obj?.connectionIds) return null;
  if (!obj?.category && !obj?.status) return null;
  const title = obj.title;
  const severity = obj.severity;
  // The GATE was widened to accept the `deviceIds` reference form, but the BODY
  // still read only the nested `device` object — so the alert Armis actually
  // emits parsed, and then rendered "device=? type=? category=?" with the device
  // reference sitting unread in the record. A gate widened without reading the
  // body it unlocks is not a fix; it just moves where the information is lost.
  const deviceRefs = Array.isArray(obj.deviceIds) ? obj.deviceIds.filter((d: any) => d != null) : [];
  const deviceName = obj.device?.name ?? obj.device?.hostname
    ?? (deviceRefs.length ? `armis-device:${deviceRefs.slice(0, 3).join(",")}` : undefined);
  const deviceType = obj.device?.type ?? obj.device?.deviceType ?? obj.type;
  const ipAddr = obj.device?.ipAddress ?? obj.device?.ip;
  const category = obj.category ?? obj.device?.category;
  const status = obj.status ?? obj.alertStatus;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  const extras: Record<string, string> = {};
  if (deviceRefs.length) extras.armisDeviceIds = deviceRefs.slice(0, 20).join(",");
  // WHICH policy the device broke is the actionable half of a policy violation,
  // and it was dropped entirely.
  if (obj.policyTitle) extras.armisPolicy = String(obj.policyTitle);
  if (obj.alertId !== undefined) extras.armisAlertId = String(obj.alertId);
  const firstStr = (v: unknown): string | undefined =>
    Array.isArray(v) ? (typeof v[0] === "string" ? v[0] : undefined)
    : typeof v === "string" ? v : undefined;
  const srcEndpoint = firstStr(obj.sourceEndpoints);
  const dstEndpoint = firstStr(obj.destinationEndpoints);
  if (Array.isArray(obj.mitreAttackLabels) && obj.mitreAttackLabels.length) {
    extras.mitreTactic = String(obj.mitreAttackLabels[0]).slice(0, 64);
  }
  if (Array.isArray(obj.connectionIds) && obj.connectionIds.length) {
    extras.armisConnectionIds = obj.connectionIds.slice(0, 20).join(",");
  }
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : obj.time ? vendorTime(obj.time) : new Date(),
    source: "armis",
    level,
    category: "asset_management",
    // A `?` is not a value. Each clause was appended whether or not the record
    // carried it, so an alert that names no device type arrived saying
    // `type=? category=?` — strings an analyst can search for and a rule can
    // match, standing where a real value would.
    message: [`Armis: ${title}`,
              severity ? `[${severity}]` : "",
              deviceName ? `device=${deviceName}` : "",
              deviceType ? `type=${deviceType}` : "",
              category ? `category=${category}` : "",
              status ? `status=${status}` : "",
              obj.policyTitle ? `policy="${obj.policyTitle}"` : "",
              srcEndpoint && dstEndpoint ? `${srcEndpoint} → ${dstEndpoint}` : "",
              obj.description ? `— ${String(obj.description).slice(0, 160)}` : ""].filter(Boolean).join(" "),
    // Armis names the two ends of the connection it alerted on, and neither was
    // read — so "communicating with an external IP" did not say with which.
    sourceIp: safeIp(ipAddr ?? srcEndpoint),
    destinationIp: safeIp(dstEndpoint),
    hostname: obj.device?.name ?? obj.device?.hostname,
    action: status,
    fields: Object.keys(extras).length ? extras : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "armis-json",
  };
}

// Asimily Medical IoT Security API alert JSON
//   { "alert_type": "Vulnerability", "device": "GE Vivid Ultrasound", "department": "Radiology",
//     "ip_address": "...", "cve_id": "CVE-...", "severity": "HIGH", "risk_score": 8.5 }
export function parseAsimilyJson(obj: any): NormalizedLog | null {
  // Each alternative here is a key many other parsers also read, so the gate
  // reduced to "claim any JSON carrying one of them". Require the vendor's own
  // marker alongside the generic one.
  if (!obj?.device_class
      && !(obj?.alert_type && (obj?.asimily || obj?.device_type || obj?.mds_score !== undefined))) return null;
  if (!obj?.device && !obj?.device_name) return null;
  if (!obj?.severity && !obj?.risk_score) return null;
  const alertType = obj.alert_type ?? obj.category;
  const device = obj.device ?? obj.device_name;
  const department = obj.department ?? obj.location;
  const ipAddr = obj.ip_address ?? obj.device_ip;
  const cveId = obj.cve_id ?? obj.cve;
  const severity = obj.severity ?? (obj.risk_score >= 9 ? "CRITICAL" : obj.risk_score >= 7 ? "HIGH" : "MEDIUM");
  const level: "error" | "warn" | "info" = /high|critical/i.test(String(severity)) ? "error" : /medium/i.test(String(severity)) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "asimily",
    level,
    category: "asset_management",
    // risk_score is Asimily's 0-10 grading of the finding and it decided the
    // severity band above, then reached nothing — so a 8.5 and a 7.1 both
    // rendered as "[HIGH]" and the queue could not be ordered. device_type is
    // what kind of machine this is, which on a clinical network is the field
    // that decides whether a finding is urgent.
    message: [`Asimily Medical IoT: ${alertType ?? "alert"}`,
              `device="${device}"`,
              `[${severity}]`,
              obj.risk_score !== undefined && obj.risk_score !== null ? `risk_score=${obj.risk_score}` : "",
              obj.device_type ? `type=${obj.device_type}` : "",
              department ? `dept=${department}` : "",
              cveId ? `${cveId}` : ""].filter(Boolean).join(" "),
    // The device's own address was filed as the SOURCE. In Asimily the device is
    // the asset the finding is ABOUT — a vulnerable ultrasound machine is the
    // subject, not the origin of traffic — so calling it the source made every
    // scanned medical device appear in source-IP aggregations as though it were
    // attacking. The Dragos parser in this repo already refuses this for exactly
    // this reason. An explicit source spelling still wins; the asset's own
    // address falls back to the destination.
    sourceIp: safeIp(obj.src_ip ?? obj.source_ip),
    destinationIp: safeIp(ipAddr ?? obj.ip),
    // "GE Vivid E95" is a make and model, not a host identity — no hostname
    // contains a space — and filing it as one meant asset lookups keyed on a
    // product name shared by every unit in the hospital.
    hostname: device && !/\s/.test(String(device)) ? String(device) : undefined,
    fields: {
      ...(device ? { targetObject: String(device).slice(0, 128) } : {}),
      ...(obj.device_type ? { targetClass: String(obj.device_type).slice(0, 64) } : {}),
      ...(obj.risk_score !== undefined && obj.risk_score !== null ? { riskScore: String(obj.risk_score) } : {}),
      ...(severity ? { vendorSeverity: String(severity).slice(0, 16) } : {}),
      ...(alertType ? { findingType: String(alertType).slice(0, 96) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "asimily-json",
  };
}

// FortiNAC Network Access Control event JSON
//   { "event_type": "Isolation", "host_name": "...", "mac": "...", "ip": "...",
//     "user": "...", "action": "Quarantine", "policy": "...", "status": "..." }
export function parseFortinacJson(obj: any): NormalizedLog | null {
  if (!obj?.event_type && !obj?.nac_event) return null;
  if (!obj?.mac && !obj?.host_name) return null;
  if (!obj?.action && !obj?.policy) return null;
  const eventType = obj.event_type ?? obj.nac_event;
  const hostName = obj.host_name ?? obj.hostname;
  const mac = obj.mac;
  const ipAddr = obj.ip ?? obj.ip_address;
  const user = obj.user ?? obj.username;
  const action = obj.action ?? obj.enforcement;
  const policy = obj.policy ?? obj.policy_name;
  const level: "error" | "warn" | "info" = /quarantine|block|isolate|deny/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "fortinac",
    level,
    category: "authentication",
    message: `FortiNAC: ${eventType ?? "event"} host=${hostName ?? mac ?? "?"} user=${user ?? "?"} action=${action ?? "?"}${policy ? ` policy=${policy}` : ""}`,
    sourceIp: safeIp(ipAddr),
    user: safeUser(user),
    hostname: hostName,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "fortinac-json",
  };
}

// Trellix Network Security (NX) API alert JSON
//   { "alert_type": "malware-object", "severity": "majr", "src_ip": "...", "dst_ip": "...",
//     "malware": { "name": "..." }, "action": "block", "protocol": "http" }
export function parseTrellixNXJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_type || !obj?.severity) return null;
  if (!obj?.src_ip && !obj?.srcIp) return null;
  if (!obj?.malware && !obj?.signature && !obj?.cnc_host) return null;
  const alertType = obj.alert_type;
  const severity = obj.severity;
  const srcIp = obj.src_ip ?? obj.srcIp;
  const dstIp = obj.dst_ip ?? obj.dstIp;
  const malwareName = obj.malware?.name ?? obj.signature ?? obj.threat;
  const action = obj.action;
  const protocol = obj.protocol;
  const level: "error" | "warn" | "info" = /crit|majr|high/i.test(severity) ? "error" : /min|medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.occurred ? vendorTime(obj.occurred) : new Date(),
    source: "trellix-nx",
    level,
    category: "network",
    message: `Trellix NX: ${alertType} [${severity}] malware=${malwareName ?? "?"} src=${srcIp} dst=${dstIp ?? "?"}${action ? ` action=${action}` : ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    protocol: safeProto(protocol),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "trellix-nx-json",
  };
}

// Orca Security cloud security alert JSON
//   { "type_string": "...", "state": { "severity": "critical", "status": "Open" },
//     "asset_id": "...", "cloud_provider": "aws", "account_id": "...", "subject": { "name": "..." } }
export function parseOrcaSecurityJson(obj: any): NormalizedLog | null {
  if (!obj?.type_string || !obj?.state?.severity) return null;
  if (!obj?.asset_id && !obj?.cloud_provider) return null;
  const alertType = obj.type_string;
  const severity = obj.state?.severity;
  const status = obj.state?.status ?? obj.status;
  const assetId = obj.asset_id ?? obj.subject?.name ?? obj.subject?.asset_name;
  const cloudProvider = obj.cloud_provider ?? obj.cloud_vendor;
  const accountId = obj.account_id ?? obj.cloud_account_id;
  const level: "error" | "warn" | "info" = /critical|high/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: obj.state?.alert_time ? vendorTime(obj.state.alert_time) : new Date(),
    source: "orca-security",
    level,
    category: "cloud",
    message: `Orca Security: ${alertType} [${severity}] asset=${assetId ?? "?"} cloud=${cloudProvider ?? "?"}${accountId ? ` account=${accountId}` : ""} status=${status ?? "?"}`,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "orca-security-json",
  };
}

// AttackIQ Breach & Attack Simulation result JSON
//   { "scenario_name": "...", "technique_id": "T1059", "result": "failed", "severity": "high",
//     "asset": "...", "control": "...", "description": "..." }
export function parseAttackIQJson(obj: any): NormalizedLog | null {
  if (!obj?.scenario_name && !obj?.test_name) return null;
  if (!obj?.result || !obj?.technique_id) return null;
  const scenarioName = obj.scenario_name ?? obj.test_name;
  const techniqueId = obj.technique_id;
  const result = obj.result;
  const severity = obj.severity ?? obj.risk_level;
  const asset = obj.asset ?? obj.asset_name ?? obj.target;
  const control = obj.control ?? obj.control_name;
  const isGap = /fail|not.blocked|not.detected|through/i.test(result);
  const level: "error" | "warn" | "info" = isGap ? (severity && /high|critical/i.test(severity) ? "error" : "warn") : "info";
  return {
    timestamp: obj.run_time ? vendorTime(obj.run_time) : new Date(),
    source: "attackiq",
    level,
    category: "security",
    message: `AttackIQ BAS: ${scenarioName} [${techniqueId}] result=${result}${severity ? ` severity=${severity}` : ""}${asset ? ` asset=${asset}` : ""}${isGap ? " [CONTROL GAP]" : ""}`,
    hostname: asset,
    action: result,
    rawLine: JSON.stringify(obj),
    parserUsed: "attackiq-json",
  };
}

// SafeBreach Security Control Validation result JSON
//   { "test_name": "...", "tactic": "Exfiltration", "technique": "T1048", "result": "not_blocked",
//     "attack_surface": "Network", "asset": "...", "severity": "medium" }
export function parseSafeBreachJson(obj: any): NormalizedLog | null {
  if (!obj?.test_name || !obj?.result) return null;
  if (!obj?.tactic && !obj?.technique && !obj?.attack_surface) return null;
  const testName = obj.test_name;
  const tactic = obj.tactic;
  const technique = obj.technique;
  const result = obj.result;
  const attackSurface = obj.attack_surface ?? obj.category;
  const severity = obj.severity ?? obj.risk;
  const asset = obj.asset ?? obj.target_host;
  const isGap = /not_blocked|passed.*through|undetected|not_detected/i.test(result);
  const level: "error" | "warn" | "info" = isGap ? "error" : "info";
  return {
    timestamp: obj.run_date ? vendorTime(obj.run_date) : new Date(),
    source: "safebreach",
    level,
    category: "security",
    message: `SafeBreach: ${testName} tactic=${tactic ?? "?"} technique=${technique ?? "?"} result=${result} surface=${attackSurface ?? "?"}${isGap ? " [CONTROL GAP]" : ""}`,
    hostname: asset,
    action: result,
    rawLine: JSON.stringify(obj),
    parserUsed: "safebreach-json",
  };
}

// Mandiant Advantage / Google Threat Intelligence API alert JSON
//   { "id": "...", "type": "indicator", "indicator": "1.2.3.4", "confidence": "high",
//     "threat_rating": { "severity": "critical" }, "actors": [{ "name": "APT29" }] }
export function parseMandiantJson(obj: any): NormalizedLog | null {
  // (id, alert_type, severity) matches a vast space of alert JSON.
  // Demand a Mandiant-distinctive marker — indicator value, mandiant_id,
  // threat_rating wrapper, actors array, or the vendor tag.
  if (!obj?.indicator && !obj?.mandiant_id && !obj?.threat_rating
      && !obj?.actors && !obj?.threat_actor
      && obj?.vendor !== 'mandiant' && obj?.source !== 'mandiant' && !obj?.mandiant) {
    return null;
  }
  if (!obj?.indicator && !obj?.alert_type && !obj?.type) return null;
  if (!obj?.confidence && !obj?.threat_rating && !obj?.severity) return null;
  if (!obj?.id && !obj?.mandiant_id) return null;
  const indicator = obj.indicator ?? obj.value ?? obj.id;
  const confidence = obj.confidence ?? obj.threat_rating?.confidence;
  const severity = obj.threat_rating?.severity ?? obj.severity ?? obj.threat_score;
  const actors = Array.isArray(obj.actors) ? obj.actors.map((a: any) => a.name).join(",") : obj.threat_actor ?? "";
  const indicatorType = obj.type ?? obj.indicator_type;
  const level: "error" | "warn" | "info" = /critical|high/i.test(String(severity)) ? "error" : /medium/i.test(String(severity)) ? "warn" : "info";
  return {
    timestamp: obj.last_updated ? vendorTime(obj.last_updated) : new Date(),
    source: "mandiant",
    level,
    category: "threat_intel",
    message: `Mandiant: ${indicatorType ?? "indicator"} ${indicator} confidence=${confidence ?? "?"} severity=${severity ?? "?"}${actors ? ` actors=${actors}` : ""}`,
    action: String(severity),
    rawLine: JSON.stringify(obj),
    parserUsed: "mandiant-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 30 JSON parsers — Data Governance, IGA, Asset Management ───────────

// Varonis DatAdvantage / DatAlert API alert JSON
//   { "alert_name": "...", "severity": "High", "rule_name": "...", "user_name": "...",
//     "path": "...", "action_type": "...", "alert_id": "...", "device_name": "..." }
export function parseVaronisJson(obj: any): NormalizedLog | null {
  // DatAlert emits PascalCase — RuleName, UserName, Severity, AlertId,
  // DeviceName, IPAddress, EventOperation — and only the snake_case spellings
  // were read, so every real Varonis alert failed this gate. An insider-threat
  // model firing on a service account touching 4,210 payroll files reached no
  // Varonis parser at all.
  const vRule = obj?.alert_name ?? obj?.rule_name ?? obj?.RuleName ?? obj?.AlertName;
  const vUser = obj?.user_name ?? obj?.by_user ?? obj?.actor ?? obj?.UserName ?? obj?.ByUser;
  const vSev = obj?.severity ?? obj?.Severity;
  const vAlertId = obj?.alert_id ?? obj?.AlertId;
  if (!vRule) return null;
  if (!vUser) return null;
  if (!vSev && !vAlertId) return null;
  const alertName = vRule;
  const severity = String(vSev ?? obj.risk_level ?? "Medium");
  const user = vUser;
  const path = obj.path ?? obj.resource_path ?? obj.file_path ?? obj.AffectedAssets ?? obj.AffectedAsset;
  const action = obj.action_type ?? obj.action ?? obj.event_type ?? obj.EventOperation ?? obj.EventType;
  const device = obj.device_name ?? obj.hostname ?? obj.DeviceName ?? obj.ComputerName;
  const srcIp = obj.device_ip ?? obj.src_ip ?? obj.ip_address ?? obj.IPAddress ?? obj.IpAddress;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.alert_time ? vendorTime(obj.timestamp ?? obj.alert_time) : new Date(),
    source: "varonis",
    level,
    category: "data_access",
    // The event COUNT is what separates a routine file open from mass access,
    // and the threat model names what Varonis thinks is happening. Both were
    // dropped, so 4,210 payroll-file accesses read like one.
    message: [`Varonis DatAlert: ${alertName}`, `[${severity}]`,
              `user=${user ?? "?"}`, `action=${action ?? "?"}`,
              obj.EventCount ?? obj.event_count ? `events=${obj.EventCount ?? obj.event_count}` : "",
              obj.ThreatModel ?? obj.threat_model ? `model="${obj.ThreatModel ?? obj.threat_model}"` : "",
              path ? `path=${path}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    hostname: device,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "varonis-json",
  };
}

// Netwrix Auditor API event JSON
//   { "ObjectType": "User", "Action": "Modified", "Who": "DOMAIN\\admin",
//     "Where": "DC01.corp.local", "ObjectName": "jdoe", "What": "Password Reset" }
export function parseNetwrixJson(obj: any): NormalizedLog | null {
  if (!obj?.ObjectType || !obj?.Action) return null;
  if (!obj?.Who || !obj?.Where) return null;
  const objectType = obj.ObjectType;
  const action = obj.Action;
  const who = obj.Who;
  const where = obj.Where;
  const objectName = obj.ObjectName ?? obj.Object;
  const what = obj.What ?? obj.DataBefore ?? obj.DataAfter;
  const isSensitive = /Remove|Delete|Failed|Add|Password Reset|Group Membership/i.test(action + (what ?? ""));
  return {
    timestamp: obj.When ? vendorTime(obj.When) : new Date(),
    source: "netwrix",
    level: isSensitive ? "warn" : "info",
    category: "audit",
    message: `Netwrix: ${action} [${objectType}] who=${who} where=${where} object=${objectName ?? "?"}${what ? ` what=${what}` : ""}`,
    user: safeUser(who),
    hostname: where,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "netwrix-json",
  };
}

// IBM Guardium REST API policy violation JSON
//   { "policyName": "...", "categoryName": "...", "dbUser": "...", "clientIp": "...",
//     "serverHostname": "...", "sql": "...", "severity": "HIGH" }
export function parseIBMGuardiumJson(obj: any): NormalizedLog | null {
  if (!obj?.policyName && !obj?.categoryName) return null;
  if (!obj?.dbUser && !obj?.db_user) return null;
  // The gate demanded a server HOSTNAME. Guardium reports routinely identify the
  // monitored database by ADDRESS instead, and requiring the name rejected those
  // outright — a database-activity record naming the server by IP is the same
  // record, differently spelled. Accepting the address is inert where a report
  // does carry the hostname.
  if (!obj?.serverHostname && !obj?.server_hostname && !obj?.serverHost
      && !obj?.serverIp && !obj?.server_ip) return null;
  const policy = obj.policyName ?? obj.policy_name;
  const category = obj.categoryName ?? obj.category_name;
  const dbUser = obj.dbUser ?? obj.db_user;
  const server = obj.serverHostname ?? obj.server_hostname ?? obj.serverHost;
  const serverAddr = obj.serverIp ?? obj.server_ip;
  const clientIp = obj.clientIp ?? obj.client_ip;
  const sql = obj.sql ?? obj.sqlString;
  const severity = obj.severity ?? obj.riskLevel ?? "MEDIUM";
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "ibm-guardium",
    level,
    category: "database",
    message: `IBM Guardium: ${policy} [${category ?? "?"}] user=${dbUser} server=${server ?? serverAddr ?? "?"}${sql ? ` sql=${sql.substring(0, 80)}` : ""}`,
    sourceIp: safeIp(clientIp),
    // The monitored database server is the DESTINATION of the session; the
    // client that ran the SQL is the source. Without both ends a flagged query
    // cannot be tied to the connection that carried it.
    destinationIp: safeIp(serverAddr),
    user: safeUser(dbUser),
    hostname: server,
    rawLine: JSON.stringify(obj),
    parserUsed: "ibm-guardium-json",
  };
}

// Silverfort zero trust MFA / risk-based auth API event JSON
//   { "user": "...", "resource": "...", "protocol": "Kerberos", "risk_level": "High",
//     "action": "Block", "reason": "Impossible travel", "source_ip": "..." }
export function parseSilverfortJson(obj: any): NormalizedLog | null {
  if (!obj?.resource || !obj?.risk_level) return null;
  if (!obj?.user && !obj?.user_upn) return null;
  if (!obj?.action && !obj?.policy_action) return null;
  const user = obj.user ?? obj.user_upn;
  const resource = obj.resource;
  const riskLevel = obj.risk_level;
  const action = obj.action ?? obj.policy_action;
  const protocol = obj.protocol ?? obj.auth_protocol;
  const reason = obj.reason ?? obj.risk_reason;
  const srcIp = obj.source_ip ?? obj.src_ip;
  const level: "error" | "warn" | "info" = /high|critical/i.test(riskLevel) ? "error" : /medium/i.test(riskLevel) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "silverfort",
    level,
    category: "authentication",
    message: `Silverfort: ${action} user=${user} resource=${resource} risk=${riskLevel} protocol=${protocol ?? "?"}${reason ? ` reason=${reason}` : ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "silverfort-json",
  };
}

// Saviynt IGA/PAM API event JSON
//   { "task_type": "AccessCertification", "status": "Revoked", "username": "jdoe",
//     "endpoint": "Salesforce", "access_name": "Admin Role", "risk_score": 85, "decision": "Revoke" }
export function parseSaviyntJson(obj: any): NormalizedLog | null {
  if (!obj?.task_type && !obj?.certificationid) return null;
  if (!obj?.username && !obj?.user_name && !obj?.requestedFor) return null;
  if (!obj?.endpoint && !obj?.system_name) return null;
  const taskType = obj.task_type ?? obj.requestType;
  const status = obj.status ?? obj.decision ?? "unknown";
  const username = obj.username ?? obj.user_name ?? obj.requestedFor;
  const endpoint = obj.endpoint ?? obj.system_name;
  const accessName = obj.access_name ?? obj.rolename ?? obj.entitlement;
  const riskScore = obj.risk_score ?? obj.riskScore;
  const level: "error" | "warn" | "info" = riskScore >= 75 ? "error" : riskScore >= 50 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.createDate ? vendorTime(obj.timestamp ?? obj.createDate) : new Date(),
    source: "saviynt",
    level,
    category: "identity",
    message: `Saviynt IGA: ${taskType ?? "event"} user=${username} access=${accessName ?? "?"} endpoint=${endpoint} status=${status}${riskScore ? ` risk=${riskScore}` : ""}`,
    user: safeUser(username),
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "saviynt-json",
  };
}

// Bitsight Security Rating change / finding JSON
//   { "company": "...", "rating": 680, "rating_date": "...", "category": "Application Security",
//     "finding_type": "...", "severity": "MEDIUM", "assets": [{ "asset": "...", "affected": true }] }
export function parseBitsightJson(obj: any): NormalizedLog | null {
  if (!obj?.rating && !obj?.finding_type) return null;
  if (!obj?.company && !obj?.company_name) return null;
  if (!obj?.rating_date && !obj?.evidence_key && !obj?.severity) return null;
  const company = obj.company ?? obj.company_name;
  const rating = obj.rating ?? obj.grade;
  const category = obj.category ?? obj.risk_category;
  const findingType = obj.finding_type ?? obj.vulnerability;
  const severity = obj.severity ?? (rating < 600 ? "HIGH" : rating < 700 ? "MEDIUM" : "LOW");
  const assets = Array.isArray(obj.assets) ? obj.assets.length : 0;
  const level: "error" | "warn" | "info" = /high|critical/i.test(String(severity)) ? "error" : /medium/i.test(String(severity)) ? "warn" : "info";
  return {
    timestamp: obj.rating_date ? vendorTime(obj.rating_date) : new Date(),
    source: "bitsight",
    level,
    category: "vulnerability",
    message: `Bitsight: ${company} rating=${rating} [${severity}] category=${category ?? "?"} finding=${findingType ?? "?"}${assets ? ` assets=${assets}` : ""}`,
    action: severity,
    rawLine: JSON.stringify(obj),
    parserUsed: "bitsight-json",
  };
}

// Axonius Asset Management policy violation / device alert JSON
//   { "adapter_count": 3, "name": "...", "asset_type": "Device", "os": "Windows 10",

// RunZero network discovery asset change JSON
//   { "id": "...", "type": "asset", "change_type": "new|changed", "asset": { "name": "...",
//     "addresses": ["..."], "os": "...", "open_ports": [22, 80, 443] } }
export function parseRunZeroJson(obj: any): NormalizedLog | null {
  if (!obj?.change_type && !obj?.asset?.addresses) return null;
  if (!obj?.asset && !obj?.type) return null;
  if (!obj?.asset?.addresses && !obj?.asset?.name && !obj?.asset?.open_ports) return null;
  const changeType = obj.change_type ?? obj.type;
  const asset = obj.asset ?? obj;
  const assetName = asset.name ?? asset.hostname;
  const addresses = Array.isArray(asset.addresses) ? asset.addresses.slice(0, 3).join(",") : asset.addresses;
  const os = asset.os ?? asset.operating_system;
  const openPorts = Array.isArray(asset.open_ports) ? asset.open_ports.slice(0, 10).join(",") : "";
  const isNew = /new|added/i.test(changeType ?? "");
  return {
    timestamp: obj.discovered_at ? vendorTime(obj.discovered_at) : new Date(),
    source: "runzero",
    level: isNew ? "warn" : "info",
    category: "asset_management",
    message: `RunZero: ${changeType ?? "asset"} ${assetName ?? addresses ?? "unknown"}${os ? ` os=${os}` : ""}${openPorts ? ` ports=${openPorts}` : ""}`,
    sourceIp: safeIp(addresses?.split(",")[0]),
    hostname: assetName,
    action: changeType,
    rawLine: JSON.stringify(obj),
    parserUsed: "runzero-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 29 JSON parsers — Microsoft Cloud Security Products ────────────────

// Microsoft Defender for Cloud Apps (MCAS) alert JSON
//   { "activityId": "...", "severity": "High", "policyId": "...", "user": { "userName": "..." }, "IP": { "address": "..." } }
export function parseMCASAlert(obj: any): NormalizedLog | null {
  if (!obj?.activityId && !obj?.alertId) return null;
  // Bare policyId is NOT MCAS-distinctive (Lacework/Prisma alerts carry it
  // too) — require the MCAS object shapes: user.userName / IP.address /
  // resolveTime. Now that this batch dispatches BEFORE the generic SIEM/ITSM
  // alert batches, a loose gate here would steal from them.
  if (!obj?.user?.userName && !obj?.resolveTime && !obj?.IP?.address) return null;
  if (!obj?.severity && !obj?.status) return null;
  const alertId = obj.alertId ?? obj.activityId;
  const severity = obj.severity ?? obj.riskScore ?? "Medium";
  const policy = obj.policyId ?? obj.policy?.name ?? obj.title;
  const user = obj.user?.userName ?? obj.userId ?? obj.actor?.name;
  const ipAddr = obj.IP?.address ?? obj.ipAddress ?? obj.clientIp;
  const status = obj.status ?? obj.resolutionStatus ?? "active";
  const level: "error" | "warn" | "info" = /high|critical/i.test(String(severity)) ? "error" : /medium/i.test(String(severity)) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "mcas",
    level,
    category: "cloud",
    message: `MCAS Alert: ${policy ?? "unknown policy"} [${severity}] user=${user ?? "?"} status=${status}`,
    sourceIp: safeIp(ipAddr),
    user: safeUser(user),
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "mcas-alert",
  };
}

// Microsoft 365 Defender (unified XDR) incident/alert JSON
//   { "incidentId": 12345, "displayName": "...", "severity": "High", "status": "Active",
//     "assignedTo": "analyst@...", "entities": [{ "entityType": "User", "accountName": "..." }] }
export function parseM365DefenderIncident(obj: any): NormalizedLog | null {
  if (typeof obj?.incidentId !== "number" && !obj?.alertId) return null;
  if (!obj?.displayName || !obj?.severity) return null;
  if (!obj?.status && !obj?.determination && !obj?.classification) return null;
  const incidentId = obj.incidentId ?? obj.alertId;
  const severity = obj.severity;
  const status = obj.status ?? "active";
  const name = obj.displayName ?? obj.title;
  const classification = obj.classification ?? obj.determination;
  const entities = obj.entities ?? obj.evidence ?? [];
  const userEntity = Array.isArray(entities) ? entities.find((e: any) => /user/i.test(e.entityType ?? "")) : undefined;
  const user = userEntity?.accountName ?? userEntity?.upn ?? obj.assignedTo;
  const srcIp = (Array.isArray(entities) ? entities.find((e: any) => /ip/i.test(e.entityType ?? "")) : undefined)?.ipAddress;
  const level: "error" | "warn" | "info" = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.createdTime ? vendorTime(obj.createdTime) : new Date(),
    source: "m365-defender",
    level,
    category: "endpoint",
    message: `M365 Defender: ${name} [${severity}] status=${status}${classification ? ` classification=${classification}` : ""}${user ? ` assigned=${obj.assignedTo ?? user}` : ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "m365-defender-incident",
  };
}

// Microsoft Purview DLP alert/activity JSON
//   { "Workload": "Exchange", "Operation": "DlpRuleMatch", "PolicyName": "...",
//     "UserId": "user@...", "SensitiveInfoType": [{ "name": "Credit Card" }] }
export function parseMicrosoftPurview(obj: any): NormalizedLog | null {
  if (!obj?.Operation || !obj?.PolicyName) return null;
  if (!/DlpRuleMatch|DlpPolicyMatch|DlpIncident|DataSensitivity/i.test(obj.Operation)) return null;
  const operation = obj.Operation;
  const policy = obj.PolicyName ?? obj.DlpPolicy;
  const workload = obj.Workload ?? obj.RecordType;
  const userId = obj.UserId ?? obj.userPrincipalName;
  const sensInfoTypes = Array.isArray(obj.SensitiveInfoType)
    ? obj.SensitiveInfoType.map((s: any) => s.name ?? s.Name).join(", ")
    : obj.SensitiveInfoTypeName ?? "";
  const action = obj.RuleAction ?? obj.Action ?? "Detect";
  const level: "error" | "warn" | "info" = /Block|Quarantine/i.test(action) ? "warn" : "info";
  return {
    timestamp: obj.CreationTime ? vendorTime(obj.CreationTime) : new Date(),
    source: "purview-dlp",
    level,
    category: "data_loss_prevention",
    message: `Purview DLP: ${policy} [${operation}] types="${sensInfoTypes}" workload=${workload ?? "?"} action=${action}`,
    user: safeUser(userId),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "purview-dlp",
  };
}

// Microsoft Entra ID Protection risk detection JSON (formerly Azure AD Identity Protection)
//   { "id": "...", "riskEventType": "unfamiliarFeatures", "riskLevel": "high",
//     "userPrincipalName": "...", "ipAddress": "...", "detectionTimingType": "realtime" }
export function parseEntraIDProtection(obj: any): NormalizedLog | null {
  if (!obj?.riskEventType || !obj?.riskLevel) return null;
  if (!obj?.userPrincipalName && !obj?.userId) return null;
  if (!/low|medium|high|none/i.test(obj.riskLevel)) return null;
  const eventType = obj.riskEventType;
  const riskLevel = obj.riskLevel;
  const upn = obj.userPrincipalName ?? obj.userId;
  const ipAddr = obj.ipAddress ?? obj.location?.ipAddress;
  const city = obj.location?.city;
  const country = obj.location?.countryOrRegion;
  const status = obj.status ?? obj.riskState ?? "active";
  const level: "error" | "warn" | "info" = /high/i.test(riskLevel) ? "error" : /medium/i.test(riskLevel) ? "warn" : "info";
  return {
    timestamp: obj.activityDateTime ? vendorTime(obj.activityDateTime) : new Date(),
    source: "entra-id-protection",
    level,
    category: "authentication",
    message: `Entra ID Protection: ${eventType} [${riskLevel}] user=${upn}${ipAddr ? ` src=${ipAddr}` : ""}${city ? ` ${city},${country ?? ""}` : ""} status=${status}`,
    sourceIp: safeIp(ipAddr),
    user: safeUser(upn),
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "entra-id-protection",
  };
}

// SharePoint Online audit log JSON (Office 365 Management API)
//   { "Workload": "SharePoint", "Operation": "FileAccessedExtended", "UserId": "...",
//     "ObjectId": "https://tenant.sharepoint.com/.../doc.docx", "SiteUrl": "..." }
export function parseSharePointAudit(obj: any): NormalizedLog | null {
  if (obj?.Workload !== "SharePoint" && obj?.Workload !== "OneDrive") return null;
  if (!obj?.Operation || !obj?.ObjectId) return null;
  if (!obj?.UserId && !obj?.userPrincipalName) return null;
  const operation = obj.Operation;
  const userId = obj.UserId ?? obj.userPrincipalName;
  const objectId = obj.ObjectId;
  const siteUrl = obj.SiteUrl ?? obj.WebUrl;
  const ipAddr = obj.ClientIP ?? obj.ActorIpAddress;
  const isSensitive = /Delete|Move|AnonymousLink|ExternalShare|Download|AccessDenied|PermissionChange/i.test(operation);
  // TargetUserOrGroupName is the person the file was shared WITH — the
  // exfiltration destination — and TargetUserOrGroupType=Guest says they are
  // outside the tenant. Neither was emitted, so a rule keying on "anonymous link
  // to a file in /sites/Finance" or on the external recipient could not fire and
  // an analyst could not tell which document left the tenant.
  const target = obj.TargetUserOrGroupName;
  const targetType = obj.TargetUserOrGroupType;
  const fileName = obj.SourceFileName
    ?? (typeof objectId === "string" ? objectId.split("/").pop() : undefined);
  const external = /Guest|SecurityGroup|PartnerAccount/i.test(String(targetType ?? ""))
    || (typeof target === "string" && /@/.test(target)
        && typeof userId === "string" && userId.includes("@")
        && target.split("@")[1]?.toLowerCase() !== userId.split("@")[1]?.toLowerCase());
  const anonymous = /AnonymousLink/i.test(operation);
  const level: "error" | "warn" | "info" = (anonymous || external) ? "error" : isSensitive ? "warn" : "info";
  return {
    timestamp: obj.CreationTime ? vendorTime(obj.CreationTime) : new Date(),
    source: "sharepoint-audit",
    level,
    category: "data_access",
    message: [`SharePoint: ${operation} by ${userId}`,
              `object=${fileName ?? objectId}`,
              siteUrl ? `site=${siteUrl}` : "",
              target ? `target=${target}${targetType ? `(${targetType})` : ""}` : "",
              anonymous ? "anonymous_link" : "",
              external ? "external_recipient" : ""].filter(Boolean).join(" ").substring(0, 500),
    sourceIp: safeIp(ipAddr),
    user: safeUser(userId),
    action: operation,
    // The document that left the tenant is the pivot on a sharing event, and it
    // was the one thing not published as an indicator. `ObjectId` is a URL and
    // this parser holds it, but the only url IOC on an AnonymousLinkCreated came
    // from the post-parse sweep over `message` — which carries `site=` and the
    // bare file NAME, so what reached the column was
    // `https://…/sites/finance`, the site, not `…/sites/finance/Shared
    // Documents/Q3-Forecast.xlsx`, the file. The sweep could not have found it
    // either way: SharePoint and OneDrive paths contain spaces, and the URL
    // matcher stops at whitespace. Encode them so what is published is a URL
    // that can actually be fetched, searched and matched.
    iocs: (() => {
      const u = typeof objectId === "string" ? _iocUrl(objectId.replace(/ /g, "%20")) : undefined;
      return u ? [`url:${u}`] : undefined;
    })(),
    fields: {
      ...(fileName ? { fileName: String(fileName).slice(0, 300) } : {}),
      ...(typeof objectId === "string" ? { filePath: objectId.slice(0, 400) } : {}),
      ...(target ? { targetUser: String(target).slice(0, 128) } : {}),
      ...(obj.ItemType ? { targetClass: String(obj.ItemType) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "sharepoint-audit",
  };
}

// Exchange Online Protection (EOP) threat detection JSON
//   { "MessageId": "<...>", "SenderAddress": "...", "RecipientAddress": ["..."],
//     "ThreatName": "Phish", "DeliveryAction": "Quarantine", "NetworkMessageId": "..." }
export function parseEOPAlert(obj: any): NormalizedLog | null {
  if (!obj?.MessageId && !obj?.NetworkMessageId) return null;
  if (!obj?.SenderAddress || !obj?.ThreatName) return null;
  if (!obj?.DeliveryAction && !obj?.LatestDeliveryLocation) return null;
  const threatName = obj.ThreatName ?? obj.ThreatType;
  const action = obj.DeliveryAction ?? obj.LatestDeliveryLocation ?? "Unknown";
  const sender = obj.SenderAddress;
  const recipients = Array.isArray(obj.RecipientAddress) ? obj.RecipientAddress.slice(0, 3).join(",") : obj.RecipientAddress;
  const subject = obj.Subject ?? obj.EmailSubject;
  const isBlocked = /quarantine|block|delete/i.test(action);
  const level: "error" | "warn" | "info" = /phish|malware|ransomware/i.test(threatName) ? "error" : isBlocked ? "warn" : "info";
  return {
    timestamp: obj.DeliveryTime ? vendorTime(obj.DeliveryTime) : new Date(),
    source: "exchange-eop",
    level,
    category: "email",
    message: `EOP: ${threatName} from=${sender} to=${recipients ?? "?"} action=${action}${subject ? ` subject="${subject}"` : ""}`,
    user: safeUser(recipients),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "exchange-eop",
  };
}

// Azure Logic Apps workflow run audit JSON
//   { "resourceId": "...WORKFLOWS/MYAPP/RUNS/08...", "operationName": "Microsoft.Logic/workflows/workflowRunStarted",
//     "status": "Succeeded|Failed", "properties": { "actions": { ... } } }
export function parseAzureLogicApps(obj: any): NormalizedLog | null {
  if (!obj?.resourceId || !obj?.operationName) return null;
  if (!/logic.*workflow|workflows\/.*\/runs/i.test(obj.resourceId + obj.operationName)) return null;
  if (!obj?.status && !obj?.level) return null;
  const operationName = obj.operationName;
  const status = obj.status ?? obj.properties?.status ?? "Unknown";
  const workflowName = obj.resourceId?.split("/").find((_: string, i: number, a: string[]) => /WORKFLOWS/i.test(a[i - 1]));
  const runId = obj.resourceId?.split("/").pop();
  const caller = obj.properties?.createdBy ?? obj.caller ?? obj.identity?.principalId;
  const isFailed = /failed|fault/i.test(status);
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "azure-logic-apps",
    level: isFailed ? "warn" : "info",
    category: "cloud",
    message: `Azure Logic Apps: ${operationName} workflow=${workflowName ?? "?"} run=${runId ?? "?"} status=${status}${caller ? ` by=${caller}` : ""}`,
    user: safeUser(caller),
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "azure-logic-apps",
  };
}

// Microsoft Power Platform (Power Automate / Power Apps) audit log JSON
//   { "Workload": "MicrosoftFlow", "Operation": "CreateFlow", "UserId": "...",
//     "FlowName": "...", "FlowConnectors": ["...", "..."] }
export function parsePowerPlatformAudit(obj: any): NormalizedLog | null {
  if (!obj?.Workload || !obj?.Operation) return null;
  if (!/MicrosoftFlow|PowerApps|PowerPlatform|CDS|Dataverse/i.test(obj.Workload)) return null;
  if (!obj?.UserId && !obj?.userPrincipalName) return null;
  const operation = obj.Operation;
  const workload = obj.Workload;
  const userId = obj.UserId ?? obj.userPrincipalName;
  const flowName = obj.FlowName ?? obj.AppName ?? obj.EntityName ?? obj.ObjectId;
  const connectors = Array.isArray(obj.FlowConnectors) ? obj.FlowConnectors.slice(0, 3).join(",") : "";
  const isSensitive = /Delete|Export|Share|Permission|Grant/i.test(operation);
  return {
    timestamp: obj.CreationTime ? vendorTime(obj.CreationTime) : new Date(),
    source: "power-platform",
    level: isSensitive ? "warn" : "info",
    category: "cloud",
    message: `Power Platform [${workload}]: ${operation} by ${userId}${flowName ? ` item=${flowName}` : ""}${connectors ? ` connectors=${connectors}` : ""}`,
    user: safeUser(userId),
    action: operation,
    rawLine: JSON.stringify(obj),
    parserUsed: "power-platform-audit",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 28 JSON parsers — Windows Security Event formats ───────────────────

// NXLog JSON Windows Event (NXLog Community/Enterprise EventLog collector)
//   { "EventID": 4625, "Channel": "Security", "SourceName": "Microsoft-Windows-Security-Auditing",
//     "EventData": { "TargetUserName": "john", "IpAddress": "1.2.3.4", "LogonType": "3" } }
export function parseNXLogWindowsEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number" && typeof obj?.EventID !== "string") return null;
  if (!obj?.Channel && !obj?.SourceName) return null;
  if (!obj?.EventData && !obj?.Message) return null;
  const eidStr = String(obj.EventID);
  const eid = Number(eidStr);
  if (isNaN(eid) || eid < 1000) return null;
  // NXLog's im_msvistalog — the module that actually ships Windows events —
  // FLATTENS event data onto the top level; the nested `EventData` wrapper is a
  // different shape. With `?? {}` every field was lost on the flattened form:
  // a 4720 (user account created) rendered as "[EventID 4720] User account
  // created" with no account, no creator, no domain and no source address. The
  // same NXLog flattening was already fixed in parseWindowsPowerShellJson;
  // this is the second parser with the same blind spot.
  // Stump Industries, LLC
  const ed = obj.EventData ?? obj.event_data ?? obj;
  const computer = obj.Hostname ?? obj.Computer ?? obj.hostname;
  const user = ed.TargetUserName ?? ed.SubjectUserName ?? ed.AccountName ?? ed.UserName;
  const srcIp = ed.IpAddress ?? ed.SourceAddress ?? ed.WorkstationName;
  const domain = ed.TargetDomainName ?? ed.SubjectDomainName;
  const fullUser = domain && user ? `${domain}\\${user}` : user;
  const evt = WIN_EVENT_MAP[eidStr]
    // An unmapped id with a vendor-rendered Message ("'FIN-SQL-01' was
    // deleted.") kept only "Windows Event <id>" — the one informative field.
    ?? { level: "info" as const, category: "windows",
         desc: typeof obj.Message === "string" && obj.Message ? obj.Message.slice(0, 200) : `Windows Event ${eidStr}` };
  return {
    timestamp: obj.EventTime ? vendorTime(obj.EventTime) : new Date(),
    // `source` is the PRODUCT column: 22 shipped rules read it, and every
    // per-vendor aggregation groups by it. Preferring the machine name gave
    // every endpoint its own source, so the column stopped identifying the
    // product and no source-keyed rule could match. The `?? "windows"` fallback
    // already said what belongs here. The host is emitted as `hostname`.
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${fullUser ? ` — user=${fullUser}` : ""}${srcIp ? ` src=${srcIp}` : ""}${winJsonDetail(eidStr, ed).text}`,
    ...(Object.keys(winJsonDetail(eidStr, ed).fields).length ? { fields: winJsonDetail(eidStr, ed).fields } : {}),
    sourceIp: safeIp(srcIp),
    user: safeUser(fullUser),
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "nxlog-windows-event",
  };
}

// Elastic Agent / Winlogbeat ECS Windows event (v8 format)
//   { "event": { "code": "4625", "action": "logon-failed" }, "winlog": { "channel": "Security",
//     "event_data": { "TargetUserName": "...", "IpAddress": "..." } }, "host": { "name": "..." } }
export function parseElasticAgentWindowsEvent(obj: any): NormalizedLog | null {
  if (!obj?.event?.code || !obj?.winlog?.channel) return null;
  if (!obj?.winlog?.event_data && !obj?.winlog?.provider_name) return null;
  const eidStr = String(obj.event.code);
  const eid = Number(eidStr);
  if (isNaN(eid)) return null;
  const ed = obj.winlog.event_data ?? {};
  const computer = obj.host?.name ?? obj.winlog?.computer_name;
  const user = ed.TargetUserName ?? ed.SubjectUserName ?? ed.AccountName
    ?? obj.user?.name ?? obj.winlog?.user?.name;
  const srcIp = ed.IpAddress ?? ed.SourceAddress ?? obj.source?.ip;
  const domain = ed.TargetDomainName ?? ed.SubjectDomainName ?? obj.user?.domain;
  const fullUser = domain && user ? `${domain}\\${user}` : user;
  const evt = WIN_EVENT_MAP[eidStr]
    // An unmapped id with a vendor-rendered Message ("'FIN-SQL-01' was
    // deleted.") kept only "Windows Event <id>" — the one informative field.
    ?? { level: "info" as const, category: "windows",
         desc: typeof obj.Message === "string" && obj.Message ? obj.Message.slice(0, 200) : `Windows Event ${eidStr}` };
  return {
    timestamp: obj["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${fullUser ? ` — user=${fullUser}` : ""}${srcIp ? ` src=${srcIp}` : ""}${winJsonDetail(eidStr, ed).text}`,
    ...(Object.keys(winJsonDetail(eidStr, ed).fields).length ? { fields: winJsonDetail(eidStr, ed).fields } : {}),
    sourceIp: safeIp(srcIp),
    user: safeUser(fullUser),
    hostname: computer,
    action: obj.event?.action,
    rawLine: JSON.stringify(obj),
    parserUsed: "elastic-agent-windows-event",
  };
}

// Microsoft Sentinel SecurityEvent table JSON (Log Analytics workspace export)
//   { "EventID": 4625, "Account": "DOMAIN\\user", "Computer": "DC01",
//     "IpAddress": "...", "LogonType": 3, "Activity": "4625 - An account failed..." }
export function parseMicrosoftSentinelSecurityEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number") return null;
  if (!obj?.Computer || !obj?.Activity) return null;
  if (!obj?.Account && !obj?.TargetAccount && !obj?.SubjectAccount) return null;
  const eidStr = String(obj.EventID);
  // NXLog's im_msvistalog — the most common Windows log shipper — emits
  // `Hostname`, not `Computer`. Reading only the latter left `hostname` NULL on
  // every Sysmon, logon, process-create, service-install and scheduled-task
  // event from an NXLog-shipped estate. `hostname` is a GROUPING entity: a
  // threshold rule counting per host cannot fill a window whose group key is
  // null, so those rules were enabled and could not fire. The PowerShell 4104
  // parser was given this spelling already; its siblings were not.
  const computer = obj.Computer ?? obj?.Hostname ?? obj?.hostname;
  const account = obj.Account ?? obj.TargetAccount ?? obj.SubjectAccount;
  const ipAddr = obj.IpAddress ?? obj.WorkstationName;
  const logonType = obj.LogonType;
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "windows", desc: "" };
  const desc = evt.desc || obj.Activity?.replace(/^\d+ - /, "") || `Windows Event ${eidStr}`;
  return {
    timestamp: obj.TimeGenerated ? vendorTime(obj.TimeGenerated) : new Date(),
    // The machine name, not the product — the same swap as the 34 sites in this
    // batch. It is emitted as `hostname` five lines below, where it already was.
    source: "azure-sentinel",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${obj.EventID}] ${desc}${account ? ` — account=${account}` : ""}${logonType ? ` logonType=${logonType}` : ""}`,
    sourceIp: safeIp(ipAddr),
    user: safeUser(account),
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "sentinel-security-event",
  };
}

// Windows Defender / Microsoft Defender Antivirus event JSON
//   { "EventID": 1116, "ThreatName": "Ransom:Win32/...", "SeverityName": "Severe",
//     "ActionName": "Quarantine", "ComputerName": "HOST01", "Path": "C:\\..." }
export function parseWindowsDefenderJson(obj: any): NormalizedLog | null {
  if (!obj?.ThreatName && !obj?.ThreatID) return null;
  if (!obj?.ComputerName && !obj?.Computer) return null;
  if (!obj?.SeverityName && !obj?.ActionName && !obj?.DetectionSource) return null;
  const eidStr = String(obj.EventID ?? "");
  const computer = obj.ComputerName ?? obj.Computer ?? obj?.Hostname ?? obj?.hostname;
  const threatName = obj.ThreatName ?? obj.ThreatID;
  const severity = obj.SeverityName ?? obj.Severity ?? "Unknown";
  const action = obj.ActionName ?? obj.Action ?? "Detected";
  const path = obj.Path ?? obj.FilePath ?? obj.ResourcePath;
  const user = obj.UserName ?? obj.DetectionUser ?? obj.User;
  const srcIp = obj.ProcessIP ?? obj.SourceIP;
  const level: "error" | "warn" | "info" = /severe|high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.DetectionTime ? vendorTime(obj.DetectionTime) : new Date(),
    source: "windows-defender",
    level,
    category: "endpoint",
    message: `Windows Defender: ${threatName} [${severity}] → ${action}${path ? ` path=${path}` : ""}`,
    user: safeUser(user),
    hostname: computer,
    sourceIp: safeIp(srcIp),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "windows-defender-json",
  };
}

// Windows Remote Desktop (RDP) session event JSON
//   { "EventID": 4825, "TargetUserName": "...", "IpAddress": "...", "Computer": "..." }
//   or Elastic ECS: { "event": { "code": "4625" }, "source": { "ip": "..." }, "destination": { "ip": "..." } }
export function parseWindowsRDPEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number" && typeof obj?.EventID !== "string") return null;
  const eid = Number(obj.EventID);
  const RDP_EIDS = new Set([4778, 4779, 4800, 4801, 4825, 1148, 1149, 1158, 4624, 4625]);
  if (!RDP_EIDS.has(eid)) return null;
  if (!obj?.IpAddress && !obj?.ClientAddress && !obj?.SessionID) return null;
  const computer = obj.Computer ?? obj.ComputerName ?? obj.hostname ?? obj?.Hostname ?? obj?.hostname;
  const user = obj.TargetUserName ?? obj.UserName ?? obj.AccountName;
  const srcIp = obj.IpAddress ?? obj.ClientAddress ?? obj.SourceAddress;
  const sessionId = obj.SessionID ?? obj.TargetSessionId;
  const eidStr = String(eid);
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "authentication", desc: `RDP Event ${eidStr}` };
  return {
    timestamp: obj.TimeGenerated ?? obj.TimeCreated ? vendorTime(obj.TimeGenerated ?? obj.TimeCreated) : new Date(),
    source: "windows-rdp",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${user ? ` — user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${sessionId ? ` session=${sessionId}` : ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "windows-rdp-event",
  };
}

// Windows Service installation / modification event JSON (4697, 7045)
//   { "EventID": 4697, "ServiceName": "evilsvc", "ServiceFileName": "C:\\...", "Computer": "..." }
export function parseWindowsServiceEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number" && typeof obj?.EventID !== "string") return null;
  const eid = Number(obj.EventID);
  if (![4697, 7045, 7040].includes(eid)) return null;
  if (!obj?.ServiceName && !obj?.param1) return null;
  const computer = obj.Computer ?? obj.ComputerName ?? obj.hostname ?? obj?.Hostname ?? obj?.hostname;
  const serviceName = obj.ServiceName ?? obj.param1;
  // `ServiceType` was a fallback for the FILE, so a record carrying a type but no
  // image path rendered "file=user mode service" — a service type in the field an
  // analyst reads as the binary on disk. param2 is the image path for 7045.
  const serviceFile = obj.ServiceFileName ?? obj.ImagePath ?? obj.param2;
  const serviceType = obj.ServiceType ?? obj.param3;
  // The start type is what makes a service PERSISTENCE rather than a one-off:
  // "auto start" survives reboot. 7045 puts it in param4 and it was dropped, so
  // a demand-start service and a boot-persistent one read identically.
  const startType = obj.ServiceStartType ?? obj.StartType ?? obj.param4;
  const user = obj.SubjectUserName ?? obj.AccountName;
  const eidStr = String(eid);
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "warn" as const, category: "persistence", desc: `Windows Service Event ${eidStr}` };
  return {
    timestamp: obj.TimeGenerated ?? obj.TimeCreated ? vendorTime(obj.TimeGenerated ?? obj.TimeCreated) : new Date(),
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc} — service=${serviceName}${serviceFile ? ` file=${serviceFile}` : ""}${serviceType ? ` type=${serviceType}` : ""}${startType ? ` start=${startType}` : ""}${user ? ` by=${user}` : ""}`,
    user: safeUser(user),
    hostname: computer,
    fields: (serviceFile || startType || serviceName) ? {
      ...(serviceName ? { serviceName: String(serviceName) } : {}),
      ...(serviceFile ? { serviceImagePath: String(serviceFile) } : {}),
      ...(startType ? { serviceStartType: String(startType) } : {}),
    } : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "windows-service-event",
  };
}

// Windows Scheduled Task event JSON (4698-4702)
//   { "EventID": 4698, "TaskName": "\\Microsoft\\...\\EvilTask", "Computer": "...", "SubjectUserName": "..." }
export function parseWindowsScheduledTaskEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number" && typeof obj?.EventID !== "string") return null;
  const eid = Number(obj.EventID);
  if (![4698, 4699, 4700, 4701, 4702].includes(eid)) return null;
  if (!obj?.TaskName) return null;
  const computer = obj.Computer ?? obj.ComputerName ?? obj.hostname ?? obj?.Hostname ?? obj?.hostname;
  const taskName = obj.TaskName;
  const user = obj.SubjectUserName ?? obj.AccountName;
  const taskContent = obj.TaskContent ?? obj.TaskDescription;
  const eidStr = String(eid);
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "warn" as const, category: "persistence", desc: `Scheduled Task Event ${eidStr}` };
  const isSuspicious = /\\AppData|Temp\\|\\Public\\|PowerShell|cmd\.exe|wscript|cscript|mshta/i.test(taskName + (taskContent ?? ""));
  // `TaskContent` is the task DEFINITION, and it was read for the suspicion
  // test above and then thrown away. So a 4698 rendered the task NAME — which
  // on a persistence event is the attacker's lie, chosen to look like
  // Microsoft's own (`\Microsoft\Windows\UpdateOrchestrator\SysHelper`) — and
  // dropped the Command, which is the truth: `C:\Users\Public\svchost.exe -w
  // hidden`, a fake svchost in a world-writable directory, run hidden at
  // logon. Every rule that matches a masquerading binary or a suspicious
  // command line was reading the lie and never the truth.
  const cmd = typeof taskContent === "string"
    ? taskContent.match(/<Command>\s*([^<]{1,400})\s*<\/Command>/i)?.[1]?.trim() : undefined;
  const args = typeof taskContent === "string"
    ? taskContent.match(/<Arguments>\s*([^<]{1,400})\s*<\/Arguments>/i)?.[1]?.trim() : undefined;
  const runAs = typeof taskContent === "string"
    ? taskContent.match(/<UserId>\s*([^<]{1,120})\s*<\/UserId>/i)?.[1]?.trim() : undefined;
  const trigger = typeof taskContent === "string"
    ? taskContent.match(/<(LogonTrigger|BootTrigger|TimeTrigger|CalendarTrigger|EventTrigger|IdleTrigger|RegistrationTrigger)\b/i)?.[1] : undefined;
  return {
    timestamp: obj.TimeGenerated ?? obj.TimeCreated ? vendorTime(obj.TimeGenerated ?? obj.TimeCreated) : new Date(),
    source: "windows",
    level: isSuspicious ? "error" : evt.level,
    category: evt.category,
    message: [`[EventID ${eid}] ${evt.desc} — task=${taskName}`,
              user ? `by=${user}` : "",
              cmd ? `command="${cmd}${args ? ` ${args}` : ""}"` : "",
              trigger ? `trigger=${trigger}` : "",
              runAs ? `runAs=${runAs}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    hostname: computer,
    fields: {
      taskName: String(taskName).slice(0, 256),
      ...(cmd ? { commandLine: `${cmd}${args ? ` ${args}` : ""}`.slice(0, 500) } : {}),
      ...(cmd ? { fileName: cmd.split("\\").pop()!.slice(0, 128) } : {}),
      ...(trigger ? { triggerType: trigger.slice(0, 32) } : {}),
      ...(runAs ? { targetUser: runAs.slice(0, 64) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "windows-scheduled-task",
  };
}

// Windows Group Policy processing event JSON (4819, 6144, 6145)
//   { "EventID": 6145, "Computer": "...", "GPOList": "Default Domain Policy", "ErrorCode": "..." }
export function parseWindowsGPOEvent(obj: any): NormalizedLog | null {
  if (typeof obj?.EventID !== "number" && typeof obj?.EventID !== "string") return null;
  const eid = Number(obj.EventID);
  if (![4819, 6144, 6145].includes(eid)) return null;
  if (!obj?.Computer && !obj?.ComputerName && !obj?.hostname) return null;
  const computer = obj.Computer ?? obj.ComputerName ?? obj.hostname ?? obj?.Hostname ?? obj?.hostname;
  const gpoList = obj.GPOList ?? obj.PolicyName ?? obj.GPOName;
  const errorCode = obj.ErrorCode ?? obj.Error;
  const user = obj.SubjectUserName ?? obj.PrincipalSamName;
  const eidStr = String(eid);
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "policy_change", desc: `GPO Event ${eidStr}` };
  return {
    timestamp: obj.TimeGenerated ?? obj.TimeCreated ? vendorTime(obj.TimeGenerated ?? obj.TimeCreated) : new Date(),
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: `[EventID ${eid}] ${evt.desc}${gpoList ? ` — gpo=${gpoList}` : ""}${errorCode ? ` error=${errorCode}` : ""}${user ? ` user=${user}` : ""}`,
    user: safeUser(user),
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "windows-gpo-event",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 27 JSON parsers — More Endpoint & Email Security ───────────────────

// Harfanglab EDR API alert JSON
//   { "agent_id": "...", "rule": { "name": "...", "score": 95 }, "process": { "name": "..." }, "status": "detected" }
export function parseHarfanglabJson(obj: any): NormalizedLog | null {
  if (!obj?.agent_id || !obj?.rule?.name) return null;
  if (typeof obj.rule.score !== "number" && !obj.process?.name) return null;
  const hostname = obj.hostname ?? obj.endpoint ?? obj.host ?? "unknown";
  const ruleName = obj.rule.name;
  const score = obj.rule.score ?? obj.threat_score;
  const processName = obj.process?.name ?? obj.process_name;
  const status = obj.status ?? obj.action ?? "detected";
  const user = obj.username ?? obj.user ?? obj.owner;
  const srcIp = obj.local_ip ?? obj.src_ip ?? obj.ip;
  const level = score >= 80 ? "error" : score >= 50 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "harfanglab",
    level,
    category: "endpoint",
    message: `HarfangLab EDR: ${ruleName} on ${hostname} [${processName ?? ""}] score=${score ?? "?"}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    hostname,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "harfanglab-json",
  };
}

// Cynet 360 API alert JSON
//   { "alert_type": "Ransomware", "endpoint_name": "...", "threat_name": "...", "severity": "High", "status": "Resolved" }
export function parseCynet360Json(obj: any): NormalizedLog | null {
  if (!obj?.alert_type || !obj?.endpoint_name) return null;
  if (!obj?.threat_name && !obj?.cynet_id) return null;
  const alertType = obj.alert_type;
  const endpoint = obj.endpoint_name ?? obj.hostname ?? obj.host;
  const threatName = obj.threat_name ?? alertType;
  const severity = obj.severity ?? obj.risk_level ?? "Medium";
  const status = obj.status ?? obj.resolution ?? "detected";
  const srcIp = obj.ip_address ?? obj.host_ip ?? obj.src_ip;
  const user = obj.username ?? obj.user;
  const level = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "cynet-360",
    level,
    category: "endpoint",
    message: `Cynet 360: ${alertType} — ${threatName} on ${endpoint}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    hostname: endpoint,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "cynet-360-json",
  };
}

// Blackpoint Cyber MDR webhook JSON
//   { "incident_id": "...", "threat_type": "Lateral Movement", "endpoint": "...", "severity": "High", "status": "Active" }
export function parseBlackpointCyberJson(obj: any): NormalizedLog | null {
  if (!obj?.incident_id || !obj?.threat_type) return null;
  if (!obj?.endpoint && !obj?.hostname) return null;
  const incidentId = obj.incident_id;
  const threatType = obj.threat_type;
  const endpoint = obj.endpoint ?? obj.hostname ?? obj.host;
  const severity = obj.severity ?? "Medium";
  const status = obj.status ?? "active";
  const srcIp = obj.ip_address ?? obj.host_ip ?? obj.src_ip;
  const level = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "blackpoint-cyber",
    level,
    category: "endpoint",
    message: `Blackpoint Cyber MDR: ${threatType} [${incidentId}] on ${endpoint}`,
    sourceIp: safeIp(srcIp),
    hostname: endpoint,
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "blackpoint-cyber-json",
  };
}

// Check Point Harmony Endpoint JSON (SmartEvent / Management API alert)
//   { "blade": "Anti-Bot", "protection_name": "...", "host": "...", "severity": "Critical", "action": "Prevent" }
export function parseCheckPointHarmonyJson(obj: any): NormalizedLog | null {
  if (!obj?.blade || !obj?.protection_name) return null;
  if (!/Anti-Bot|Anti-Virus|Threat Emulation|Sandblast|Harmony/i.test(obj.blade ?? obj.product ?? "")) return null;
  const blade = obj.blade ?? obj.product;
  const protection = obj.protection_name ?? obj.malware_name;
  const host = obj.host ?? obj.endpoint_name ?? obj.src_machine_name;
  const severity = obj.severity ?? obj.confidence_level ?? "Medium";
  const action = obj.action ?? obj.prevention_key ?? "detect";
  const srcIp = obj.src ?? obj.src_ip ?? obj.origin_ip;
  const user = obj.src_user_name ?? obj.user_name ?? obj.user;
  const level = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.time ? vendorTime(obj.time * 1000) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "checkpoint-harmony-endpoint",
    level,
    category: "endpoint",
    message: `CP Harmony Endpoint [${blade}]: ${protection} on ${host ?? "unknown"}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    hostname: host,
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "checkpoint-harmony-endpoint-json",
  };
}

// Sublime Security API alert JSON
//   { "id": "...", "rule": { "name": "..." }, "message": { "from": { "email": "..." } }, "action": "move_to_spam", "score": 0.93 }
export function parseSublimeSecurityJson(obj: any): NormalizedLog | null {
  if (!obj?.rule?.name || !obj?.action) return null;
  if (!obj?.message?.from?.email && !obj?.sender && !obj?.from_address) return null;
  const ruleName = obj.rule.name;
  const action = obj.action;
  const from = obj.message?.from?.email ?? obj.sender ?? obj.from_address;
  const to = obj.message?.to?.[0]?.email ?? obj.recipient ?? obj.to_address;
  const score = obj.score ?? obj.rule?.score;
  const severity = obj.severity ?? (score >= 0.9 ? "high" : score >= 0.6 ? "medium" : "low");
  const level = /block|quarantine|move_to_spam/i.test(action) ? "warn" : "info";
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "sublime-security",
    level,
    category: "email",
    message: `Sublime Security: ${ruleName} → ${action} | from=${from ?? "?"} to=${to ?? "?"}`,
    // Recipient, not sender — see the syslog sibling. `to` was extracted and
    // printed and then dropped from the identity column, so the attacker was
    // the principal and the targeted mailbox was nowhere.
    user: safeUser(to),
    ...(from ? { fields: { senderAddress: String(from).slice(0, 320) } } : {}),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "sublime-security-json",
  };
}

// Cofense Triage / Intelligence API report JSON
//   { "report_id": 1234, "category": "Malicious", "threat_type": "Phishing", "reporter": "user@example.com", "phish_score": 0.95 }
export function parseCofenseJson(obj: any): NormalizedLog | null {
  if (!obj?.report_id || !obj?.threat_type) return null;
  if (!obj?.reporter && !obj?.reporter_email) return null;
  const reportId = obj.report_id;
  const threatType = obj.threat_type;
  const category = obj.category ?? obj.classification ?? "unknown";
  const reporter = obj.reporter ?? obj.reporter_email;
  const subject = obj.subject ?? obj.email_subject;
  const score = obj.phish_score ?? obj.score;
  const level = /malicious|phishing/i.test(category) ? "warn" : "info";
  return {
    timestamp: obj.reported_at ? vendorTime(obj.reported_at) : new Date(),
    source: "cofense",
    level,
    category: "email",
    // subject and phish_score are optional in the Triage API payload; both
    // used to render as `?`, so an absent subject became `subject="?"` — a
    // stated value, and one that matches a `subject=` message search.
    message: [
      `Cofense: ${threatType} [#${reportId}] from reporter=${reporter}`,
      subject ? `subject="${subject}"` : "",
      score !== undefined && score !== null ? `score=${score}` : "",
    ].filter(Boolean).join(" "),
    user: safeUser(reporter),
    action: category,
    rawLine: JSON.stringify(obj),
    parserUsed: "cofense-json",
  };
}

// Ironscales API incident JSON

// Sekoia.io Intelligence Center / XDR API alert JSON
//   { "rule": { "uuid": "...", "name": "..." }, "severity": 80, "source": { "ip": "..." }, "status": "ongoing" }
export function parseSekoiaIOJson(obj: any): NormalizedLog | null {
  if (!obj?.rule?.uuid || !obj?.rule?.name) return null;
  if (typeof obj.severity === "undefined" && !obj.status) return null;
  const ruleName = obj.rule.name;
  const severity = obj.severity ?? obj.urgency?.value ?? 50;
  const status = obj.status ?? "ongoing";
  const srcIp = obj.source?.ip ?? obj.source_ip ?? obj.src_ip;
  const dstIp = obj.target?.ip ?? obj.destination_ip ?? obj.dst_ip;
  const user = obj.source?.user ?? obj.username ?? obj.user;
  const level = severity >= 80 ? "error" : severity >= 50 ? "warn" : "info";
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "sekoia-io",
    level,
    category: "siem",
    message: `Sekoia.io XDR: ${ruleName} [severity=${severity}] status=${status}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    user: safeUser(user),
    action: status,
    rawLine: JSON.stringify(obj),
    parserUsed: "sekoia-io-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 26 JSON parsers — Endpoint Security ─────────────────────────────────

// CrowdStrike Falcon Streaming API / Event Stream JSON
//   { "metadata": { "eventType": "DetectionSummaryEvent|AuthActivityAuditEvent|...",
//     "customerIDString": "..." }, "event": { "DetectId": "...", "Severity": N,
//     "ComputerName": "...", "UserName": "...", "FileName": "...",
//     "CommandLine": "...", "PatternDispositionDescription": "..." } }
export function parseCrowdStrikeFalconJson(obj: any): NormalizedLog | null {
  if (!obj?.metadata?.eventType || !obj?.event) return null;
  if (!/DetectionSummaryEvent|AuthActivityAuditEvent|UserActivityAuditEvent|IncidentSummaryEvent|NetworkContainEvent|ProcessRollup2/i.test(obj.metadata.eventType)) return null;
  const ev = obj.event;
  // The detection schema changed names in 2024 (EppDetectionSummaryEvent):
  // Hostname for ComputerName, Name / Description for DetectName /
  // DetectDescription, a 0–100 Severity. Reading only the old names left the
  // current event with no host and no detection name.
  const host = ev.ComputerName ?? ev.Hostname ?? ev.HostName ?? ev.HostnameField;
  const detectName = ev.DetectName ?? ev.Name;
  const detectDesc = ev.DetectDescription ?? ev.Description;
  const evType = String(obj.metadata.eventType);
  // The two audit streams are about the CONSOLE, not an endpoint: who signed
  // in to Falcon and what they changed there. `Success: false` on an
  // authentication was reported as action "allow".
  const isAuthAudit = /AuthActivityAuditEvent/i.test(evType);
  const isUserAudit = /UserActivityAuditEvent/i.test(evType);
  const auditFailed = (isAuthAudit || isUserAudit) && ev.Success === false;
  const fine = Number(ev.FineScore);
  // Precedence: === binds tighter than ||, and || tighter than ?:. Without the
  // parens this was Number((ev.Severity || SeverityName==="Critical") ? 4 : …) — so
  // ev.Severity was only a truthiness GATE and any numeric Severity (which normal
  // DetectionSummaryEvents always carry, 1–5) pinned sev=4 → level "error", routing
  // even Low/Informational detections into the HIGH lane (the same operator-precedence
  // class fixed in parseAzureLog). Use the numeric Severity's VALUE, with the
  // SeverityName mapping only as a fallback when it's absent/zero.
  const sev = Number(ev.Severity) || (ev.SeverityName === "Critical" ? 4 : ev.SeverityName === "High" ? 3 : ev.SeverityName === "Medium" ? 2 : 1);
  // Two severity scales are in use. The legacy detection event grades 1–5; the
  // current one (EppDetectionSummaryEvent) grades 0–100, where 10 is
  // Informational. Read as a 1–5 number, every current detection — an
  // informational custom-rule match included — cleared the "3 or more" bar and
  // was raised as an error. The NAME means the same on both, so it decides the
  // level; the number is used only when there is no name, on its own scale.
  const sevFromName = ev.SeverityName === "Critical" ? 4 : ev.SeverityName === "High" ? 3
    : ev.SeverityName === "Medium" ? 2 : ev.SeverityName === "Low" || ev.SeverityName === "Informational" ? 1 : 0;
  const sevGrade = sevFromName || (sev > 5 ? (sev >= 90 ? 4 : sev >= 70 ? 3 : sev >= 50 ? 2 : 1) : sev);
  const isBlocked = /Blocked|Prevented|Killed/i.test(ev.PatternDispositionDescription || ev.Tactic || "");
  const iocs: string[] = [];
  if (typeof ev.SHA256String === "string" && /^[0-9a-f]{64}$/i.test(ev.SHA256String)) iocs.push(`sha256:${ev.SHA256String.toLowerCase()}`);
  if (typeof ev.SHA1String === "string" && /^[0-9a-f]{40}$/i.test(ev.SHA1String)) iocs.push(`sha1:${ev.SHA1String.toLowerCase()}`);
  if (typeof ev.MD5String === "string" && /^[0-9a-f]{32}$/i.test(ev.MD5String)) iocs.push(`md5:${ev.MD5String.toLowerCase()}`);
  // Auth/UserActivity audit events carry UTCTimestamp — seconds in most
  // streams, milliseconds in some — where detections carry ProcessStartTime.
  const utcTs = Number(ev.UTCTimestamp);
  return {
    timestamp: ev.ProcessStartTime ? vendorTime(ev.ProcessStartTime * 1000)
      : ev.DetectTime ? vendorTime(ev.DetectTime * 1000)
      : utcTs ? vendorTime(utcTs > 1e12 ? utcTs : utcTs * 1000)
      : new Date(),
    source: "crowdstrike-falcon",
    level: auditFailed ? "warn"
      : isAuthAudit || isUserAudit ? "info"
      : /IncidentSummaryEvent/i.test(evType) && Number.isFinite(fine) ? (fine >= 8 ? "error" : fine >= 4 ? "warn" : "info")
      : sevGrade >= 3 ? "error" : sevGrade >= 2 ? "warn" : "info",
    category: isAuthAudit ? "authentication" : isUserAudit ? "audit"
      : /Detection|Incident/i.test(obj.metadata.eventType) ? "threat" : "endpoint",
    // DetectName/DetectDescription is WHAT CROWDSTRIKE FOUND — "Ransomware",
    // "Credential Theft" — and it was missing from the message entirely, so the
    // correlation engine (which matches on `message`) could not see it. Measured:
    // a Falcon DetectionSummaryEvent for Ransomware fired ZERO of ~1,800 rules.
    // EDR is the highest-signal source in the stack and its verdict was being
    // dropped on the floor between the parser and the rules.
    // Audit events (AuthActivityAuditEvent / UserActivityAuditEvent) name the
    // principal UserId, the client UserIp and the operation OperationName —
    // none of which this message read, so a two-factor denial rendered as
    // 'type=AuthActivityAuditEvent host= user= file="" …' with every field
    // empty. Include them when present; detection fields are unaffected.
    // …and the COMMAND LINE was still missing. It sat in `fields.commandLine`
    // while detection rules resolve `message`, so the one string that says
    // what actually ran — `rundll32.exe comsvcs.dll MiniDump 704 …`,
    // `procdump64.exe -ma lsass.exe` — was invisible to them. Measured against
    // the shipped library: three credential-dumping rules were DARK on Falcon
    // detections carrying exactly those command lines, among them "LSASS
    // Memory Dump via Comsvcs.dll", which exists for that technique and
    // nothing else. This repo already fixed the identical defect for Defender;
    // the flagship EDR still had it.
    //
    // The trailing fields were also emitted unconditionally, so an audit event
    // with no file and no disposition ended `file="" disposition=""` — empty
    // assignments that read as "this field is blank" rather than "the record
    // did not state it".
    message: [`[CrowdStrike Falcon] type=${obj.metadata.eventType}`,
              detectName ? `detect="${String(detectName).substring(0, 120)}"` : "",
              detectDesc ? `desc="${String(detectDesc).substring(0, 160)}"` : "",
              (ev.IncidentID ?? ev.IncidentId) ? `incident=${ev.IncidentID ?? ev.IncidentId}` : "",
              Number.isFinite(fine) ? `score=${fine}` : "",
              ev.State ? `state=${ev.State}` : "",
              ev.OperationName ? `op=${ev.OperationName}` : "",
              ev.ServiceName ? `service="${ev.ServiceName}"` : "",
              // "failed", not `success=false`: a message that contains the word
              // "success" reads as a success to anything scanning it for a verdict.
              ev.Success !== undefined ? (ev.Success === false ? "result=failed" : "success=true") : "",
              host ? `host=${host}` : "",
              ev.UserName || ev.UserId ? `user=${ev.UserName || ev.UserId}` : "",
              ev.FileName ? `file="${ev.FileName}"` : "",
              ev.CommandLine ? `cmd="${String(ev.CommandLine).substring(0, 400)}"` : "",
              ev.ParentBaseFileName ? `parent=${ev.ParentBaseFileName}` : "",
              `severity=${ev.SeverityName || sev}`,
              ev.PatternDispositionDescription
                ? `disposition="${String(ev.PatternDispositionDescription).substring(0, 80)}"` : "",
              ev.SHA256String ? `sha256=${ev.SHA256String}` : "",
              ev.Tactic ? `tactic=${ev.Tactic}` : "",
              ev.Technique ? `technique=${ev.Technique}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(ev.LocalIP || ev.NetworkAccessIP || ev.UserIp),
    hostname: host,
    user: safeUser(ev.UserName || ev.UserId),
    // "allow" was the default for ANY event whose disposition text didn't say
    // Blocked/Prevented/Killed — so a detection Falcon merely REPORTED (the common
    // case for a DetectionSummaryEvent, where PatternDispositionDescription is
    // often absent) was recorded as though the endpoint had permitted it. On a
    // detection that is not just wrong, it is backwards: unknown disposition means
    // the threat was DETECTED and possibly still running, so it is reported as
    // "detected" and only a genuine allow-verdict says allow.
    action: isAuthAudit ? (auditFailed ? "login_failed" : "login")
      // A console operation's name is not a verdict ("detection_update" is an
      // analyst editing a detection, not a detection), so it goes in a field of
      // its own and the action column is left empty.
      : isUserAudit ? undefined
      : isBlocked
      ? "deny"
      : /Detection|Incident/i.test(obj.metadata.eventType) ? "detected" : "allow",
    iocs: iocs.length > 0 ? iocs : undefined,
    // CrowdStrike has already done the ATT&CK mapping and named the disposition;
    // the post-parse extractor can only find a literal T#### string, which the
    // Streaming payload does not contain, so both were being thrown away.
    fields: {
      ...(isAuthAudit || isUserAudit ? { outcome: auditFailed ? "failure" : "success" } : {}),
      ...(isUserAudit && Array.isArray(ev.AuditKeyValues)
        ? { auditDetail: ev.AuditKeyValues.map((k: any) => `${k?.Key}=${k?.ValueString ?? ""}`).join(" ").slice(0, 400) } : {}),
      ...((ev.IncidentID ?? ev.IncidentId) ? { incidentId: String(ev.IncidentID ?? ev.IncidentId).slice(0, 128) } : {}),
      ...(isUserAudit && ev.OperationName ? { operation: String(ev.OperationName).slice(0, 96) } : {}),
      ...(isUserAudit && ev.ServiceName ? { service: String(ev.ServiceName).slice(0, 96) } : {}),
      ...(ev.CommandLine ? { commandLine: String(ev.CommandLine).slice(0, 500) } : {}),
      ...(ev.FileName ? { fileName: String(ev.FileName).slice(0, 300) } : {}),
      ...(ev.FilePath ? { filePath: String(ev.FilePath).slice(0, 400) } : {}),
      ...(ev.ParentCommandLine ? { parentProcess: String(ev.ParentImageFileName ?? ev.ParentCommandLine).slice(0, 300) } : {}),
      ...(ev.PatternDispositionDescription ? { disposition: String(ev.PatternDispositionDescription).slice(0, 200) } : {}),
      ...(ev.Tactic ? { mitreTactic: String(ev.Tactic).slice(0, 100) } : {}),
      // Technique is sometimes the ATT&CK ID and sometimes its name — keep each
      // in the field that means it, rather than filing "OS Credential Dumping"
      // where a rule expects T1003.
      ...(ev.Technique
        ? (/^T\d{4}(?:\.\d{3})?$/.test(String(ev.Technique))
            ? { mitreTechniqueId: String(ev.Technique) }
            : { mitreTechnique: String(ev.Technique).slice(0, 150) })
        : {}),
      ...(!ev.Technique || !/^T\d{4}/.test(String(ev.Technique))
        ? ((t: RegExpMatchArray | null) => (t ? { mitreTechniqueId: t[1] } : {}))(
            JSON.stringify(obj).match(/\b(T\d{4}(?:\.\d{3})?)\b/))
        : {}) as Record<string, string>,
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "crowdstrike-falcon-json",
  };
}

// CrowdStrike Spotlight vulnerability finding JSON (Falcon Spotlight API)
//   { "id": "...", "cve": { "id": "CVE-...", "base_score": 9.8, "severity": "CRITICAL" },
//     "host_info": { "hostname": "...", "local_ip": "...", "platform_name": "Windows" },
//     "status": "open|closed", "remediation": { "ids": ["..."] } }
export function parseCrowdStrikeSpotlightJson(obj: any): NormalizedLog | null {
  if (!obj?.cve?.id || !obj?.host_info?.hostname) return null;
  if (!String(obj.cve.id).startsWith("CVE-")) return null;
  if (!obj?.status || !/open|closed|expired|reopen/i.test(obj.status)) return null;
  const score = Number(obj.cve.base_score || 0);
  const severity = obj.cve.severity || (score >= 9 ? "CRITICAL" : score >= 7 ? "HIGH" : score >= 4 ? "MEDIUM" : "LOW");
  return {
    timestamp: obj.updated_timestamp ? vendorTime(obj.updated_timestamp) : obj.created_timestamp ? vendorTime(obj.created_timestamp) : new Date(),
    source: "crowdstrike-spotlight",
    level: /CRITICAL|HIGH/i.test(severity) ? "error" : /MEDIUM/i.test(severity) ? "warn" : "info",
    category: "vulnerability",
    // `platform_name` alone printed an empty `platform=` on every finding that
    // uses `platform` — which is what the Spotlight API actually returns in the
    // sample record. An empty key= token is worse than no token: it reads as
    // "the platform is unknown" when the record states it plainly.
    //
    // `apps[].product_name_version` is the vulnerable software — "OpenSSL 1.1.1n"
    // — and it was dropped. That is the single most actionable field on a
    // vulnerability finding: the alert said a CVE exists on a host without
    // saying what to patch, so every finding needed a round-trip to the console
    // before anyone could act on it.
    message: `[CrowdStrike Spotlight] ${obj.cve.id} cvss=${score} severity=${severity} host=${obj.host_info.hostname}` +
      `${obj.host_info.platform_name || obj.host_info.platform ? ` platform=${obj.host_info.platform_name || obj.host_info.platform}` : ""}` +
      `${(() => {
        const apps = Array.isArray(obj.apps) ? obj.apps : [];
        const names = apps.map((a: any) => a?.product_name_version).filter((s: any) => typeof s === "string" && s);
        return names.length ? ` product=${names.slice(0, 3).join(",").slice(0, 200)}` : "";
      })()}` +
      ` status=${obj.status}`,
    sourceIp: safeIp(obj.host_info.local_ip),
    hostname: obj.host_info.hostname,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "crowdstrike-spotlight-json",
  };
}

// CrowdStrike Identity Protection (Falcon Identity Threat Detection) JSON
//   { "id": "...", "alertType": "BruteForce|PasswordSpray|GoldenTicket|DCSync|LateralMovement",
//     "severity": "HIGH|MEDIUM|LOW", "riskScore": 90, "identity": { "primaryDisplayName": "..." },
//     "endpoint": { "hostname": "..." } }
export function parseCrowdStrikeIdentityJson(obj: any): NormalizedLog | null {
  if (!obj?.alertType && !obj?.detectionType) return null;
  if (!obj?.identity?.primaryDisplayName && !obj?.identity?.samAccountName) return null;
  if (!obj?.riskScore && !obj?.severity) return null;
  const alertType = obj.alertType || obj.detectionType || "";
  const isIdentityAttack = /BruteForce|PasswordSpray|GoldenTicket|DCSync|LateralMovement|Kerberoasting|PassTheHash|PassTheTicket/i.test(alertType);
  if (!isIdentityAttack && !obj?.severity) return null;
  const riskScore = Number(obj.riskScore || 0);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : obj.startTime ? vendorTime(obj.startTime) : new Date(),
    source: "crowdstrike-identity",
    level: riskScore >= 70 || /HIGH/i.test(obj.severity || "") ? "error" : "warn",
    category: "authentication",
    message: `[CrowdStrike Identity] type=${alertType} user="${obj.identity?.primaryDisplayName || obj.identity?.samAccountName}" host=${obj.endpoint?.hostname || ""} risk=${riskScore}`,
    hostname: obj.endpoint?.hostname,
    user: safeUser(obj.identity?.primaryDisplayName || obj.identity?.samAccountName),
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "crowdstrike-identity-json",
  };
}

// Palo Alto Cortex XDR alert JSON (XDR Public API / XSOAR alert)
//   { "alert_id": "...", "name": "...", "severity": "high|medium|low|informational",
//     "endpoint_name": "...", "host_ip": ["..."], "actor_process_image_name": "...",
//     "action_process_image_command_line": "...", "mitre_tactic_id_and_name": ["T1059:..."] }
export function parseCortexXDRJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_id || !obj?.name) return null;
  if (!obj?.severity || !/high|medium|low|informational|unknown/i.test(obj.severity)) return null;
  if (!obj?.endpoint_name && !obj?.host_ip) return null;
  const hostIp = Array.isArray(obj.host_ip) ? obj.host_ip[0] : obj.host_ip;
  const mitre = Array.isArray(obj.mitre_tactic_id_and_name) ? obj.mitre_tactic_id_and_name[0] : "";
  const cmdLine = obj.action_process_image_command_line || obj.actor_process_command_line || "";
  return {
    timestamp: obj.detection_timestamp ? vendorTime(obj.detection_timestamp) : obj.alert_id_time ? vendorTime(obj.alert_id_time) : new Date(),
    source: "cortex-xdr",
    level: /high/i.test(obj.severity) ? "error" : /medium/i.test(obj.severity) ? "warn" : "info",
    category: "threat",
    message: `[Cortex XDR] id=${obj.alert_id} "${obj.name}" severity=${obj.severity} host=${obj.endpoint_name || ""} ip=${hostIp || ""} mitre="${mitre}" cmd="${cmdLine.substring(0, 80)}"`,
    sourceIp: safeIp(/^\d+\.\d+\.\d+\.\d+$/.test(hostIp || "") ? hostIp : undefined),
    hostname: obj.endpoint_name,
    action: /prevented|blocked/i.test(obj.action || obj.alert_category || "") ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cortex-xdr-json",
  };
}

// Trellix / McAfee MVision EDR / Trellix EDR alert JSON
//   { "alert_id": "...", "ruleName": "...", "severity": "s1|s2|s3|s4|s5",
//     "deviceName": "...", "deviceIp": "...", "processName": "...",
//     "technique": { "id": "T...", "name": "..." }, "action": "BLOCKED|DETECTED" }
export function parseTrellixEDR(obj: any): NormalizedLog | null {
  if (!obj?.ruleName && !obj?.ruleId) return null;
  if (!obj?.deviceName || !obj?.deviceIp) return null;
  if (!obj?.severity || !/^s[1-5]$|Critical|High|Medium|Low/i.test(obj.severity)) return null;
  const technique = obj.technique?.name || obj.mitreTechnique || "";
  const sevNum = /s1|Critical/i.test(obj.severity) ? 5 : /s2|High/i.test(obj.severity) ? 4 : /s3|Medium/i.test(obj.severity) ? 3 : 2;
  const isBlocked = /BLOCKED|PREVENTED/i.test(obj.action || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : obj.time ? vendorTime(obj.time) : new Date(),
    source: "trellix-edr",
    level: sevNum >= 4 ? "error" : sevNum >= 3 ? "warn" : "info",
    category: "threat",
    message: `[Trellix EDR] rule="${obj.ruleName || obj.ruleId}" severity=${obj.severity} host=${obj.deviceName} ip=${obj.deviceIp || ""} technique="${technique}" action=${obj.action || ""}`,
    sourceIp: safeIp(obj.deviceIp),
    hostname: obj.deviceName,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "trellix-edr",
  };
}

// Trellix Helix / Trellix XDR alert JSON
//   { "id": "...", "rule_name": "...", "severity": "critical|high|medium|low",
//     "src_ip": "...", "dst_ip": "...", "event_type": "...", "category": "...",
//     "status": "new|acknowledged|closed" }
export function parseTrellixHelixJson(obj: any): NormalizedLog | null {
  if (!obj?.rule_name || !obj?.event_type) return null;
  if (!obj?.severity || !/critical|high|medium|low/i.test(obj.severity)) return null;
  if (!obj?.src_ip && !obj?.dst_ip && !obj?.id) return null;
  if (!obj?.status || !/new|acknowledged|closed|open/i.test(obj.status)) return null;
  const isDeny = /block|deny|drop|prevent/i.test(obj.action || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "trellix-helix",
    level: /critical|high/i.test(obj.severity) ? "error" : /medium/i.test(obj.severity) ? "warn" : "info",
    category: "threat",
    message: `[Trellix Helix] rule="${obj.rule_name}" type=${obj.event_type} severity=${obj.severity} src=${obj.src_ip || ""} dst=${obj.dst_ip || ""} status=${obj.status}`,
    sourceIp: safeIp(obj.src_ip),
    destinationIp: safeIp(obj.dst_ip),
    action: isDeny ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "trellix-helix-json",
  };
}

// Morphisec Moving Target Defense alert JSON
//   { "id": "...", "alert_type": "Injection|Exploit|RansomwareBehavior|...",
//     "host": "...", "process": "...", "technique": "...",
//     "status": "blocked|detected", "severity": "critical|high|medium|low" }
export function parseMorphisecJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_type || !obj?.host) return null;
  if (!obj?.status || !/blocked|detected|allow/i.test(obj.status)) return null;
  if (!obj?.process && !obj?.technique) return null;
  const isBlocked = /blocked/i.test(obj.status);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "morphisec",
    level: /critical|high/i.test(obj.severity || "") ? "error" : "warn",
    category: "threat",
    message: `[Morphisec MTD] type=${obj.alert_type} technique="${obj.technique || ""}" process=${obj.process || ""} host=${obj.host} status=${obj.status}`,
    hostname: obj.host,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "morphisec-json",
  };
}

// Velociraptor DFIR hunt result / artifact collection JSON
//   { "client_id": "C.xxx", "flow_id": "F.xxx", "artifact": "Windows.Detection.Amcache",
//     "request": { "creator": "admin", "hunt_id": "H.xxx" },
//     "state": "FINISHED|ERROR|RUNNING" }
export function parseVelociraptorJson(obj: any): NormalizedLog | null {
  if (!obj?.client_id || !String(obj.client_id).startsWith("C.")) return null;
  if (!obj?.flow_id || !obj?.artifact) return null;
  if (!obj?.state && !obj?.request) return null;
  const isAlert = /Windows\.Detection|MacOS\.Detection|Linux\.Detection|Threat|Suspicious|Malware|Persistence|Privilege/i.test(obj.artifact);
  const isError = /ERROR/i.test(obj.state || "");
  return {
    timestamp: obj.create_time ? vendorTime(obj.create_time * 1000) : obj.active_time ? vendorTime(obj.active_time * 1000) : new Date(),
    source: "velociraptor",
    level: isError ? "error" : isAlert ? "warn" : "info",
    category: isAlert ? "threat" : "endpoint",
    message: `[Velociraptor] artifact=${obj.artifact} client=${obj.client_id} flow=${obj.flow_id} hunt=${obj.request?.hunt_id || ""} state=${obj.state || ""}`,
    action: isAlert ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "velociraptor-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 25 JSON parsers ─────────────────────────────────────────────────────

// GCP Cloud Armor security policy violation JSON (Cloud Logging LogEntry)
//   { "jsonPayload": { "securityPolicy": "...", "outcomeReason": "DENY|ALLOW",
//     "responseCodeDetails": "BLOCKED_BY_SECURITY_POLICY" },
//     "httpRequest": { "remoteIp": "...", "requestUrl": "..." } }
export function parseGCPCloudArmorJson(obj: any): NormalizedLog | null {
  if (!obj?.jsonPayload?.securityPolicy) return null;
  if (!obj?.jsonPayload?.outcomeReason && !obj?.jsonPayload?.responseCodeDetails) return null;
  const jp = obj.jsonPayload;
  const http = obj.httpRequest || {};
  const isDeny = /DENY|BLOCK/i.test(jp.outcomeReason || jp.responseCodeDetails || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : obj.receiveTimestamp ? vendorTime(obj.receiveTimestamp) : new Date(),
    source: "gcp-cloud-armor",
    level: isDeny ? "warn" : "info",
    category: "firewall",
    message: `[GCP Cloud Armor] policy=${jp.securityPolicy} reason=${jp.outcomeReason || ""} src=${http.remoteIp || ""} url="${http.requestUrl || ""}"`,
    sourceIp: safeIp(http.remoteIp),
    action: isDeny ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gcp-cloud-armor-json",
  };
}

// MongoDB Atlas audit event JSON (Atlas Activity Feed / Audit Log)
//   { "atype": "authenticate|createCollection|find", "ts": { "$date": "..." },
//     "param": { "user": "...", "db": "...", "mechanism": "..." }, "result": 0 }
export function parseMongoDBAtlasJson(obj: any): NormalizedLog | null {
  if (!obj?.atype || !obj?.param) return null;
  if (!obj?.ts?.$date && !obj?.ts && !obj?.timestamp) return null;
  if (!obj?.param?.db && !obj?.param?.user) return null;
  const isFailure = obj.result !== 0 && obj.result !== undefined;
  const ts = obj.ts?.$date || obj.ts || obj.timestamp;
  return {
    timestamp: ts ? vendorTime(ts) : new Date(),
    source: "mongodb",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: `[MongoDB Atlas] atype=${obj.atype} user=${obj.param?.user || ""} db=${obj.param?.db || ""} result=${obj.result || 0}`,
    user: safeUser(obj.param?.user),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "mongodb-atlas-json",
  };
}

// MySQL Enterprise Audit JSON (audit_log_format=JSON)
//   { "timestamp": "...", "id": N, "class": "connection|query|table_access",
//     "event": "connect|disconnect|read|write|drop", "account": { "user": "...", "host": "..." },
//     "login": { "user": "...", "os": "...", "ip": "...", "proxy": "..." } }
export function parseMySQLAuditJson(obj: any): NormalizedLog | null {
  if (!obj?.class || !obj?.event) return null;
  if (!/connection|query|table_access|general/i.test(obj.class)) return null;
  if (!obj?.account?.user && !obj?.login?.user) return null;
  const user = obj.account?.user || obj.login?.user || "";
  const host = obj.account?.host || obj.login?.ip || "";
  // The Enterprise Audit plugin emits `connection_data.status` (and general_data
  // for query records); reading obj.connection?.status found nothing, so `status`
  // was always undefined, every record rendered "status=0", and a failed root login
  // (1045 access denied) was indistinguishable from a successful one.
  const status = obj.connection_data?.status ?? obj.connection?.status
    ?? obj.general_data?.status ?? obj.general?.status ?? obj.status;
  const isFailure = status !== undefined && status !== null && Number(status) !== 0;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "mysql",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: `[MySQL Audit] class=${obj.class} event=${obj.event} user=${user}@${host} status=${status ?? 0}${isFailure ? " FAILED" : ""}`,
    // The client address is present on every connection record (login.ip, or the
    // host half of account.host) and was never read, so a brute-force source could
    // not be identified or blocked.
    sourceIp: safeIp(obj.login?.ip || obj.account?.host || obj.connection_data?.client_ip),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "mysql-audit-json",
  };
}

// PostgreSQL pgAudit JSON (pgaudit extension structured output)
//   { "type": "SESSION|OBJECT|RELATION", "subtype": "CONNECT|SELECT|INSERT|UPDATE",
//     "object_type": "TABLE|INDEX|...", "object_name": "...",
//     "statement": "...", "role": "..." }
export function parsePostgreSQLAuditJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.subtype) return null;
  if (!/SESSION|OBJECT|RELATION|STATEMENT/i.test(obj.type)) return null;
  if (!obj?.role && !obj?.statement && !obj?.session_line_num) return null;
  const isError = /error|fail|denied/i.test(obj.subtype || obj.error_message || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "postgresql",
    level: isError ? "warn" : "info",
    category: "database",
    message: `[pgAudit] type=${obj.type} subtype=${obj.subtype} role=${obj.role || ""} object="${obj.object_name || ""}" stmt="${(obj.statement || "").substring(0, 100)}"`,
    user: safeUser(obj.role),
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "postgresql-audit-json",
  };
}

// GCP Cloud Run request log JSON (Cloud Logging LogEntry from Cloud Run service)
//   { "resource": { "type": "cloud_run_revision", "labels": { "service_name": "...", "project_id": "..." } },
//     "httpRequest": { "status": 200, "remoteIp": "...", "requestMethod": "GET", "requestUrl": "..." } }
export function parseGCPCloudRun(obj: any): NormalizedLog | null {
  if (!obj?.resource?.type || obj.resource.type !== "cloud_run_revision") return null;
  if (!obj?.httpRequest?.status && !obj?.jsonPayload) return null;
  const service = obj.resource?.labels?.service_name || "";
  const project = obj.resource?.labels?.project_id || "";
  const http = obj.httpRequest || {};
  const status = Number(http.status || 0);
  const isError = status >= 400;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "gcp-cloud-run",
    level: status >= 500 ? "error" : isError ? "warn" : "info",
    category: "application",
    message: `[GCP Cloud Run] service=${service} ${http.requestMethod || ""} ${http.requestUrl || ""} status=${status} src=${http.remoteIp || ""}`,
    sourceIp: safeIp(http.remoteIp),
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gcp-cloud-run",
  };
}

// MSSQL Extended Events / Audit JSON (XEL/XESession export)
//   { "name": "sql_statement_completed|login_failed|...", "timestamp": "...",
//     "server_principal_name": "...", "client_hostname": "...",
//     "statement": "...", "result": 0 }
export function parseMSSQLExtEventsJson(obj: any): NormalizedLog | null {
  if (!obj?.name || !obj?.timestamp) return null;
  if (!/sql_statement|login_failed|audit_login|object_permission|database_permission|schema_object/i.test(obj.name)) return null;
  if (!obj?.server_principal_name && !obj?.session_server_principal_name) return null;
  const user = obj.server_principal_name || obj.session_server_principal_name || "";
  const isFailure = /login_failed|permission_denied|error/i.test(obj.name) || (obj.result !== 0 && obj.result !== undefined);
  return {
    timestamp: vendorTime(obj.timestamp),
    source: "mssql",
    level: isFailure ? "warn" : "info",
    category: "database",
    message: `[MSSQL] event=${obj.name} user=${user} host=${obj.client_hostname || ""} stmt="${(obj.statement || "").substring(0, 100)}"`,
    user: safeUser(user),
    hostname: obj.client_hostname,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "mssql-extended-events-json",
  };
}

// Grafana Loki push API JSON (batch of streams)
//   { "streams": [{ "stream": { "job": "nginx", "level": "error" },
//     "values": [["1704067200000000000", "error message here"]] }] }
export function parseGrafanaLokiJson(obj: any): NormalizedLog | null {
  if (!obj?.streams || !Array.isArray(obj.streams) || obj.streams.length === 0) return null;
  if (!obj.streams[0]?.stream || !obj.streams[0]?.values) return null;
  const stream = obj.streams[0].stream;
  const values = obj.streams[0].values;
  if (!Array.isArray(values) || values.length === 0) return null;
  const logLine = values[0][1] || "";
  const level = stream.level || stream.severity || (logLine.match(/\blevel[=:\s]+(\w+)/i)?.[1] || "info");
  const isError = /error|critical/i.test(level);
  return {
    timestamp: values[0][0] ? vendorTime(Number(BigInt(values[0][0]) / BigInt(1000000))) : new Date(),
    source: "loki",
    level: isError ? "error" : /warn/i.test(level) ? "warn" : "info",
    category: "application",
    message: `[Loki] job=${stream.job || stream.service_name || ""} level=${level} ${logLine.substring(0, 300)}`,
    hostname: stream.instance || stream.host,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    // Loki labels describe the SHIPPER; the request being logged lives inside
    // the entry text, and that is where an nginx error line names the actual
    // client (`client=203.0.113.77`) and the upstream it failed to reach. Only
    // the labels were read, so the most common real use of Loki — shipping web
    // server logs — produced records with no client and no upstream at all.
    // Stump Industries, LLC
    ..._lokiEmbeddedPeers(String(logLine)),
    application: typeof stream.job === "string" ? stream.job : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "grafana-loki-json",
  };
}

// OpenTelemetry span/trace JSON (OTLP JSON format)
//   { "resourceSpans": [{ "resource": { "attributes": [{"key":"service.name","value":{"stringValue":"..."}}] },
//     "scopeSpans": [{ "spans": [{"traceId":"...","spanId":"...","name":"...","status":{"code":2},"endTimeUnixNano":"..."}] }] }] }
export function parseOpenTelemetryJson(obj: any): NormalizedLog | null {
  if (!obj?.resourceSpans || !Array.isArray(obj.resourceSpans)) return null;
  const rs = obj.resourceSpans[0];
  if (!rs?.scopeSpans?.[0]?.spans?.[0]) return null;
  const span = rs.scopeSpans[0].spans[0];
  const attrs = rs.resource?.attributes || [];
  const serviceName = attrs.find((a: any) => a.key === "service.name")?.value?.stringValue || "";
  const statusCode = span.status?.code;
  const isError = statusCode === 2 || statusCode === "STATUS_CODE_ERROR";
  return {
    timestamp: span.endTimeUnixNano ? vendorTime(Number(BigInt(span.endTimeUnixNano) / BigInt(1000000))) : new Date(),
    source: "opentelemetry",
    level: isError ? "error" : "info",
    category: "application",
    message: `[OpenTelemetry] service=${serviceName} span="${span.name}" traceId=${span.traceId || ""} status=${statusCode || "OK"}`,
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "opentelemetry-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 24 JSON parsers ─────────────────────────────────────────────────────

// Kaspersky Security Center / Kaspersky Endpoint Security event JSON
//   { "computer": "...", "event": "...", "threatName": "...",
//     "detectionResult": "Blocked|Quarantined|Allowed", "severity": "High|Medium|Low",
//     "taskName": "...", "description": "..." }
export function parseKasperskyJson(obj: any): NormalizedLog | null {
  if (!obj?.computer || !obj?.event) return null;
  if (!obj?.detectionResult && !obj?.severity) return null;
  if (obj?.threatName === undefined && !obj?.description) return null;
  const isBlocked = /Blocked|Quarantined|Cleaned|Denied/i.test(obj.detectionResult || "");
  return {
    timestamp: obj.eventTime ? vendorTime(obj.eventTime) : obj.createdAt ? vendorTime(obj.createdAt) : new Date(),
    source: "kaspersky",
    level: /Critical|High/i.test(obj.severity || "") || /malware|ransomware|trojan/i.test(obj.threatName || "") ? "error" : "warn",
    category: "threat",
    message: ["[Kaspersky]",
              obj.event ? `event=${obj.event}` : "",
              obj.threatName ? `threat="${obj.threatName}"` : "",
              obj.computer ? `computer=${obj.computer}` : "",
              obj.detectionResult ? `result=${obj.detectionResult}` : ""].filter(Boolean).join(" "),
    hostname: obj.computer,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "kaspersky-json",
  };
}

// AWS Macie finding JSON (Security Hub ASFF-wrapped or raw Macie API)
//   { "type": "SensitiveData:S3Object/Multiple", "severity": { "score": 80, "description": "High" },
//     "resourcesAffected": { "s3Bucket": { "name": "..." } }, "accountId": "...", "region": "..." }
export function parseAWSMacieJson(obj: any): NormalizedLog | null {
  if (!obj?.type || !String(obj.type).startsWith("SensitiveData:")) return null;
  if (!obj?.severity?.description && !obj?.severity?.score) return null;
  if (!obj?.resourcesAffected?.s3Bucket && !obj?.accountId) return null;
  const severity = obj.severity?.description || "Medium";
  const bucket = obj.resourcesAffected?.s3Bucket?.name || "";
  const account = obj.accountId || "";
  return {
    timestamp: obj.updatedAt ? vendorTime(obj.updatedAt) : obj.createdAt ? vendorTime(obj.createdAt) : new Date(),
    source: "aws-macie",
    level: /High|Critical/i.test(severity) ? "error" : "warn",
    category: "cloud",
    // Macie grades a finding on 1-100 and ALSO gives it a word. The parser kept
    // only the word, so every "High" finding — a bucket with one test credit
    // card at 51 and one with a customer PII export at 89 — sorted identically.
    // The bucket and region were rendered even when absent (the guard admits a
    // record with an accountId and no bucket), which asserted an empty resource.
    message: [`[AWS Macie] type=${obj.type}`,
              `severity=${severity}`,
              obj.severity?.score !== undefined && obj.severity?.score !== null
                ? `score=${obj.severity.score}` : "",
              bucket ? `bucket=${bucket}` : "",
              account ? `account=${account}` : "",
              obj.region ? `region=${obj.region}` : ""].filter(Boolean).join(" "),
    fields: {
      ...(obj.severity?.score !== undefined && obj.severity?.score !== null
        ? { riskScore: String(obj.severity.score) } : {}),
      ...(severity ? { vendorSeverity: String(severity).slice(0, 16) } : {}),
      ...(bucket ? { targetObject: String(bucket).slice(0, 128) } : {}),
    },
    // NO action. Macie discovers and classifies sensitive data; it denies
    // nothing. A hardcoded "deny" made every Macie record — including a purely
    // informational classification result — assert an enforcement that never
    // occurred.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-macie-json",
  };
}

// AWS Inspector v2 finding JSON (EventBridge / API response)
//   { "findingArn": "...", "type": "PACKAGE_VULNERABILITY|NETWORK_REACHABILITY",
//     "severity": "CRITICAL|HIGH|MEDIUM|LOW", "status": "ACTIVE|SUPPRESSED|CLOSED",
//     "packageVulnerabilityDetails": { "cvss": [{ "score": 9.8 }], "vulnerabilityId": "CVE-..." } }
export function parseAWSInspectorJson(obj: any): NormalizedLog | null {
  if (!obj?.findingArn || !obj?.type) return null;
  if (!/PACKAGE_VULNERABILITY|NETWORK_REACHABILITY|PACKAGE_VULNERABILITY/i.test(obj.type)) return null;
  if (!obj?.severity || !/CRITICAL|HIGH|MEDIUM|LOW|INFORMATIONAL/i.test(obj.severity)) return null;
  // Inspector v2's CvssScore object names the value `baseScore`; only `score`
  // was read, so the CVSS was blank on every real finding and the message
  // ended with a bare "cvss=". `inspectorScore` is the service's own rating
  // and is the sensible last resort.
  const cvssScore = obj.packageVulnerabilityDetails?.cvss?.[0]?.baseScore
    ?? obj.packageVulnerabilityDetails?.cvss?.[0]?.score
    ?? obj.inspectorScore;
  const cve = obj.packageVulnerabilityDetails?.vulnerabilityId || "";
  const resource = obj.resources?.[0]?.id || "";
  return {
    timestamp: obj.updatedAt ? vendorTime(obj.updatedAt) : new Date(),
    source: "aws-inspector",
    level: /CRITICAL|HIGH/i.test(obj.severity) ? "error" : /MEDIUM/i.test(obj.severity) ? "warn" : "info",
    category: "vulnerability",
    message: `[AWS Inspector] ${cve ? cve + " " : ""}type=${obj.type} severity=${obj.severity}${cvssScore !== undefined && cvssScore !== null ? ` cvss=${cvssScore}` : ""} resource=${resource}`,
    // The instance the finding is ABOUT — the only thing a rule can group a
    // stream of findings on, and it was dropped.
    hostname: typeof resource === "string" && resource ? resource : undefined,
    // NO action. Inspector is a vulnerability scanner: it does not allow or
    // deny anything. This field was derived from the severity, so every
    // CRITICAL CVE reached the rule engine asserting a BLOCK that never
    // happened, and every MEDIUM one asserted that something was ALLOWED —
    // the more dangerous direction, since it states a permission as fact. A
    // finding's severity is already in `level`; restating it as a verdict adds
    // no information and fabricates one.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-inspector-json",
  };
}

// AWS Network Firewall stateful/stateless alert JSON (CloudWatch Logs)
//   { "firewall_name": "...", "availability_zone": "...", "event": {
//     "alert": { "action": "blocked|alerted", "signature_id": N, "signature": "..." },
//     "src_ip": "...", "dest_ip": "...", "proto": "TCP|UDP" } }
export function parseAWSNetworkFirewallJson(obj: any): NormalizedLog | null {
  if (!obj?.firewall_name || !obj?.event) return null;
  if (!obj?.event?.alert && !obj?.event?.src_ip) return null;
  const ev = obj.event;
  const alert = ev.alert || {};
  const isBlocked = /blocked|drop/i.test(alert.action || "");
  return {
    timestamp: obj.event_timestamp ? vendorTime(Number(obj.event_timestamp) * 1000) : new Date(),
    source: "aws-network-firewall",
    level: isBlocked ? "warn" : "info",
    category: "firewall",
    message: `[AWS Network Firewall] firewall=${obj.firewall_name} action=${alert.action || ""} sig="${alert.signature || ""}" src=${ev.src_ip || ""} dst=${ev.dest_ip || ""}`,
    sourceIp: safeIp(ev.src_ip),
    destinationIp: safeIp(ev.dest_ip),
    protocol: safeProto(ev.proto),
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-network-firewall-json",
  };
}

// Azure Key Vault diagnostic log JSON (Log Analytics / Monitor)
//   { "operationName": "SecretGet", "resultType": "Success|Failed", "resultDescription": "...",
//     "callerIpAddress": "...", "identity": { "claim": { "oid": "..." } }, "resourceId": "..." }
export function parseAzureKeyVaultJson(obj: any): NormalizedLog | null {
  if (!obj?.operationName || !obj?.resultType) return null;
  // parseAzureKeyVaultJson used to accept a hand-picked SIX operation names
  // (SecretGet/SecretSet/KeyCreate/CertificateGet/VaultGet/AccessPolicy) while
  // parseAzureLog defers EVERY `MICROSOFT.KEYVAULT` record to it. The two gates
  // disagreed, and everything in the gap fell through both into the generic JSON
  // handler: no source, no user, no caller IP, no action, level "info", message =
  // the raw blob. The gap was not obscure — it was the destructive and
  // exfiltration half of the API: KeyDelete, SecretDelete, SecretPurge,
  // KeyBackup, KeyImport, CertificateDelete, VaultDelete, KeySign. A secret READ
  // was parsed; wiping the vault was not.
  //
  // A Key Vault resourceId is the same discriminator parseAzureLog defers on, so
  // accepting it here closes the crack by construction — no operation can be
  // handed over and then declined. The name list stays as a fallback for exports
  // that carry callerIpAddress but no ARM id, widened to the real prefixes.
  const isKeyVaultResource = typeof obj.resourceId === "string" && /MICROSOFT\.KEYVAULT/i.test(obj.resourceId);
  if (!isKeyVaultResource
      && !/^(?:Vault|Secret|Key|Certificate|SasDefinition|StorageAccount)[A-Z]/.test(String(obj.operationName))
      && !/AccessPolicy|Authentication/i.test(String(obj.operationName))) return null;
  if (!obj?.callerIpAddress && !obj?.resourceId) return null;
  // Azure writes `resultType: "Failure"`. `/Failed/` does not match "Failure" —
  // one letter, and so `isFailure` was false for every refusal Key Vault has
  // ever logged. An UNAUTHORIZED attempt on a production database password came
  // out at `level: "info"`, indistinguishable from the read that succeeded, and
  // `resultSignature` — which carries the HTTP reason ("Forbidden") — was never
  // read at all. `isFailure` is the only thing separating the two, so widening
  // it is what makes a denial visible.
  const isFailure = /Fail|Unauthorized|Forbidden|Denied|Error/i.test(String(obj.resultType ?? ""))
    || /Unauthorized|Forbidden|Denied|BadRequest|Conflict/i.test(String(obj.resultSignature ?? ""));
  // Key Vault's identity claims are keyed by their full claim URIs, so `oid` and
  // `unique_name` never matched and every caller fell through to `appid` — the
  // APPLICATION's id, which is the same well-known GUID for everyone using the
  // Azure CLI. A whole tenant's Key Vault activity collapsed onto one grouping
  // key, and no rule counting per-user access could ever separate two people.
  const claims = obj.identity?.claim ?? {};
  const claimBy = (suffix: string): string | undefined => {
    for (const k of Object.keys(claims)) {
      if (k === suffix || k.endsWith(`/${suffix}`)) {
        const v = claims[k];
        if (typeof v === "string" && v) return v;
      }
    }
    return undefined;
  };
  const user = claimBy("upn") || claimBy("name") || claimBy("unique_name")
    || claimBy("objectidentifier") || claims.oid || claims.appid;
  // ── WHICH secret, from WHICH vault ────────────────────────────────────────
  //
  // The message named the operation and the caller but never the object, so a
  // secret read was reported as "operation=SecretGet result=Success". Ten reads
  // of a monitoring probe's token and one read of the production database
  // password were indistinguishable — in the alert, in the console, and in
  // search. For a store whose entire purpose is holding credentials, the name of
  // the credential is the event.
  //
  // Key Vault puts it in properties.id as a URL:
  //   https://prod-kv.vault.azure.net/secrets/db-password/9f8e7d
  // The vault and object are split out so each is separately greppable, and the
  // trailing version segment is dropped — it changes on every rotation and would
  // fragment any search or aggregation by secret name.
  const kvId = String(obj.properties?.id ?? "");
  const kvMatch = /^https?:\/\/([^./]+)\.vault\.azure\.net\/(secrets|keys|certificates)\/([^/?#]+)/i.exec(kvId);
  // Fall back to the vault named in the ARM resourceId when there is no object
  // URL (VaultGet, AccessPolicy changes) — the vault is still worth stating.
  const kvVaultFromArm = /\/VAULTS\/([^/]+)/i.exec(String(obj.resourceId ?? ""))?.[1];
  const kvBits = kvMatch
    ? ` vault=${kvMatch[1]} ${kvMatch[2].replace(/s$/, "")}=${decodeURIComponent(kvMatch[3]).slice(0, 200)}`
    : (kvVaultFromArm ? ` vault=${kvVaultFromArm}` : "");
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "azure-key-vault",
    // A SUCCESSFUL destroy is not routine either: deleting or purging a vault,
    // key or secret is unrecoverable once the soft-delete window closes, and it
    // used to score the same `info` as reading one.
    level: isFailure ? "warn"
      : /Delete|Purge/i.test(String(obj.operationName)) ? "warn"
      : "info",
    category: "cloud",
    message: `[Azure Key Vault] operation=${obj.operationName} result=${obj.resultType}${obj.resultSignature ? `/${obj.resultSignature}` : ""} src=${obj.callerIpAddress || ""} user=${user || ""}${kvBits}`,
    sourceIp: safeIp(obj.callerIpAddress),
    user: safeUser(user),
    // `action` carries the Key Vault operationName, matching every other Azure
    // parser (parseAzureLog, parseAzureBlobJson) and the convention the Azure
    // cloud rules were migrated onto — they key on `action contains <operation>`
    // because `source` is a bare vendor token. This parser was the lone holdout,
    // emitting the allow/deny DECISION instead, which is why the shipped critical
    // rule `Azure Key Vault Key Deleted` (`action contains "KeyDelete"`) could
    // never fire: on the only path that reaches it, `action` is the string
    // "allow". Nothing is lost — the outcome is still on `level` (warn on
    // failure) and spelled out in the message as `result=`.
    action: String(obj.operationName),
    fields: {
      ...(obj.operationName ? { keyVaultOperation: String(obj.operationName) } : {}),
      ...(obj.resultSignature ? { resultSignature: String(obj.resultSignature) } : {}),
      ...(claims.appid ? { callerAppId: String(claims.appid) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-key-vault-json",
  };
}

// Azure Front Door WAF log JSON (diagnostic logs)
//   { "properties": { "clientIp": "...", "requestUri": "...", "action": "Block|Log|Allow",
//     "ruleName": "...", "ruleGroup": "...", "details": [{"matchVariableName":"...","matchVariableValue":"..."}] } }
export function parseAzureFrontDoorJson(obj: any): NormalizedLog | null {
  if (!obj?.properties?.clientIp || !obj?.properties?.action) return null;
  if (!/Block|Log|Allow|Redirect/i.test(obj.properties.action)) return null;
  if (!obj?.properties?.requestUri && !obj?.properties?.ruleName) return null;
  const p = obj.properties;
  const isBlocked = /Block/i.test(p.action);
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "azure-front-door",
    level: isBlocked ? "warn" : "info",
    category: "firewall",
    // `rule=` and `uri=""` were emitted whether or not the record carried
    // them, so a WAF block with no request URI ended `uri=""` — blank rather
    // than absent, and a literal for anything scanning the text.
    message: [`[Azure Front Door WAF] action=${p.action}`,
              p.clientIp ? `src=${p.clientIp}` : "",
              p.ruleName ? `rule=${p.ruleName}` : "",
              p.requestUri ? `uri="${p.requestUri}"` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(p.clientIp),
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-front-door-json",
  };
}

// Cisco Firepower Management Center (FMC) / FTD event JSON (REST API / eStreamer)
//   { "eventType": "Intrusion Event|Connection Event|Malware Event",
//     "priority": N, "classification": "...", "srcIp": "...", "dstIp": "...",
//     "blocked": true, "ruleId": N, "message": "..." }
export function parseCiscoFMCJson(obj: any): NormalizedLog | null {
  if (!obj?.eventType || !obj?.srcIp) return null;
  if (!/Intrusion|Connection|Malware|File Event|Security Intel/i.test(obj.eventType)) return null;
  // `!obj?.priority === undefined` compared a boolean to undefined — always
  // false, so this guard never declined anything and a record with neither a
  // priority nor a rule id was claimed anyway.
  if (obj?.priority === undefined && !obj?.ruleId) return null;
  const isThreat = /Intrusion|Malware|File/i.test(obj.eventType);
  const isBlocked = Boolean(obj.blocked) || /blocked|deny/i.test(obj.action || "");
  return {
    timestamp: obj.eventTime ? vendorTime(obj.eventTime) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "cisco-fmc",
    level: isThreat ? "error" : "warn",
    category: isThreat ? "threat" : "firewall",
    message: `[Cisco FMC] type=${obj.eventType} classification="${obj.classification || ""}" src=${obj.srcIp} dst=${obj.dstIp || ""} blocked=${obj.blocked || false}`,
    sourceIp: safeIp(obj.srcIp),
    destinationIp: safeIp(obj.dstIp),
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-fmc-json",
  };
}

// Amazon CloudFront Logpush / real-time log JSON (distinct from access-log TSV format)
//   { "timestamp": N, "c-ip": "...", "cs-method": "GET", "cs-host": "...",
//     "cs-uri-stem": "...", "sc-status": 200, "x-edge-result-type": "Hit|Miss|Error" }
export function parseCloudFrontJson(obj: any): NormalizedLog | null {
  if (!obj?.["c-ip"] || !obj?.["cs-method"]) return null;
  if (!obj?.["cs-host"] || !obj?.["sc-status"]) return null;
  if (!obj?.["x-edge-result-type"] && !obj?.["x-edge-location"]) return null;
  const status = Number(obj["sc-status"]);
  const isError = status >= 400;
  return {
    timestamp: obj.timestamp ? vendorTime(Number(obj.timestamp) * 1000) : new Date(),
    source: "cloudfront",
    level: status >= 500 ? "error" : isError ? "warn" : "info",
    category: "network",
    message: `[CloudFront JSON] ${obj["cs-method"]} ${obj["cs-host"]}${obj["cs-uri-stem"] || ""} status=${obj["sc-status"]} result=${obj["x-edge-result-type"] || ""}`,
    sourceIp: safeIp(obj["c-ip"]),
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cloudfront-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 23 JSON parsers ─────────────────────────────────────════════════════

// AlgoSec Firewall Analyzer policy/change JSON
//   { "changeRequestId": "...", "deviceName": "...", "changeType": "...",
//     "riskLevel": "Critical|High|Medium|Low", "status": "Approved|Pending|Rejected" }
export function parseAlgoSec(obj: any): NormalizedLog | null {
  if (!obj?.changeRequestId && !obj?.requestId) return null;
  if (!obj?.deviceName || !obj?.riskLevel) return null;
  if (!/Critical|High|Medium|Low|None/i.test(obj.riskLevel)) return null;
  const isHigh = /Critical|High/i.test(obj.riskLevel);
  const isRejected = /Rejected|Denied/i.test(obj.status || "");
  return {
    timestamp: obj.createdAt ? vendorTime(obj.createdAt) : new Date(),
    source: "algosec",
    level: isHigh ? "error" : /Medium/i.test(obj.riskLevel) ? "warn" : "info",
    category: "firewall",
    message: `[AlgoSec] changeId=${obj.changeRequestId || obj.requestId} device=${obj.deviceName} risk=${obj.riskLevel} type=${obj.changeType || ""} status=${obj.status || ""}`,
    // The device whose policy changed is in the message and was in no field, so
    // "what changed on THIS firewall" could not be asked of the data.
    hostname: typeof obj.deviceName === "string" && obj.deviceName ? obj.deviceName : undefined,
    action: isRejected ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "algosec",
  };
}

// FireMon Security Intelligence / Policy Manager JSON
//   { "ruleId": "...", "device": "...", "risk": {...}, "violations": [...],
//     "lastUsed": "...", "hitCount": N, "unusedDays": N }
export function parseFireMon(obj: any): NormalizedLog | null {
  if (!obj?.ruleId || !obj?.device) return null;
  if (!obj?.risk && !obj?.violations && obj?.hitCount === undefined) return null;
  if (obj?.rule && !obj?.ruleId) return null;
  const riskLevel = obj.risk?.level || obj.riskLevel || (obj.violations?.length > 0 ? "High" : "Low");
  const isHigh = /Critical|High/i.test(riskLevel);
  return {
    timestamp: obj.lastModified ? vendorTime(obj.lastModified) : new Date(),
    source: "firemon",
    level: isHigh ? "warn" : "info",
    category: "firewall",
    message: `[FireMon] ruleId=${obj.ruleId} device=${obj.device} risk=${riskLevel} violations=${obj.violations?.length || 0} hitCount=${obj.hitCount || 0}`,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "firemon",
  };
}

// Rapid7 InsightVM / Nexpose vulnerability scan JSON (site scan result)
//   { "id": "...", "type": "site-scan|asset-scan", "status": "...",
//     "assets": N, "vulnerabilities": { "critical": N, "severe": N, "moderate": N } }
export function parseInsightVM(obj: any): NormalizedLog | null {
  // Same dead shape as parseCiscoFMCJson above: the negations made both sides
  // always false, so a record with no vulnerability counts at all was claimed.
  if (obj?.vulnerabilities?.critical === undefined && obj?.vulnerabilities?.severe === undefined) return null;
  if (!obj?.type || !/site.scan|asset.scan|nexpose|insightvm/i.test(obj.type)) return null;
  if (!obj?.status) return null;
  const crit = Number(obj.vulnerabilities?.critical || 0);
  const severe = Number(obj.vulnerabilities?.severe || 0);
  const mod = Number(obj.vulnerabilities?.moderate || 0);
  return {
    timestamp: obj.startTime ? vendorTime(obj.startTime) : new Date(),
    source: "insightvm",
    level: crit > 0 ? "error" : severe > 0 ? "warn" : "info",
    category: "vulnerability",
    message: `[InsightVM] type=${obj.type} assets=${obj.assets || 0} critical=${crit} severe=${severe} moderate=${mod} status=${obj.status}`,
    // NO action. This is a vulnerability scanner — the same product class as the Qualys parser above, which already states this; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "insightvm",
  };
}

// OpenStack Keystone audit event JSON (oslo.messaging / CADF format)
//   { "typeURI": "http://schemas.dmtf.org/cloud/audit/1.0/event",
//     "action": "authenticate|create|delete", "outcome": "success|failure",
//     "initiator": { "id": "...", "host": { "address": "..." } },
//     "target": { "id": "...", "typeURI": "service/security/account/user" } }
export function parseOpenStackKeystoneJson(obj: any): NormalizedLog | null {
  if (!obj?.typeURI || !String(obj.typeURI).includes("cloud/audit")) return null;
  if (!obj?.action || !obj?.outcome) return null;
  if (!obj?.initiator?.id && !obj?.initiator?.host) return null;
  const isFailure = /failure|fail|denied/i.test(obj.outcome);
  return {
    timestamp: obj.eventTime ? vendorTime(obj.eventTime) : new Date(),
    source: "openstack-keystone",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `[Keystone CADF] action=${obj.action} outcome=${obj.outcome} initiator=${obj.initiator?.id || ""} target=${obj.target?.typeURI || ""}`,
    sourceIp: safeIp(obj.initiator?.host?.address),
    user: safeUser(obj.initiator?.id || obj.initiator?.name),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "openstack-keystone-json",
  };
}

// Proxmox VE API / task log JSON
//   { "upid": "UPID:node:pid:start:type:id:user@realm:",
//     "status": "OK|FAILED|stopped", "exitstatus": "OK|error: ...",
//     "type": "qmcreate|qmstart|vzdump|...", "node": "...", "user": "..." }
export function parseProxmoxJson(obj: any): NormalizedLog | null {
  if (!obj?.upid || !String(obj.upid).startsWith("UPID:")) return null;
  if (!obj?.type && !obj?.status) return null;
  const upidParts = String(obj.upid).split(":");
  const node = upidParts[1] || obj.node || "";
  const user = upidParts[7] || obj.user || "";
  const type = upidParts[5] || obj.type || "";
  const isFailure = /FAILED|error/i.test(obj.exitstatus || obj.status || "");
  return {
    timestamp: obj.starttime ? vendorTime(Number(obj.starttime) * 1000) : new Date(),
    source: "proxmox",
    level: isFailure ? "error" : "info",
    category: "system",
    message: `[Proxmox VE] type=${type} node=${node} user=${user} status=${obj.exitstatus || obj.status || ""}`,
    hostname: node,
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "proxmox-json",
  };
}

// VMware vSphere / vCenter event JSON (REST API / EventManager)
//   { "event_type": "VmPoweredOnEvent|VmMigratedEvent|...",
//     "datacenter": {"name": "..."}, "computeResource": {"name": "..."},
//     "vm": {"name": "..."}, "userName": "...", "createdTime": "..." }
export function parseVMwarevCenter(obj: any): NormalizedLog | null {
  if (!obj?.event_type || !obj?.userName) return null;
  if (!obj?.vm?.name && !obj?.datacenter?.name) return null;
  if (!/Event$/i.test(obj.event_type)) return null;
  const isError = /Error|Fail|Unauthorized|Denied/i.test(obj.event_type || "");
  return {
    timestamp: obj.createdTime ? vendorTime(obj.createdTime) : new Date(),
    source: "vmware-vcenter",
    level: isError ? "error" : "info",
    category: "system",
    message: `[vCenter] event=${obj.event_type} vm="${obj.vm?.name || ""}" user=${obj.userName} datacenter=${obj.datacenter?.name || ""} host=${obj.host?.name || ""}`,
    user: safeUser(obj.userName),
    hostname: obj.vm?.name || obj.host?.name,
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "vmware-vcenter",
  };
}

// Cohesity DataProtect backup/recovery alert JSON (REST API alert)
//   { "id": 12345, "alertType": "kProtectionJobFailed|kSoftwareUpgrade...",
//     "severity": "kCritical|kWarning|kInfo", "alertState": "kOpen|kResolved",
//     "propertyList": [{"key": "jobName", "value": "..."}] }
export function parseCohesityJson(obj: any): NormalizedLog | null {
  if (!obj?.alertType || !obj?.severity) return null;
  if (!/kCritical|kWarning|kInfo|kMedium|kHigh/i.test(obj.severity)) return null;
  if (!obj?.alertState || !/kOpen|kResolved|kSuppressed/i.test(obj.alertState)) return null;
  const jobName = (obj.propertyList || []).find((p: any) => p.key === "jobName")?.value || "";
  const cluster = (obj.propertyList || []).find((p: any) => p.key === "clusterName")?.value || "";
  const isCritical = /kCritical|kWarning/i.test(obj.severity);
  return {
    timestamp: obj.latestTimestampUsecs ? vendorTime(obj.latestTimestampUsecs / 1000) : new Date(),
    source: "cohesity",
    level: /kCritical/i.test(obj.severity) ? "error" : /kWarning/i.test(obj.severity) ? "warn" : "info",
    category: "application",
    message: `[Cohesity] alert=${obj.alertType} severity=${obj.severity} state=${obj.alertState} job="${jobName}" cluster=${cluster}`,
    action: isCritical ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cohesity-json",
  };
}

// Nessus / Tenable.io vulnerability scan result JSON
//   { "scan_id": "...", "scan_end": timestamp, "hosts": [{"hostname":"...","critical":N,"high":N}],
//     "hosts_total": N, "critical": N, "high": N }
export function parseNessusScanJson(obj: any): NormalizedLog | null {
  // `!obj?.hosts_total === undefined` compared a boolean to undefined — always
  // false, dead clause (same precedence class as the OTX gate). scan_id is the
  // real requirement; hosts_total is optional (hosts.length covers it below).
  if (!obj?.scan_id) return null;
  if (!obj?.hosts || !Array.isArray(obj.hosts)) return null;
  if (obj?.critical === undefined && obj?.high === undefined) return null;
  const crit = Number(obj.critical || 0);
  const high = Number(obj.high || 0);
  const medium = Number(obj.medium || 0);
  const hostCount = Number(obj.hosts_total || obj.hosts.length);
  return {
    timestamp: obj.scan_end ? vendorTime(Number(obj.scan_end) * 1000) : new Date(),
    source: "nessus",
    level: crit > 0 ? "error" : high > 0 ? "warn" : "info",
    category: "vulnerability",
    message: `[Nessus] scanId=${obj.scan_id} hosts=${hostCount} critical=${crit} high=${high} medium=${medium}`,
    // NO action. This is a vulnerability scanner; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    // The scan NAME ("Weekly - Prod DB subnet") is what a trend query groups
    // by — scan_id changes every run, so keying on it makes every scan look
    // like a new thing. `hostname` stays unset: this record summarises 24
    // hosts, and naming one of them would misrepresent the other 23.
    // Stump Industries, LLC
    application: typeof obj.scan_name === "string" ? obj.scan_name : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nessus-scan-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 22 JSON parsers ─────────────────────────────────────────────────────

// Check Point CloudGuard / Harmony Endpoint alert JSON
//   { "blade": "...", "action": "prevent|detect", "matchedKey": "...",
//     "verdict": "Malicious|Suspicious", "severity": "Critical|High|Medium|Low",
//     "src": "...", "computer_name": "..." }
export function parseCheckPointCloudGuard(obj: any): NormalizedLog | null {
  if (!obj?.blade || !obj?.verdict) return null;
  if (!/Malicious|Suspicious|Benign/i.test(obj.verdict)) return null;
  if (!obj?.action && !obj?.matchedKey) return null;
  const isMalicious = /Malicious/i.test(obj.verdict);
  return {
    timestamp: obj.time ? vendorTime(obj.time * 1000) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "checkpoint-cloudguard",
    level: isMalicious ? "error" : "warn",
    category: "threat",
    message: `[CheckPoint CloudGuard] blade=${obj.blade} verdict=${obj.verdict} severity=${obj.severity || ""} src=${obj.src || ""} computer=${obj.computer_name || ""}`,
    sourceIp: safeIp(obj.src),
    hostname: obj.computer_name,
    action: /prevent|block/i.test(obj.action || "") ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "checkpoint-cloudguard",
  };
}

// Sophos Intercept X / EDR alert JSON (Central API)
//   { "type": "Event::Endpoint::Threat::Detected", "name": "...",
//     "severity": "high|medium|low", "source": { "ip": "..." },
//     "endpoint_id": "...", "endpoint_hostname": "..." }
export function parseSophosInterceptX(obj: any): NormalizedLog | null {
  if (!obj?.endpoint_id || !obj?.endpoint_hostname) return null;
  if (!obj?.type || !String(obj.type).startsWith("Event::Endpoint")) return null;
  if (!obj?.severity && !obj?.name) return null;
  const isThreat = /Threat|Malware|Exploit|Ransomware/i.test(obj.type || "");
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : obj.when ? vendorTime(obj.when) : new Date(),
    source: "sophos-intercept-x",
    level: /high|critical/i.test(obj.severity || "") ? "error" : /medium/i.test(obj.severity || "") ? "warn" : "info",
    category: isThreat ? "threat" : "application",
    message: `[Sophos Intercept X] type=${obj.type} name="${obj.name || ""}" severity=${obj.severity || ""} host=${obj.endpoint_hostname}`,
    sourceIp: safeIp(obj.source?.ip),
    hostname: obj.endpoint_hostname,
    action: isThreat ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sophos-intercept-x",
  };
}

// Winlogbeat / Elastic ECS Windows event log JSON
//   { "winlog": { "event_id": 4625, "channel": "Security", "provider_name": "...",
//     "event_data": { "TargetUserName": "...", "IpAddress": "..." } },
//     "event": { "code": "4625", "category": "authentication" } }
export function parseWinlogbeat(obj: any): NormalizedLog | null {
  if (!obj?.winlog?.event_id) return null;
  if (!obj?.winlog?.channel && !obj?.winlog?.provider_name) return null;
  const wl = obj.winlog;
  const eventId = Number(wl.event_id);
  const ed = wl.event_data || {};
  const user = ed.TargetUserName || ed.SubjectUserName || ed.UserName;
  const srcIp = ed.IpAddress || ed.SourceAddress || ed.ClientAddress;
  const isAuthFail = [4625, 4771, 4776].includes(eventId);
  const isPrivEsc = [4672, 4673, 4697, 4698].includes(eventId);
  const isSuspicious = isAuthFail || isPrivEsc || [4688, 4689, 7045, 7040].includes(eventId);
  return {
    timestamp: obj["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "winlogbeat",
    level: isAuthFail || isPrivEsc ? "warn" : "info",
    category: wl.channel === "Security" ? "authentication" : "system",
    message: `[Winlogbeat] EventId=${eventId} channel=${wl.channel || ""} user=${user || ""} src=${srcIp || ""} provider=${wl.provider_name || ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action: isSuspicious ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "winlogbeat",
  };
}

// Shodan host data JSON (search API / host API result)
//   { "ip_str": "1.2.3.4", "ports": [22,80,443], "vulns": { "CVE-..": {...} },
//     "org": "...", "country_name": "...", "os": "..." }
export function parseShodanHost(obj: any): NormalizedLog | null {
  if (!obj?.ip_str || !obj?.ports) return null;
  if (!obj?.org && !obj?.country_name && !obj?.os) return null;
  if (!Array.isArray(obj.ports)) return null;
  const vulnCount = obj.vulns ? Object.keys(obj.vulns).length : 0;
  const critCVEs = obj.vulns ? Object.entries(obj.vulns as Record<string, any>).filter(([, v]) => /critical|high/i.test(v?.cvss || v?.severity || "")).length : 0;
  return {
    timestamp: obj.last_update ? vendorTime(obj.last_update) : new Date(),
    source: "shodan",
    level: critCVEs > 0 ? "error" : vulnCount > 0 ? "warn" : "info",
    category: "vulnerability",
    message: `[Shodan] ip=${obj.ip_str} ports=[${obj.ports.slice(0, 10).join(",")}] org="${obj.org || ""}" vulns=${vulnCount} critCVEs=${critCVEs} os="${obj.os || ""}"`,
    destinationIp: safeIp(obj.ip_str),
    // NO action. This is external recon data about a host; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "shodan",
  };
}

// Censys host data JSON (v2 API)
//   { "ip": "1.2.3.4", "services": [{ "port": 22, "service_name": "SSH", "transport_protocol": "TCP" }],
//     "location": { "country": "...", "country_code": "..." } }
export function parseCensysHost(obj: any): NormalizedLog | null {
  if (!obj?.ip || !obj?.services) return null;
  if (!Array.isArray(obj.services) || obj.services.length === 0) return null;
  if (!obj?.services[0]?.port || !obj?.services[0]?.service_name) return null;
  const ports = obj.services.map((s: any) => s.port).filter(Boolean);
  const services = obj.services.map((s: any) => s.service_name).filter(Boolean);
  return {
    timestamp: obj.last_updated_at ? vendorTime(obj.last_updated_at) : new Date(),
    source: "censys",
    level: "info",
    category: "vulnerability",
    message: `[Censys] ip=${obj.ip} services=[${services.slice(0, 8).join(",")}] ports=[${ports.slice(0, 8).join(",")}] country=${obj.location?.country_code || ""}`,
    destinationIp: safeIp(obj.ip),
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    // `ports` and `services` are computed above for the message and then set as
    // no field, so the exposed surface — the entire content of a Censys host
    // record — was unqueryable. As with nmap, NormalizedLog.port stays EMPTY on
    // purpose: this host exposes 22, 443 and 3306, and electing one to occupy
    // the single port column would assert something untrue about the other two.
    // Stump Industries, LLC
    fields: ports.length ? {
      openPorts: ports.slice(0, 32).join(","),
      ...(services.length ? { services: services.slice(0, 32).join(",") } : {}),
      ...(obj.location?.country_code ? { country: String(obj.location.country_code) } : {}),
    } : undefined,
    // NO sourceIp. The scanned host's address is already in `destinationIp`
    // above, and it was ALSO being written here, so every Censys exposure
    // record claimed the host had connected to itself. An exposure record names
    // one host — the asset it is about — and the only other address in the
    // document is Censys's own scanner (`services[].source_ip`), which is not a
    // party to anything in the tenant. Same reasoning as the absent `action`
    // and `port` above: a column that cannot be answered truthfully is left
    // empty rather than filled with the nearest available value.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "censys",
  };
}

// Pulsedive threat intelligence feed JSON
//   { "indicator": "...", "type": "ip|domain|url", "risk": "critical|high|medium|low|none",
//     "stamp_updated": "...", "threats": [{"name":"..."}] }
export function parsePulsedive(obj: any): NormalizedLog | null {
  if (!obj?.indicator || !obj?.type || !obj?.risk) return null;
  if (!/ip|domain|url/i.test(obj.type)) return null;
  if (!/critical|high|medium|low|none|unknown/i.test(obj.risk)) return null;
  const threatNames = Array.isArray(obj.threats) ? obj.threats.map((t: any) => t.name).join(",") : "";
  const isHigh = /critical|high/i.test(obj.risk);
  return {
    timestamp: obj.stamp_updated ? vendorTime(obj.stamp_updated) : new Date(),
    source: "pulsedive",
    level: isHigh ? "error" : /medium/i.test(obj.risk) ? "warn" : "info",
    category: "threat",
    message: `[Pulsedive] indicator=${obj.indicator} type=${obj.type} risk=${obj.risk} threats="${threatNames}"`,
    sourceIp: safeIp(/ip/i.test(obj.type) ? obj.indicator : undefined),
    // NO action. This is a reputation lookup; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "pulsedive",
  };
}

// FortiSIEM correlation incident JSON (REST API export)
//   { "incidentId": 12345, "ruleName": "...", "status": "active|cleared",

// Microsoft Defender for Endpoint alert JSON (Graph Security API / SIEM connector)
//   { "alertType": "...", "title": "...", "severity": "High|Medium|Low|Informational",
//     "status": "New|InProgress|Resolved", "machineId": "...", "computerDnsName": "..." }
export function parseMSDefenderEndpoint(obj: any): NormalizedLog | null {
  if (!obj?.machineId || !obj?.computerDnsName) return null;
  if (!obj?.alertType && !obj?.detectionSource) return null;
  if (!obj?.severity || !/High|Medium|Low|Informational/i.test(obj.severity)) return null;
  if (!obj?.status || !/New|InProgress|Resolved|Suppressed/i.test(obj.status)) return null;
  const isHigh = /High/i.test(obj.severity);
  return {
    timestamp: obj.alertCreationTime ? vendorTime(obj.alertCreationTime) : new Date(),
    source: "ms-defender-endpoint",
    level: isHigh ? "error" : /Medium/i.test(obj.severity) ? "warn" : "info",
    category: "threat",
    message: `[MDE] alert="${obj.title || obj.alertType}" severity=${obj.severity} host=${obj.computerDnsName} status=${obj.status} detection=${obj.detectionSource || ""}`,
    hostname: obj.computerDnsName,
    sourceIp: safeIp(obj.evidence?.[0]?.ipAddress),
    action: isHigh ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "ms-defender-endpoint",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 21 JSON parsers ─────────────────────────────────────────────────────

// AbuseIPDB report check API JSON
//   { "data": { "ipAddress": "...", "abuseConfidenceScore": 80, "countryCode": "US",
//     "usageType": "...", "isp": "...", "lastReportedAt": "..." } }
export function parseAbuseIPDB(obj: any): NormalizedLog | null {
  if (!obj?.data?.ipAddress || obj?.data?.abuseConfidenceScore === undefined) return null;
  if (!obj?.data?.countryCode && !obj?.data?.isp) return null;
  const d = obj.data;
  const score = Number(d.abuseConfidenceScore);
  return {
    timestamp: d.lastReportedAt ? vendorTime(d.lastReportedAt) : new Date(),
    source: "abuseipdb",
    level: score >= 80 ? "error" : score >= 40 ? "warn" : "info",
    category: "threat",
    message: `[AbuseIPDB] ip=${d.ipAddress} confidence=${score}% country=${d.countryCode || ""} isp="${d.isp || ""}" usage=${d.usageType || ""}`,
    sourceIp: safeIp(d.ipAddress),
    // NO action. This is a reputation lookup; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "abuseipdb",
  };
}

// GreyNoise IP context / noise API JSON
//   { "ip": "...", "noise": true, "riot": false, "classification": "malicious|benign|unknown",
//     "name": "...", "link": "...", "last_seen": "..." }
export function parseGreyNoise(obj: any): NormalizedLog | null {
  if (!obj?.ip || obj?.noise === undefined || obj?.classification === undefined) return null;
  if (!obj?.last_seen && !obj?.first_seen) return null;
  const isMalicious = obj.classification === "malicious";
  return {
    timestamp: obj.last_seen ? vendorTime(obj.last_seen) : new Date(),
    source: "greynoise",
    level: isMalicious ? "error" : obj.noise ? "warn" : "info",
    category: "threat",
    message: `[GreyNoise] ip=${obj.ip} classification=${obj.classification} noise=${obj.noise} name="${obj.name || ""}"`,
    sourceIp: safeIp(obj.ip),
    // NO action. This is a reputation lookup — a BENIGN verdict on 8.8.8.8 was reported as `allow`; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "greynoise",
  };
}

// VirusTotal file/URL report JSON
//   { "data": { "id": "...", "type": "file|url", "attributes": { "last_analysis_stats": {
//     "malicious": N, "suspicious": N }, "meaningful_name": "..." } } }
export function parseVirusTotal(obj: any): NormalizedLog | null {
  if (!obj?.data?.attributes?.last_analysis_stats) return null;
  if (!obj?.data?.type || !/file|url|domain|ip_address/i.test(obj.data.type)) return null;
  const stats = obj.data.attributes.last_analysis_stats;
  if (stats.malicious === undefined) return null;
  const malicious = Number(stats.malicious || 0);
  const suspicious = Number(stats.suspicious || 0);
  const name = obj.data.attributes.meaningful_name || obj.data.attributes.name || obj.data.id || "";
  return {
    timestamp: obj.data.attributes.last_analysis_date ? vendorTime(obj.data.attributes.last_analysis_date * 1000) : new Date(),
    source: "virustotal",
    level: malicious > 5 ? "error" : malicious > 0 || suspicious > 0 ? "warn" : "info",
    category: "threat",
    message: `[VirusTotal] type=${obj.data.type} name="${name}" malicious=${malicious}/${(stats.harmless || 0) + malicious + suspicious} suspicious=${suspicious}`,
    // NO action. This is a multi-engine reputation lookup; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    iocs: extractHashIocs(JSON.stringify(obj)),
    parserUsed: "virustotal",
  };
}

// AlienVault OTX threat intelligence pulse/indicator JSON
//   { "pulse_info": { "count": N, "pulses": [{"name":"...","tags":["..."]}] },
//     "indicator": "...", "type": "IPv4|domain|URL|FileHash-SHA256", "reputation": N }
export function parseAlienVaultOTX(obj: any): NormalizedLog | null {
  if (!obj?.indicator || !obj?.type) return null;
  // Operator precedence made this guard dead code: `!obj?.pulse_info?.count
  // === undefined` compares a BOOLEAN to undefined (always false), so any
  // indicator+type record passed — a Cisco Talos indicator (confidence 90,
  // Malware) rendered as "[OTX] pulses=0 reputation=0", level info, action
  // ALLOW. Demand actual OTX evidence: a pulse count or a reputation score.
  if (obj?.pulse_info?.count === undefined && obj?.reputation === undefined) return null;
  if (!/IPv4|IPv6|domain|hostname|URL|FileHash/i.test(obj.type)) return null;
  const pulseCount = obj.pulse_info?.count || 0;
  const reputation = Number(obj.reputation || 0);
  const isThreat = pulseCount > 0 || reputation < -1;
  return {
    timestamp: obj.whois ? new Date() : new Date(),
    source: "alienvault-otx",
    level: pulseCount > 5 || reputation < -3 ? "error" : isThreat ? "warn" : "info",
    category: "threat",
    message: `[OTX] indicator=${obj.indicator} type=${obj.type} pulses=${pulseCount} reputation=${reputation}`,
    sourceIp: safeIp(/IPv4|IPv6/i.test(obj.type) ? obj.indicator : undefined),
    // NO action. This is a reputation lookup; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "alienvault-otx",
  };
}

// Oracle Cloud Infrastructure (OCI) audit event JSON
//   { "eventType": "com.oraclecloud...", "cloudEventsVersion": "0.1",
//     "data": { "compartmentName": "...", "resourceName": "...", "identity": { "principalId": "..." } } }
export function parseOCIAuditJson(obj: any): NormalizedLog | null {
  if (!obj?.eventType || !String(obj.eventType).startsWith("com.oraclecloud")) return null;
  if (!obj?.data?.compartmentName && !obj?.data?.resourceName) return null;
  const d = obj.data;
  const identity = d?.identity || {};
  const srcIp = identity.ipAddress || d?.request?.headers?.["x-forwarded-for"]?.[0];
  const errCode = d?.response?.status;
  const isError = errCode && Number(errCode) >= 400;
  return {
    timestamp: obj.eventTime ? vendorTime(obj.eventTime) : new Date(),
    source: "oci-audit",
    level: isError ? "warn" : "info",
    category: "cloud",
    // The response status separates an attempted privileged action from a
    // successful one — a 403 CreateUser and a 200 CreateUser are the same
    // record without it.
    message: `[OCI] event=${obj.eventType} resource=${d.resourceName || ""} compartment=${d.compartmentName || ""} principal=${identity.principalName || identity.principalId || ""}`
      + (d.response?.status !== undefined ? ` status=${d.response.status}` : "")
      + (d.response?.message ? ` responseMessage=${d.response.message}` : ""),
    sourceIp: safeIp(srcIp),
    user: safeUser(identity.principalName || identity.principalId),
    // A refusal is a real verdict and stays. But filing every SUCCESSFUL call
    // as "allow" says nothing a rule can use and hides the thing that matters:
    // the OPERATION. A DELETE of an IAM user reported `action: allow`, so a
    // rule looking for user deletion could not see it. Prefer the operation,
    // exactly as the CloudTrail parser does.
    action: isError ? "deny"
      : (typeof obj.eventType === "string"
          ? String(obj.eventType).split(".").pop() || undefined
          : undefined),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "oci-audit-json",
  };
}

// Tencent Cloud CloudAudit event JSON
//   { "ActionType": "Read|Write", "EventName": "...", "EventTime": epoch,
//     "SourceIPAddress": "...", "Username": "...", "ErrorCode": 0 }
export function parseTencentCloudJson(obj: any): NormalizedLog | null {
  if (!obj?.EventName || !obj?.SourceIPAddress) return null;
  if (!obj?.ActionType || !/Read|Write/i.test(obj.ActionType)) return null;
  if (obj?.EventRegion === undefined && obj?.Region === undefined && obj?.ResourceName === undefined) return null;
  const isError = obj.ErrorCode && obj.ErrorCode !== 0 && obj.ErrorCode !== "Success";
  return {
    timestamp: obj.EventTime ? vendorTime(Number(obj.EventTime) * 1000) : new Date(),
    source: "tencent-cloud",
    level: isError ? "warn" : "info",
    category: "cloud",
    message: `[Tencent Cloud] event=${obj.EventName} user=${obj.Username || ""} src=${obj.SourceIPAddress} region=${obj.EventRegion || obj.Region || ""} err=${obj.ErrorCode || 0}`,
    sourceIp: safeIp(obj.SourceIPAddress),
    user: safeUser(obj.Username),
    action: isError ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "tencent-cloud-json",
  };
}

// IBM Cloud Activity Tracker event JSON
//   { "action": "iam-identity.user.login", "outcome": "success|failure",
//     "initiator": { "id": "...", "name": "...", "host": { "address": "..." } },
//     "target": { "id": "...", "name": "..." } }
export function parseIBMCloudJson(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.outcome) return null;
  if (!obj?.initiator?.id && !obj?.initiator?.name) return null;
  if (!obj?.target?.id && !obj?.target?.name) return null;
  if (!/success|failure|pending/i.test(obj.outcome)) return null;
  const isFailure = /failure|fail|denied/i.test(obj.outcome);
  return {
    timestamp: obj.eventTime ? vendorTime(obj.eventTime) : new Date(),
    source: "ibm-cloud",
    level: isFailure ? "warn" : "info",
    category: "cloud",
    message: `[IBM Cloud AT] action=${obj.action} initiator=${obj.initiator?.name || obj.initiator?.id} target=${obj.target?.name || ""} outcome=${obj.outcome}`,
    sourceIp: safeIp(obj.initiator?.host?.address),
    user: safeUser(obj.initiator?.name || obj.initiator?.id),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "ibm-cloud-json",
  };
}

// Lookout Mobile Security alert JSON
//   { "deviceId": "...", "deviceFriendlyName": "...", "platform": "iOS|Android",
//     "threat": { "name": "...", "severity": "Critical|High|Medium|Low", "type": "..." } }
export function parseLookout(obj: any): NormalizedLog | null {
  if (!obj?.deviceId || !obj?.threat?.name) return null;
  if (!obj?.platform || !/iOS|Android|Windows Phone/i.test(obj.platform)) return null;
  if (!obj?.threat?.severity) return null;
  const threat = obj.threat;
  const isCritical = /Critical|High/i.test(threat.severity);
  return {
    timestamp: obj.detectedAt ? vendorTime(obj.detectedAt) : new Date(),
    source: "lookout",
    level: isCritical ? "error" : "warn",
    category: "threat",
    message: `[Lookout] device=${obj.deviceFriendlyName || obj.deviceId} platform=${obj.platform} threat="${threat.name}" severity=${threat.severity} type=${threat.type || ""}`,
    hostname: obj.deviceFriendlyName || obj.deviceId,
    user: safeUser(obj.userEmail || obj.userName),
    // Lookout is a mobile threat DETECTION service. It classifies an app or a
    // device state and reports it; any actual containment is a separate MDM
    // action taken elsewhere. `deny` claimed the malicious app had been
    // stopped when the record only says it was found — and it is still
    // installed and still running.
    fields: {
      ...(threat.type ? { threatType: String(threat.type).slice(0, 64) } : {}),
      ...(threat.name ? { threatName: String(threat.name).slice(0, 128) } : {}),
      ...(threat.severity ? { vendorSeverity: String(threat.severity).slice(0, 16) } : {}),
      ...(obj.platform ? { devicePlatform: String(obj.platform).slice(0, 32) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "lookout",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 19 JSON parsers ─────────────────────────────────────────────────────

// Zabbix monitoring alert JSON (webhook)
//   { "triggerName": "...", "hostName": "...", "severity": "Disaster|High|Average|Warning|Information",
//     "status": "PROBLEM|OK", "eventDate": "...", "eventTime": "..." }
export function parseZabbixJson(obj: any): NormalizedLog | null {
  if (!obj?.triggerName || !obj?.hostName || !obj?.severity) return null;
  if (!/Disaster|High|Average|Warning|Information|Not_classified/i.test(obj.severity)) return null;
  const isProblem = /PROBLEM/i.test(obj.status || "");
  return {
    timestamp: obj.eventDate && obj.eventTime ? vendorTime(`${obj.eventDate} ${obj.eventTime}`) : new Date(),
    source: "zabbix",
    level: /Disaster|High/i.test(obj.severity) ? "error" : /Average|Warning/i.test(obj.severity) ? "warn" : "info",
    category: "monitoring",
    message: `[Zabbix] ${isProblem ? "PROBLEM" : "RECOVERY"} trigger="${obj.triggerName}" host=${obj.hostName} sev=${obj.severity}`,
    hostname: obj.hostName,
    sourceIp: safeIp(obj.hostIP),
    // NO action. This is a monitoring alert; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "zabbix-json",
  };
}

// Nagios / Icinga monitoring alert JSON (Nagstamon/REST)
//   { "type": "SERVICE|HOST", "name": "...", "state": "OK|WARNING|CRITICAL|UNKNOWN|UP|DOWN",
//     "host": "...", "message": "...", "timestamp": N }
export function parseNagiosJson(obj: any): NormalizedLog | null {
  if (!obj?.state || !obj?.host || !obj?.message) return null;
  if (!/OK|WARNING|CRITICAL|UNKNOWN|UP|DOWN|UNREACHABLE/i.test(obj.state)) return null;
  if (!obj?.type || !/SERVICE|HOST|service|host/i.test(obj.type)) return null;
  return {
    timestamp: obj.timestamp ? vendorTime(typeof obj.timestamp === "number" ? obj.timestamp * 1000 : obj.timestamp) : new Date(),
    source: "nagios",
    level: /CRITICAL|DOWN|UNREACHABLE/i.test(obj.state) ? "error" : /WARNING/i.test(obj.state) ? "warn" : "info",
    category: "monitoring",
    message: `[Nagios] ${obj.state} ${obj.type}=${obj.name || ""} host=${obj.host}: ${obj.message.substring(0, 200)}`,
    hostname: obj.host,
    // NO verdict. Nagios MONITORS; a host being DOWN is not a denial and a
    // host being UP is not a permission. The state is the whole content of the
    // record and belongs in a field.
    fields: { outcome: String(obj.state ?? "").toLowerCase() },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nagios-json",
  };
}

// AWS Security Hub finding JSON
//   { "SchemaVersion": "2018-10-08", "Id": "...", "Severity": { "Label": "CRITICAL|HIGH|...", "Normalized": N },
//     "Title": "...", "ProductArn": "...", "Resources": [...] }
export function parseAWSSecurityHubFinding(obj: any): NormalizedLog | null {
  if (!obj?.SchemaVersion || !obj?.Id || !obj?.Severity) return null;
  if (!/2018-10-08/i.test(obj.SchemaVersion)) return null;
  const sev = obj.Severity?.Label || "";
  const resource = (obj.Resources || [])[0];
  return {
    timestamp: obj.CreatedAt ? vendorTime(obj.CreatedAt) : new Date(),
    source: "aws-security-hub",
    level: /CRITICAL|HIGH/.test(sev) ? "error" : /MEDIUM/.test(sev) ? "warn" : "info",
    category: "cloud-security",
    message: `[SecurityHub] ${obj.Title || obj.Id} sev=${sev} product=${(obj.ProductArn || "").split("/").pop()} resource=${resource?.Id || ""}`,
    action: /CRITICAL|HIGH/.test(sev) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-security-hub-finding",
  };
}

// Azure Defender for Cloud alert JSON (Security Center)
//   { "AlertType": "...", "AlertName": "...", "Severity": "High|Medium|Low|Informational",
//     "CompromisedEntity": "...", "StartTimeUtc": "...", "Status": "Active|Resolved" }
export function parseAzureDefenderCloud(obj: any): NormalizedLog | null {
  if (!obj?.AlertType || !obj?.AlertName || !obj?.CompromisedEntity) return null;
  if (!obj?.Severity || !/High|Medium|Low|Informational/i.test(obj.Severity)) return null;
  const sev = String(obj.Severity).toLowerCase();
  return {
    timestamp: obj.StartTimeUtc ? vendorTime(obj.StartTimeUtc) : new Date(),
    source: "azure-defender",
    level: /high|critical/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "cloud-security",
    message: `[AzureDefender] ${obj.AlertName} sev=${obj.Severity} entity=${obj.CompromisedEntity} status=${obj.Status || ""}`,
    action: /high|critical/.test(sev) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-defender-cloud",
  };
}

// Google Cloud Security Command Center (SCC) finding JSON
//   { "name": "...", "category": "...", "severity": "CRITICAL|HIGH|MEDIUM|LOW",
//     "resourceName": "...", "createTime": "...", "state": "ACTIVE|INACTIVE" }
export function parseGCPSCCFinding(obj: any): NormalizedLog | null {
  if (!obj?.category || !obj?.severity || !obj?.resourceName) return null;
  if (!/CRITICAL|HIGH|MEDIUM|LOW/i.test(obj.severity)) return null;
  if (!obj?.createTime && !obj?.updateTime) return null;
  if (obj?.name && !String(obj.name).includes("findings/")) return null;
  return {
    timestamp: obj.createTime ? vendorTime(obj.createTime) : new Date(),
    source: "gcp-scc",
    level: /CRITICAL|HIGH/.test(obj.severity) ? "error" : /MEDIUM/.test(obj.severity) ? "warn" : "info",
    category: "cloud-security",
    message: `[GCP SCC] ${obj.category} sev=${obj.severity} resource=${obj.resourceName} state=${obj.state || ""}`,
    // NO action — see the note on the Inspector parser above. Security
    // Command Center reports posture findings; it permits and refuses nothing.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gcp-scc-finding",
  };
}

// DigitalOcean audit log JSON
//   { "type": "action", "action": { "type": "power_off|destroy|...", "started_at": "...",
//     "resource_type": "droplet", "region": {...} }, "actor": { "name": "..." } }
export function parseDigitalOcean(obj: any): NormalizedLog | null {
  if (!obj?.actor?.name && !obj?.actor?.email) return null;
  if (!obj?.action?.type || !obj?.action?.started_at) return null;
  if (!obj?.action?.resource_type) return null;
  const isDangerous = /destroy|delete|disable|revoke|power_off/i.test(obj.action.type);
  return {
    timestamp: vendorTime(obj.action.started_at),
    source: "digitalocean",
    level: isDangerous ? "warn" : "info",
    category: "cloud-audit",
    message: `[DigitalOcean] ${obj.action.type} ${obj.action.resource_type}=${obj.action.resource_id || ""} actor=${obj.actor.name || obj.actor.email}`,
    user: safeUser(obj.actor.name || obj.actor.email),
    // NO action. This is an audit record — the droplet destroy COMPLETED, nothing was blocked; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "digitalocean",
  };
}

// Linode / Akamai Cloud audit event JSON
//   { "action": "linodeCreate|linodeDelete|...", "created": "...", "username": "...",
//     "entity": { "type": "linode|domain|...", "label": "...", "id": N } }
export function parseLinode(obj: any): NormalizedLog | null {
  if (!obj?.action || !obj?.created || !obj?.username) return null;
  if (!obj?.entity?.type && !obj?.entity?.label) return null;
  const isDangerous = /delete|destroy|revoke|disable|reboot/i.test(obj.action);
  return {
    timestamp: vendorTime(obj.created),
    source: "linode",
    level: isDangerous ? "warn" : "info",
    category: "cloud-audit",
    message: `[Linode] ${obj.action} ${obj.entity?.type || "resource"}=${obj.entity?.label || obj.entity?.id || ""} user=${obj.username}`,
    user: safeUser(obj.username),
    // NO action. This is an audit record — `linode_delete` of prod-db-replica-02 finished, nothing was blocked; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "linode",
  };
}

// Sumo Logic Infrastructure Monitoring alert JSON (Metrics)
//   { "alertType": "Critical|Warning|...", "name": "...", "triggerType": "...",
//     "monitorType": "Metrics|Logs", "queryUrl": "..." }
export function parseSumoInfra(obj: any): NormalizedLog | null {
  if (!obj?.alertType || !obj?.name || !obj?.monitorType) return null;
  if (!/Metrics|Logs|Slo/i.test(obj.monitorType)) return null;
  if (obj?.signalId || obj?.ruleId) return null;
  const isCritical = /Critical|High/i.test(obj.alertType);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "sumo-logic",
    level: isCritical ? "error" : /Warning/i.test(obj.alertType) ? "warn" : "info",
    category: "monitoring",
    message: `[SumoInfra] ${obj.alertType} monitor="${obj.name}" type=${obj.monitorType} trigger=${obj.triggerType || ""}`,
    // NO action. This is a metrics monitor; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sumo-infra",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 18 JSON parsers ─────────────────────────────────────────────────────

// Qualys VMDR vulnerability JSON (Cloud Agent / API)
//   { "QID": N, "SEVERITY": N, "CVE_LIST": [...], "IP": "...", "TITLE": "...", "FIRST_FOUND_DATETIME": "..." }
export function parseQualysJson(obj: any): NormalizedLog | null {
  if (!obj?.QID || !obj?.SEVERITY || !obj?.IP) return null;
  if (typeof obj.SEVERITY !== "number" && isNaN(parseInt(obj.SEVERITY))) return null;
  const sev = typeof obj.SEVERITY === "number" ? obj.SEVERITY : parseInt(obj.SEVERITY);
  // Qualys names a single CVE `CVE_ID`; only the list form was read, so the one
  // identifier a vulnerability record exists to carry was absent from the
  // message on every single-CVE finding.
  const cves = Array.isArray(obj.CVE_LIST) ? obj.CVE_LIST.join(",")
    : obj.CVE_LIST || obj.CVE_ID || "";
  return {
    timestamp: obj.FIRST_FOUND_DATETIME ? vendorTime(obj.FIRST_FOUND_DATETIME) : new Date(),
    source: "qualys",
    level: sev >= 4 ? "error" : sev >= 3 ? "warn" : "info",
    category: "vulnerability",
    message: [`[Qualys] QID=${obj.QID}`, `sev=${sev}`, cves,
              obj.CVSS_BASE !== undefined ? `cvss=${obj.CVSS_BASE}` : "",
              obj.DNS ? `host=${obj.DNS}` : obj.IP ? `host=${obj.IP}` : "",
              `"${String(obj.TITLE ?? "").substring(0, 100)}"`].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.IP),
    hostname: obj.DNS || obj.NETBIOS,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "qualys-json",
  };
}

// Cisco Talos / Threat Intelligence Indicator JSON
//   { "indicator": "...", "type": "domain|ip|url|file_hash", "confidence": N,
//     "threat_type": "Malware|Spam|...", "tags": [...] }
export function parseCiscoTalos(obj: any): NormalizedLog | null {
  if (!obj?.indicator || !obj?.type || !obj?.threat_type) return null;
  if (!/domain|ip|url|file_hash|sha256|md5/i.test(obj.type)) return null;
  const conf = typeof obj.confidence === "number" ? obj.confidence : 0;
  return {
    timestamp: obj.last_updated ? vendorTime(obj.last_updated) : new Date(),
    source: "cisco-talos",
    level: conf >= 80 ? "error" : conf >= 50 ? "warn" : "info",
    category: "threat-intel",
    // A threat-intel record exists to deliver an INDICATOR, and this one reached
    // no `iocs` list at all — the one field the whole feed is for. Nothing could
    // match a Talos domain against an observed DNS lookup or a proxy log.
    //
    // The `tags` and `description` were dropped with it, and they carry the
    // FAMILY: "Qakbot C2 domain observed in AP invoice-lure campaign" is the
    // finding, while `threat=Malware` is a category so broad it distinguishes
    // nothing. A rule keyed on qakbot, or on C2, could not see this record.
    message: [`[Talos TI] ${obj.type}=${obj.indicator}`,
              `threat=${obj.threat_type}`, `conf=${conf}`,
              Array.isArray(obj.tags) && obj.tags.length
                ? `tags=${obj.tags.filter((t: any) => typeof t === "string").slice(0, 10).join(",")}` : "",
              obj.description ? `— ${String(obj.description).slice(0, 300)}` : "",
             ].filter(Boolean).join(" ").slice(0, 600),
    iocs: (() => {
      const ind = String(obj.indicator);
      const kind = /^ip$/i.test(obj.type) ? "ip"
        : /^domain$/i.test(obj.type) ? "domain"
        : /^url$/i.test(obj.type) ? "url"
        : /^sha256$/i.test(obj.type) || /^[0-9a-f]{64}$/i.test(ind) ? "sha256"
        : /^md5$/i.test(obj.type) || /^[0-9a-f]{32}$/i.test(ind) ? "md5"
        : /^file_hash$/i.test(obj.type) ? "hash" : undefined;
      return kind ? [`${kind}:${ind.slice(0, 300)}`] : undefined;
    })(),
    sourceIp: safeIp(obj.type === "ip" ? obj.indicator : undefined),
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-talos",
  };
}

// OpenCTI threat intelligence JSON
//   { "type": "indicator|malware|threat-actor|attack-pattern", "name": "...",
//     "confidence": N, "x_opencti_score": N, "created": "..." }
export function parseOpenCTI(obj: any): NormalizedLog | null {
  if (!obj?.type || !obj?.name || !obj?.created) return null;
  if (!/indicator|malware|threat-actor|attack-pattern|tool|campaign|intrusion-set/i.test(obj.type)) return null;
  const score = typeof obj.x_opencti_score === "number" ? obj.x_opencti_score : 50;
  return {
    timestamp: vendorTime(obj.created),
    source: "opencti",
    level: score >= 75 ? "error" : score >= 50 ? "warn" : "info",
    category: "threat-intel",
    message: `[OpenCTI] ${obj.type}: ${obj.name} score=${score} tlp=${obj.object_marking_refs?.[0]?.split("--")[0] || ""}`,
    // NO action. This is a threat-intelligence store being queried; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "opencti",
  };
}

// PhishTank / URLhaus malicious URL JSON
//   { "url": "...", "target": "...", "phish_detail_url": "...", "submission_time": "...", "verified": "yes|no" }
export function parsePhishTank(obj: any): NormalizedLog | null {
  if (!obj?.url || !obj?.submission_time) return null;
  if (!obj?.phish_detail_url && !obj?.urlhaus_reference && !obj?.verified) return null;
  const isVerified = obj.verified === "yes" || obj.urlStatus === "online";
  return {
    timestamp: vendorTime(obj.submission_time || obj.date_added || Date.now()),
    source: obj.phish_detail_url ? "phishtank" : "urlhaus",
    level: isVerified ? "error" : "warn",
    category: "threat-intel",
    message: `[PhishTank] url=${obj.url} target=${obj.target || obj.tags || ""} verified=${obj.verified || obj.urlStatus || ""}`,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "phishtank",
  };
}

// Recorded Future threat intelligence JSON
//   { "entity": { "type": "ip|url|hash|domain", "name": "..." }, "risk": { "score": N, "rules": [...] } }
export function parseRecordedFuture(obj: any): NormalizedLog | null {
  if (!obj?.entity?.type || !obj?.risk?.score || !obj?.entity?.name) return null;
  if (!/ip|url|hash|domain|malware|vulnerability/i.test(obj.entity.type)) return null;
  const score = obj.risk.score;
  const topRule = (obj.risk.rules || [])[0];
  return {
    timestamp: obj.timestamp || obj.evidence_summary?.lastMentioned ? vendorTime(obj.timestamp || obj.evidence_summary.lastMentioned) : new Date(),
    source: "recorded-future",
    level: score >= 75 ? "error" : score >= 50 ? "warn" : "info",
    category: "threat-intel",
    message: `[RF] ${obj.entity.type}=${obj.entity.name} risk=${score} rule=${topRule?.rule || ""}`,
    sourceIp: safeIp(obj.entity.type === "ip" ? obj.entity.name : undefined),
    // NO action. This is a risk-score lookup; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "recorded-future",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 17 JSON parsers ─────────────────────────────────────────────────────

// Cisco Meraki MX dashboard event JSON
//   { "occurredAt": "...", "network": { "name": "..." }, "type": "security_event|vpn_connectivity_change",
//     "eventData": { "decision": "block|allow", "srcIp": "...", "dstIp": "..." } }
export function parseCiscoMerakiJson(obj: any): NormalizedLog | null {
  // The webhook v0.1 payload — the shape Meraki actually POSTs — names the
  // network as FLAT `networkName`/`networkId` and the event as `alertType`
  // ("IDS alert"), not `network.name` and `type`. Requiring the nested form
  // made this parser unreachable for the documented webhook, which was then
  // claimed by parseLaceworkJson and rendered as a cloud posture finding with
  // both IPs dropped. Accept both shapes.
  const merakiType = obj?.type ?? obj?.alertType ?? obj?.alertTypeId;
  const merakiNet = obj?.network?.name ?? obj?.networkName ?? obj?.networkId;
  if (!(obj?.occurredAt || obj?.sentAt) || !merakiNet || !merakiType) return null;
  if (!/security_event|vpn_connectivity|client_vpn|ids_alerted|ids.?alert|flows|malware/i.test(String(merakiType))) return null;
  const data = obj.eventData || obj.alertData || {};
  const isDeny = /block|drop|deny/i.test(data.decision || data.action || "");
  // The body dereferenced `obj.network.name` unconditionally, so the moment the
  // flat webhook shape became reachable it THREW and the line fell through to
  // `raw` — worse than the mis-attribution it replaced. Use the resolved values.
  // The webhook also spells the destination `destIp`, and both addresses carry
  // an `:port` suffix that safeIp must not be handed verbatim.
  const bare = (v: any) => (typeof v === "string" ? v.split(":")[0] : v);
  const mSrc = bare(data.srcIp ?? data.src_ip ?? data.clientIp);
  const mDst = bare(data.destIp ?? data.dstIp ?? data.dest_ip);
  const portOf = (v: any) => {
    const m = typeof v === "string" ? /:(\d{1,5})$/.exec(v) : null;
    return m ? Number(m[1]) : undefined;
  };
  const mPort = data.destPort ?? data.dest_port ?? portOf(data.destIp ?? data.dstIp ?? data.dest_ip);
  return {
    timestamp: vendorTime(obj.occurredAt ?? obj.sentAt),
    source: "cisco-meraki",
    level: /security_event|ids_alerted|ids.?alert|malware/i.test(String(merakiType)) ? "warn" : "info",
    category: /security_event|ids.?alert|malware/i.test(String(merakiType)) ? "threat" : "network",
    message: `[Meraki] ${merakiType} net=${merakiNet}`
      + `${data.signature ? ` sig=${data.signature}` : ""}`
      + `${data.classification ? ` class="${data.classification}"` : ""}`
      + ` src=${mSrc || ""} dst=${mDst || ""}`
      + `${data.decision ? ` decision=${data.decision}` : ""}`,
    sourceIp: safeIp(mSrc),
    destinationIp: safeIp(mDst),
    // Meraki writes endpoints as "ip:port", and `bare()` above splits the port
    // off to get a usable address — then threw it away. The transport sat in
    // `data.protocol`, also unread. An IDS alert that names both addresses and
    // neither port cannot be joined to the firewall record for the same flow,
    // which is the first thing anyone does with one.
    port: safePort(mPort),
    protocol: typeof data.protocol === "string" && data.protocol ? data.protocol.toLowerCase() : undefined,
    action: isDeny ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-meraki-json",
  };
}

// Azure Active Directory / Entra ID sign-in log JSON
//   { "userPrincipalName": "...", "status": { "errorCode": N }, "ipAddress": "...",
//     "appDisplayName": "...", "createdDateTime": "..." }
export function parseAzureADJson(obj: any): NormalizedLog | null {
  if (!obj?.userPrincipalName || !obj?.ipAddress || !obj?.createdDateTime) return null;
  if (!obj?.status && !obj?.riskDetail && !obj?.conditionalAccessStatus) return null;
  const errorCode = obj.status?.errorCode || 0;
  const isFailure = errorCode !== 0;
  return {
    timestamp: vendorTime(obj.createdDateTime),
    source: "azure-ad",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: `[AzureAD] signin user=${obj.userPrincipalName} app=${obj.appDisplayName || ""} status=${isFailure ? `fail(${errorCode})` : "success"} ip=${obj.ipAddress}`,
    sourceIp: safeIp(obj.ipAddress),
    user: safeUser(obj.userPrincipalName),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "azure-ad-json",
  };
}

// Zscaler Internet Access (ZIA) JSON
//   { "time": "...", "user": "...", "url": "...", "action": "Allowed|Blocked|Quarantine",
//     "urlcategory": "...", "clientip": "..." }
export function parseZscalerZIA(obj: any): NormalizedLog | null {
  if (!obj?.url || !obj?.action || !obj?.time) return null;
  if (!/Allowed|Blocked|Quarantine|Cautioned/i.test(obj.action)) return null;
  if (!obj?.user && !obj?.clientip && !obj?.deviceName) return null;
  if (obj?.SessionStatus !== undefined) return null;
  const isBlock = /Blocked|Quarantine/i.test(obj.action);
  return {
    timestamp: vendorTime(obj.time),
    source: "zscaler-zia",
    level: isBlock ? "warn" : "info",
    category: "web-security",
    message: [`[ZIA] action=${obj.action}`,
              obj.user ? `user=${obj.user}` : "",
              obj.url ? `url=${String(obj.url).substring(0, 100)}` : "",
              obj.urlcategory ? `cat=${obj.urlcategory}` : "",
              obj.deviceName ? `device=${obj.deviceName}` : "",
             ].filter(Boolean).join(" ").slice(0, 500),
    sourceIp: safeIp(obj.clientip),
    // `deviceName` is in this parser's own guard three lines up — it recognises
    // the field and then emitted it nowhere, so every ZIA web record arrived
    // with no host attribution: nothing to isolate on a blocked malware URL, and
    // no join to that machine's other telemetry.
    hostname: typeof obj.deviceName === "string" && obj.deviceName.trim()
      ? obj.deviceName.trim() : undefined,
    user: safeUser(obj.user),
    action: isBlock ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "zscaler-zia",
  };
}

// Abnormal Security + Proofpoint combined email threat (newer format)
//   NOTE: distinct guard from existing parsers
//   { "threatId": "...", "attackType": "...", "overallStatus": "...", "messages": [...] }
export function parseEmailThreat(obj: any): NormalizedLog | null {
  if (!obj?.threatId || !obj?.attackType || !obj?.messages) return null;
  if (!Array.isArray(obj.messages) || obj.messages.length === 0) return null;
  if (obj.severity || obj.recipientAddress) return null;
  const msg = obj.messages[0];
  const sev = /ransomware|credential|bec/i.test(obj.attackType) ? "error" : "warn";
  return {
    timestamp: obj.firstSeen ? vendorTime(obj.firstSeen) : new Date(),
    source: "email-threat",
    level: sev,
    category: "email-security",
    message: `[EmailThreat] type=${obj.attackType} from=${msg.fromAddress || ""} to=${msg.toAddresses?.[0] || ""} status=${obj.overallStatus || ""}`,
    user: safeUser(msg.toAddresses?.[0]),
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "email-threat",
  };
}

// Stamus Networks NDR / Scirius Security JSON
//   { "event_type": "alert", "src_ip": "...", "dest_ip": "...", "alert": { "signature": "...", "severity": N } }
export function parseStamusNetworks(obj: any): NormalizedLog | null {
  if (!obj?.event_type || !obj?.alert?.signature || !obj?.src_ip) return null;
  if (obj?.alert?.severity === undefined) return null;
  const sev = obj.alert.severity;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "stamus",
    level: sev === 1 ? "error" : sev === 2 ? "warn" : "info",
    category: "ndr",
    message: `[Stamus] ${obj.alert.signature} src=${obj.src_ip} dst=${obj.dest_ip || ""} sev=${sev}`,
    sourceIp: safeIp(obj.src_ip),
    destinationIp: safeIp(obj.dest_ip),
    protocol: safeProto(obj.proto),
    action: "deny",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "stamus",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 16 JSON parsers ─────────────────────────────────────────────────────

// AWS GuardDuty finding JSON
//   { "type": "UnauthorizedAccess:IAMUser/...", "severity": 8.0, "accountId": "...",
//     "region": "...", "resource": { "resourceType": "..." }, "service": {...} }
export function parseGuardDutyJson(obj: any): NormalizedLog | null {
  if (!obj?.type || obj?.severity === undefined || !obj?.accountId) return null;
  if (!/^[A-Za-z]+:[A-Za-z]+\//.test(obj.type) && !obj.service?.action) return null;
  const sev = typeof obj.severity === "number" ? obj.severity : parseFloat(obj.severity);
  const ip = obj.service?.action?.networkConnectionAction?.remoteIpDetails?.ipAddressV4 ||
             obj.service?.action?.awsApiCallAction?.remoteIpDetails?.ipAddressV4;
  return {
    timestamp: obj.updatedAt || obj.createdAt ? vendorTime(obj.updatedAt || obj.createdAt) : new Date(),
    source: "guardduty",
    level: sev >= 7 ? "error" : sev >= 4 ? "warn" : "info",
    category: "cloud-security",
    message: `[GuardDuty] ${obj.type} sev=${sev} account=${obj.accountId} region=${obj.region || ""}`,
    sourceIp: safeIp(ip),
    action: sev >= 4 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "guardduty",
  };
}

// AWS Config compliance change JSON
//   { "configRuleName": "...", "complianceType": "COMPLIANT|NON_COMPLIANT",
//     "configurationItem": { "resourceType": "...", "resourceId": "...", "awsRegion": "..." } }
export function parseAWSConfigJson(obj: any): NormalizedLog | null {
  if (!obj?.configRuleName || !obj?.complianceType) return null;
  if (!/COMPLIANT|NON_COMPLIANT|NOT_APPLICABLE/i.test(obj.complianceType)) return null;
  const ci = obj.configurationItem || {};
  const isNonCompliant = /NON_COMPLIANT/i.test(obj.complianceType);
  return {
    timestamp: ci.configurationItemCaptureTime ? vendorTime(ci.configurationItemCaptureTime) : new Date(),
    source: "aws-config",
    level: isNonCompliant ? "warn" : "info",
    category: "compliance",
    message: `[AWS Config] rule=${obj.configRuleName} ${obj.complianceType} resource=${ci.resourceType || ""}/${ci.resourceId || ""}`,
    // NO action. This is a posture check — the NON_COMPLIANT bucket is still unencrypted and still serving; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "aws-config",
  };
}

// GCP Cloud Audit Log JSON (Cloud Logging)
//   { "logName": "projects/.../logs/cloudaudit.googleapis.com%2Factivity",
//     "protoPayload": { "methodName": "...", "authenticationInfo": { "principalEmail": "..." } } }
export function parseGCPAuditJson(obj: any): NormalizedLog | null {
  const pp = obj?.protoPayload;
  if (!pp?.methodName || !pp?.authenticationInfo) return null;
  if (!obj?.logName || !/cloudaudit|data_access|system_event/i.test(obj.logName)) return null;
  const email = pp.authenticationInfo.principalEmail;
  const ip = pp.requestMetadata?.callerIp;
  const isWrite = /create|delete|update|insert|patch|set|disable|enable/i.test(pp.methodName);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "gcp-audit",
    level: /delete|iam\.setIamPolicy|disable/i.test(pp.methodName) ? "warn" : "info",
    category: "cloud-audit",
    message: `[GCP Audit] ${pp.methodName} principal=${email || ""} status=${pp.status?.code || "OK"}`,
    sourceIp: safeIp(ip),
    user: safeUser(email),
    action: isWrite ? "allow" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "gcp-audit",
  };
}

// Cloudflare Logpush / Logs JSON
//   { "Action": "block|allow|challenge", "ClientIP": "...", "RuleID": "...",
//     "RayID": "...", "ClientRequestURI": "...", "EdgeColoCode": "..." }
export function parseCloudflareLogpush(obj: any): NormalizedLog | null {
  // Cloudflare ACCESS is a different dataset from the HTTP/firewall Logpush
  // this parser reads, and it is snake_case: ray_id, ip_address, app_domain,
  // allowed, email. None matched the PascalCase gate below, so a REFUSED
  // Access login to an admin host — from a contractor, from another country —
  // reached the generic JSON handler with no verdict and no subject.
  if (obj?.app_domain && (obj?.ray_id || obj?.app_uuid) && obj?.allowed !== undefined) {
    const allowed = obj.allowed === true || /^true$/i.test(String(obj.allowed));
    return {
      timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
      source: "cloudflare-access",
      level: allowed ? "info" : "warn",
      category: "zero_trust",
      message: [`Cloudflare Access ${obj.action ?? "event"}`,
                allowed ? "allowed" : "denied",
                obj.app_domain ? `app=${obj.app_domain}` : "",
                obj.email ? `user=${obj.email}` : "",
                obj.connection ? `method=${obj.connection}` : "",
                obj.country ? `country=${obj.country}` : ""].filter(Boolean).join(" "),
      sourceIp: safeIp(obj.ip_address),
      user: safeUser(obj.email),
      hostname: typeof obj.app_domain === "string" ? obj.app_domain : undefined,
      action: allowed ? "allow" : "deny",
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "cloudflare-access",
    };
  }
  if (!obj?.RayID && !obj?.ClientRayID) return null;
  if (!obj?.Action && !obj?.Outcome) return null;
  if (!obj?.ClientIP) return null;
  const action = obj.Action || obj.Outcome;
  const isBlock = /block|challenge|jschallenge/i.test(action);
  return {
    timestamp: obj.EdgeStartTimestamp ? vendorTime(Number(obj.EdgeStartTimestamp) / 1000000) : new Date(),
    source: "cloudflare",
    level: isBlock ? "warn" : "info",
    category: /RuleID|WAF/i.test(String(obj.RuleID || "")) ? "waf" : "cdn",
    message: `[Cloudflare] action=${action} rule=${obj.RuleID || ""} src=${obj.ClientIP} uri=${obj.ClientRequestURI || ""}`,
    sourceIp: safeIp(obj.ClientIP),
    action: isBlock ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cloudflare",
  };
}

// HackerOne / Bugcrowd bug bounty report JSON
//   { "type": "report", "id": N, "severity": { "rating": "critical|high|..." }, "title": "...", "state": "..." }
export function parseBugBounty(obj: any): NormalizedLog | null {
  if (!obj?.title || !obj?.severity?.rating) return null;
  if (obj?.type !== "report" && !obj?.vulnerability_information) return null;
  const rating = String(obj.severity.rating).toLowerCase();
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: obj.program?.name ? `bugbounty-${obj.program.name}` : "bug-bounty",
    level: /critical|high/.test(rating) ? "error" : /medium/.test(rating) ? "warn" : "info",
    category: "vulnerability",
    message: `[BugBounty] ${obj.title} sev=${rating} state=${obj.state || ""}`,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "bug-bounty",
  };
}

// Semgrep SAST / SCA findings JSON
//   { "check_id": "...", "path": "...", "start": { "line": N }, "extra": { "severity": "ERROR|WARNING|INFO" } }
export function parseSemgrep(obj: any): NormalizedLog | null {
  if (!obj?.check_id || !obj?.path || !obj?.extra) return null;
  if (!obj.extra?.severity && !obj.extra?.message) return null;
  const sev = String(obj.extra?.severity || "").toUpperCase();
  return {
    timestamp: new Date(),
    source: "semgrep",
    level: sev === "ERROR" ? "error" : sev === "WARNING" ? "warn" : "info",
    category: "sast",
    message: `[Semgrep] ${obj.check_id} in ${obj.path}:${obj.start?.line || "?"} — ${(obj.extra?.message || "").substring(0, 200)}`,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "semgrep",
  };
}

// Anchore / Grype container image scan JSON
//   { "vulnerability": { "id": "CVE-...", "severity": "Critical|High|...", "fix": {...} },
//     "artifact": { "name": "...", "version": "...", "type": "rpm|deb|..." } }
export function parseContainerScan(obj: any): NormalizedLog | null {
  if (!obj?.vulnerability?.id || !obj?.artifact?.name) return null;
  if (!/^CVE-|^GHSA-|^ALAS/i.test(obj.vulnerability.id)) return null;
  const sev = String(obj.vulnerability.severity || "").toLowerCase();
  const hasFix = obj.vulnerability.fix?.versions?.length > 0;
  return {
    timestamp: new Date(),
    source: "container-scan",
    level: /critical|high/.test(sev) ? "error" : /medium/.test(sev) ? "warn" : "info",
    category: "vulnerability",
    message: `[ContainerScan] ${obj.vulnerability.id} sev=${obj.vulnerability.severity} pkg=${obj.artifact.name}@${obj.artifact.version || "?"} fix=${hasFix ? "available" : "none"}`,
    // NO action. This product REPORTS; it permits and refuses nothing, so a
    // hardcoded verdict asserted a fact it never stated. `allow` is the more
    // dangerous direction — a rule reading "not blocked" would treat every
    // unpatched critical finding as an allowed event. Same class as the
    // Inspector/Macie/SCC/Sumo/Panther verdicts removed in 2.1025.0.
    iocs: _hashIocs(obj),
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "container-scan",
  };
}

// KICS / Checkov IaC security scan JSON
//   { "check_id": "CKV_AWS_...", "check_result": { "result": "failed|passed" },
//     "resource": "...", "file_path": "..." }
export function parseIaCScan(obj: any): NormalizedLog | null {
  if (!obj?.check_id || !obj?.check_result || !obj?.file_path) return null;
  if (!/^CKV_|^KICS_|^W\d{4}$/i.test(obj.check_id) && !obj?.guideline) return null;
  const result = obj.check_result?.result || obj.check_result;
  const isFail = /failed|FAILED/i.test(String(result));
  return {
    timestamp: new Date(),
    source: "iac-scan",
    level: isFail ? "warn" : "info",
    category: "compliance",
    message: `[IaCScan] ${obj.check_id} ${result} resource=${obj.resource || ""} file=${obj.file_path}:${obj.file_line_range?.[0] || "?"}`,
    // NO action. This is a scanner; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "iac-scan",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Windows Security-audit JSON — the event IDs that had NO JSON path at all
//
// A dedicated text parser exists for each of these (parseWindowsAMSI,
// parseWindowsAppLocker, parseWindowsPrivilegeUse, …) and every one of them
// begins `if (_isJsonDoc(line)) return null`. They only ever handled the
// key=value syslog rendering — but JSON is how modern Windows shippers send
// events (Winlogbeat, NXLog `om_json`, the Splunk UF's JSON sourcetype, Azure
// Monitor), and on that shape these records fell through to the generic JSON
// handler: `level: info`, `category: application`, the raw document as the
// message, and no user.
//
// What that meant, per event, on records this parser is now tested against:
//   1116  Defender/AMSI detected Trojan:PowerShell/Powersploit.A — informational
//   8004  AppLocker BLOCKED mimikatz.exe — informational
//   4776  NTLM logon failure 0xC000006A against `administrator` — no user,
//         no workstation, so a password-spray source could not be counted
//   4672  SeDebugPrivilege assigned — the privilege that makes LSASS dumpable
//   4663  payroll_2026.xlsx opened — no user
//   4719  audit policy changed to "Success removed, Failure removed", which is
//         an attacker turning the logging off, filed as application noise
//   4728  a member added to Domain Admins — privilege escalation, unparsed
//   5157  an outbound connection from \users\public\svchost.exe
//
// WIN_EVENT_MAP already carries the severity and the human description for
// most of these; this reads the event_data the shippers actually emit and
// leaves the IDs that already have a JSON parser (4624/4625/4688/4768/4769/
// 4103/4104/4698) strictly alone.
// ══════════════════════════════════════════════════════════════════════════════
const _WIN_AUDIT_JSON_IDS = new Set([
  "1116", "1117",                       // Defender / AMSI detection
  "8003", "8004", "8006", "8007",       // AppLocker audit + enforcement
  "4776",                               // NTLM credential validation
  "4672",                               // special privileges assigned
  "4663",                               // object access attempted
  "4719",                               // system audit policy changed
  "4728", "4732", "4756",               // member added to a security group
  "5152", "5157",                       // WFP blocked a connection
]);

export function parseWindowsSecurityAuditJson(obj: any): NormalizedLog | null {
  const eid = obj?.EventID ?? obj?.event?.code ?? obj?.winlog?.event_id;
  if (eid === undefined || eid === null) return null;
  const eidStr = String(eid);
  if (!_WIN_AUDIT_JSON_IDS.has(eidStr)) return null;
  const ed = obj?.event_data ?? obj?.winlog?.event_data ?? obj;
  const g = (...keys: string[]): string | undefined => {
    for (const k of keys) {
      const v = ed?.[k] ?? obj?.[k];
      if (typeof v === "string" && v.length) return v;
      if (typeof v === "number") return String(v);
    }
    return undefined;
  };
  const computer = g("Computer", "ComputerName", "Hostname", "host");
  // WIN_EVENT_MAP predates AppLocker and WFP auditing and carries neither, so
  // those rendered the placeholder "Windows event 8004" under a generic
  // "windows" category. Supply what the map is missing rather than shipping a
  // description that names no behaviour.
  const LOCAL: Record<string, { level: "error" | "warn" | "info"; category: string; desc: string }> = {
    "8003": { level: "warn",  category: "application_control", desc: "AppLocker: file allowed but would be blocked by policy" },
    "8004": { level: "error", category: "application_control", desc: "AppLocker blocked an executable" },
    "8006": { level: "warn",  category: "application_control", desc: "AppLocker: script allowed but would be blocked by policy" },
    "8007": { level: "error", category: "application_control", desc: "AppLocker blocked a script or installer" },
    "5152": { level: "warn",  category: "firewall", desc: "Windows Filtering Platform blocked a packet" },
    "5157": { level: "warn",  category: "firewall", desc: "Windows Filtering Platform blocked a connection" },
  };
  const evt = WIN_EVENT_MAP[eidStr] ?? LOCAL[eidStr]
    ?? { level: "warn" as const, category: "windows", desc: `Windows event ${eidStr}` };

  // The acting principal, by the spellings the shippers use. A wrong user is
  // worse than none, so nothing here falls back to a SID or a group name.
  const subject = g("SubjectUserName", "User", "AccountName");
  const target = g("TargetUserName", "MemberName");
  const bits: string[] = [];
  let level: "error" | "warn" | "info" = evt.level;
  let action: string | undefined;
  const fields: Record<string, string | number> = { eventId: Number(eidStr) };

  if (eidStr === "1116" || eidStr === "1117") {
    const threat = g("Threat Name", "ThreatName", "ContentName");
    const src = g("Detection Source", "DetectionSource", "ProviderName");
    const act = g("Action", "ActionName");
    const sev = g("Severity Name", "SeverityName");
    if (threat) { bits.push(`threat="${threat}"`); fields.threatName = threat.slice(0, 200); }
    if (src) { bits.push(`source=${src}`); fields.detectionSource = src.slice(0, 64); }
    if (act) { bits.push(`action=${act}`); action = /quarantin|remove|clean|block/i.test(act) ? "block" : undefined; }
    if (sev) fields.vendorSeverity = sev.slice(0, 32);
    const p = g("Process Name", "ProcessName");
    if (p) { bits.push(`process=${p}`); fields.processName = p.slice(0, 200); }
  } else if (eidStr.startsWith("800")) {
    const file = g("FilePath", "FullFilePath");
    const policy = g("PolicyName");
    // 8004 and 8007 are the ENFORCEMENT ids — the run was prevented. 8003 and
    // 8006 are audit-only: the binary ran and AppLocker merely noted it, which
    // is a different fact and must not read as a block.
    const enforced = eidStr === "8004" || eidStr === "8007";
    if (file) { bits.push(`file=${file}`); fields.filePath = file.slice(0, 400);
                fields.fileName = file.split("\\").pop()!.slice(0, 128); }
    if (policy) { bits.push(`policy=${policy}`); fields.policyName = policy.slice(0, 64); }
    bits.push(enforced ? "result=blocked" : "result=audited");
    action = enforced ? "block" : undefined;
    level = enforced ? "error" : "warn";
  } else if (eidStr === "4776") {
    const status = g("Status", "ErrorCode");
    const wks = g("Workstation", "WorkstationName");
    const failed = !!status && status !== "0x0" && status !== "0";
    if (wks) { bits.push(`workstation=${wks}`); fields.targetObject = wks.slice(0, 64); }
    if (status) { bits.push(`status=${status}`); fields.statusCode = status.slice(0, 16); }
    // 0xC000006A is a bad password and 0xC0000064 a nonexistent account — the
    // two a spray produces in bulk. A validated credential stays info.
    action = failed ? "deny" : "allow";
    level = failed ? "warn" : "info";
    fields.outcome = failed ? "failure" : "success";
  } else if (eidStr === "4672") {
    const privs = g("PrivilegeList");
    if (privs) {
      const list = privs.split(/[\s,]+/).filter((p) => /^Se\w+Privilege$/.test(p));
      if (list.length) { bits.push(`privileges=${list.join(",")}`); fields.privileges = list.join(",").slice(0, 300); }
      // SeDebugPrivilege is what makes another process's memory readable, and
      // it is the prerequisite for dumping LSASS.
      if (/SeDebugPrivilege|SeTcbPrivilege|SeLoadDriverPrivilege/.test(privs)) level = "error";
    }
  } else if (eidStr === "4663") {
    const objName = g("ObjectName");
    const objType = g("ObjectType");
    const mask = g("AccessMask");
    const proc = g("ProcessName");
    if (objName) { bits.push(`object="${objName}"`); fields.targetObject = objName.slice(0, 400); }
    if (objType) fields.objectType = objType.slice(0, 32);
    if (mask) { bits.push(`accessMask=${mask}`); fields.accessMask = mask.slice(0, 16); }
    if (proc) { bits.push(`process=${proc}`); fields.processName = proc.slice(0, 300); }
  } else if (eidStr === "4719") {
    const changes = g("AuditPolicyChanges");
    const cat = g("CategoryId", "SubcategoryId");
    if (changes) { bits.push(`changes="${changes}"`); fields.policyChange = changes.slice(0, 200); }
    if (cat) { bits.push(`category=${cat}`); fields.policyName = cat.slice(0, 96); }
    // Auditing being switched OFF is an attacker removing the record of what
    // comes next, not a configuration note.
    if (changes && /removed/i.test(changes)) level = "error";
  } else if (eidStr === "4728" || eidStr === "4732" || eidStr === "4756") {
    const group = g("TargetUserName");
    // `target` above prefers TargetUserName, and on a group-membership event
    // that IS the group — so the member rendered as the group's own name and
    // the record said "Domain Admins was added to Domain Admins". The member
    // is MemberName, and it is a different principal from both the group and
    // the admin who made the change.
    const member = g("MemberName");
    if (group) { bits.push(`group="${group}"`); fields.targetGroup = group.slice(0, 128); }
    if (member) { bits.push(`member="${member}"`); fields.targetUser = member.slice(0, 256); }
    // Domain Admins, Enterprise Admins and the local Administrators group are
    // the memberships that end an incident rather than start one.
    if (group && /domain admins|enterprise admins|schema admins|^administrators$/i.test(group)) level = "error";
  } else if (eidStr === "5152" || eidStr === "5157") {
    const app = g("Application");
    const dPort = g("DestPort", "DestinationPort");
    if (app) { bits.push(`application=${app}`); fields.processName = app.slice(0, 400);
               fields.fileName = app.split("\\").pop()!.slice(0, 128); }
    if (dPort) bits.push(`dport=${dPort}`);
    // The Windows Filtering Platform BLOCKED the connection — that is what
    // 5152/5157 mean, and it is a real verdict from the record.
    action = "block";
  }

  return {
    timestamp: obj?.TimeCreated ?? obj?.EventTime ?? obj?.["@timestamp"]
      ? vendorTime(obj.TimeCreated ?? obj.EventTime ?? obj["@timestamp"]) : new Date(),
    source: "windows",
    level,
    category: evt.category,
    message: [`[EventID ${eidStr}] ${evt.desc}`,
              subject ? `by=${subject}` : "",
              target && !fields.targetUser ? `target=${target}` : "",
              ...bits].filter(Boolean).join(" "),
    user: safeUser(subject ?? (eidStr === "4776" ? target : undefined)),
    hostname: computer,
    sourceIp: safeIp(g("SourceAddress", "IpAddress", "ClientAddress")),
    destinationIp: safeIp(g("DestAddress", "DestinationAddress")),
    port: safePort(g("DestPort", "DestinationPort")),
    protocol: safeProto(g("Protocol") === "6" ? "tcp" : g("Protocol") === "17" ? "udp" : g("Protocol")),
    action,
    fields,
    rawLine: JSON.stringify(obj).substring(0, 700),
    parserUsed: "windows-security-audit-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Palo Alto WildFire verdict JSON
//   { type: "wildfire", verdict, sha256, filename, malware_family, src_ip, ... }
//
// A sandbox verdict of `malware` with a full SHA-256 and a named family
// reached the generic handler at `warn` with no verdict column and no
// indicator — the record that says a file was detonated and found malicious.
// ══════════════════════════════════════════════════════════════════════════════
export function parseWildFireJson(obj: any): NormalizedLog | null {
  const verdict = obj?.verdict ?? obj?.wildfire_verdict;
  if (typeof verdict !== "string" || !verdict) return null;
  const sha = obj?.sha256 ?? obj?.filedigest;
  const isWf = String(obj?.type ?? obj?.subtype ?? "").toLowerCase() === "wildfire"
    || typeof obj?.wildfire_verdict === "string" || typeof obj?.malware_family === "string";
  // Verdict alone is far too generic; pair it with WildFire's own shape and a
  // digest, which every WildFire report carries.
  if (!isWf || typeof sha !== "string" || !/^[a-f0-9]{64}$/i.test(sha)) return null;
  const malicious = /malware|malicious|phishing/i.test(verdict);
  const grey = /grayware|greyware|suspicious/i.test(verdict);
  return {
    timestamp: obj?.submit_time ?? obj?.receive_time
      ? vendorTime(obj.submit_time ?? obj.receive_time) : new Date(),
    source: "wildfire",
    level: malicious ? "error" : grey ? "warn" : "info",
    category: "malware",
    message: [`WildFire: verdict=${verdict}`,
              obj?.malware_family ? `family=${obj.malware_family}` : "",
              obj?.filename ? `file="${obj.filename}"` : "",
              obj?.file_type ? `type=${obj.file_type}` : "",
              obj?.app ? `app=${obj.app}` : "",
              `sha256=${sha}`].filter(Boolean).join(" "),
    sourceIp: safeIp(obj?.src_ip ?? obj?.source_ip),
    destinationIp: safeIp(obj?.dst_ip ?? obj?.dest_ip),
    user: safeUser(obj?.user ?? obj?.srcuser),
    // WildFire is a SANDBOX. It detonates a sample and returns a verdict; the
    // firewall decides what to do about it, and that is a different record.
    fields: {
      threatName: String(obj?.malware_family ?? verdict).slice(0, 128),
      vendorSeverity: String(obj?.severity ?? verdict).slice(0, 32),
      ...(obj?.filename ? { fileName: String(obj.filename).slice(0, 200) } : {}),
      ...(obj?.file_type ? { fileType: String(obj.file_type).slice(0, 32) } : {}),
    },
    iocs: [`sha256:${sha.toLowerCase()}`],
    rawLine: JSON.stringify(obj).substring(0, 600),
    parserUsed: "wildfire-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Velociraptor DFIR flow/artifact result JSON
//   { ClientId: "C.xxxx", Flow: { artifact, state }, Fqdn, OSPath, ... }
//
// `ClientId` in Velociraptor's `C.<hex>` form plus a Flow is its own shape.
// An LSASS-dump collection artifact reached the generic handler at `info`.
// ══════════════════════════════════════════════════════════════════════════════
export function parseVelociraptorFlowJson(obj: any): NormalizedLog | null {
  const client = obj?.ClientId ?? obj?.client_id;
  if (typeof client !== "string" || !/^C\.[0-9a-f]+$/i.test(client)) return null;
  const artifact = obj?.Flow?.artifact ?? obj?.artifact ?? obj?.Artifact;
  if (typeof artifact !== "string" || !artifact) return null;
  const host = obj?.Fqdn ?? obj?.Hostname ?? obj?.host;
  // The artifact NAME is what was hunted for. Velociraptor's detection
  // artifacts say so in their own namespace — Windows.Detection.*,
  // Generic.Detection.* — and a collection that fired one is not routine.
  const isDetection = /\.Detection\.|Malware|Lsass|Persistence|Suspicious/i.test(artifact);
  return {
    timestamp: obj?.Timestamp ?? obj?.timestamp ? vendorTime(obj.Timestamp ?? obj.timestamp) : new Date(),
    source: "velociraptor",
    level: isDetection ? "error" : "info",
    category: "endpoint",
    message: [`Velociraptor: artifact=${artifact}`,
              obj?.Flow?.state ? `state=${obj.Flow.state}` : "",
              host ? `host=${host}` : "",
              obj?.ProcessName ? `process=${obj.ProcessName}` : "",
              obj?.OSPath ? `path=${obj.OSPath}` : "",
              obj?.EventMessage ? `— ${String(obj.EventMessage).slice(0, 200)}` : ""]
             .filter(Boolean).join(" "),
    hostname: typeof host === "string" ? host : undefined,
    user: safeUser(obj?.User ?? obj?.user),
    // A DFIR collector RETRIEVES evidence. It contains nothing, so it renders
    // no verdict.
    fields: {
      findingType: artifact.slice(0, 128),
      ...(obj?.ClientId ? { detectionId: String(obj.ClientId).slice(0, 64) } : {}),
      ...(obj?.ProcessName ? { processName: String(obj.ProcessName).slice(0, 200) } : {}),
      ...(obj?.OSPath ? { filePath: String(obj.OSPath).slice(0, 300) } : {}),
      ...(obj?.Flow?.state ? { outcome: String(obj.Flow.state).slice(0, 32) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 600),
    parserUsed: "velociraptor-flow-json",
  };
}
