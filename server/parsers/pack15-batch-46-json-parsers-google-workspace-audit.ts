// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack15-batch-46-json-parsers-google-workspace-audit).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import {
  NormalizedLog, _atdFirstIp, _atdMalwareName, _azureAppServiceFields, _hashIocs, _nmapPortFields, _nmapPtrName, _psScriptCallbackIp,
  _sysmonFirstAnswer, _tetragonFields, _winStatus, extractHashIocs, normalizeAction, safeIp, safePort, safeProto,
  safeUser, vendorTime } from "./common";
import { WIN_EVENT_MAP } from "./pack01-cef";



// ── Batch 46 JSON parsers — Google Workspace Audit, GCP Services, Endpoint ──────────────────

// Google Workspace Admin Audit JSON (Reports API)
//   { "kind": "admin#reports#activity", "actor": { "email": "admin@corp.com" }, "events": [{ "type": "USER_ACCOUNTS", "name": "CREATE_USER", "parameters": [{ "name": "USER_EMAIL", "value": "..." }] }] }
export function parseGoogleWorkspaceAdminJson(obj: any): NormalizedLog | null {
  const kind = obj?.kind;
  if (!kind?.includes("admin#reports") && !kind?.includes("admin#audit")) return null;
  const actor = obj?.actor?.email ?? obj?.actor?.profileId;
  const events = obj?.events;
  if (!Array.isArray(events) || events.length === 0) return null;
  const evt = events[0];
  const evtName = evt?.name;
  const evtType = evt?.type;
  const params = evt?.parameters ?? [];
  const targetUser = params.find((p: any) => p.name === "USER_EMAIL")?.value ?? params.find((p: any) => /user|target/i.test(p.name))?.value;
  const ipAddr = obj?.ipAddress;
  if (!evtName && !evtType) return null;
  const isRisky = /DELETE|SUSPEND|REVOKE|GRANT_ADMIN|ADD_PRIVILEGE|EXTERNAL/i.test(evtName ?? "");
  return {
    timestamp: obj?.id?.time ? vendorTime(obj.id.time) : new Date(),
    source: "google-workspace-admin",
    level: isRisky ? "warn" : "info",
    category: "account_management",
    message: `GW Admin: ${evtName ?? evtType ?? "event"} actor=${actor ?? "?"} target=${targetUser ?? "?"}`,
    user: safeUser(actor),
    sourceIp: safeIp(ipAddr),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGoogleWorkspaceAdminJson",
  };
}

// Google Workspace Login Audit JSON
//   { "kind": "admin#reports#activity", "actor": { "email": "..." }, "events": [{ "type": "login", "name": "login_success", "parameters": [{ "name": "is_suspicious", "boolValue": false }] }] }
export function parseGoogleWorkspaceLoginJson(obj: any): NormalizedLog | null {
  const kind = obj?.kind;
  const events = obj?.events;
  if (!Array.isArray(events)) return null;
  const evt = events[0];
  if (evt?.type !== "login" && !kind?.includes("login")) return null;
  const actor = obj?.actor?.email;
  const evtName = evt?.name;
  const params = evt?.parameters ?? [];
  const isSuspicious = params.find((p: any) => p.name === "is_suspicious")?.boolValue;
  const loginType = params.find((p: any) => p.name === "login_type")?.value;
  const ipAddr = obj?.ipAddress;
  if (!actor || !evtName) return null;
  const isFail = /fail|blocked/i.test(evtName);
  return {
    timestamp: obj?.id?.time ? vendorTime(obj.id.time) : new Date(),
    source: "google-workspace-login",
    level: (isFail || isSuspicious) ? "warn" : "info",
    category: "authentication",
    message: `GW Login: ${evtName} user=${actor}${loginType ? " type=" + loginType : ""}${isSuspicious ? " [SUSPICIOUS]" : ""} from=${ipAddr ?? "?"}`,
    user: safeUser(actor),
    sourceIp: safeIp(ipAddr),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGoogleWorkspaceLoginJson",
  };
}

// Google Workspace Token / OAuth Audit JSON
//   { "kind": "admin#reports#activity", "events": [{ "type": "token", "name": "authorize", "parameters": [{ "name": "client_id", "value": "..." }, { "name": "scope", "value": "..." }] }] }
export function parseGoogleWorkspaceTokenJson(obj: any): NormalizedLog | null {
  const kind = obj?.kind;
  const events = obj?.events;
  if (!Array.isArray(events)) return null;
  const evt = events[0];
  if (evt?.type !== "token" && !/token|oauth/i.test(kind ?? "")) return null;
  const actor = obj?.actor?.email;
  const evtName = evt?.name;
  const params = evt?.parameters ?? [];
  const clientId = params.find((p: any) => p.name === "client_id")?.value;
  const scope = params.find((p: any) => p.name === "scope")?.value;
  const appName = params.find((p: any) => p.name === "app_name")?.value;
  if (!actor || !evtName) return null;
  return {
    timestamp: obj?.id?.time ? vendorTime(obj.id.time) : new Date(),
    source: "google-workspace-token",
    level: /authorize|grant/i.test(evtName) ? "warn" : "info",
    category: "authentication",
    message: `GW Token: ${evtName} user=${actor} app=${appName ?? clientId ?? "?"} scope=${scope ?? "?"}`,
    user: safeUser(actor),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGoogleWorkspaceTokenJson",
  };
}

// Google Cloud Run audit JSON (Cloud Audit Logs)
//   { "protoPayload": { "methodName": "google.cloud.run.v1.Services.CreateService", "authenticationInfo": { "principalEmail": "..." }, "resourceName": "..." } }
export function parseGCPCloudRunJson(obj: any): NormalizedLog | null {
  const proto = obj?.protoPayload;
  if (!proto) return null;
  const methodName = proto?.methodName;
  if (!/cloud\.run|cloudrun/i.test(methodName ?? "")) return null;
  const principal = proto?.authenticationInfo?.principalEmail;
  const resource = proto?.resourceName;
  const serviceData = proto?.serviceData ?? {};
  const status = proto?.status;
  const srcIp = proto?.requestMetadata?.callerIp;
  if (!methodName || !principal) return null;
  const isRisky = /Delete|Update|SetIamPolicy/i.test(methodName);
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "gcp-cloud-run",
    level: isRisky ? "warn" : "info",
    category: "cloud",
    message: `GCP Cloud Run: ${methodName.split(".").pop() ?? methodName} resource=${resource ?? "?"} by=${principal} from=${srcIp ?? "?"}${status?.code ? " code=" + status.code : ""}`,
    user: safeUser(principal),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGCPCloudRunJson",
  };
}

// GCP BigQuery audit JSON (data access + admin activity)
//   { "protoPayload": { "methodName": "google.cloud.bigquery.v2.TableDataService.insertAll", "authenticationInfo": { "principalEmail": "..." }, "resourceName": "projects/.../tables/..." } }
export function parseGCPBigQueryJson(obj: any): NormalizedLog | null {
  const proto = obj?.protoPayload;
  if (!proto) return null;
  const methodName = proto?.methodName;
  if (!/bigquery/i.test(methodName ?? "")) return null;
  const principal = proto?.authenticationInfo?.principalEmail;
  const resource = proto?.resourceName;
  const jobConfig = proto?.serviceData?.jobCompletedEvent?.job?.jobConfiguration;
  const query = jobConfig?.query?.query;
  const bytesProcessed = jobConfig?.query?.totalBytesProcessed;
  const srcIp = proto?.requestMetadata?.callerIp;
  if (!methodName || !principal) return null;
  const isRisky = /SetIamPolicy|Delete|TruncateTable/i.test(methodName);
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "gcp-bigquery",
    level: isRisky ? "warn" : "info",
    category: "database",
    message: `GCP BigQuery: ${methodName.split(".").pop() ?? methodName} resource=${resource ?? "?"} by=${principal}${bytesProcessed ? " bytes=" + bytesProcessed : ""}${query ? " query=" + query.slice(0, 60) + "..." : ""}`,
    user: safeUser(principal),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGCPBigQueryJson",
  };
}

// GCP Cloud Build audit JSON (CI/CD pipeline)
//   { "protoPayload": { "methodName": "google.devtools.cloudbuild.v1.CloudBuild.CreateBuild", "authenticationInfo": { "principalEmail": "..." } }, "resource": { "labels": { "build_id": "..." } } }
export function parseGCPCloudBuildJson(obj: any): NormalizedLog | null {
  const proto = obj?.protoPayload;
  if (!proto) return null;
  const methodName = proto?.methodName;
  if (!/cloudbuild|cloud\.build/i.test(methodName ?? "")) return null;
  const principal = proto?.authenticationInfo?.principalEmail;
  const buildId = obj?.resource?.labels?.build_id ?? proto?.resourceName?.split("/").pop();
  const status = (typeof obj?.textPayload === "string" ? obj.textPayload.match(/status=(\w+)/)?.[1] : undefined) ?? proto?.response?.status;
  const srcIp = proto?.requestMetadata?.callerIp;
  if (!methodName || !principal) return null;
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "gcp-cloud-build",
    level: /fail|error/i.test(status ?? "") ? "warn" : "info",
    category: "system",
    message: `GCP Cloud Build: ${methodName.split(".").pop() ?? methodName} build=${buildId ?? "?"} by=${principal} status=${status ?? "?"}`,
    user: safeUser(principal),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGCPCloudBuildJson",
  };
}

// GCP Artifact Registry audit JSON (container image push/pull)
//   { "protoPayload": { "methodName": "google.devtools.artifactregistry.v1.ArtifactRegistry.CreateRepository", "authenticationInfo": { "principalEmail": "..." }, "resourceName": "..." } }
export function parseGCPArtifactRegistryJson(obj: any): NormalizedLog | null {
  const proto = obj?.protoPayload;
  if (!proto) return null;
  const methodName = proto?.methodName;
  if (!/artifactregistry/i.test(methodName ?? "")) return null;
  const principal = proto?.authenticationInfo?.principalEmail;
  const resource = proto?.resourceName;
  const srcIp = proto?.requestMetadata?.callerIp;
  if (!methodName || !principal) return null;
  const isRisky = /Delete|SetIamPolicy|TagVersion/i.test(methodName);
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "gcp-artifact-registry",
    level: isRisky ? "warn" : "info",
    category: "system",
    message: `GCP Artifact Registry: ${methodName.split(".").pop() ?? methodName} resource=${resource ?? "?"} by=${principal} from=${srcIp ?? "?"}`,
    user: safeUser(principal),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGCPArtifactRegistryJson",
  };
}

// Google BeyondCorp / Context-Aware Access JSON
//   { "protoPayload": { "methodName": "google.cloud.beyondcorp.appconnections.v1.AppConnectionsService.CreateAppConnection", "authenticationInfo": { "principalEmail": "..." } } }
export function parseGCPBeyondCorpJson(obj: any): NormalizedLog | null {
  const proto = obj?.protoPayload;
  if (!proto) return null;
  const methodName = proto?.methodName;
  if (!/beyondcorp|context.*aware.*access|access.*policy/i.test(methodName ?? obj?.resource?.type ?? "")) return null;
  const principal = proto?.authenticationInfo?.principalEmail;
  const resource = proto?.resourceName;
  const srcIp = proto?.requestMetadata?.callerIp;
  if (!methodName) return null;
  const isAccess = /List|Get|Check/i.test(methodName);
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "gcp-beyondcorp",
    level: isAccess ? "info" : "warn",
    category: "network",
    message: `GCP BeyondCorp: ${methodName.split(".").pop() ?? methodName} resource=${resource ?? "?"} by=${principal ?? "?"} from=${srcIp ?? "?"}`,
    user: safeUser(principal),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGCPBeyondCorpJson",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 45 JSON parsers — AWS Detective, Shield, SSM, Route53, Organizations ──────────────

// AWS Detective finding JSON (integrated from GuardDuty/Security Hub)
//   { "findingType": "TTP:...", "severity": "HIGH", "entityArn": "arn:aws:iam::...", "accountId": "...", "description": "..." }
export function parseAWSDetectiveJson(obj: any): NormalizedLog | null {
  const findingType = obj?.findingType ?? obj?.finding_type;
  const entityArn = obj?.entityArn ?? obj?.entity_arn;
  const accountId = obj?.accountId ?? obj?.account_id;
  const severity = obj?.severity;
  const description = obj?.description ?? obj?.title ?? obj?.summary;
  // Detective findings are ABOUT an entity — an IAM principal, an instance, an
  // address — and that entity is the only thing a correlation rule can group
  // on. It was never read, so every Detective record arrived with no subject.
  const entityType = String(obj?.entityType ?? obj?.entity_type ?? "");
  const entityValue = obj?.entityValue ?? obj?.entity_value;
  // `graphArn` is a behaviour graph identifier and belongs to Detective alone,
  // but the gate accepted only findingType/entityArn — so a Detective finding
  // that names its graph and its entity some other way fell through to the
  // generic JSON handler and was stored entirely unparsed.
  const graphArn = obj?.graphArn ?? obj?.graph_arn;
  if (!findingType && !entityArn && !(graphArn && /:detective:/i.test(String(graphArn)))) return null;
  if (!accountId && !description) return null;
  if (!obj?.service && !severity) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: obj?.updatedAt ?? obj?.createdAt ? vendorTime(obj?.updatedAt ?? obj?.createdAt) : new Date(),
    source: "aws-detective",
    // A numeric severity throws TypeError here and discards the record.
    level: sevMap[String(severity ?? "").toUpperCase()] ?? "warn",
    category: "cloud_security",
    message: `AWS Detective: ${findingType ?? "finding"} [${severity ?? "?"}] ${description ? String(description).slice(0, 80) : ""} account=${accountId ?? "?"}${entityValue ? ` entity=${entityValue}` : ""}`,
    user: safeUser(/user|principal|role|account/i.test(entityType) ? entityValue : undefined),
    hostname: /instance|host|resource/i.test(entityType) ? entityValue : undefined,
    sourceIp: safeIp(/ip|address/i.test(entityType) ? entityValue : undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAWSDetectiveJson",
  };
}

// AWS Shield Advanced attack event JSON
//   { "AttackId": "...", "AttackVectors": [{ "VectorType": "UDP_FRAGMENT", "VectorCounters": [{ "Name": "Bps", "Max": 1000000 }] }], "ResourceArn": "...", "StartTime": "..." }
export function parseAWSShieldJson(obj: any): NormalizedLog | null {
  const attackId = obj?.AttackId ?? obj?.attack_id;
  const vectors = obj?.AttackVectors ?? obj?.attack_vectors;
  const resource = obj?.ResourceArn ?? obj?.resource_arn;
  const attackType = obj?.AttackType ?? obj?.alert_type ?? vectors?.[0]?.VectorType;
  if (!attackId && !attackType) return null;
  if (!resource && !vectors) return null;
  const bps = vectors?.[0]?.VectorCounters?.find((c: any) => c.Name === "Bps")?.Max;
  const pps = vectors?.[0]?.VectorCounters?.find((c: any) => c.Name === "Pps")?.Max;
  return {
    timestamp: obj?.StartTime ? vendorTime(obj.StartTime) : new Date(),
    source: "aws-shield",
    level: "error",
    category: "network",
    message: `AWS Shield: ${attackType ?? "DDoS attack"} id=${attackId ?? "?"} resource=${resource ?? "?"}${bps ? " bps=" + bps : ""}${pps ? " pps=" + pps : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAWSShieldJson",
  };
}

// AWS Systems Manager (SSM) Session Manager JSON
//   { "eventType": "SessionManagerEventType", "sessionId": "...", "target": "i-...", "initiatorId": "...", "command": "...", "status": "Connected" }
export function parseAWSSSMJson(obj: any): NormalizedLog | null {
  const eventType = obj?.eventType ?? obj?.event_type;
  const sessionId = obj?.sessionId ?? obj?.session_id;
  const target = obj?.target ?? obj?.Target;
  const initiator = obj?.initiatorId ?? obj?.initiator_id ?? obj?.principalId;
  const status = obj?.status ?? obj?.Status;
  // `target` and `eventType` are universal, so this pair claimed anything with
  // both — a SailPoint access request APPROVING membership of AD Domain Admins
  // was filed as an AWS SSM session, with the approver, the requester and the
  // decision all dropped. Session Manager's own identifier is what identifies
  // an SSM record; a bare target is not.
  // A bare `session_id` is not an SSM marker either — every UEBA, VPN and
  // broker product has one. Tightening this gate to require a session id (from
  // a previous round) simply moved the problem: an Exabeam UEBA session then
  // arrived here as "AWS SSM: session target=? initiator=? status=?". Require
  // something AWS-shaped alongside it.
  // …and the third tightening. `^s-[0-9a-f]` on a session id is not an AWS
  // marker either: it matches any id beginning `s-` followed by a digit. A
  // Centrify PrivilegeElevation carrying `session_id: "s-9001"` matched it and
  // was filed as "AWS SSM: session target=? initiator=? status=?" — a
  // privilege elevation for `mallory` on prod-app-01, with the user, the
  // system and the source address all dropped, under a product the customer
  // may not run. A Centrify JSON parser exists and matches this record
  // exactly; it was simply losing the race.
  //
  // What remains is AWS-shaped and nothing else: an SSM event source, a
  // document name, or an EC2/managed instance id as the target.
  const ssmAws = /ssm/i.test(String(obj?.eventSource ?? obj?.source ?? ""))
    || obj?.documentName || obj?.document_name
    || /^(?:i-|mi-)[0-9a-f]/i.test(String(target ?? ""));
  if (!ssmAws) return null;
  // And decline outright when the record carries another product's own marker
  // — a positive AWS signal should not be able to outvote a foreign one.
  if (obj?.centrify_event || obj?.privilege_service || obj?.centrify) return null;
  if (!eventType && !initiator && !sessionId) return null;
  return {
    timestamp: obj?.startDate ?? obj?.timestamp ? vendorTime(obj?.startDate ?? obj?.timestamp) : new Date(),
    source: "aws-ssm",
    level: "warn",
    category: "endpoint",
    message: `AWS SSM: ${eventType ?? "session"} target=${target ?? "?"} initiator=${initiator ?? "?"} session=${sessionId ?? "?"} status=${status ?? "?"}`,
    user: safeUser(initiator),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAWSSSMJson",
  };
}

// AWS Route53 Resolver DNS query log JSON
//   { "version": "1.100000", "account_id": "...", "region": "...", "query_name": "example.com.", "query_type": "A", "src_addr": "10.0.0.1", "answers": [{ "Rdata": "93.184.216.34" }] }
export function parseAWSRoute53ResolverJson(obj: any): NormalizedLog | null {
  const queryName = obj?.query_name ?? obj?.queryName;
  const queryType = obj?.query_type ?? obj?.queryType;
  const srcAddr = obj?.src_addr ?? obj?.srcaddr ?? obj?.srcAddress ?? obj?.clientIp;
  const answers = obj?.answers ?? obj?.queryAnswer;
  const vpcId = obj?.vpc_id ?? obj?.vpcId;
  if (!queryName || !srcAddr) return null;
  if (!obj?.version && !vpcId && !answers) return null;
  const firstAnswer = Array.isArray(answers) ? answers[0]?.Rdata : answers;
  const isSuspicious = queryName.length > 60 || /\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}|\.onion$/.test(queryName);
  return {
    timestamp: obj?.query_timestamp ?? obj?.timestamp ? vendorTime(obj?.query_timestamp ?? obj?.timestamp) : new Date(),
    source: "aws-route53-resolver",
    // Route 53 Resolver DNS Firewall writes its verdict on the same record:
    // firewall_rule_action BLOCK or ALERT. It was not read, so a query the
    // firewall refused looked exactly like one it answered.
    level: isSuspicious || /^(BLOCK|ALERT)$/i.test(String(obj?.firewall_rule_action ?? "")) ? "warn" : "info",
    category: "network",
    action: /^BLOCK$/i.test(String(obj?.firewall_rule_action ?? "")) ? "blocked"
      : /^ALERT$/i.test(String(obj?.firewall_rule_action ?? "")) ? "alert" : undefined,
    message: `AWS Route53 DNS: ${queryType ?? "query"} ${queryName} from=${srcAddr} answer=${firstAnswer ?? "?"} vpc=${vpcId ?? "?"}`
      + (obj?.firewall_rule_action ? ` firewall=${obj.firewall_rule_action}` : "")
      + (obj?.rcode && obj.rcode !== "NOERROR" ? ` rcode=${obj.rcode}` : ""),
    sourceIp: safeIp(srcAddr),
    // DNS over TCP is the unusual case and a tunnelling signal, so the transport
    // is worth keeping rather than leaving in the raw line. Route53 Resolver
    // spells it `transport`, which nothing was reading.
    protocol: typeof obj?.transport === "string" && obj.transport ? obj.transport.toLowerCase() : undefined,
    // `srcport` is the port the QUERY CAME FROM, and it was written to the
    // destination column — the only column the flat result has. A Route53
    // Resolver record names no destination port at all (the resolver is the
    // destination), so the stored event claimed a DNS query to port 52341,
    // which never happened: a filter for `destination.port = 53` missed the
    // record and a filter for an ephemeral destination port matched a
    // destination that does not exist. `fields.sourcePort` is the column that
    // means it — see _RAW_SOURCE_PORT.
    fields: ((p) => (p === undefined ? undefined : { sourcePort: p }))(safePort(obj?.srcport ?? obj?.src_port)),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAWSRoute53ResolverJson",
  };
}

// AWS Organizations policy change JSON (CloudTrail event)
//   { "eventName": "CreatePolicy", "eventSource": "organizations.amazonaws.com", "userIdentity": { "arn": "..." }, "requestParameters": { "name": "...", "type": "SERVICE_CONTROL_POLICY" } }
export function parseAWSOrganizationsJson(obj: any): NormalizedLog | null {
  const evtSource = obj?.eventSource ?? obj?.event_source;
  if (evtSource !== "organizations.amazonaws.com") return null;
  const evtName = obj?.eventName ?? obj?.event_name;
  const policyName = obj?.requestParameters?.name ?? obj?.requestParameters?.policyName;
  const policyType = obj?.requestParameters?.type;
  const userArn = obj?.userIdentity?.arn ?? obj?.userIdentity?.userName;
  const accountId = obj?.requestParameters?.accountId ?? obj?.recipientAccountId;
  if (!evtName) return null;
  const isRisky = /Detach|Delete|Disable|Leave|Remove/i.test(evtName);
  return {
    timestamp: obj?.eventTime ? vendorTime(obj.eventTime) : new Date(),
    source: "aws-organizations",
    level: isRisky ? "warn" : "info",
    category: "cloud_security",
    message: `AWS Organizations: ${evtName} policy="${policyName ?? "?"}" type=${policyType ?? "?"} by=${userArn ?? "?"} account=${accountId ?? "?"}`,
    user: safeUser(userArn),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAWSOrganizationsJson",
  };
}

// AWS Secrets Manager access JSON (CloudTrail event)
//   { "eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "requestParameters": { "secretId": "..." }, "userIdentity": { "arn": "..." }, "sourceIPAddress": "..." }
export function parseAWSSecretsManagerJson(obj: any): NormalizedLog | null {
  const evtSource = obj?.eventSource ?? obj?.event_source;
  if (evtSource !== "secretsmanager.amazonaws.com") return null;
  const evtName = obj?.eventName ?? obj?.event_name;
  const secretId = obj?.requestParameters?.secretId ?? obj?.requestParameters?.name;
  const userArn = obj?.userIdentity?.arn ?? obj?.userIdentity?.principalId;
  const srcIp = obj?.sourceIPAddress ?? obj?.source_ip_address;
  const errorCode = obj?.errorCode ?? obj?.error_code;
  if (!evtName || !secretId) return null;
  const isRisky = /GetSecretValue|DeleteSecret|UpdateSecret/i.test(evtName);
  return {
    timestamp: obj?.eventTime ? vendorTime(obj.eventTime) : new Date(),
    source: "aws-secrets-manager",
    level: (isRisky || errorCode) ? "warn" : "info",
    category: "credential_access",
    message: `AWS Secrets Manager: ${evtName} secret=${secretId} by=${userArn ?? "?"} from=${srcIp ?? "?"}${errorCode ? " error=" + errorCode : ""}`,
    user: safeUser(userArn),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAWSSecretsManagerJson",
  };
}

// AWS CloudWatch Alarm state change JSON (SNS notification)
//   { "AlarmName": "...", "NewStateValue": "ALARM", "OldStateValue": "OK", "NewStateReason": "...", "MetricName": "...", "Threshold": 100 }
export function parseAWSCloudWatchAlarmJson(obj: any): NormalizedLog | null {
  const alarmName = obj?.AlarmName ?? obj?.alarm_name;
  const newState = obj?.NewStateValue ?? obj?.new_state;
  const oldState = obj?.OldStateValue ?? obj?.old_state;
  const reason = obj?.NewStateReason ?? obj?.reason;
  const metric = obj?.Trigger?.MetricName ?? obj?.MetricName;
  if (!alarmName || !newState) return null;
  return {
    timestamp: obj?.StateChangeTime ? vendorTime(obj.StateChangeTime) : new Date(),
    source: "aws-cloudwatch",
    level: newState === "ALARM" ? "warn" : newState === "INSUFFICIENT_DATA" ? "info" : "info",
    category: "alert",
    message: `CloudWatch Alarm: "${alarmName}" ${oldState ?? "?"} → ${newState} metric=${metric ?? "?"} reason=${reason ? reason.slice(0, 80) : "?"}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAWSCloudWatchAlarmJson",
  };
}

// AWS IAM Identity Center (SSO) event JSON (CloudTrail)
//   { "eventSource": "sso.amazonaws.com", "eventName": "Authenticate", "requestParameters": { "AccountId": "...", "PermissionSetArn": "..." }, "userIdentity": { "userName": "..." } }
export function parseAWSIdentityCenterJson(obj: any): NormalizedLog | null {
  const evtSource = obj?.eventSource ?? obj?.event_source;
  if (!/sso|identity.*center/i.test(evtSource ?? "")) return null;
  const evtName = obj?.eventName ?? obj?.event_name;
  const user = obj?.userIdentity?.userName ?? obj?.userIdentity?.principalId;
  const accountId = obj?.requestParameters?.AccountId ?? obj?.requestParameters?.accountId;
  const permSet = obj?.requestParameters?.PermissionSetArn ?? obj?.requestParameters?.permissionSetArn;
  const srcIp = obj?.sourceIPAddress;
  const errorCode = obj?.errorCode;
  if (!evtName || (!user && !accountId)) return null;
  const isRisky = /Authenticate|CreateAccountAssignment|DeleteAccountAssignment|ProvisionPermissionSet/i.test(evtName);
  return {
    timestamp: obj?.eventTime ? vendorTime(obj.eventTime) : new Date(),
    source: "aws-identity-center",
    level: errorCode ? "warn" : isRisky ? "info" : "info",
    category: "authentication",
    message: `AWS Identity Center: ${evtName} user=${user ?? "?"} account=${accountId ?? "?"} permSet=${permSet ? permSet.split("/").pop() : "?"}${errorCode ? " error=" + errorCode : ""} from=${srcIp ?? "?"}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAWSIdentityCenterJson",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 44 JSON parsers — M365, Azure AD PIM, Azure Services, Exchange Online ──────────────

// Exchange Online Unified Audit Log JSON (Office 365 Management API)
//   { "CreationTime": "...", "Operation": "Send", "UserId": "...", "MailboxOwnerUPN": "...", "Subject": "...", "InternetMessageId": "..." }
export function parseExchangeOnlineJson(obj: any): NormalizedLog | null {
  const operation = obj?.Operation ?? obj?.operation;
  const userId = obj?.UserId ?? obj?.userId ?? obj?.user;
  const mailbox = obj?.MailboxOwnerUPN ?? obj?.TargetMailboxOwnerUPN;
  const subject = obj?.Subject ?? obj?.MailboxItemProperties?.Subject;
  const workload = obj?.Workload ?? obj?.workload;
  if (!operation || !(userId || mailbox)) return null;
  if (workload && !/exchange|mail/i.test(workload)) return null;
  if (!workload && !subject && !obj?.InternetMessageId && !obj?.MailboxGuid) return null;
  const isRisky = /InboxRule|Redirect|Forward|PurgedMessage|HardDelete|SearchQueryInitiated/i.test(operation);
  return {
    timestamp: obj?.CreationTime ? vendorTime(obj.CreationTime) : new Date(),
    source: "exchange-online",
    level: isRisky ? "warn" : "info",
    category: "email",
    message: `Exchange Online: ${operation} user=${userId ?? mailbox ?? "?"} subject="${subject ? subject.slice(0, 50) : "?"}"`,
    user: safeUser(userId),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseExchangeOnlineJson",
  };
}

// Microsoft Teams audit JSON (Office 365 Unified Audit Log)
//   { "Operation": "MemberAdded", "Workload": "MicrosoftTeams", "UserId": "...", "CommunicationType": "...", "TeamName": "..." }
export function parseMSTeamsJson(obj: any): NormalizedLog | null {
  const operation = obj?.Operation ?? obj?.operation;
  const workload = obj?.Workload ?? obj?.workload;
  const userId = obj?.UserId ?? obj?.userId;
  const teamName = obj?.TeamName ?? obj?.teamName;
  const channelName = obj?.ChannelName ?? obj?.channelName;
  if (!operation || !userId) return null;
  if (workload && !/teams/i.test(workload)) return null;
  if (!workload && !teamName && !channelName && !obj?.CommunicationType) return null;
  const isRisky = /MemberRemoved|ChannelDeleted|TeamDeleted|BotAddedToTeam|ExternalSharing|MessageDeleted/i.test(operation);
  return {
    timestamp: obj?.CreationTime ? vendorTime(obj.CreationTime) : new Date(),
    source: "ms-teams",
    level: isRisky ? "warn" : "info",
    category: "cloud",
    message: `Teams: ${operation} user=${userId} team=${teamName ?? "?"} channel=${channelName ?? "?"}`,
    user: safeUser(userId),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseMSTeamsJson",
  };
}

// Azure AD Privileged Identity Management (PIM) JSON
//   { "category": "RoleManagement", "operationName": "Add eligible member to role in PIM", "properties": { "role": "...", "user": "...", "requestor": "..." } }
export function parseAzureADPIMJson(obj: any): NormalizedLog | null {
  const category = obj?.category ?? obj?.Category;
  const operationName = obj?.operationName ?? obj?.OperationName;
  const props = obj?.properties ?? obj?.Properties;
  if (category !== "RoleManagement" && !/pim|privileged.*identity/i.test(category ?? operationName ?? "")) return null;
  const role = props?.role ?? props?.roleName ?? props?.targetResources?.[0]?.displayName ?? obj?.targetResources?.[0]?.displayName;
  const user = props?.user ?? props?.initiatedBy?.user?.userPrincipalName ?? obj?.initiatedBy?.user?.userPrincipalName;
  const targetUser = props?.targetUser ?? props?.targetResources?.find((r: any) => r.type === "User")?.userPrincipalName;
  if (!role && !operationName) return null;
  const isRisky = /add|assign|activate|permanent/i.test(operationName ?? "");
  return {
    timestamp: obj?.createdDateTime ?? obj?.eventDateTime ? vendorTime(obj?.createdDateTime ?? obj?.eventDateTime) : new Date(),
    source: "azure-ad-pim",
    level: isRisky ? "warn" : "info",
    category: "identity",
    message: `Azure PIM: ${operationName ?? "event"} role="${role ?? "?"}" user=${targetUser ?? "?"} requestor=${user ?? "?"}`,
    user: safeUser(targetUser ?? user),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAzureADPIMJson",
  };
}

// Microsoft Entra ID Identity Protection — handles all three Graph API
// shapes that most SIEMs get wrong:
//
//   1. /identityProtection/riskDetections — has riskEventType + risk fields
//        + ipAddress + location + userPrincipalName.
//   2. /identityProtection/riskyUsers — per-user summary: riskState +
//        riskLevel + riskDetail + userPrincipalName, NO riskEventType.
//   3. /auditLogs/signIns with risk fields — riskLevelDuringSignIn,
//        riskLevelAggregated, riskEventTypes[]. Caught by parseAzureADSignIn
//        below; this parser only fires when the risk fields are the PRIMARY
//        signal (the riskDetections / riskyUsers shapes).
//
// Critical for SIEM correctness: riskState=confirmedCompromised and
// riskLevel=high MUST score as `error`. Most parsers silently leave them
// at `info`, hiding the most actionable identity events.
export function parseAzureADRiskEventJson(obj: any): NormalizedLog | null {
  const riskLevel = obj?.riskLevel ?? obj?.risk_level;
  const riskState = obj?.riskState ?? obj?.risk_state;
  const riskType = obj?.riskEventType ?? obj?.risk_event_type ?? obj?.riskType;
  const riskDetail = obj?.riskDetail ?? obj?.risk_detail;
  const riskEventTypes = Array.isArray(obj?.riskEventTypes) ? obj.riskEventTypes
                       : Array.isArray(obj?.riskEventTypes_v2) ? obj.riskEventTypes_v2
                       : [];
  const upn = obj?.userPrincipalName ?? obj?.userDisplayName;
  const ipAddr = obj?.ipAddress ?? obj?.location?.ipAddress;

  // Distinguish risky-user shapes from plain Azure AD sign-ins. A
  // sign-in carries appDisplayName / status / clientAppUsed; the
  // identity-protection shapes don't.
  const hasRiskMarker = !!(riskType
                          || riskState
                          || riskDetail
                          || (riskEventTypes.length > 0));
  if (!hasRiskMarker) return null;
  // Need a principal identifier. Service-principal risk events ship
  // servicePrincipalId / servicePrincipalDisplayName instead of UPN —
  // accept those too. Compromised SPNs are the canonical cloud-to-cloud
  // lateral-movement signal; missing them is a real coverage gap.
  const spnId   = obj?.servicePrincipalId;
  const spnName = obj?.servicePrincipalDisplayName;
  if (!upn && !obj?.userId && !obj?.userDisplayName && !spnId && !spnName) return null;

  // Skip when this is actually a sign-in event (the dedicated sign-in
  // parser will pick up the risk fields via its own escalation logic).
  const isSignIn = !!(obj?.appDisplayName || obj?.clientAppUsed || obj?.conditionalAccessStatus);
  if (isSignIn && !riskType) return null;

  // riskState dominates: confirmedCompromised is the operator-reviewed
  // Level priority order matters here. riskState is the TERMINAL
  // disposition of the risk event — it overrides the raw riskLevel for
  // anything except the operator-confirmed "compromised" state. So:
  //
  //   1. confirmedCompromised → error  (SOC-confirmed; always alert)
  //   2. dismissed / remediated / confirmedSafe → info
  //        (operator already acted; staying at error/warn floods the
  //         SOC with already-triaged alerts — the #1 SIEM noise
  //         complaint operators have about risky-user feeds)
  //   3. atRisk + riskLevel=high → error
  //   4. atRisk + riskLevel=medium → warn
  //   5. atRisk (no level) → warn
  //   6. otherwise fall back to numeric riskLevel
  const stateLc = String(riskState ?? "").toLowerCase();
  const lvlLc   = String(riskLevel ?? "").toLowerCase();
  let level: "error" | "warn" | "info";
  if (stateLc === "confirmedcompromised") {
    level = "error";
  } else if (stateLc === "dismissed" || stateLc === "remediated" || stateLc === "confirmedsafe") {
    level = "info";
  } else if (stateLc === "atrisk" && (lvlLc === "high" || lvlLc === "critical")) {
    level = "error";
  } else if (stateLc === "atrisk" && lvlLc === "medium") {
    level = "warn";
  } else if (stateLc === "atrisk") {
    level = "warn";
  } else if (lvlLc === "high" || lvlLc === "critical") {
    level = "error";
  } else if (lvlLc === "medium") {
    level = "warn";
  } else {
    level = "info";
  }

  const eventTypeStr = riskType ?? riskEventTypes[0] ?? "riskyUser";
  const location = obj?.location
    ? [obj.location.city, obj.location.state, obj.location.countryOrRegion].filter(Boolean).join(",")
    : "";
  return {
    timestamp: obj?.detectedDateTime ?? obj?.activityDateTime ?? obj?.riskLastUpdatedDateTime
      ? vendorTime(obj?.detectedDateTime ?? obj?.activityDateTime ?? obj?.riskLastUpdatedDateTime)
      : new Date(),
    source: "azure-ad-identity-protection",
    level,
    category: "authentication",
    // Surface either the UPN or the service-principal identifier so SPN
    // events don't render as `user=undefined` in the SIEM list view.
    // The message renamed Microsoft's own field names — `riskEventType` became
    // a bracket, `riskState` became `state=`, `riskDetail` became `detail=` —
    // and the shipped rules for this source match Microsoft's spellings. Three
    // of them were therefore DARK against the parser feeding them, including
    // the one named "Azure AD Risky Sign-In", which exists for nothing else.
    // A rule that cannot match its own source is worse than a missing rule:
    // the coverage is on the board and the detection is not. The vendor's
    // spelling is what goes in the message.
    //
    // The `?` fillers are gone with them: an absent risk level rendered
    // `riskLevel=?`, which reads as a stated unknown rather than an omission
    // and matches as a literal for anything scanning the text.
    message: ["Identity Protection",
              eventTypeStr ? `riskEventType=${eventTypeStr}` : "",
              spnName || spnId ? `spn=${spnName ?? spnId}` : (upn ? `user=${upn}` : ""),
              riskLevel ? `riskLevel=${riskLevel}` : "",
              riskState ? `riskState=${riskState}` : "",
              riskDetail && riskDetail !== "none" ? `riskDetail=${riskDetail}` : "",
              ipAddr ? `ip=${ipAddr}` : "",
              location ? `loc=${location}` : ""].filter(Boolean).join(" "),
    user: safeUser(upn ?? spnName ?? spnId),
    sourceIp: safeIp(ipAddr),
    // Identity Protection DETECTS risk. Conditional Access is what allows or
    // blocks, and it is a different record. Putting the risk event type in the
    // verdict column made `action` read `unfamiliarFeatures` — not a verdict,
    // and not groupable with any other source's allow/deny. It is a column of
    // its own now, and the rules that pivot on it read the message, which
    // carries Microsoft's spelling.
    fields: {
      ...(eventTypeStr ? { findingType: String(eventTypeStr).slice(0, 64) } : {}),
      ...(riskLevel ? { vendorSeverity: String(riskLevel).slice(0, 16) } : {}),
      ...(riskState ? { outcome: String(riskState).slice(0, 32) } : {}),
      ...(riskDetail && riskDetail !== "none" ? { reason: String(riskDetail).slice(0, 96) } : {}),
      ...(location ? { sourceCountry: location.split(",").pop()!.slice(0, 8) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "azure-ad-identity-protection",
  };
}

// Azure SQL Database audit JSON
//   { "category": "SQLSecurityAuditEvents", "action_name": "SELECT", "database_name": "...", "server_principal_name": "...", "client_ip": "...", "statement": "..." }
export function parseAzureSQLAuditJson(obj: any): NormalizedLog | null {
  const category = obj?.category ?? obj?.Category;
  const action = obj?.action_name ?? obj?.ActionName ?? obj?.event_type;
  const dbName = obj?.database_name ?? obj?.databaseName;
  const principal = obj?.server_principal_name ?? obj?.serverPrincipalName ?? obj?.client_app_name;
  const clientIp = obj?.client_ip ?? obj?.clientIp ?? obj?.properties?.clientIpAddress;
  const statement = obj?.statement ?? obj?.sql_text;
  if (!/sql.*security|sql.*audit|sqlaudit/i.test(category ?? "") && !dbName) return null;
  if (!action && !statement) return null;
  const isRisky = /DROP|TRUNCATE|ALTER.*TABLE|EXEC|xp_cmdshell|BULK|OPENROWSET|OPENDATASOURCE/i.test(statement ?? action ?? "");
  return {
    timestamp: obj?.event_time ?? obj?.time ? vendorTime(obj.event_time ?? obj.time) : new Date(),
    source: "azure-sql",
    level: isRisky ? "warn" : "info",
    category: "database",
    message: `Azure SQL: ${action ?? "query"} db=${dbName ?? "?"} principal=${principal ?? "?"} from=${clientIp ?? "?"}${statement ? " stmt=" + statement.slice(0, 60) + "..." : ""}`,
    user: safeUser(principal),
    sourceIp: safeIp(clientIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAzureSQLAuditJson",
  };
}

// Azure Kubernetes Service (AKS) audit JSON
//   { "category": "kube-audit", "properties": { "log": { "kind": "Event", "apiVersion": "audit.k8s.io/v1", "verb": "create", "user": { "username": "..." }, "objectRef": { "resource": "pods", "name": "..." } } } }
export function parseAzureAKSAuditJson(obj: any): NormalizedLog | null {
  const category = obj?.category ?? obj?.Category;
  if (!/kube-audit|aks.*audit/i.test(category ?? "")) return null;
  // Azure Monitor ships kube-audit with `properties.log` as a SERIALIZED JSON
  // STRING, not an object — so every field read off it (`log.verb`,
  // `log.user.username`, `log.objectRef`) was undefined, and the record fell
  // back to the generic Azure handler which reports only the operation name.
  // The entire Kubernetes audit event was inside the record and none of it was
  // read.
  const rawLog = obj?.properties?.log ?? obj?.log ?? obj;
  const log = (() => {
    if (typeof rawLog !== "string") return rawLog;
    try { return JSON.parse(rawLog); } catch { return obj; }
  })();
  const verb = log?.verb;
  const username = log?.user?.username ?? log?.impersonatedUser?.username;
  const resource = log?.objectRef?.resource;
  const resName = log?.objectRef?.name;
  const namespace = log?.objectRef?.namespace;
  const sourceIPs = log?.sourceIPs?.[0];
  const statusCode = log?.responseStatus?.code;
  if (!verb || !resource) return null;
  const isRisky = /exec|privileged|hostpid|hostipc|hostnetwork|runasroot/i.test(resName ?? JSON.stringify(log?.requestObject ?? {}).slice(0, 200));
  return {
    timestamp: obj?.time ? vendorTime(obj.time) : new Date(),
    source: "azure-aks",
    level: (statusCode >= 400 || isRisky) ? "warn" : "info",
    category: "cloud",
    message: `AKS Audit: ${verb} ${resource}/${resName ?? "?"} ns=${namespace ?? "?"} user=${username ?? "?"} from=${sourceIPs ?? "?"} status=${statusCode ?? "?"}`,
    user: safeUser(username),
    sourceIp: safeIp(sourceIPs),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAzureAKSAuditJson",
  };
}

// Azure Conditional Access policy evaluation JSON (sign-in with CA detail)
//   { "properties": { "conditionalAccessPolicies": [{ "id": "...", "displayName": "MFA Required", "enforcedGrantControls": ["mfa"], "result": "success" }], "userPrincipalName": "..." } }
export function parseAzureConditionalAccessJson(obj: any): NormalizedLog | null {
  const props = obj?.properties ?? obj;
  const caPolicies = props?.conditionalAccessPolicies ?? obj?.conditionalAccessPolicies;
  const upn = props?.userPrincipalName ?? obj?.userPrincipalName;
  if (!Array.isArray(caPolicies) || !upn) return null;
  const failedPolicies = caPolicies.filter((p: any) => /failure|blocked|notApplied/i.test(p.result ?? ""));
  const successPolicies = caPolicies.filter((p: any) => /success|applied/i.test(p.result ?? ""));
  const policyName = failedPolicies[0]?.displayName ?? caPolicies[0]?.displayName;
  const ipAddr = props?.ipAddress ?? obj?.ipAddress;
  return {
    timestamp: obj?.createdDateTime ? vendorTime(obj.createdDateTime) : new Date(),
    source: "azure-conditional-access",
    level: failedPolicies.length > 0 ? "warn" : "info",
    category: "authentication",
    message: `Azure CA: user=${upn} policies=${caPolicies.length} passed=${successPolicies.length} failed=${failedPolicies.length} "${policyName ?? "?"}" from=${ipAddr ?? "?"}`,
    user: safeUser(upn),
    sourceIp: safeIp(ipAddr),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAzureConditionalAccessJson",
  };
}

// Azure App Service diagnostic JSON (WAF, access, error logs)
//   { "category": "AppServiceHTTPLogs", "properties": { "CsMethod": "POST", "CsUriStem": "/api/...", "ScStatus": 403, "CIp": "...", "CsUsername": "..." } }
export function parseAzureAppServiceJson(obj: any): NormalizedLog | null {
  const category = obj?.category ?? obj?.Category;
  if (!/AppService|app.*service/i.test(category ?? "")) return null;
  const props = obj?.properties ?? obj;
  const method = props?.CsMethod ?? props?.httpMethod;
  const uri = props?.CsUriStem ?? props?.requestUri ?? props?.RequestQuery;
  const status = props?.ScStatus ?? props?.httpStatus ?? props?.statusCode;
  const clientIp = props?.CIp ?? props?.clientIp;
  const user = props?.CsUsername ?? props?.identity;
  const timeTaken = props?.TimeTaken ?? props?.timeTaken;
  if (!method && !uri) return null;
  if (!clientIp && !status) return null;
  return {
    timestamp: obj?.time ? vendorTime(obj.time) : new Date(),
    source: "azure-app-service",
    level: (status >= 500) ? "error" : (status >= 400) ? "warn" : "info",
    category: "web",
    message: `Azure App Service: ${method ?? "?"} ${uri ?? "?"} status=${status ?? "?"} from=${clientIp ?? "?"}${timeTaken ? " ms=" + timeTaken : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(clientIp),
    // A 403 on POST /api/v2/account/login is a failed authentication, and the
    // outcome App Service reports in `Result` was set as no field — so a
    // credential-stuffing rule counting failures per IP had nothing to count.
    // `CsHost` is the site the request hit; `ComputerName` is the App Service
    // INSTANCE ("pl0sdlwk0000M9"), which rotates, so the site is the stable
    // host dimension and the instance goes to fields.
    // Stump Industries, LLC
    action: typeof props?.Result === "string" ? props.Result
      : Number(status) >= 400 ? "failure" : Number(status) ? "success" : undefined,
    hostname: typeof props?.CsHost === "string" ? props.CsHost : undefined,
    port: safePort(props?.SPort),
    fields: _azureAppServiceFields(props),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAzureAppServiceJson",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 43 JSON parsers — Windows Telemetry, Sysmon, PowerShell, Lateral Movement ──────────

// Sysmon JSON output (e.g., via NXLog or Winlogbeat with full event_data)
//   { "EventID": 1, "Image": "C:\\...\\cmd.exe", "CommandLine": "...", "ParentImage": "...", "User": "...", "Hashes": "...", "Computer": "..." }
export function parseSysmonJson(obj: any): NormalizedLog | null {
  const eid = obj?.EventID ?? obj?.event?.code;
  if (!eid) return null;
  const eidStr = String(eid);
  if (!["1","2","3","5","6","7","8","9","10","11","12","13","14","15","17","18","19","20","21","22","23","25","26"].includes(eidStr)) return null;
  const channel = obj?.Channel ?? obj?.winlog?.channel;
  if (channel && !/microsoft.windows.sysmon|sysmon/i.test(String(channel))) return null;
  const ed = obj?.event_data ?? obj?.winlog?.event_data ?? obj;
  const image = ed?.Image ?? obj?.Image;
  const cmdLine = ed?.CommandLine ?? obj?.CommandLine;
  const parent = ed?.ParentImage ?? obj?.ParentImage;
  const user = ed?.User ?? obj?.User ?? obj?.user?.name;
  // NXLog's im_msvistalog — the most common Windows log shipper — emits
  // `Hostname`, not `Computer`. Reading only the latter left `hostname` NULL on
  // every Sysmon, logon, process-create, service-install and scheduled-task
  // event from an NXLog-shipped estate. `hostname` is a GROUPING entity: a
  // threshold rule counting per host cannot fill a window whose group key is
  // null, so those rules were enabled and could not fire. The PowerShell 4104
  // parser was given this spelling already; its siblings were not.
  const computer = obj?.Computer ?? obj?.host?.name ?? obj?.Hostname ?? obj?.hostname;
  const hashes = ed?.Hashes ?? obj?.Hashes;
  const targetImg = ed?.TargetImage ?? obj?.TargetImage;
  // SourceImage is the ACTING process on the two events that have both halves —
  // ProcessAccess (10) and CreateRemoteThread (8). It was never read at all, so
  // the normalized message named only TargetImage: for the classic LSASS dump
  // that is `lsass.exe`, the VICTIM, while `mimikatz.exe` — the entire point of
  // the detection — was dropped before any rule saw it. Conditions read
  // log.message and never the raw payload (evaluateCondition resolves
  // log[cond.field] with no fallback), so every rule keyed on the attacking tool
  // name silently could not fire on parsed Sysmon telemetry.
  const srcImg = ed?.SourceImage ?? obj?.SourceImage;
  // TargetObject is the registry KEY on events 12/13/14 — which is the entire
  // content of a registry event. It was not read, so a Run-key persistence write
  // normalized to `Sysmon [13] Registry Value Set: C:\Temp\dropper.exe user=?`:
  // the path that makes it persistence, rather than any other registry write,
  // was absent from the only text a rule can read. Every autorun/Run-key rule
  // was therefore dark on Sysmon, the single most common source of these events.
  const targetObject = ed?.TargetObject ?? obj?.TargetObject;
  const regDetails = ed?.Details ?? obj?.Details;
  // The access mask is the other half of the LSASS-dump signature: 0x1410 and
  // 0x1010 are what a credential dumper requests, and a benign handle is not.
  const grantedAccess = ed?.GrantedAccess ?? obj?.GrantedAccess;
  const destIp = ed?.DestinationIp ?? obj?.DestinationIp;
  const destPort = ed?.DestinationPort ?? obj?.DestinationPort;
  const queryName = ed?.QueryName ?? obj?.QueryName;
  // Sysmon writes the answers as a semicolon-terminated list, often with
  // "type: 5 " CNAME prefixes. Keep the addresses and names, drop the padding.
  const dnsAnswers = String(ed?.QueryResults ?? obj?.QueryResults ?? "")
    .split(";").map(s => s.replace(/^type:\s*\d+\s*/i, "").trim())
    .filter(Boolean).slice(0, 8).join(",") || undefined;
  const sysmonEventMap: Record<string, { desc: string; level: "error" | "warn" | "info" }> = {
    "1": { desc: "Process Create", level: "info" },
    "2": { desc: "File Time Changed", level: "warn" },
    "3": { desc: "Network Connect", level: "info" },
    "5": { desc: "Process Exit", level: "info" },
    "6": { desc: "Driver Load", level: "warn" },
    "7": { desc: "Image Load", level: "info" },
    "8": { desc: "CreateRemoteThread", level: "error" },
    "9": { desc: "RawAccessRead (disk)", level: "warn" },
    "10": { desc: "ProcessAccess (LSASS?)", level: "error" },
    "11": { desc: "FileCreate", level: "info" },
    "12": { desc: "Registry Create/Delete", level: "warn" },
    "13": { desc: "Registry Value Set", level: "warn" },
    "14": { desc: "Registry Key Rename", level: "warn" },
    "15": { desc: "FileCreate (ADS)", level: "warn" },
    "17": { desc: "Pipe Created", level: "warn" },
    "18": { desc: "Pipe Connected", level: "warn" },
    "19": { desc: "WMI Filter Created", level: "error" },
    "20": { desc: "WMI Consumer Created", level: "error" },
    "21": { desc: "WMI Subscription", level: "error" },
    "22": { desc: "DNS Query", level: "info" },
    "23": { desc: "File Deleted (archived)", level: "warn" },
    "25": { desc: "Process Tamper", level: "error" },
    "26": { desc: "File Delete Detected", level: "warn" },
  };
  const evtInfo = sysmonEventMap[eidStr] ?? { desc: `Sysmon ${eidStr}`, level: "info" as const };
  // Shell detection reads the ACTOR. On 8/10 that is SourceImage, so a
  // powershell.exe injecting into another process is recognised as a shell.
  const isShell = /cmd\.exe|powershell|wscript|cscript|mshta|regsvr32|rundll32/i.test(image ?? srcImg ?? "");
  const isLsass = /lsass/i.test(targetImg ?? "");
  // Actor → victim, in that order, for the events that have both. Reading it
  // the other way round is what made "who did this" unanswerable.
  const subject = (eidStr === "8" || eidStr === "10") && srcImg
    ? `${srcImg} -> ${targetImg ?? "?"}`
    // Registry events: the writing process, then the key it wrote. Same
    // actor-then-object order as 8/10, for the same reason.
    : (eidStr === "12" || eidStr === "13" || eidStr === "14") && targetObject
    ? `${image ?? "?"} -> ${targetObject}${regDetails ? ` = ${String(regDetails).slice(0, 200)}` : ""}`
    // EventID 22 (DNSEvent). The DOMAIN QUERIED is the subject, and `image`
    // won the `??` chain ahead of it — so a lookup of c2.evil-domain.example
    // rendered as "Sysmon [22] DNS Query: chrome.exe", naming the browser and
    // not the domain. Every DNS-based detection there is reads the name. The
    // XML sibling of this parser extracts QueryName already; this shape did
    // not. Same actor-then-object order as the registry and 8/10 branches.
    //
    // QueryResults carries what the name RESOLVED to — "91.240.118.168;" — and
    // it is the join between a domain seen in DNS and an address seen in a
    // connection. It reached nothing at all.
    : eidStr === "22" && queryName
    ? `${image ?? "?"} -> ${queryName}${dnsAnswers ? ` answers=${dnsAnswers}` : ""}`
    : (image ?? targetImg ?? queryName ?? destIp ?? "?");
  return {
    timestamp: obj?.EventTime ? vendorTime(obj.EventTime) : obj?.["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    // `source` is the PRODUCT column: 22 shipped rules read it, and every
    // per-vendor aggregation groups by it. Preferring the machine name gave
    // every endpoint its own source, so the column stopped identifying the
    // product and no source-keyed rule could match. The `?? "sysmon"` fallback
    // already said what belongs here. The host is emitted as `hostname`.
    source: "sysmon",
    level: (eidStr === "10" && isLsass) ? "error" : isShell && eidStr === "1" ? "warn" : evtInfo.level,
    category: "endpoint",
    // The COMMAND LINE was extracted at the top of this function and then never
    // put anywhere a rule can read it. Conditions resolve `log.message` and
    // never the raw payload or `fields`, so on Sysmon Event 1 — the single
    // highest-volume, highest-value process-execution source there is — the
    // normalized text named the image and the parent and stopped. Every
    // detection written against what was actually RUN was therefore dark on
    // Sysmon: encoded PowerShell, rundll32/mshta/regsvr32 LOLBins, certutil
    // downloads, the lot. The sibling 4688 parser had already been given this
    // and this one had not. Bounded and cut on a safe boundary for the same
    // reason as every other attacker-authored value in this file.
    //
    // `Hashes` was cut at 32 characters with an ellipsis, which lands in the
    // MIDDLE of the SHA-256: `SHA256=7F83B1657FF1FC53B92DC1814...`. A partial
    // digest matches no IOC list and no rule, and indicators are extracted
    // from the rendered text, so the hash of the process that ran never became
    // one. Sysmon's Hashes is a short, fixed-shape list
    // (MD5=…,SHA256=…,IMPHASH=…) — it is bounded, but not mid-digest.
    message: `Sysmon [${eidStr}] ${evtInfo.desc}: ${subject} user=${user ?? "?"}${parent ? " parent=" + parent.split("\\").pop() : ""}${grantedAccess ? " access=" + grantedAccess : ""}${destIp ? " dst=" + destIp + ":" + (destPort ?? "?") : ""}${hashes ? " " + String(hashes).slice(0, 220) : ""}${
      cmdLine ? " cmd=" + String(cmdLine).slice(0, 300) + (String(cmdLine).length > 300 ? "…" : "") : ""}`,
    user: safeUser(user),
    hostname: computer,
    // Event 22 (DnsQuery) has no DestinationIp — the answer is in QueryResults,
    // a semicolon-separated list ("91.240.118.168;"). It was never read, so a
    // Sysmon DNS query to a C2 domain reached the database with the RESOLVED
    // ADDRESS discarded: the one field that lets a DNS event join a firewall
    // or NetFlow record. It is a destination (the host the process is about to
    // reach), never a source. Stump Industries, LLC
    destinationIp: safeIp(destIp) ?? _sysmonFirstAnswer(ed?.QueryResults ?? obj?.QueryResults),
    // Event 3 (NetworkConnect) states both ends and the port. Only the
    // destination address was kept, so a connection could not be joined to the
    // firewall record of the same flow by source, and "which port" had no answer.
    sourceIp: eidStr === "3" ? safeIp(ed?.SourceIp ?? obj?.SourceIp) : undefined,
    port: eidStr === "3" ? safePort(destPort) : undefined,
    protocol: eidStr === "3" && typeof (ed?.Protocol ?? obj?.Protocol) === "string" ? String(ed?.Protocol ?? obj?.Protocol).toLowerCase() : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSysmonJson",
  };
}

// Windows PowerShell Script Block Logging JSON (EID 4103/4104)
//   { "EventID": 4104, "ScriptBlockText": "...", "Path": "...", "UserName": "DOMAIN\\user", "Computer": "..." }
export function parseWindowsPowerShellJson(obj: any): NormalizedLog | null {
  const eid = obj?.EventID ?? obj?.event?.code;
  const eidStr = String(eid);
  if (!["4103","4104","4105","4106","600","403"].includes(eidStr)) return null;
  const ed = obj?.event_data ?? obj?.winlog?.event_data ?? obj;
  const scriptText = ed?.ScriptBlockText ?? obj?.ScriptBlockText ?? obj?.Payload;
  const path = ed?.Path ?? obj?.Path;
  // NXLog's im_msvistalog — the most common Windows shipper — emits
  // `AccountName`/`Domain`/`Hostname`, not `UserName`/`Computer`. The parser
  // read only the latter, so a real 4104 script-block event arrived with no
  // user and, worse, `source` fell back to the literal "powershell" for every
  // host in the estate. `source: computer` is what the UI groups by, so an
  // entire fleet of 4104s collapsed into one indistinguishable bucket.
  // Stump Industries, LLC
  // `UserId` is the spelling the PowerShell/Operational channel itself uses —
  // and only the `UserID` capitalisation was matched, so a 4104 shipped by a
  // forwarder that preserves the channel's own casing rendered `user=?` with
  // an empty user column. On a script-block record that is the difference
  // between "someone ran Invoke-Expression against a remote URL" and knowing
  // who.
  const user = ed?.UserName ?? obj?.UserName ?? obj?.user?.name
    ?? (ed?.AccountName ?? obj?.AccountName)
    ?? (ed?.UserID ?? obj?.UserID)
    ?? (ed?.UserId ?? obj?.UserId);
  const computer = obj?.Computer ?? obj?.host?.name ?? obj?.Hostname ?? obj?.hostname;
  if (!scriptText && !path) return null;
  const isSuspicious = /invoke-expression|iex\s*\(|downloadstring|system\.net\.webclient|frombase64|encodedcommand|-bypass|-noprofile|-hidden|amsiutils|mimikatz|invoke-mimikatz|invoke-bloodhound|sharphound|cobalt|rubeus/i.test(scriptText ?? path ?? "");
  const isEncoded = /[A-Za-z0-9+/]{20,}={0,2}/.test(scriptText ?? "") && /frombase64|encodedcommand/i.test(scriptText ?? "");
  return {
    timestamp: obj?.EventTime ? vendorTime(obj.EventTime) : obj?.["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "powershell",
    level: isSuspicious ? "error" : eidStr === "4104" ? "warn" : "info",
    category: "endpoint",
    // Three defects in one template.
    //
    // `${path ?? "script block"}` — the PowerShell/Operational channel sends
    // `"Path": ""` for an interactive script block, and `??` falls back only on
    // null/undefined, never on an empty string. So the fallback was unreachable
    // on the shape that needs it and every 4104 rendered a gap: "[SUSPICIOUS]:
    // user=CORP\amcguire".
    //
    // `+ "..."` was appended UNCONDITIONALLY, whether or not anything was cut.
    // A 74-character script block was reported as `…stage2.ps1')...`, telling a
    // responder there is more to find when there is not, and handing them a
    // command string that is not what ran.
    //
    // …and 100 characters is well inside a real loader one-liner. `message` is
    // what 1412 of the 1440 shipped rule conditions match on, so every token
    // past character 100 of a script block was unsearchable. 500 is the cap this
    // repo already uses for a command line, which is the same kind of artefact.
    message: `PowerShell [EID ${eidStr}]${isSuspicious ? " [SUSPICIOUS]" : ""}${isEncoded ? " [ENCODED]" : ""}: ${path || "script block"}${user ? ` user=${user}` : ""}${scriptText ? " script=" + scriptText.slice(0, 500) + (scriptText.length > 500 ? "…" : "") : ""}`,
    user: safeUser(user),
    hostname: computer,
    // A downloader's stage-2 host is the whole point of catching a 4104. When
    // the script block hard-codes a bare IP literal (the common case for
    // commodity loaders), that address is the callback target, so it goes in
    // destinationIp — never sourceIp, which would invert the direction and
    // make the victim look like the attacker. Domain-name URLs are left to the
    // centralized IOC extractor.
    destinationIp: _psScriptCallbackIp(scriptText ?? path),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseWindowsPowerShellJson",
  };
}

// Windows enriched logon event JSON (4624 with full logon type and network fields)
//   { "EventID": 4624, "TargetUserName": "...", "TargetDomainName": "...", "LogonType": 3, "IpAddress": "...", "Computer": "...", "AuthenticationPackageName": "NTLM" }
export function parseWindowsLogonJson(obj: any): NormalizedLog | null {
  const eid = obj?.EventID ?? obj?.event?.code;
  const eidStr = String(eid);
  if (!["4624","4625","4634","4647","4648","4649"].includes(eidStr)) return null;
  const ed = obj?.event_data ?? obj?.winlog?.event_data ?? obj;
  const targetUser = ed?.TargetUserName ?? obj?.TargetUserName;
  const targetDomain = ed?.TargetDomainName ?? obj?.TargetDomainName;
  const logonType = ed?.LogonType ?? obj?.LogonType;
  const srcIp = ed?.IpAddress ?? obj?.IpAddress ?? ed?.SourceAddress;
  const computer = obj?.Computer ?? obj?.host?.name ?? obj?.Hostname ?? obj?.hostname;
  const authPkg = ed?.AuthenticationPackageName ?? obj?.AuthenticationPackageName;
  const failureReason = ed?.FailureReason ?? ed?.SubStatus ?? obj?.FailureReason;
  // KeyLength is the other half of the pass-the-hash signature: a network logon
  // that negotiated NTLM with a key length of ZERO is what a hash-relay tool
  // produces, and an ordinary NTLM session is not. It was never read, so the
  // shipped Pass-the-Hash rule — which keys on AuthenticationPackageName and
  // KeyLength together — could match the RAW JSON and nothing else. Conditions
  // resolve `log.message`, so on parsed Windows telemetry, which is all a SIEM
  // ever sees, the rule was inert.
  const keyLenRaw = ed?.KeyLength ?? obj?.KeyLength;
  const keyLen = keyLenRaw === undefined || keyLenRaw === null || keyLenRaw === ""
    ? undefined
    : (Number.isFinite(Number(keyLenRaw)) ? Number(keyLenRaw) : undefined);
  const workstation = ed?.WorkstationName ?? obj?.WorkstationName;
  if (!targetUser) return null;
  const fullUser = targetDomain && targetUser && targetDomain !== "-" ? `${targetDomain}\\${targetUser}` : targetUser;
  const logonTypeMap: Record<string, string> = {
    "2": "interactive", "3": "network", "4": "batch", "5": "service",
    "7": "unlock", "8": "networkCleartext", "9": "newCredentials", "10": "remoteInteractive(RDP)", "11": "cachedInteractive",
  };
  // `FailureReason` on a 4625 is a SUBSTITUTION CODE, not text: Windows ships
  // `%%2313` and the Event Viewer resolves it against the provider's message
  // table at display time. A forwarder sends the raw code, so the record read
  // `reason=%%2313` — an opaque number where the answer should be. %%2313 is
  // "unknown user name or bad password", which is the single most common
  // brute-force indicator there is, and neither an analyst nor a rule keyed on
  // the reason could see it. The codes are a fixed, documented set.
  const WIN_FAILURE_REASON: Record<string, string> = {
    "%%2304": "an error occurred during logon",
    "%%2305": "the specified user account has expired",
    "%%2306": "the specified network account restriction prevents logon",
    "%%2307": "account currently locked out",
    "%%2308": "logon failure",
    "%%2309": "the specified account's password has expired",
    "%%2310": "account currently disabled",
    "%%2311": "account logon time restriction violation",
    "%%2312": "user not allowed to logon at this computer",
    "%%2313": "unknown user name or bad password",
  };
  const reasonRaw = failureReason === undefined || failureReason === null ? undefined : String(failureReason);
  const reasonText = reasonRaw
    ? (WIN_FAILURE_REASON[reasonRaw] ?? (/^%%\d+$/.test(reasonRaw) ? undefined : reasonRaw))
    : undefined;
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "authentication", desc: `Windows logon event ${eidStr}` };
  const ltStr = logonType ? (logonTypeMap[String(logonType)] ?? String(logonType)) : "?";
  return {
    timestamp: obj?.EventTime ? vendorTime(obj.EventTime) : obj?.["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "windows-security",
    level: eidStr === "4625" || eidStr === "4649" ? "warn" : evt.level,
    category: evt.category,
    // Status / SubStatus are the codes that say WHY a 4625 failed, and they are
    // the difference between three completely different investigations:
    // 0xC000006A bad password (spray), 0xC0000064 no such user (enumeration),
    // 0xC0000072 account disabled, 0xC0000234 locked out. `failureReason` prefers
    // the human string and falls back to SubStatus, so on a record carrying both
    // the codes never appeared anywhere — and a rule keyed on the sub-status,
    // which is how password-spray detection is normally written, could not fire.
    // …and `from=?` / `auth=?` were printed for fields the record simply does
    // not carry, which reads as a stated unknown rather than an omission and
    // matches as a literal for anything scanning the text.
    message: [`[EID ${eidStr}] ${evt.desc}: user=${fullUser}`,
              `logonType=${ltStr}`,
              srcIp ? `from=${srcIp}` : "",
              authPkg ? `auth=${authPkg}` : "",
              keyLen !== undefined ? `keyLength=${keyLen}` : "",
              workstation && workstation !== "-" ? `workstation=${String(workstation).slice(0, 64)}` : "",
              reasonText ? `reason="${reasonText}"` : "",
              // The raw code is kept alongside the text when it resolved, and
              // on its own when it did not, so a rule already keyed on the
              // code keeps matching and an unrecognised one is still visible.
              reasonRaw && /^%%\d+$/.test(reasonRaw) ? `reasonCode=${reasonRaw}` : "",
              reasonRaw && !/^%%\d+$/.test(reasonRaw) && !reasonText ? `reason=${reasonRaw}` : "",
             ].filter(Boolean).join(" ") + (_winStatus(ed, obj) ?? ""),
    user: safeUser(fullUser),
    sourceIp: safeIp(srcIp),
    hostname: computer,
    fields: {
      eventId: Number(eidStr),
      ...(logonType !== undefined && Number.isFinite(Number(logonType)) ? { logonType: Number(logonType) } : {}),
      ...(targetUser ? { targetUser: String(targetUser).slice(0, 128) } : {}),
      ...(keyLen !== undefined ? { keyLength: keyLen } : {}),
      ...(authPkg ? { authPackage: String(authPkg).slice(0, 64) } : {}),
      ...(workstation && workstation !== "-" ? { workstation: String(workstation).slice(0, 64) } : {}),
    },
    // The outcome was set as no field, so on the single most rule-carrying
    // event class in Windows — 4624 vs 4625 — nothing could be filtered to
    // failures. Every brute-force and spray rule keyed on `action` was blind to
    // parsed Windows security logs. Elastic's winlogbeat already normalises it
    // ("logon-failed"); the EventID decides it when the shipper does not.
    // Stump Industries, LLC
    // Derived from the EventID, not from the shipper string: winlogbeat sends
    // "logon-failed", NXLog sends nothing, and a raw channel export sends
    // nothing either — passing each through would give the SAME 4625 three
    // different action values, so a rule filtering on failures would match
    // whichever shipper it happened to be written against. The EventID is
    // authoritative and identical on all three.
    action: eidStr === "4625" || eidStr === "4649" ? "failure"
      : eidStr === "4634" || eidStr === "4647" ? "logoff" : "success",
    rawLine: JSON.stringify(obj),
    parserUsed: "parseWindowsLogonJson",
  };
}

// Windows process creation enriched JSON (EID 4688 with command line + parent process)
//   { "EventID": 4688, "NewProcessName": "...", "CommandLine": "...", "ParentProcessName": "...", "SubjectUserName": "...", "Computer": "..." }
export function parseWindowsProcessCreateJson(obj: any): NormalizedLog | null {
  const eid = obj?.EventID ?? obj?.event?.code;
  if (String(eid) !== "4688") return null;
  const ed = obj?.event_data ?? obj?.winlog?.event_data ?? obj;
  const newProc = ed?.NewProcessName ?? obj?.NewProcessName;
  const cmdLine = ed?.CommandLine ?? obj?.CommandLine ?? ed?.ProcessCommandLine;
  const parentProc = ed?.ParentProcessName ?? obj?.ParentProcessName;
  const user = ed?.SubjectUserName ?? obj?.SubjectUserName ?? ed?.TargetUserName;
  const domain = ed?.SubjectDomainName ?? obj?.SubjectDomainName;
  const computer = obj?.Computer ?? obj?.host?.name ?? obj?.Hostname ?? obj?.hostname;
  if (!newProc) return null;
  const fullUser = domain && user && domain !== "-" ? `${domain}\\${user}` : user;
  const procName = newProc.split("\\").pop() ?? newProc;
  const parentName = parentProc?.split("\\").pop() ?? parentProc;
  const isSuspicious = /cmd\.exe|powershell|wscript|cscript|mshta|regsvr32|rundll32|bitsadmin|certutil|msiexec|wmic/i.test(procName ?? "");
  const isParentSuspicious = /office|winword|excel|outlook|iexplore|chrome|firefox/i.test(parentName ?? "");
  return {
    timestamp: obj?.EventTime ? vendorTime(obj.EventTime) : obj?.["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "windows-security",
    level: (isSuspicious && isParentSuspicious) ? "error" : isSuspicious ? "warn" : "info",
    category: "process",
    // The message carried BASENAMES only, so a masquerading
    // C:\Users\Public\powershell.exe rendered byte-for-byte identically to the
    // real one in System32 — and the message is what 1412 of the 1440 shipped
    // rule conditions read, so no rule could tell them apart. The basename
    // leads (nothing that matched before stops matching) and the full path
    // follows. `parent=?` and `user=?` also asserted values the record did not
    // carry; omit those segments instead.
    message: [`[EID 4688] Process Create: ${procName}`,
              newProc && newProc !== procName ? `image=${newProc}` : "",
              parentName ? `parent=${parentName}` : "",
              parentProc && parentProc !== parentName ? `parentImage=${parentProc}` : "",
              fullUser ? `user=${fullUser}` : "",
              cmdLine ? "cmd=" + cmdLine.slice(0, 80) + (cmdLine.length > 80 ? "..." : "") : "",
             ].filter(Boolean).join(" "),
    user: safeUser(fullUser),
    hostname: computer,
    fields: {
      ...(newProc ? { processName: String(newProc).slice(0, 500) } : {}),
      ...(parentProc ? { parentProcess: String(parentProc).slice(0, 500) } : {}),
      ...(cmdLine ? { commandLine: String(cmdLine).slice(0, 500) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseWindowsProcessCreateJson",
  };
}

// Windows Kerberos enriched JSON (EID 4768/4769/4771 with SPN and encryption type)
//   { "EventID": 4769, "ServiceName": "host/dc01.corp.com", "TargetUserName": "...", "IpAddress": "...", "TicketEncryptionType": "0x17", "Status": "0x0" }
export function parseWindowsKerberosJson(obj: any): NormalizedLog | null {
  const eid = obj?.EventID ?? obj?.event?.code;
  const eidStr = String(eid);
  if (!["4768","4769","4770","4771","4820","4821"].includes(eidStr)) return null;
  const ed = obj?.event_data ?? obj?.winlog?.event_data ?? obj;
  // AccountName / SubjectUserName are the other two spellings shippers use for
  // the REQUESTING account. Only TargetUserName was read, so a 4769 from an
  // exporter using either of the others normalized to `user=?` with a NULL user
  // column — and Kerberoasting is precisely a per-account behaviour: a threshold
  // rule grouped by user cannot count a group key that is null on every row, so
  // the detection could not fire and the finding had nobody to attribute it to.
  const targetUser = ed?.TargetUserName ?? obj?.TargetUserName
    ?? ed?.AccountName ?? obj?.AccountName
    ?? ed?.SubjectUserName ?? obj?.SubjectUserName;
  const serviceName = ed?.ServiceName ?? obj?.ServiceName;
  const srcIp = ed?.IpAddress ?? obj?.IpAddress;
  // Shippers emit these three ways: hex string ("0x17"), decimal number (23) or
  // decimal string ("23"). `.toLowerCase()` on the NUMBER threw, and the throw
  // did not merely lose a field — it discarded the entire record to `raw`. A
  // 4769 TGS request is exactly what Kerberoasting looks like, so any estate
  // whose exporter writes decimals lost the evidence for the detection outright.
  const _hex = (v: unknown): string | undefined =>
    v === undefined || v === null ? undefined
    : typeof v === "number" ? `0x${v.toString(16)}`
    : /^\d+$/.test(String(v)) ? `0x${parseInt(String(v), 10).toString(16)}`
    : String(v);
  const encType = _hex(ed?.TicketEncryptionType ?? obj?.TicketEncryptionType);
  const status = _hex(ed?.Status ?? obj?.Status);
  const ticketOptions = ed?.TicketOptions ?? obj?.TicketOptions;
  const computer = obj?.Computer ?? obj?.host?.name ?? obj?.Hostname ?? obj?.hostname;
  if (!targetUser && !serviceName) return null;
  const encTypes: Record<string, string> = {
    "0x17": "RC4-HMAC(weak)", "0x18": "RC4-HMAC-EXP(weak)", "0x3": "DES(weak)",
    "0x11": "AES128", "0x12": "AES256",
  };
  const encDesc = encType ? (encTypes[encType.toLowerCase()] ?? encType) : "?";
  const isWeak = /0x17|0x18|0x3/.test(encType?.toLowerCase() ?? "");
  const isFail = status && status !== "0x0";
  const evt = WIN_EVENT_MAP[eidStr] ?? { level: "info" as const, category: "authentication", desc: `Kerberos event ${eidStr}` };
  return {
    timestamp: obj?.EventTime ? vendorTime(obj.EventTime) : obj?.["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "windows-kerberos",
    level: (isWeak || isFail) ? "warn" : evt.level,
    category: "authentication",
    // Both encryption-type vocabularies, deliberately. Translating 0x17 to
    // RC4-HMAC(weak) is more readable for a human, but shipped Kerberoasting
    // rules match the RAW hex — the number is what every reference and every
    // Sigma rule uses. Emitting only the friendly name silently unmatched them.
    // Carrying both costs a few characters and means a rule written against
    // either spelling works.
    message: `[EID ${eidStr}] ${evt.desc}: user=${targetUser ?? "?"} service=${serviceName ?? "?"} from=${srcIp ?? "?"} enc=${encDesc}${encType && encDesc !== encType ? `(${encType})` : ""} status=${status ?? "0x0"}`,
    user: safeUser(targetUser),
    sourceIp: safeIp(srcIp),
    hostname: computer,
    // `action` is the verdict field. A Kerberos ticket request either succeeded
    // or was refused, and carrying no verdict left every outcome filter blind to
    // the difference between a granted TGS and a rejected pre-auth.
    action: status !== undefined ? (isFail ? "deny" : "allow") : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseWindowsKerberosJson",
  };
}

// Windows WMI persistence JSON (Sysmon EID 19/20/21 or WMI operational log)
//   { "EventID": 19, "EventNamespace": "root\\CimV2", "Name": "backdoor_filter", "Query": "SELECT * FROM __InstanceModificationEvent..." }
export function parseWindowsWMIPersistenceJson(obj: any): NormalizedLog | null {
  const eid = obj?.EventID ?? obj?.event?.code;
  const eidStr = String(eid);
  if (!["19","20","21"].includes(eidStr)) return null;
  const ed = obj?.event_data ?? obj?.winlog?.event_data ?? obj;
  const evtNamespace = ed?.EventNamespace ?? obj?.EventNamespace;
  const filterName = ed?.Name ?? obj?.Name;
  const query = ed?.Query ?? obj?.Query;
  const consumer = ed?.Consumer ?? obj?.Consumer;
  const user = ed?.User ?? obj?.user?.name ?? obj?.User;
  const computer = obj?.Computer ?? obj?.host?.name ?? obj?.Hostname ?? obj?.hostname;
  const evtMap: Record<string, string> = {
    "19": "WMI Filter Created", "20": "WMI Consumer Created", "21": "WMI Subscription Created",
  };
  return {
    timestamp: obj?.EventTime ? vendorTime(obj.EventTime) : obj?.["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "windows-sysmon",
    level: "error",
    category: "persistence",
    message: `Sysmon [EID ${eidStr}] ${evtMap[eidStr] ?? "WMI event"}: name=${filterName ?? "?"} ns=${evtNamespace ?? "?"} query=${(query ?? consumer ?? "").slice(0, 80)}`,
    user: safeUser(user),
    hostname: computer,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseWindowsWMIPersistenceJson",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 42 JSON parsers — Deep Endpoint: CrowdStrike, Palo XDR, Trellix, Defender ────────

// CrowdStrike Falcon Device Control JSON event
//   { "event_type": "DeviceControlBlocked", "DeviceId": "...", "Policy": "...", "USBVendorId": "...", "HostName": "...", "UserName": "..." }
export function parseCrowdStrikeDeviceControlJson(obj: any): NormalizedLog | null {
  const evtType = obj?.event_type ?? obj?.EventType;
  const deviceId = obj?.DeviceId ?? obj?.device_id;
  const policy = obj?.Policy ?? obj?.policy_name;
  const usbVendor = obj?.USBVendorId ?? obj?.usb_vendor_id;
  const action = obj?.Action ?? obj?.action;
  const hostname = obj?.HostName ?? obj?.ComputerName ?? obj?.host_name ?? obj?.Hostname ?? obj?.hostname;
  const user = obj?.UserName ?? obj?.user_name;
  // `device_id` alone is not a Device Control marker — it is what every product
  // that knows about a device emits. A Twingate resource-access record carrying
  // device_id/device_name was claimed here and rendered as "CrowdStrike Device
  // Control: resource_access USB vendor=?" — a zero-trust network event
  // reported as a USB insertion, with the resource, the verdict and the client
  // IP all dropped. Device Control is about REMOVABLE MEDIA: require the USB
  // identity, or the device id alongside a CrowdStrike/DC signal.
  if (!usbVendor
      && !(deviceId && (obj?.USBProductId ?? obj?.usb_product_id ?? obj?.USBSerial
                        ?? obj?.DevicePolicy ?? obj?.falcon ?? obj?.crowdstrike
                        ?? obj?.aid ?? obj?.cid ?? policy))) return null;
  if (!evtType && !policy) return null;
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "crowdstrike-device-control",
    level: /block/i.test(action ?? evtType ?? "") ? "warn" : "info",
    category: "endpoint",
    message: `CrowdStrike Device Control: ${evtType ?? action ?? "event"} USB vendor=${usbVendor ?? "?"} policy=${policy ?? "?"} host=${hostname ?? "?"}`,
    user: safeUser(user),
    hostname: hostname,
    action: action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCrowdStrikeDeviceControlJson",
  };
}

// CrowdStrike Falcon RTR (Real Time Response) JSON
//   { "event_type": "RemoteResponseSessionStarted", "SessionId": "...", "CommandName": "ls", "OperatorName": "admin", "HostName": "...", "Status": "Success" }
export function parseCrowdStrikeRTRJson(obj: any): NormalizedLog | null {
  const evtType = obj?.event_type ?? obj?.EventType;
  const sessionId = obj?.SessionId ?? obj?.session_id;
  const cmdName = obj?.CommandName ?? obj?.command_name;
  const operator = obj?.OperatorName ?? obj?.operator ?? obj?.operator_name;
  const hostname = obj?.HostName ?? obj?.host_name ?? obj?.ComputerName ?? obj?.Hostname ?? obj?.hostname;
  const status = obj?.Status ?? obj?.status;
  // RTR (Real Time Response) is operator-driven remote command execution, so a
  // genuine record always names a command or the operator who ran it. Keying off
  // a bare SessionId+EventType pair swallowed unrelated JSON (backup jobs, etc.).
  if (!cmdName && !operator) return null;
  if (!sessionId && !evtType) return null;
  // RTR is an operator typing commands on a production host. WHAT they typed was
  // dropped, so `runscript -CloudFile='CollectMemory'` and
  // `runscript -CloudFile='ExfilData'` reached storage as the same record — the
  // one field that separates incident response from an insider using the IR tool.
  const cmdLine = obj?.CommandString ?? obj?.command_string ?? obj?.CommandLine ?? obj?.command_line ?? "";
  const failed = /fail|error|denied|timeout/i.test(String(status ?? ""));
  const extras: Record<string, string> = {};
  if (cmdLine) extras.commandLine = String(cmdLine).slice(0, 512);
  if (sessionId) extras.rtrSessionId = String(sessionId);
  if (status !== undefined && status !== null) extras.rtrStatus = String(status);
  if (obj?.aid) extras.crowdstrikeAid = String(obj.aid);
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "crowdstrike-rtr",
    level: failed ? "error" : "warn",
    category: "endpoint",
    message: `CrowdStrike RTR: ${evtType ?? cmdName ?? "command"} on ${hostname ?? "?"} by ${operator ?? "?"} status=${status ?? "?"}`
      + `${cmdLine ? ` cmd="${String(cmdLine).slice(0, 300)}"` : ""}`,
    user: safeUser(operator),
    hostname: hostname,
    // `action` is the verdict field; an RTR record carried none, so no outcome
    // filter could tell a refused command from one that ran on the host.
    action: status !== undefined && status !== null ? (failed ? "deny" : "allow") : undefined,
    fields: Object.keys(extras).length ? extras : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCrowdStrikeRTRJson",
  };
}

// CrowdStrike OverWatch managed threat hunting JSON
//   { "ActivityType": "CriticalEnvironmentBreachAttempted", "ThreatName": "FANCY BEAR", "Severity": "Critical", "Hostname": "...", "TacticName": "Credential Access", "TechniqueName": "...", "Objective": "..." }
export function parseCrowdStrikeOverWatchJson(obj: any): NormalizedLog | null {
  const activity = obj?.ActivityType ?? obj?.activity_type;
  const threat = obj?.ThreatName ?? obj?.threat_name ?? obj?.AdversaryName;
  const severity = obj?.Severity ?? obj?.severity;
  const hostname = obj?.Hostname ?? obj?.ComputerName ?? obj?.host_name;
  const tactic = obj?.TacticName ?? obj?.tactic;
  const technique = obj?.TechniqueName ?? obj?.technique;
  if (!activity && !threat) return null;
  if (!hostname && !tactic) return null;
  // `ThreatName` + `Hostname` is exactly a Windows Defender detection record,
  // which was being reported as a CrowdStrike OverWatch managed-hunting finding
  // — inventing analyst attribution for a detection no human ever reviewed.
  // OverWatch findings always name the adversary or the ATT&CK tactic, and
  // Falcon stamps its own agent/customer ids.
  if (!obj?.AdversaryName && !tactic && !technique && !obj?.aid && !obj?.cid
      && !obj?.DetectId && !obj?.falcon && !obj?.crowdstrike) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "crowdstrike-overwatch",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "endpoint",
    message: `CrowdStrike OverWatch: ${activity ?? "threat"} adversary="${threat ?? "unknown"}" host=${hostname ?? "?"} tactic=${tactic ?? "?"} technique=${technique ?? "?"}`,
    hostname: hostname,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCrowdStrikeOverWatchJson",
  };
}

// CrowdStrike Falcon LogScale / Next-Gen SIEM JSON
//   { "#event_simpleName": "ProcessRollup2", "FileName": "cmd.exe", "CommandLine": "...", "SHA256HashData": "...", "UserName": "...", "ComputerName": "...", "ParentBaseFileName": "...", "Timestamp": 1234567890 }
export function parseCrowdStrikeLogscaleJson(obj: any): NormalizedLog | null {
  const eventName = obj?.["#event_simpleName"] ?? obj?.event_simpleName;
  const fileName = obj?.FileName ?? obj?.file_name ?? obj?.ImageFileName;
  const cmdLine = obj?.CommandLine ?? obj?.command_line;
  const sha256 = obj?.SHA256HashData ?? obj?.sha256;
  const user = obj?.UserName ?? obj?.user_name;
  const computer = obj?.ComputerName ?? obj?.computer_name ?? obj?.Hostname ?? obj?.hostname;
  const parentFile = obj?.ParentBaseFileName ?? obj?.parent_base_file_name;
  // 'aip' (Agent IP) is the CrowdStrike-canonical client/source IP;
  // DetectionSummaryEvent uses LocalIP for the sensor's address.
  const aip = obj?.aip ?? obj?.LocalIP ?? obj?.LocalAddressIP4 ?? obj?.RemoteAddressIP4;
  if (!eventName || !computer) return null;
  const isRisky = /shell|cmd|powershell|wscript|cscript|mshta|regsvr|rundll|schtask|service/i.test(fileName ?? "");

  // DetectionSummaryEvent carries the sensor's own conclusion — DetectName
  // ("Malicious File"), DetectDescription, Tactic/Technique and SeverityName.
  // None of it reached the message, so a Critical malware detection arrived as
  // an "info" process record naming only the file: severity routing, the
  // critical batch lane and every rule keyed on the detection name all missed
  // it. The sensor's severity is authoritative — do not re-derive it from the
  // filename.
  const detectName = obj?.DetectName ?? obj?.detect_name;
  const detectDesc = obj?.DetectDescription ?? obj?.detect_description;
  const sevName = String(obj?.SeverityName ?? obj?.severity_name ?? "").toLowerCase();
  const sevNum = Number(obj?.Severity ?? obj?.severity);
  const sevLevel = sevName === "critical" || sevName === "high" ? "error"
    : sevName === "medium" ? "warn"
    : sevName === "low" || sevName === "informational" ? "info"
    : Number.isFinite(sevNum) ? (sevNum >= 5 ? "error" : sevNum >= 3 ? "warn" : "info")
    : undefined;

  return {
    timestamp: obj?.Timestamp ? vendorTime(Number(obj.Timestamp) > 1e12 ? obj.Timestamp : obj.Timestamp * 1000) : new Date(),
    source: "crowdstrike-logscale",
    level: sevLevel ?? (isRisky ? "warn" : "info"),
    category: "endpoint",
    message: `CrowdStrike LogScale: ${eventName}`
      + (detectName ? ` detect="${detectName}"` : "")
      + (detectDesc ? ` desc="${detectDesc}"` : "")
      + (sevName ? ` severity=${obj?.SeverityName ?? obj?.severity_name}` : "")
      // A NetworkConnectIP4 or DnsRequest record has no file, no parent and no
      // user, and rendered `file=? parent=? user=?` — three fillers that read
      // as stated unknowns rather than fields the record never carried, and
      // that match as literals for anything scanning the text. Absent fields
      // are simply absent.
      + (fileName ? ` file=${fileName}` : "")
      + (parentFile ? ` parent=${parentFile}` : "")
      + (user ? ` user=${user}` : "")
      + (computer ? ` host=${computer}` : "")
      + (obj?.FilePath ? ` path=${obj.FilePath}` : "")
      + (obj?.Tactic ? ` tactic=${obj.Tactic}` : "")
      + (obj?.Technique ? ` technique=${obj.Technique}` : "")
      + (cmdLine ? " cmd=" + cmdLine.slice(0, 200) : ""),
    sourceIp: safeIp(aip),
    user: safeUser(user),
    hostname: computer,
    // PatternDispositionDescription is the sensor's response verdict
    // ("Prevention, process killed.") on DetectionSummaryEvent records.
    // …and it is a SENTENCE ("Prevention, process killed."), not a verdict, so
    // it never matched normalizeAction's anchored vocabulary. The rule that
    // fires when an endpoint product stops malware could not see a CrowdStrike
    // prevention at all. Fold the phrase; keep the original in `fields`.
    action: (() => {
      const d = String(obj?.PatternDispositionDescription ?? "");
      if (!d) return undefined;
      if (/quarantin/i.test(d)) return "quarantine";
      if (/kill|block|terminat|prevent|denied/i.test(d)) return "block";
      if (/allowed to continue|detection/i.test(d)) return "detect";
      return normalizeAction(d) ?? d;
    })(),
    fields: { dispositionDescription: String(obj?.PatternDispositionDescription ?? "") },
    rawLine: JSON.stringify(obj),
    iocs: extractHashIocs(JSON.stringify(obj)),
    parserUsed: "parseCrowdStrikeLogscaleJson",
  };
}

// Trellix (McAfee) DLP JSON event
//   { "event_type": "dlp_incident", "policy_name": "...", "rule_name": "...", "severity": "High", "source_user": "...", "action": "blocked", "file_name": "...", "content_type": "...", "destination": "..." }
export function parseTrellixDLPJson(obj: any): NormalizedLog | null {
  const evtType = obj?.event_type ?? obj?.EventType;
  const policyName = obj?.policy_name ?? obj?.PolicyName;
  const ruleName = obj?.rule_name ?? obj?.RuleName;
  const severity = obj?.severity ?? obj?.Severity;
  // source_user / SourceUser is Trellix's own spelling; a bare `user` is not a
  // Trellix marker, it is a field every product emits.
  const trellixUser = obj?.source_user ?? obj?.SourceUser;
  const user = trellixUser ?? obj?.user;
  const action = obj?.action ?? obj?.Action;
  const fileName = obj?.file_name ?? obj?.FileName;
  // Require a DLP-distinctive signal: a file/content subject, the dlp
  // event_type, Trellix's own user spelling, or a policy name TOGETHER with a
  // Trellix/ePO marker. `policy_name` and a bare `user` were each accepted on
  // their own, and `policy_name` + `severity` is the shape of every DLP, CASB
  // and EPM product — a real Microsoft Defender for Cloud Apps alert
  // ({policy_name:"Mass download by a single user", app_id, appName, alertType,
  // user, severity}) was therefore labelled Trellix DLP, with MCAS's own fields
  // dropped. Mis-attributed telemetry is worse than unparsed telemetry: it looks
  // like trustworthy data about a product the customer may not even run, while
  // the CASB mass-download alert goes unrecorded as such.
  if (!fileName && !obj?.content_type && !obj?.classification && !trellixUser
      && !(typeof evtType === "string" && /dlp/i.test(evtType))
      && !(policyName && (obj?.trellix || obj?.mcafee || obj?.epo_event
                          || obj?.destination_type || obj?.DestinationType))) return null;
  // A policy name plus a file name is the shape of EVERY DLP product, so this
  // claimed a Symantec CASB incident and rendered it "rule=? user=? action=?"
  // — every Trellix field absent because the record is not Trellix's. A
  // competing vendor's own marker is decisive.
  if (obj?.symantec_casb || obj?.netskope || obj?.forcepoint || obj?.digitalguardian
      || /^(?:symantec|netskope|forcepoint|zscaler|digital ?guardian)$/i.test(String(obj?.vendor ?? ""))) return null;
  if (!ruleName && !policyName) return null;
  if (!evtType && !severity) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "trellix-dlp",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "endpoint",
    message: `Trellix DLP: ${evtType ?? "incident"} policy="${policyName ?? "?"}" rule="${ruleName ?? "?"}" user=${user ?? "?"} action=${action ?? "?"}${fileName ? " file=" + fileName : ""}`,
    user: safeUser(user),
    action: action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseTrellixDLPJson",
  };
}

// Trellix ATD (Advanced Threat Defense) sandbox JSON
//   { "Summary": { "Subject": { "md5": "...", "sha256": "...", "Name": "malware.exe", "Type": "PE32" }, "Verdict": { "Severity": 4, "Description": "High Risk" } } }
export function parseTrellixATDJson(obj: any): NormalizedLog | null {
  const summary = obj?.Summary ?? obj;
  const subject = summary?.Subject;
  const verdict = summary?.Verdict;
  if (!subject?.md5 && !subject?.sha256) return null;
  if (!verdict?.Severity && !verdict?.Description) return null;
  const severity = verdict?.Severity ?? 0;
  const desc = verdict?.Description ?? verdict?.description;
  const name = subject?.Name ?? subject?.name;
  const md5 = subject?.md5;
  const sha256 = subject?.sha256;
  // ATD reports all three digests of the sample and only two reached the
  // searchable text, so the sha1 never reached `iocs` either — the post-parse
  // sweep reads this message, which is the design the comment below states.
  // A blocklist distributed by sha1, which is most of what MISP and VirusTotal
  // feeds carry for older samples, could not match a confirmed-malicious
  // detonation this product had already fully identified.
  const sha1 = subject?.sha1;
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "trellix-atd",
    level: severity >= 4 ? "error" : severity >= 2 ? "warn" : "info",
    category: "endpoint",
    // MalwareName is the family attribution — what the sandbox actually decided
    // this is — and it was dropped entirely. The sha256 is deliberately shown as
    // a 16-char prefix for readability, which is display, not data: the full
    // digest goes to iocs, which is what extractLogHashes reads.
    // A TRUNCATED HASH IS NOT A HASH. It matches no IOC list, no threat-intel
    // lookup and no rule — "Known Malware Hash Executed" requires
    // [a-f0-9]{32,64} — and it is worse than an absent one because it looks
    // present. The full digest goes in the searchable text.
    message: `Trellix ATD: "${name ?? "sample"}" verdict=${desc ?? severity}${_atdMalwareName(obj) ? ` malware=${_atdMalwareName(obj)}` : ""} ${md5 ? ` md5=${md5}` : ""}${sha1 ? ` sha1=${sha1}` : ""}${sha256 ? ` sha256=${sha256}` : ""}`,
    // `Summary.Ips` is the network the detonation actually reached out to —
    // the sandbox's C2 observation, and the single most pivotable thing in an
    // ATD report. It was dropped, so a confirmed-malicious sample told the
    // correlation engine nothing about where it called home. It goes in
    // destinationIp, not sourceIp: the sandbox is the source, the entry is the
    // callback target. Ipv4/Port are strings in ATD's JSON; safeIp/safePort
    // reject anything that is not really one.
    // Stump Industries, LLC
    destinationIp: safeIp(_atdFirstIp(summary)?.Ipv4),
    port: safePort(_atdFirstIp(summary)?.Port),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseTrellixATDJson",
  };
}

// Microsoft Defender for Endpoint rich alert JSON (MDE streaming API)
//   { "AlertId": "...", "Title": "...", "Category": "DefenseEvasion", "Severity": "High", "Status": "New",
//     "ThreatFamilyName": "...", "MitreTechniques": ["T1059"], "ComputerName": "...", "AccountName": "..." }
export function parseMSDefenderEndpointRich(obj: any): NormalizedLog | null {
  // Use the Defender-specific alert key, not a generic `id` — {title, hostname,
  // id} was matching as a Defender alert. EXCEPTION: Microsoft's canonical
  // /api/alerts payload uses `id: "ra:..."` (the "ra" prefix is unique to
  // Defender for Endpoint alerts). Accept that form too so the real
  // Microsoft API output isn't dropped to generic JSON.
  const alertIdRaw = obj?.AlertId ?? obj?.alert_id
                  ?? (typeof obj?.id === "string" && /^(ra|da):/.test(obj.id) ? obj.id : undefined);
  const alertId = alertIdRaw;
  const title = obj?.Title ?? obj?.title;
  const category = obj?.Category ?? obj?.category;
  const severity = obj?.Severity ?? obj?.severity;
  const status = obj?.Status ?? obj?.status;
  const threatFamily = obj?.ThreatFamilyName ?? obj?.threat_family ?? obj?.ThreatName;
  const mitre = obj?.MitreTechniques ?? obj?.mitreTechniques;
  const computer = obj?.ComputerName ?? obj?.computer_name ?? obj?.DeviceName ?? obj?.hostname ?? obj?.Hostname ?? obj?.hostname;
  let account = obj?.AccountName ?? obj?.account_name ?? obj?.InitiatingProcessAccountName;
  // Real MDE /api/alerts payloads emit an `evidence` array with per-entity
  // info — the User/Process/File rows carry accountName + ipAddress + file
  // hashes. Use those when the legacy AccountName/ComputerName fields are
  // missing.
  const evidence = Array.isArray(obj?.evidence) ? obj.evidence : [];
  const userEvidence = evidence.find((e: any) => e?.accountName || /user/i.test(e?.entityType ?? ""));
  const ipEvidence   = evidence.find((e: any) => e?.ipAddress);
  if (!account && userEvidence?.accountName) account = userEvidence.accountName;
  const sourceIp = ipEvidence?.ipAddress;
  const detectionSource = obj?.detectionSource ?? obj?.DetectionSource;

  // Surface file hashes from File-type evidence entries as IOCs so
  // detection rules and threat-intel enrichment can pivot on them
  // without grepping the message text.
  const mdeIocs: string[] = [];
  for (const e of evidence) {
    if (!e || typeof e !== "object") continue;
    const h256 = (e.sha256 ?? e.SHA256) as string | undefined;
    const h1   = (e.sha1   ?? e.SHA1)   as string | undefined;
    const hm5  = (e.md5    ?? e.MD5)    as string | undefined;
    if (h256 && /^[a-f0-9]{64}$/i.test(h256)) mdeIocs.push(`sha256:${h256.toLowerCase()}`);
    if (h1   && /^[a-f0-9]{40}$/i.test(h1))   mdeIocs.push(`sha1:${h1.toLowerCase()}`);
    if (hm5  && /^[a-f0-9]{32}$/i.test(hm5))  mdeIocs.push(`md5:${hm5.toLowerCase()}`);
  }

  if (!alertId || !title) return null;
  // Original gate required computer OR category. That rejected the
  // canonical /api/alerts payload from Microsoft's Defender API since
  // the operator-visible alert ships `evidence` / `detectionSource`
  // instead of those legacy fields. Accept either form.
  const hasEvidenceShape = evidence.length > 0 || !!detectionSource;
  if (!computer && !category && !hasEvidenceShape) return null;

  const sevMap: Record<string, "error" | "warn" | "info"> = {
    high: "error", critical: "error", medium: "warn", low: "info", informational: "info",
  };
  const mitreStr = Array.isArray(mitre) ? mitre.slice(0, 3).join(",") : String(mitre ?? "");
  return {
    timestamp: obj?.AlertTime ?? obj?.alertTime ?? obj?.createdDateTime
      ? vendorTime(obj.AlertTime ?? obj.alertTime ?? obj.createdDateTime)
      : new Date(),
    source: "ms-defender-endpoint",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "endpoint",
    message: `Defender MDE: [${severity}] "${title}" cat=${category ?? "?"} host=${computer ?? "?"} user=${account ?? "?"} family=${threatFamily ?? "?"}${mitreStr ? " MITRE=" + mitreStr : ""}`,
    user: safeUser(account),
    hostname: computer,
    sourceIp: safeIp(sourceIp),
    action: status,
    iocs: mdeIocs.length ? mdeIocs : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "ms-defender-endpoint",
  };
}

// SentinelOne Deep Visibility telemetry JSON
//   { "event_type": "DNS", "src_ip": "10.0.0.1", "dst_ip": "8.8.8.8", "process_name": "svchost.exe", "file_path": "...", "sha256": "...", "network_direction": "outbound" }
export function parseSentinelOneDeepVizJson(obj: any): NormalizedLog | null {
  const evtType = obj?.event_type ?? obj?.eventType ?? obj?.type;
  // SentinelOne Deep Visibility emits camelCase — srcIp / dstIp / srcPort /
  // dstPort / trueUser / endpointName — and only the snake_case and
  // fully-spelled forms were read. So a record whose fields were all present,
  // under SentinelOne's OWN names, parsed with sourceIp, destinationIp, user
  // and hostname ALL EMPTY: the connection had no endpoints and the event no
  // actor. The parser claimed the record and then dropped everything in it.
  const srcIp = obj?.src_ip ?? obj?.srcIp ?? obj?.sourceIp ?? obj?.source?.ip;
  const dstIp = obj?.dst_ip ?? obj?.dstIp ?? obj?.destinationIp ?? obj?.destination?.ip;
  const processName = obj?.process_name ?? obj?.processName ?? obj?.process?.name;
  const filePath = obj?.file_path ?? obj?.filePath;
  const sha256 = obj?.sha256 ?? obj?.sha256Hash ?? obj?.fileSha256 ?? obj?.tgtFileSha256;
  const agentId = obj?.agent_id ?? obj?.agentId;
  if (!evtType || !processName) return null;
  if (!agentId && !srcIp && !filePath) return null;
  const isSuspicious = /cmd|powershell|wscript|mshta|regsvr|rundll/i.test(processName);
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "sentinelone-deep-visibility",
    level: isSuspicious ? "warn" : "info",
    category: "endpoint",
    // Same truncation as the syslog sibling: 16 characters and an ellipsis is
    // not a digest. Indicators are extracted from the rendered text, so the
    // hash of the file involved never became one. The `?` fillers go with it.
    message: [`S1 Deep Visibility: ${evtType}`,
              processName ? `process=${processName}` : "",
              srcIp ? `src=${srcIp}` : "",
              dstIp ? `dst=${dstIp}` : "",
              sha256 ? `sha256=${sha256}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    // An "IP Connect" deep-visibility event is a NETWORK event; dstPort was
    // in the record and dropped, so powershell.exe reaching 203.0.113.90
    // could not be told from any other outbound connection by that process.
    // Stump Industries, LLC
    port: safePort(obj.dstPort ?? obj.destinationPort ?? obj.dst_port),
    // Neither of these was emitted at all, so a Deep Visibility event named no
    // actor and no machine — the two things an analyst pivots on first.
    user: safeUser(obj?.trueUser ?? obj?.true_user ?? obj?.loginsUserName
                   ?? obj?.user ?? obj?.userName),
    hostname: obj?.endpointName ?? obj?.endpoint_name ?? obj?.agentComputerName
              ?? obj?.hostname ?? obj?.computerName,
    // The message deliberately shows a 16-char prefix for readability. That is
    // display, not data: extractLogHashes cannot use it (16 chars match none of
    // {32}/{40}/{64}), so the FULL digest goes to iocs, which is what it reads.
    iocs: _hashIocs(obj, [sha256]),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSentinelOneDeepVizJson",
  };
}

// Palo Alto Cortex XDR alert enriched JSON
//   { "alert_id": "...", "name": "...", "category": "...", "severity": "high", "actor_process_image_name": "...",
//     "actor_primary_username": "...", "local_ip": "...", "mitre_tactic_id_and_name": [...] }
export function parseCortexXDREnrichedJson(obj: any): NormalizedLog | null {
  const alertId = obj?.alert_id ?? obj?.alertId;
  const name = obj?.name ?? obj?.alert_name;
  const severity = obj?.severity;
  const category = obj?.category;
  const actor = obj?.actor_process_image_name ?? (typeof obj?.actor_process_image_path === "string" ? obj.actor_process_image_path.split("/").pop()?.split("\\").pop() : undefined);
  // `user_name` is what the Cortex alerts API puts on an alert record, and it
  // was not in the chain at all — so an alert naming the account a blocked
  // process ran as reached storage with an EMPTY user column, and its message
  // printed the literal `user=?` beside a record that stated the user.
  const user = obj?.actor_primary_username ?? obj?.actor_effective_username
    ?? obj?.user_name ?? obj?.username;
  // sourceIp is IP-typed — do NOT fall back to actor_process_image_md5 (a process HASH).
  // Cortex XDR file/process detections carry the image MD5 but no local_ip, and this
  // parser doesn't require local_ip, so that fallback routinely wrote a 32-char MD5 into
  // sourceIp (and message `ip=`), corrupting IP correlation/GeoIP/threat-intel. Fall back
  // only to other IP-typed Cortex fields; leave it undefined when the event has no IP.
  // host_ip and endpoint_name are Cortex's OTHER canonical IP/host fields and
  // were not read at all: an alert carrying host_ip but no local_ip (the common
  // shape for XDR Agent detections, as opposed to network-module ones) arrived
  // with no IP and no hostname. Both are IP/host-typed, so they honour the
  // constraint stated above — no hash ever reaches sourceIp. host_ip is
  // sometimes an ARRAY in the Cortex API; take the first entry.
  // Stump Industries, LLC
  const rawHostIp = Array.isArray(obj?.host_ip) ? obj.host_ip[0] : obj?.host_ip;
  const localIp = obj?.local_ip ?? obj?.action_local_ip ?? rawHostIp;
  const endpoint = obj?.endpoint_name ?? obj?.host_name;
  const mitre = obj?.mitre_tactic_id_and_name ?? obj?.mitre_technique_id_and_name;
  const remoteIp = obj?.remote_ip ?? obj?.action_remote_ip ?? obj?.dest_ip;
  const verdict = typeof obj?.action === "string" ? obj.action
    : typeof obj?.alert_action === "string" ? obj.alert_action : undefined;
  if (!alertId || !name) return null;
  if (!severity && !category) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  const mitreStr = Array.isArray(mitre) ? mitre.slice(0, 2).join(",") : String(mitre ?? "");
  return {
    timestamp: obj?.detection_timestamp ? vendorTime(obj.detection_timestamp) : obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "cortex-xdr",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "endpoint",
    // `?` is not a value. An absent actor rendered `actor=?`, which reads as a
    // stated unknown rather than an omission and matches as a literal for any
    // rule scanning the message — the same placeholder class already cleared
    // out of `policy="?"` and `category=?` elsewhere. Absent parts are now
    // simply absent.
    message: [`Cortex XDR: [${severity}] "${name}"`,
              category ? `cat=${category}` : "",
              actor ? `actor=${actor}` : "",
              user ? `user=${user}` : "",
              localIp ? `ip=${localIp}` : "",
              remoteIp ? `remote=${remoteIp}` : "",
              verdict ? `action=${verdict}` : "",
              mitreStr ? `MITRE=${mitreStr.slice(0, 60)}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    sourceIp: safeIp(localIp),
    // The far end of the connection an XDR network detection is about was
    // dropped whole — only the local address was read.
    destinationIp: safeIp(remoteIp),
    hostname: typeof endpoint === "string" && endpoint ? endpoint : undefined,
    // Cortex states whether it BLOCKED the behaviour or only detected it, and
    // nothing read it, so a prevented execution was indistinguishable from one
    // that ran. This is the vendor's own word, not an inference.
    action: verdict ? (/block|prevent|deny/i.test(verdict) ? "block"
      : /detect|report|notify/i.test(verdict) ? "detect" : undefined) : undefined,
    fields: {
      ...(alertId ? { detectionId: String(alertId).slice(0, 64) } : {}),
      ...(category ? { findingType: String(category).slice(0, 64) } : {}),
      ...(severity ? { vendorSeverity: String(severity).slice(0, 16) } : {}),
      ...(mitreStr ? { mitreTactic: mitreStr.split(" ")[0].slice(0, 32) } : {}),
      ...(actor ? { processName: String(actor).slice(0, 128) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCortexXDREnrichedJson",
  };
}

// VMware Carbon Black Enterprise EDR JSON (process/network/file events)
//   { "type": "endpoint.event.procstart", "process_name": "...", "cmdline": "...", "username": "...", "device_name": "...", "device_external_ip": "...", "sha256": "..." }
export function parseCarbonBlackEDRJson(obj: any): NormalizedLog | null {
  const evtType = obj?.type ?? obj?.event_type;
  const processName = obj?.process_name ?? obj?.process?.name;
  const cmdLine = obj?.cmdline ?? obj?.cmd_line;
  const user = obj?.username ?? obj?.process?.username;
  const device = obj?.device_name ?? obj?.deviceName;
  const sha256 = obj?.sha256 ?? obj?.process?.sha256;
  const extIp = obj?.device_external_ip ?? obj?.externalIp;
  if (!evtType || !processName) return null;
  if (!device && !user) return null;
  const isSuspicious = /endpoint\.event\.(?:net|injectcode|crossproc|tamper|filelessscript)/i.test(evtType);
  const isProc = /procstart|process/i.test(evtType);
  const isShellCmd = /cmd|powershell|wscript|mshta/i.test(processName);
  return {
    timestamp: obj?.backend_timestamp ? vendorTime(obj.backend_timestamp) : obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "carbon-black-edr",
    level: isSuspicious || isShellCmd ? "warn" : "info",
    category: "endpoint",
    message: `CB EDR: ${evtType} process=${processName} user=${user ?? "?"} host=${device ?? "?"}${cmdLine ? " cmd=" + cmdLine.slice(0, 60) : ""}${sha256 ? " sha256=" + sha256.slice(0, 16) + "..." : ""}`,
    user: safeUser(user),
    hostname: device,
    sourceIp: safeIp(extIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCarbonBlackEDRJson",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 41 JSON parsers — ZTNA, IaC Security, Container Supply Chain, K8s Policy ───────

// Twingate ZTNA JSON event
//   { "event_type": "access_attempt", "timestamp": "...", "user": "alice@corp.com", "resource_name": "db-prod", "result": "allowed", "connector_id": "..." }
export function parseTwingateJson(obj: any): NormalizedLog | null {
  const evtType = obj?.event_type ?? obj?.eventType;
  const user = obj?.user ?? obj?.user_email;
  const resource = obj?.resource_name ?? obj?.resource ?? obj?.resource_id;
  const result = obj?.result ?? obj?.action;
  const connectorId = obj?.connector_id ?? obj?.connectorId;
  // Require a Twingate-distinctive marker (connector_id or twingate flag);
  // without it the (event_type, user) shape steals GitLab pushes, generic
  // webhooks, and most app audit logs.
  if (!connectorId && !obj?.twingate && obj?.source !== "twingate" && !obj?.network_name) return null;
  if (!evtType && !resource) return null;
  if (!user && !connectorId) return null;
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "twingate",
    level: result === "denied" ? "warn" : "info",
    category: "network",
    message: `Twingate: ${evtType ?? "access"} user=${user ?? "?"} resource=${resource ?? "?"} result=${result ?? "?"}`,
    user: safeUser(user),
    action: result,
    // A ZTNA denial is investigated by WHERE it came from and WHICH device —
    // Twingate names them `client_ip` and `device_name`, and neither was read.
    // The protected resource is the application dimension.
    // Stump Industries, LLC
    sourceIp: safeIp(obj?.client_ip ?? obj?.clientIp),
    // …and the transport, which the record carries and a network rule needs to
    // tell a database session from a web one.
    protocol: typeof obj?.protocol === "string" && obj.protocol ? obj.protocol.toLowerCase() : undefined,
    port: safePort(obj?.port ?? obj?.destination_port ?? obj?.dest_port),
    hostname: typeof obj?.device_name === "string" ? obj.device_name : undefined,
    application: typeof resource === "string" ? resource : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseTwingateJson",
  };
}

// Tailscale JSON audit log
//   { "time": "...", "type": "nodeConnected", "tailnet": "...", "user": "alice@github", "node": { "id": "...", "name": "...", "ipv4": "..." } }
export function parseTailscaleJson(obj: any): NormalizedLog | null {
  const evtType = obj?.type ?? obj?.event;
  const user = obj?.user ?? obj?.actor;
  const node = obj?.node?.name ?? obj?.node_name;
  const tailnet = obj?.tailnet ?? obj?.tailnetName;
  if (!evtType || (!user && !node)) return null;
  // `type` + `user` + `node` is EXACTLY a Proxmox VE task record — Proxmox names
  // its cluster member `node` and its PVE account `user` — so a hypervisor task
  // was rendered as a Tailscale network event. `node` alone proves nothing;
  // require the tailnet or one of Tailscale's own device identifiers.
  if (!tailnet && !obj?.tailscale && !obj?.nodeKey && !obj?.node_key
      && !obj?.stableId && !obj?.nodeId) return null;
  const isBlocked = /blocked|denied|drop/i.test(evtType);
  return {
    timestamp: obj?.time ? vendorTime(obj.time) : new Date(),
    source: "tailscale",
    level: isBlocked ? "warn" : "info",
    category: "network",
    message: `Tailscale: ${evtType} user=${user ?? "?"} node=${node ?? "?"} tailnet=${tailnet ?? "?"}`,
    user: safeUser(user),
    hostname: node,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseTailscaleJson",
  };
}

// tfsec / Trivy IaC config scan JSON
//   { "results": [{ "rule_id": "aws-s3-block-public-acls", "severity": "CRITICAL", "description": "...", "location": { "filename": "main.tf", "start_line": 10 } }] }
export function parseTfsecJson(obj: any): NormalizedLog | null {
  const results = obj?.results;
  if (!Array.isArray(results)) return null;
  if (!results[0]?.rule_id && !results[0]?.ruleID) return null;
  const issue = results[0];
  const ruleId = issue.rule_id ?? issue.ruleID;
  const severity = issue.severity;
  const desc = issue.description ?? issue.summary;
  const filename = issue.location?.filename ?? issue.filename;
  const line = issue.location?.start_line ?? issue.line;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info", INFO: "info",
  };
  return {
    timestamp: new Date(),
    source: "tfsec",
    level: sevMap[severity ?? "MEDIUM"] ?? "warn",
    category: "vulnerability",
    message: `tfsec: [${ruleId}] ${desc ?? "IaC issue"} in ${filename ?? "?"}:${line ?? "?"} — ${results.length} total`,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseTfsecJson",
  };
}

// KICS IaC scanner JSON
//   { "severity_counters": { "HIGH": 5 }, "queries": [{ "query_name": "...", "severity": "HIGH", "files": [{ "file_name": "...", "line": 10 }] }] }
export function parseKICSJson(obj: any): NormalizedLog | null {
  const queries = obj?.queries;
  const severityCounters = obj?.severity_counters ?? obj?.severityCounters;
  if (!Array.isArray(queries) && !severityCounters) return null;
  if (!queries?.[0]?.query_name && !severityCounters) return null;
  const q = queries?.[0] ?? {};
  const queryName = q.query_name ?? q.queryName;
  const severity = q.severity;
  const file = q.files?.[0]?.file_name ?? q.filename;
  const line = q.files?.[0]?.line;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info", INFO: "info", TRACE: "info",
  };
  return {
    timestamp: new Date(),
    source: "kics",
    level: sevMap[severity ?? "MEDIUM"] ?? "warn",
    category: "vulnerability",
    // Four fields on this line carry `?? "?"` and `severity` alone did not, so
    // a finding without one read `KICS: [undefined]`. Same `"?"` marker as its
    // neighbours rather than a new convention.
    message: `KICS: [${severity ?? "?"}] ${queryName ?? "IaC finding"} in ${file ?? "?"}:${line ?? "?"} (${queries?.length ?? "?"} findings)`,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseKICSJson",
  };
}

// Anchore Enterprise container vulnerability JSON
//   { "imageDigest": "sha256:...", "vulnerabilities": [{ "vuln": "CVE-2023-...", "package": "openssl-3.0.2", "severity": "High", "fix": "3.0.7" }] }
export function parseAnchoreJson(obj: any): NormalizedLog | null {
  const vulns = obj?.vulnerabilities;
  const imageDigest = obj?.imageDigest ?? obj?.image_digest ?? obj?.image;
  if (!Array.isArray(vulns) || !imageDigest) return null;
  const vuln = vulns[0] ?? {};
  const cve = vuln.vuln ?? vuln.id;
  const pkg = vuln.package ?? vuln.package_name;
  const severity = vuln.severity;
  const fix = vuln.fix;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    Critical: "error", High: "error", Medium: "warn", Low: "info", Negligible: "info",
  };
  return {
    timestamp: new Date(),
    source: "anchore",
    level: sevMap[severity ?? "Medium"] ?? "warn",
    category: "vulnerability",
    // An image digest cut at 20 characters (`sha256:9c3e0b1a2d4f6...`) names no
    // image: it cannot be matched against a registry, a build record or an
    // admission decision. The digest is short and fixed-length; print it.
    message: [`Anchore: ${cve ?? "finding"}`,
              pkg ? `in ${pkg}` : "",
              severity ? `severity=${severity}` : "",
              `fix=${fix ?? "none"}`,
              typeof imageDigest === "string" && imageDigest ? `— image=${imageDigest}` : "",
              `(${vulns.length} total)`].filter(Boolean).join(" "),
    iocs: _hashIocs(obj),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAnchoreJson",
  };
}

// JFrog Artifactory audit JSON
//   { "timestamp": "...", "subject": "...", "action": "downloaded", "user": "svc-deploy", "address": "10.0.0.1", "repo": "npm-local" }
export function parseJFrogArtifactoryJson(obj: any): NormalizedLog | null {
  // Artifactory's access log names the artifact `repo_path` and the operation
  // `event_type`/`event_name`; only the subject/action spellings were read, so
  // a DENIED anonymous pull against a production Docker repository — a 403 on
  // docker-prod — failed the gate and was stored unparsed.
  const subject = obj?.subject ?? obj?.repo_path ?? obj?.repoPath;
  const action = obj?.action ?? obj?.event_type ?? obj?.event_name;
  const user = obj?.user ?? obj?.username;
  const address = obj?.address ?? obj?.ip ?? obj?.client_ip;
  const repo = obj?.repo ?? obj?.repository
    ?? (typeof obj?.repo_path === "string" ? String(obj.repo_path).split("/")[0] : undefined);
  if (!subject || !action) return null;
  if (!user && !repo) return null;
  // rspamd verdicts also carry subject/action/user — but with a symbols map
  // and required_score no artifact record has. Declining keeps a PHISHING
  // reject from rendering as "Artifactory: reject".
  if (obj?.symbols !== undefined || obj?.required_score !== undefined) return null;
  // A DENIED pull and a 403 are refusals — the exact records worth alerting on
  // in a registry — and neither word was in this list.
  const isRisky = /delete|override|overwrite|deploy.*malicious|blocked|denied|deny|unauthori[sz]ed/i.test(String(action))
    || Number(obj?.response_code ?? obj?.status) === 403 || Number(obj?.response_code ?? obj?.status) === 401;
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "jfrog-artifactory",
    level: isRisky ? "warn" : "info",
    category: "system",
    message: `Artifactory: ${action} on ${subject} user=${user ?? "?"} repo=${repo ?? "?"} from=${address ?? "?"}`,
    user: safeUser(user),
    sourceIp: safeIp(address),
    action: action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseJFrogArtifactoryJson",
  };
}

// Sonatype Nexus Lifecycle (IQ Server) JSON
//   { "applicationId": "...", "stage": "build", "policyName": "...", "componentName": "...", "threatLevel": 8, "policyAction": "fail" }
export function parseSonatypeLifecycleJson(obj: any): NormalizedLog | null {
  const appId = obj?.applicationId ?? obj?.application_id;
  const stage = obj?.stage;
  const policyName = obj?.policyName ?? obj?.policy_name;
  const componentName = obj?.componentName ?? obj?.component_name ?? obj?.displayName;
  const threatLevel = obj?.threatLevel ?? obj?.threat_level;
  const policyAction = obj?.policyAction ?? obj?.policy_action;
  if (!appId || !policyName) return null;
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "sonatype-lifecycle",
    level: (threatLevel ?? 0) >= 8 ? "error" : (threatLevel ?? 0) >= 4 ? "warn" : "info",
    category: "vulnerability",
    // Every optional field used to render as `key=?` when absent. A key
    // asserted with no value is not a smaller message, it is a false one: it
    // matches a `component=`/`action=` message search and reads to an analyst
    // as a failed extraction rather than a field the build event never had.
    message: [
      `Sonatype Lifecycle: policy="${policyName}"`,
      `app=${appId}`,
      stage ? `stage=${stage}` : "",
      componentName ? `component=${componentName}` : "",
      threatLevel !== undefined && threatLevel !== null ? `threatLevel=${threatLevel}` : "",
      policyAction ? `action=${policyAction}` : "",
    ].filter(Boolean).join(" "),
    // policyAction is the verdict this build got — fail/warn/none. It is the
    // one column a "which builds were blocked" query reads, and it was
    // reachable only by regexing the message.
    action: policyAction ? String(policyAction) : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSonatypeLifecycleJson",
  };
}

// Skyhigh Security (McAfee MVISION Cloud) CASB JSON
//   { "timestamp": "...", "type": "threat", "service": "Office365", "user": "...", "severity": "high", "policy_name": "...", "action": "block" }
export function parseSkyhighSecurityJson(obj: any): NormalizedLog | null {
  const evtType = obj?.type ?? obj?.event_type;
  // `?? obj.app` used to be here, and `app` is every CASB's spelling, not
  // Skyhigh's. Combined with the `user`-only fallback below, the gate read as
  // "any JSON with a type, an app and a user" — which is most cloud telemetry
  // there is. A Netskope DLP alert matched it and was reported as coming from
  // Skyhigh Security: not a missing field but a wrong vendor stated as fact,
  // on a record whose own product was identifiable from its own field names.
  // `service` / `cloud_service` are the spellings this parser's documented
  // shape uses, and a policy name is required alongside them.
  const service = obj?.service ?? obj?.cloud_service;
  const user = obj?.user ?? obj?.user_name;
  const severity = obj?.severity;
  const policyName = obj?.policy_name ?? obj?.policyName;
  const action = obj?.action;
  if (!evtType || !service) return null;
  if (!policyName) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "skyhigh-security",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "cloud_security",
    // A `?` is not a value. The message rendered `policy="?"` and `action=?`
    // for anything the record did not carry, so an absent field arrived looking
    // like a policy literally named "?" — a string an analyst can search for
    // and a rule can match. Name only what is there.
    message: [`Skyhigh: ${evtType} on ${service}`,
              user ? `user=${user}` : "",
              policyName ? `policy="${policyName}"` : "",
              action ? `action=${action}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    // The source address was never read at all, on a CASB record whose whole
    // purpose is to say where the access came from.
    sourceIp: safeIp(obj?.src_ip ?? obj?.srcip ?? obj?.source_ip ?? obj?.client_ip),
    action: action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSkyhighSecurityJson",
  };
}

// Kubeaudit Kubernetes security scan JSON
//   { "AuditResultName": "AllowPrivilegeEscalation", "ResourceKind": "Deployment", "ResourceName": "webapp", "Namespace": "prod", "Severity": "warn" }
export function parseKubeauditJson(obj: any): NormalizedLog | null {
  const auditResult = obj?.AuditResultName ?? obj?.audit_result;
  const resKind = obj?.ResourceKind ?? obj?.resource_kind;
  const resName = obj?.ResourceName ?? obj?.resource_name;
  const namespace = obj?.Namespace ?? obj?.namespace;
  const severity = obj?.Severity ?? obj?.severity;
  if (!auditResult && !resKind) return null;
  if (!resName && !namespace) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    error: "error", warn: "warn", info: "info",
  };
  return {
    timestamp: new Date(),
    source: "kubeaudit",
    level: sevMap[(severity ?? "warn").toLowerCase()] ?? "warn",
    category: "vulnerability",
    // The guard admits a record with a kind but no name (or the reverse), and
    // namespace is optional for cluster-scoped objects — each of those used to
    // render as a literal `?`, so "on ? ? in namespace=?" claimed three
    // extractions that were never in the record.
    message: [
      `Kubeaudit: ${auditResult ?? "finding"}`,
      resKind || resName ? `on ${[resKind, resName].filter(Boolean).join(" ")}` : "",
      namespace ? `in namespace=${namespace}` : "",
    ].filter(Boolean).join(" "),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseKubeauditJson",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 40 JSON parsers — HIDS, Runtime Security, Cloud WAF, Compliance ───────

// Tracee eBPF runtime security JSON
//   { "timestamp": "...", "processName": "...", "eventName": "ptrace", "argsNum": 4, "hostName": "...", "containerId": "...", "severity": 3 }
export function parseTraceeJson(obj: any): NormalizedLog | null {
  const eventName = obj?.eventName ?? obj?.event_name;
  const processName = obj?.processName ?? obj?.process_name;
  const hostName = obj?.hostName ?? obj?.hostname;
  if (!eventName || !processName) return null;
  if (!obj?.containerId && !obj?.container_id && !obj?.argsNum && obj?.argsNum !== 0) return null;
  const severity = obj?.severity ?? 1;
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "tracee",
    level: severity >= 3 ? "error" : severity >= 2 ? "warn" : "info",
    category: "security",
    message: `Tracee: ${eventName} by ${processName} on ${hostName ?? "?"}${obj?.containerId ? " container=" + obj.containerId : ""}`,
    hostname: hostName,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseTraceeJson",
  };
}

// Tetragon (Cilium) eBPF runtime security JSON
//   { "process_exec": { "process": { "binary": "...", "pid": 123 } }, "node_name": "...", "time": "..." }
export function parseTetragonJson(obj: any): NormalizedLog | null {
  const execEvt = obj?.process_exec ?? obj?.process_kprobe ?? obj?.process_exit ?? obj?.process_loader;
  const node = obj?.node_name ?? obj?.nodeName;
  if (!execEvt || !node) return null;
  const proc = execEvt?.process ?? execEvt?.parent;
  const binary = proc?.binary ?? proc?.arguments?.[0];
  const pid = proc?.pid;
  const funcName = obj?.process_kprobe?.function_name;
  const evtType = Object.keys(obj).find(k => k.startsWith("process_")) ?? "process_event";
  return {
    timestamp: obj?.time ? vendorTime(obj.time) : new Date(),
    source: "tetragon",
    level: evtType === "process_kprobe" ? "warn" : "info",
    category: "security",
    message: `Tetragon: ${evtType}${funcName ? " func=" + funcName : ""} binary=${binary ?? "?"} pid=${pid ?? "?"} node=${node}`,
    hostname: node,
    // The executed binary, its arguments and the pod were rendered into the
    // message and set as no field. `arguments` is where a stage-2 fetch shows
    // up ("http://203.0.113.200:8080/stage2.sh"); the address in it is a
    // DESTINATION — the workload reached out to it — so it is filed as one
    // rather than inverted into sourceIp. Stump Industries, LLC
    destinationIp: _psScriptCallbackIp(typeof proc?.arguments === "string" ? proc.arguments : undefined),
    user: safeUser(proc?.pod?.workload),
    application: typeof proc?.pod?.container?.image?.name === "string"
      ? proc.pod.container.image.name : undefined,
    fields: _tetragonFields(proc, binary, pid),
    iocs: _hashIocs(obj),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseTetragonJson",
  };
}

// Elastic Auditbeat JSON
//   { "event": { "module": "auditd", "category": ["authentication"], "type": ["start"], "outcome": "failure" }, "user": { "name": "..." }, "source": { "ip": "..." } }
export function parseAuditbeatJson(obj: any): NormalizedLog | null {
  const evtModule = obj?.event?.module;
  const evtCategory = obj?.event?.category;
  const evtOutcome = obj?.event?.outcome;
  if (evtModule !== "auditd" && evtModule !== "file_integrity" && evtModule !== "system") return null;
  const userName = obj?.user?.name ?? obj?.user?.effective?.name;
  const srcIp = obj?.source?.ip ?? obj?.network?.src_ip;
  const fileName = obj?.file?.path ?? obj?.process?.executable;
  const categories = Array.isArray(evtCategory) ? evtCategory.join(",") : evtCategory;
  return {
    timestamp: obj?.["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "auditbeat",
    level: evtOutcome === "failure" ? "error" : evtOutcome === "success" ? "info" : "warn",
    category: "security",
    message: `Auditbeat (${evtModule}): ${categories ?? "event"} outcome=${evtOutcome ?? "?"} user=${userName ?? "?"} file=${fileName ?? srcIp ?? "?"}`,
    user: safeUser(userName),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAuditbeatJson",
  };
}

// OpenSCAP compliance scan JSON
//   { "scan-result": { "profile": "xccdf_...", "score": 72, "pass": 80, "fail": 20, "hostname": "..." } }
export function parseOpenSCAPJson(obj: any): NormalizedLog | null {
  const scanResult = obj?.["scan-result"] ?? obj?.scanResult ?? obj?.report;
  if (!scanResult) return null;
  const profile = scanResult?.profile ?? scanResult?.profileId;
  const score = scanResult?.score ?? scanResult?.score_percent;
  const hostname = scanResult?.hostname ?? scanResult?.target;
  const fail = scanResult?.fail ?? scanResult?.failed ?? scanResult?.rule_result_fail;
  if (!profile && !score) return null;
  // A STIG report that carries only counts — no `score` — scored `info` no matter
  // how many rules failed, because the level was derived from the score alone and
  // an absent score defaulted to a perfect 100. A scan with 41 failed rules and a
  // high-severity failure among them was filed as routine.
  const nScore = score === undefined || score === null || score === "" ? undefined : Number(score);
  const nFail = typeof fail === "number" ? fail : /^\d+$/.test(String(fail ?? "")) ? Number(fail) : undefined;
  const worst = String(scanResult?.severity_of_highest_failure ?? scanResult?.highest_severity ?? "").toLowerCase();
  const level: "error" | "warn" | "info" =
      (nScore !== undefined && Number.isFinite(nScore) && nScore < 60) ? "error"
    : (/high|critical/.test(worst) && (nFail ?? 0) > 0) ? "error"
    : (nScore !== undefined && Number.isFinite(nScore) && nScore < 80) ? "warn"
    : (nFail !== undefined && nFail > 0) ? "warn"
    : "info";
  const extras: Record<string, string> = {};
  if (nFail !== undefined) extras.rulesFailed = String(nFail);
  if (scanResult?.pass !== undefined) extras.rulesPassed = String(scanResult.pass);
  if (worst) extras.highestFailureSeverity = worst;
  if (profile) extras.scapProfile = String(profile);
  if (scanResult?.benchmark) extras.scapBenchmark = String(scanResult.benchmark);
  return {
    timestamp: scanResult?.start_time ? vendorTime(scanResult.start_time) : new Date(),
    source: "openscap",
    level,
    category: "compliance",
    message: `OpenSCAP: ${profile ?? "scan"} score=${score ?? "?"}% fail=${fail ?? "?"}${worst ? ` worst=${worst}` : ""} host=${hostname ?? "?"}`,
    hostname: hostname,
    // A benchmark run either passed the host or it did not. Without a verdict no
    // outcome filter could separate a clean scan from a failing one.
    // NO action. This is a compliance scan; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    fields: Object.keys(extras).length ? extras : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseOpenSCAPJson",
  };
}

// Wallarm WAF JSON
//   { "time": "...", "type": "sqli", "clientip": "1.2.3.4", "target": "https://...", "action": "block", "response_code": 403 }
export function parseWallarmJson(obj: any): NormalizedLog | null {
  const type = obj?.type ?? obj?.attack_type;
  const clientIp = obj?.clientip ?? obj?.client_ip ?? obj?.ip;
  const target = obj?.target ?? obj?.uri ?? obj?.url;
  const action = obj?.action ?? obj?.block_flag;
  if (!type || (!clientIp && !target)) return null;
  // Wallarm-distinctive fields — without them {type, url, timestamp} is a
  // generic web log, not a Wallarm WAF event.
  if (obj?.attack_type === undefined && obj?.block_flag === undefined) return null;
  if (!obj?.time && !obj?.timestamp && !obj?.response_code) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    sqli: "error", xss: "error", rce: "error", lfi: "warn", ssrf: "warn", traversal: "warn",
  };
  return {
    timestamp: obj?.time ? vendorTime(obj.time) : new Date(),
    source: "wallarm",
    level: sevMap[type?.toLowerCase()] ?? "warn",
    category: "network",
    message: `Wallarm: ${type} attack from ${clientIp ?? "?"} target=${target ?? "?"} action=${action ?? "?"}`,
    sourceIp: safeIp(clientIp),
    action: String(action),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseWallarmJson",
  };
}

// Signal Sciences / Fastly NGWAF JSON
//   { "ServerHostname": "...", "Timestamp": "...", "Type": "BLOCK", "RemoteCountryCode": "US", "RemoteAddr": "1.2.3.4:...", "Tags": [{"Type": "SQLI"}], "Path": "/api/..." }
export function parseSignalSciencesJson(obj: any): NormalizedLog | null {
  const type = obj?.Type ?? obj?.type;
  const remoteAddr = obj?.RemoteAddr ?? obj?.remote_addr ?? obj?.RemoteIP;
  const hostname = obj?.ServerHostname ?? obj?.server_hostname ?? obj?.Hostname;
  const path = obj?.Path ?? obj?.path ?? obj?.Uri;
  const tags = obj?.Tags ?? obj?.tags;
  if (!type || !remoteAddr || !hostname) return null;
  const tagNames = Array.isArray(tags) ? tags.map((t: any) => t.Type ?? t.type ?? t).join(",") : String(tags ?? "");
  const srcIp = remoteAddr.split(":")[0];
  return {
    timestamp: obj?.Timestamp ? vendorTime(obj.Timestamp) : new Date(),
    source: "signal-sciences",
    level: type === "BLOCK" ? "warn" : "info",
    category: "network",
    message: `Signal Sciences: ${type} from ${srcIp ?? "?"} path=${path ?? "?"} tags=${tagNames || "none"} host=${hostname}`,
    sourceIp: safeIp(srcIp),
    hostname: hostname,
    action: type?.toLowerCase(),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSignalSciencesJson",
  };
}

// Grafana OnCall webhook JSON
//   { "alert_uid": "...", "title": "...", "message": "...", "state": "firing", "link_to_upstream_details": "..." }
export function parseGrafanaOnCallJson(obj: any): NormalizedLog | null {
  const alertUid = obj?.alert_uid ?? obj?.alertUid;
  const title = obj?.title ?? obj?.name;
  const state = obj?.state ?? obj?.status;
  const message = obj?.message ?? obj?.description;
  // (title + status) catches generic test/build/job JSON. Require an
  // alert_uid OR an OnCall-distinctive link/grafana marker.
  if (!alertUid && !obj?.link_to_upstream_details && !obj?.oncall_webhook && obj?.source !== 'grafana-oncall' && !obj?.grafana) return null;
  if (!alertUid && !title) return null;
  if (!state && !obj?.link_to_upstream_details) return null;
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "grafana-oncall",
    level: state === "firing" ? "error" : state === "resolved" ? "info" : "warn",
    category: "alert",
    message: `Grafana OnCall: ${title ?? alertUid} state=${state ?? "?"} — ${message ?? ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGrafanaOnCallJson",
  };
}

// OpenSearch Security audit JSON
//   { "audit_cluster_name": "...", "audit_node_name": "...", "audit_category": "FAILED_LOGIN", "audit_request_remote_address": "1.2.3.4", "audit_request_effective_user": "admin" }
export function parseOpenSearchSecurityJson(obj: any): NormalizedLog | null {
  const category = obj?.audit_category ?? obj?.auditCategory;
  const clusterName = obj?.audit_cluster_name ?? obj?.audit_node_name;
  const user = obj?.audit_request_effective_user ?? obj?.audit_request_initiating_user;
  const remoteAddr = obj?.audit_request_remote_address;
  if (!category || !clusterName) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    FAILED_LOGIN: "error", MISSING_PRIVILEGES: "error", AUTHENTICATED: "info",
    GRANTED_PRIVILEGES: "info", INDEX_EVENT: "info", OPENDISTRO_SECURITY_INDEX_ATTEMPT: "warn",
  };
  return {
    timestamp: obj?.["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "opensearch-security",
    level: sevMap[category] ?? "warn",
    category: "security",
    message: `OpenSearch Security: ${category} user=${user ?? "?"} cluster=${clusterName} from=${remoteAddr ?? "?"}`,
    user: safeUser(user),
    sourceIp: safeIp(remoteAddr),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseOpenSearchSecurityJson",
  };
}

// Thales CipherTrust Manager (formerly Gemalto/SafeNet) JSON
//   { "id": "...", "type": "key_created", "time": "...", "client_info": { "client_ip": "..." }, "user": "admin", "affected_key": "..." }
export function parseThalesCipherTrustJson(obj: any): NormalizedLog | null {
  const evtType = obj?.type ?? obj?.event_type ?? obj?.operation;
  const keyId = obj?.affected_key ?? obj?.key_id ?? obj?.resource_id;
  const clientIp = obj?.client_info?.client_ip ?? obj?.client_ip;
  const user = obj?.user ?? obj?.initiating_user;
  // Key/resource identity or the client_info envelope is what makes this Thales
  // CipherTrust; a bare `user` made {type, user, id} match generically.
  if (!evtType || (!keyId && !obj?.client_info)) return null;
  if (!obj?.id && !obj?.time && !obj?.timestamp) return null;
  const isRisky = /delete|revoke|export|unauthorized|fail/i.test(evtType);
  return {
    timestamp: obj?.time ? vendorTime(obj.time) : obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "thales-ciphertrust",
    level: isRisky ? "warn" : "info",
    category: "security",
    message: `CipherTrust: ${evtType} key=${keyId ?? "?"} user=${user ?? "?"} from=${clientIp ?? "?"}`,
    user: safeUser(user),
    sourceIp: safeIp(clientIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseThalesCipherTrustJson",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 39 JSON parsers — DAST/Secrets Scanners, Backup Platforms, DDoS ───────

// Invicti (formerly Netsparker) JSON report
//   { "Vulnerabilities": [{ "Name": "...", "Severity": "High", "Url": "...", "CvssScore": 8.5 }] }
export function parseInvictiJson(obj: any): NormalizedLog | null {
  const vulns = obj?.Vulnerabilities ?? obj?.vulnerabilities;
  // ScanProfile / scan_profile is Invicti's own wrapper — generic Target
  // alone matches Trivy and many other scanner outputs. Require the
  // Invicti-specific marker.
  if (!Array.isArray(vulns)) return null;
  if (!obj?.ScanProfile && !obj?.scanProfile && !obj?.ScanType && !obj?.scan_type && !obj?.Netsparker && !obj?.netsparker) return null;
  const vuln = vulns[0] ?? {};
  const name = vuln.Name ?? vuln.name;
  const severity = vuln.Severity ?? vuln.severity;
  const url = vuln.Url ?? vuln.url;
  const cvss = vuln.CvssScore ?? vuln.cvssScore;
  const target = obj.Target ?? obj.target ?? obj.ScanProfile?.TargetUri ?? url;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: new Date(),
    source: "invicti",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "vulnerability",
    message: `Invicti: ${name ?? "finding"} at ${url ?? target ?? "unknown"} (CVSS: ${cvss ?? "N/A"}) — ${vulns.length} total`,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseInvictiJson",
  };
}

// Nuclei JSON output
//   { "template-id": "...", "type": "...", "severity": "high", "matched-at": "https://...", "info": { "name": "..." } }
export function parseNucleiJson(obj: any): NormalizedLog | null {
  const templateId = obj?.["template-id"] ?? obj?.templateId;
  const severity = obj?.info?.severity ?? obj?.severity;
  const matched = obj?.["matched-at"] ?? obj?.matchedAt;
  const host = obj?.host ?? obj?.ip;
  if (!templateId) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info", info: "info", unknown: "info",
  };
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "nuclei",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "vulnerability",
    message: `Nuclei: ${obj?.info?.name ?? templateId} [${severity ?? "?"}] matched ${matched ?? host ?? "target"}`,
    // `host` is the NAME and `ip`/`port` are the address it resolved to —
    // separate fields in Nuclei's JSONL, and only the name was read. A critical
    // Log4Shell finding therefore could not be joined against any network
    // record. Nuclei emits `port` as a string. Stump Industries, LLC
    hostname: host,
    destinationIp: safeIp(obj?.ip),
    port: safePort(obj?.port),
    // NO sourceIp. The scanned host's address is already in `destinationIp`
    // three lines above, and it was ALSO being written here — so every Nuclei
    // finding claimed the host had connected to itself. A scan finding names
    // one host: the asset the finding is about. There is no second party, and
    // inventing one gives every rule that groups by source->destination a pair
    // that never existed and every "internal talking to external" view a
    // self-loop. `nmap-text`, the sibling scanner parser, has always set only
    // `destinationIp`; this now matches it.
    rawLine: JSON.stringify(obj),
    parserUsed: "parseNucleiJson",
  };
}

// Bandit Python SAST JSON
//   { "results": [{ "test_id": "B105", "test_name": "...", "issue_severity": "HIGH", "filename": "...", "line_number": 42 }] }
export function parseBanditJson(obj: any): NormalizedLog | null {
  const results = obj?.results;
  if (!Array.isArray(results) || !obj?.metrics) return null;
  const issue = results[0] ?? {};
  const testId = issue.test_id;
  const severity = issue.issue_severity ?? issue.severity;
  const filename = issue.filename;
  const lineNo = issue.line_number;
  const testName = issue.test_name;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: new Date(),
    source: "bandit",
    level: sevMap[severity ?? "LOW"] ?? "info",
    category: "vulnerability",
    message: `Bandit: ${testId ?? ""} ${testName ?? "finding"} in ${filename ?? "?"}:${lineNo ?? "?"} — ${results.length} total issues`,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseBanditJson",
  };
}

// Brakeman Ruby/Rails SAST JSON
//   { "scan_info": { "app_path": "..." }, "warnings": [{ "warning_type": "...", "confidence": "High", "file": "...", "line": 10 }] }
export function parseBrakemanJson(obj: any): NormalizedLog | null {
  const warnings = obj?.warnings;
  const scanInfo = obj?.scan_info;
  if (!Array.isArray(warnings) || !scanInfo) return null;
  const warn = warnings[0] ?? {};
  const warnType = warn.warning_type;
  const confidence = warn.confidence;
  const file = warn.file;
  const line = warn.line;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    High: "error", Medium: "warn", Low: "info", Weak: "info",
  };
  return {
    timestamp: new Date(),
    source: "brakeman",
    level: sevMap[confidence ?? "Medium"] ?? "warn",
    category: "vulnerability",
    message: `Brakeman: ${warnType ?? "warning"} in ${file ?? "?"}:${line ?? "?"} — ${warnings.length} total warnings`,
    // The scanned application is the dimension every AppSec report groups by,
    // and it was set as no field. No IP is emitted: a Brakeman warning quotes
    // SOURCE CODE, and a dotted-quad appearing in a Ruby string literal is not
    // an observed connection. Stump Industries, LLC
    action: warnType ? String(warnType) : "warning",
    application: typeof scanInfo.app_path === "string" ? scanInfo.app_path : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseBrakemanJson",
  };
}

// TruffleHog secrets scanner JSON
//   { "SourceMetadata": { "Data": { "Git": { "repository": "...", "branch": "..." } } }, "DetectorName": "...", "Verified": true }
export function parseTruffleHogJson(obj: any): NormalizedLog | null {
  const detector = obj?.DetectorName ?? obj?.detectorName ?? obj?.detector_name;
  const verified = obj?.Verified ?? obj?.verified;
  const raw = obj?.RawV2 ?? obj?.Raw ?? obj?.raw;
  if (!detector) return null;
  const gitData = obj?.SourceMetadata?.Data?.Git ?? obj?.sourceMetadata?.data?.git;
  const repo = gitData?.repository ?? obj?.repository;
  const branch = gitData?.branch ?? obj?.branch;
  const commit = gitData?.commit ?? obj?.commit;
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "trufflehog",
    level: verified ? "error" : "warn",
    category: "vulnerability",
    message: `TruffleHog: ${detector} secret found${verified ? " (verified)" : " (unverified)"} in ${repo ?? "repo"}${branch ? " branch=" + branch : ""}${commit ? " commit=" + commit.slice(0, 8) : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseTruffleHogJson",
  };
}

// NetScout / Arbor Sightline DDoS JSON
//   { "alert": { "id": "...", "type": "dos_host_detection", "importance": 5, "severity": "high", "start": "...", "source_ip": "..." } }
export function parseNetScoutArborJson(obj: any): NormalizedLog | null {
  // Without the NetScout wrapper, (alert_id, severity) matches Orca /
  // generic SaaS-alert JSON. Demand a NetScout-distinctive field:
  // the Arbor 'importance' rating, bandwidth, attacker/target, or an
  // explicit alert wrapper.
  const alert = obj?.alert ?? obj?.Alert ?? obj;
  const alertId = alert?.id ?? alert?.alertId ?? alert?.alert_id;
  const alertType = alert?.type ?? alert?.alert_type;
  if (!alertId && !alertType) return null;
  if (alert?.importance === undefined && alert?.bandwidth === undefined
      && alert?.attacker === undefined && alert?.target === undefined
      && !alert?.source_ip && !alert?.target_ip
      && obj?.vendor !== 'netscout' && obj?.source !== 'netscout-arbor' && !obj?.arbor) {
    return null;
  }
  if (!alert?.importance && !alert?.severity && !alert?.bandwidth) return null;
  // The Sightline/Arbor alert API names the victim `host_address` and the
  // rate `max_impact_bps`; only the source_ip/target_ip/bandwidth spellings
  // were read, so a host DoS detection rendered as "id=undefined src=? dst=?" —
  // no alert id, no victim, no volume, which is the whole record.
  const srcIp = alert?.source_ip ?? alert?.sourceIp ?? alert?.attacker;
  const dstIp = alert?.target_ip ?? alert?.targetIp ?? alert?.target ?? alert?.host_address;
  const bw = alert?.bandwidth ?? alert?.bandwidth_bps ?? alert?.max_impact_bps;
  const severity = alert?.severity ?? (alert?.importance >= 4 ? "high" : "medium");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: alert?.start ? vendorTime(alert.start) : new Date(),
    source: "netscout-arbor",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "network",
    message: [`NetScout: ${alertType ?? "DDoS alert"}`,
              alertId !== undefined && alertId !== null ? `id=${alertId}` : "",
              srcIp ? `src=${srcIp}` : "", dstIp ? `dst=${dstIp}` : "",
              bw ? `bw=${bw}` : "",
              Array.isArray(alert?.misuse_types) && alert.misuse_types.length
                ? `misuse=${alert.misuse_types.slice(0, 3).join(",")}` : "",
              alert?.managed_object ? `object=${alert.managed_object}` : "",
              alert?.mitigation_status ? `mitigation=${alert.mitigation_status}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseNetScoutArborJson",
  };
}

// Acronis Cyber Protect JSON event
//   { "event_type": "backup_completed", "machine_name": "...", "status": "succeeded", "plan_name": "...", "backup_size": 1234567 }
export function parseAcronisJson(obj: any): NormalizedLog | null {
  const eventType = obj?.event_type ?? obj?.eventType ?? obj?.type;
  const machine = obj?.machine_name ?? obj?.machineName ?? obj?.host;
  const status = obj?.status ?? obj?.result;
  if (!eventType || !(machine || status)) return null;
  if (!obj?.plan_name && !obj?.planName && !obj?.backup_size && !obj?.task_id) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    failed: "error", error: "error", warning: "warn", succeeded: "info", success: "info", completed: "info",
  };
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "acronis",
    level: sevMap[String(status ?? "").toLowerCase()] ?? "info",
    category: "system",
    message: `Acronis: ${eventType} status=${status ?? "?"} machine=${machine ?? "?"} plan=${obj?.plan_name ?? obj?.planName ?? "?"}`,
    hostname: machine,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAcronisJson",
  };
}

// Datto RMM / BCDR JSON alert
//   { "alertType": "backup_failure", "deviceName": "...", "siteName": "...", "severity": "critical", "description": "...", "timestamp": "..." }
export function parseDattoJson(obj: any): NormalizedLog | null {
  // Datto-specific keys only. Generic obj.type / obj.description matches
  // Auth0 and most other JSON event shapes, so leaving those in the gate
  // makes Datto a free-for-all.
  const alertType = obj?.alertType ?? obj?.alert_type;
  const device = obj?.deviceName ?? obj?.device_name;
  const site = obj?.siteName ?? obj?.site_name;
  const severity = obj?.severity ?? obj?.priority;
  const desc = obj?.description ?? obj?.message;
  // Datto always carries deviceName / siteName (its asset namespace)
  // AND an alertType + severity/description. Bare deviceName matches
  // any device-management JSON, so require the full Datto envelope.
  // `siteName` + `alertType` is not a Datto envelope — Claroty, Nozomi, Armis and
  // most OT/ICS platforms name a site and an alert type too. A Claroty
  // unauthorized-PLC-configuration-change alert was filed as Datto, an MSP backup
  // product. Require Datto's own asset namespace (deviceName), not the site alone.
  // `deviceName` + `alertType` is the shape of every device-monitoring product,
  // so this claimed an Asimily medical-device alert once the NetWitness gate
  // stopped taking it — the same record, one parser further down. Datto RMM
  // identifies itself; require that.
  if (!device) return null;
  if (!alertType) return null;
  // Requiring a Datto marker was too strict: the product's own alerts carry
  // none (an "Agent Offline" record is alertType + deviceName + siteName and
  // nothing else). Defer on a COMPETING vendor's marker instead — that stops an
  // Asimily medical-device alert from landing here without breaking the records
  // Datto actually sends.
  if (obj?.asimily || obj?.armis || obj?.ordr || obj?.medigate || obj?.claroty
      || obj?.nozomi || obj?.mds_score !== undefined
      || /^(?:asimily|armis|ordr|medigate|claroty|nozomi)$/i.test(String(obj?.vendor ?? ""))) return null;
  if (!severity && !desc) return null;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info", info: "info",
  };
  return {
    timestamp: obj?.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "datto",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "system",
    message: `Datto: ${alertType ?? "alert"} device=${device ?? "?"} site=${site ?? "?"}${desc ? " — " + desc : ""}`,
    hostname: device,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseDattoJson",
  };
}

// GoSec Go SAST JSON
//   { "Issues": [{ "rule_id": "G101", "details": "...", "severity": "HIGH", "confidence": "LOW", "file": "...", "line": "42" }] }
export function parseGoSecJson(obj: any): NormalizedLog | null {
  const issues = obj?.Issues ?? obj?.issues;
  if (!Array.isArray(issues)) return null;
  const stats = obj?.Stats ?? obj?.stats;
  if (!stats && issues.length === 0) return null;
  // gosec's gate is a strict SUPERSET of JFrog Xray's, and gosec is dispatched
  // first — so every Xray violation was reported as a Go static-analysis
  // finding and parseJFrogXrayJson was unreachable for every possible input.
  // gosec reports on Go SOURCE; it has no concept of a registry artifact.
  if (obj?.artifacts && !stats && !issues[0]?.rule_id && !issues[0]?.ruleId) return null;
  const issue = issues[0] ?? {};
  const ruleId = issue.rule_id ?? issue.ruleId;
  const details = issue.details;
  const severity = issue.severity;
  const file = issue.file;
  const line = issue.line;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: new Date(),
    source: "gosec",
    level: sevMap[severity ?? "MEDIUM"] ?? "warn",
    category: "vulnerability",
    message: `GoSec: ${ruleId ?? "issue"} — ${details ?? "finding"} in ${file ?? "?"}:${line ?? "?"} (${issues.length} total)`,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGoSecJson",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 37 JSON parsers — Incident Mgmt, AIOps, Network Traffic, SAST ────────

// OpsGenie JSON webhook alert
//   { "alert": { "alertId": "...", "alias": "...", "message": "...", "priority": "P2", "source": "...", "status": "open" } }
export function parseOpsGenieJson(obj: any): NormalizedLog | null {
  const alert = obj?.alert ?? obj;
  // {alertId, status} alone is a GENERIC alert shape — MCAS and other cloud
  // security alerts carry exactly those fields and were stolen here. Require
  // an OpsGenie-distinctive signal: the webhook's `alert` wrapper, an
  // alias/tinyId, or a P1–P5 priority string.
  const opsgenieish = obj?.alert != null || alert?.alias != null || alert?.tinyId != null
    || /^P[1-5]$/i.test(String(alert?.priority ?? ""));
  if (!opsgenieish) return null;
  if (!alert?.alertId && !alert?.alias) return null;
  if (!alert?.priority && !alert?.status) return null;
  const message = String(alert.message ?? "");
  const priority = String(alert.priority ?? "").toUpperCase();
  const status = String(alert.status ?? "");
  const source = String(alert.source ?? alert.integrationName ?? "");
  const alertId = String(alert.alertId ?? "");
  const action = String(obj.action ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    P1: "error", P2: "error", P3: "warn", P4: "info", P5: "info",
  };
  return {
    timestamp: vendorTime(alert.createdAt ?? obj.timestamp ?? Date.now()),
    source: "opsgenie",
    level: sevMap[priority] ?? "info",
    category: "incident_management",
    message: `OpsGenie${action ? ` ${action}` : ""}: [${priority}] ${message || alertId} — ${status}${source ? ` (${source})` : ""}`,
    // `action` ("Create" | "Acknowledge" | "Close" | "AddNote") is read into a
    // local above and discarded. It is the entire lifecycle of the alert:
    // without it you cannot measure time-to-acknowledge, which is the number an
    // incident-management feed exists to produce. Stump Industries, LLC
    action: action || undefined,
    application: source || undefined,
    user: safeUser(alert.username ?? alert.owner ?? obj.username),
    rawLine: JSON.stringify(obj),
    parserUsed: "opsgenie-json",
  };
}

// Splunk On-Call (formerly VictorOps) JSON alert
//   { "message_type": "CRITICAL|WARNING|INFO", "entity_id": "...", "entity_display_name": "...",
//     "state_message": "...", "monitoring_tool": "...", "routing_key": "..." }
export function parseVictorOpsJson(obj: any): NormalizedLog | null {
  if (!obj?.message_type && !obj?.entity_id) return null;
  if (!obj?.entity_display_name && !obj?.state_message) return null;
  const msgType = String(obj.message_type ?? "").toUpperCase();
  const entityName = String(obj.entity_display_name ?? obj.entity_id ?? "");
  const stateMsg = String(obj.state_message ?? "");
  const tool = String(obj.monitoring_tool ?? "");
  const routingKey = String(obj.routing_key ?? "");
  const levelMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", WARNING: "warn", INFO: "info", ACKNOWLEDGEMENT: "info", RECOVERY: "info",
  };
  return {
    timestamp: vendorTime(obj.timestamp ? obj.timestamp * 1000 : Date.now()),
    source: "splunk-oncall",
    level: levelMap[msgType] ?? "warn",
    category: "incident_management",
    message: `Splunk On-Call: [${msgType}] ${entityName}${stateMsg ? ` — ${stateMsg}` : ""}${tool ? ` (${tool})` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "victorops-json",
  };
}

// BigPanda AIOps incident JSON
//   { "incidents": [{ "id": "...", "status": "ok|critical|warning", "description": "...", "source_systems": [...],
//     "start": 1234567890, "end": null }] }
//   or single incident
export function parseBigPandaJson(obj: any): NormalizedLog | null {
  const incident = obj?.incident ?? (Array.isArray(obj?.incidents) ? obj.incidents[0] : obj);
  if (!incident?.status || !incident?.id) return null;
  if (!incident?.description && !incident?.source_systems) return null;
  const status = String(incident.status ?? "").toLowerCase();
  const description = String(incident.description ?? "");
  const id = String(incident.id ?? "");
  const sources = Array.isArray(incident.source_systems) ? incident.source_systems.join(", ") : String(incident.source_systems ?? "");
  const levelMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", warning: "warn", ok: "info", unknown: "info",
  };
  return {
    timestamp: vendorTime(incident.start ? incident.start * 1000 : Date.now()),
    source: "bigpanda",
    level: levelMap[status] ?? "info",
    category: "incident_management",
    message: `BigPanda: incident ${id} [${status}] ${description}${sources ? ` (${sources})` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "bigpanda-json",
  };
}

// Freshservice ITSM JSON webhook
//   { "freshservice_webhook": { "ticket_id": 123, "ticket_subject": "...", "ticket_priority_name": "High",
//     "ticket_status_name": "Open", "ticket_type": "...", "requester_name": "..." } }
export function parseFreshserviceJson(obj: any): NormalizedLog | null {
  const ticket = obj?.freshservice_webhook ?? obj;
  // (id, subject) matches Azure Event Grid, GitHub issues, and most
  // webhook envelopes. Demand a Freshservice-specific token.
  if (!obj?.freshservice_webhook && !ticket?.ticket_id
      && !ticket?.ticket_subject && !ticket?.ticket_priority_name
      && !ticket?.ticket_status_name && !ticket?.ticket_type
      && !ticket?.requester_name) {
    return null;
  }
  if (!ticket?.ticket_id && !ticket?.id) return null;
  if (!ticket?.ticket_subject && !ticket?.subject) return null;
  const ticketId = String(ticket.ticket_id ?? ticket.id ?? "");
  const subject = String(ticket.ticket_subject ?? ticket.subject ?? "");
  const priority = String(ticket.ticket_priority_name ?? ticket.priority?.name ?? "Medium").toUpperCase();
  const status = String(ticket.ticket_status_name ?? ticket.status?.name ?? "");
  const type = String(ticket.ticket_type ?? ticket.type ?? "");
  const requester = String(ticket.requester_name ?? ticket.requester?.name ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    URGENT: "error", CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(ticket.ticket_created_at ?? ticket.created_at ?? Date.now()),
    source: "freshservice",
    level: sevMap[priority] ?? "info",
    category: "incident_management",
    message: `Freshservice: #${ticketId} [${priority}] ${subject}${type ? ` (${type})` : ""} — ${status}`,
    user: safeUser(requester || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "freshservice-json",
  };
}

// BMC Helix ITSM JSON
//   { "Incident_Number": "INC000001", "Priority": "1-Critical", "Status": "Assigned",
//     "Summary": "...", "Assigned_Group": "...", "Submit_Date": "..." }
export function parseBMCHelixJson(obj: any): NormalizedLog | null {
  if (!obj?.Incident_Number && !obj?.Request_ID && !obj?.Problem_Number) return null;
  if (!obj?.Priority && !obj?.Summary) return null;
  const id = String(obj.Incident_Number ?? obj.Request_ID ?? obj.Problem_Number ?? "");
  const priority = String(obj.Priority ?? "").toLowerCase();
  const status = String(obj.Status ?? "");
  const summary = String(obj.Summary ?? "");
  const group = String(obj.Assigned_Group ?? "");
  const assignee = String(obj.Assignee ?? "");
  const isCritical = /1-critical|critical|emergency/i.test(priority);
  const isHigh = /2-high|high/i.test(priority);
  return {
    timestamp: vendorTime(obj.Submit_Date ?? obj.Last_Modified_Date ?? Date.now()),
    source: "bmc-helix",
    level: isCritical ? "error" : isHigh ? "warn" : "info",
    category: "incident_management",
    message: `BMC Helix: ${id} [${priority}] ${summary} — ${status}${group ? ` (${group})` : ""}`,
    user: safeUser(assignee || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "bmc-helix-json",
  };
}

// ntopng network traffic analysis JSON alert
//   { "alert_type": "...", "severity": "error|warning|notice", "src_ip": "...", "dst_ip": "...",
//     "proto": "TCP", "info": "...", "cli_host": "...", "srv_host": "..." }
export function parseNtopngJson(obj: any): NormalizedLog | null {
  // Each alternative here is a key many other parsers also read, so the gate
  // reduced to "claim any JSON carrying one of them". Require the vendor's own
  // marker alongside the generic one.
  if (!obj?.alert_entity
      && !(obj?.alert_type && (obj?.ntopng || obj?.ifid !== undefined || obj?.alert_id !== undefined || obj?.cli_ip))) return null;
  if (!obj?.severity && !obj?.score) return null;
  if (!obj?.src_ip && !obj?.cli_ip && !obj?.cli_host) return null;
  const alertType = String(obj.alert_type ?? obj.alert_name ?? "");
  const severity = String(obj.severity ?? "notice").toLowerCase();
  const srcIp = String(obj.src_ip ?? obj.cli_ip ?? "");
  const dstIp = String(obj.dst_ip ?? obj.srv_ip ?? "");
  const proto = String(obj.proto ?? obj.l4_proto ?? "");
  const info = String(obj.info ?? obj.msg ?? "");
  // The map covered only ntopng's syslog-style words. Records also state the
  // critical/high/medium/low scale, and every one of those fell to the `??
  // "info"` default — a HIGH remote-to-local insecure-protocol alert arrived
  // as informational.
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    error: "error", warning: "warn", notice: "info",
    critical: "error", high: "error", medium: "warn", low: "info", info: "info", debug: "info",
  };
  return {
    timestamp: vendorTime(obj.tstamp ?? obj.timestamp ?? Date.now()),
    source: "ntopng",
    level: sevMap[severity] ?? "info",
    category: "network_security",
    message: `ntopng: ${alertType}${srcIp ? ` from ${srcIp}` : ""}${dstIp ? ` to ${dstIp}` : ""}${proto ? ` [${proto}]` : ""}${info ? ` — ${info}` : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    destinationIp: safeIp(dstIp || undefined),
    protocol: safeProto(proto || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "ntopng-json",
  };
}

// Arkime (Moloch) PCAP session JSON
//   { "node": "...", "srcIp": "...", "dstIp": "...", "srcPort": 443, "dstPort": 65000, "protocol": 6,
//     "totBytes": 1234, "tags": [...], "threat": "...", "network.community_id": "..." }
export function parseArkimeMolochJson(obj: any): NormalizedLog | null {
  if (!obj?.srcIp && !obj?.source?.ip) return null;
  if (!obj?.dstIp && !obj?.destination?.ip) return null;
  if (!obj?.totBytes && !obj?.network?.bytes && !obj?.dstPort) return null;
  const srcIp = String(obj.srcIp ?? obj.source?.ip ?? "");
  const dstIp = String(obj.dstIp ?? obj.destination?.ip ?? "");
  const srcPort = Number(obj.srcPort ?? obj.source?.port ?? 0);
  const dstPort = Number(obj.dstPort ?? obj.destination?.port ?? 0);
  const bytes = Number(obj.totBytes ?? obj.network?.bytes ?? 0);
  const tags = Array.isArray(obj.tags) ? obj.tags : [];
  const threat = String(obj.threat ?? tags.find((t: string) => /threat|malware|c2/i.test(t)) ?? "");
  const proto = Number(obj.protocol) === 6 ? "TCP" : Number(obj.protocol) === 17 ? "UDP" : String(obj.protocol ?? "");
  return {
    timestamp: vendorTime(obj.firstPacket ?? obj.timestamp ?? Date.now()),
    source: "arkime",
    level: threat ? "warn" : "info",
    category: "network_security",
    message: `Arkime: ${srcIp}:${srcPort} → ${dstIp}:${dstPort} ${proto} ${bytes} bytes${threat ? ` [${threat}]` : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    destinationIp: safeIp(dstIp || undefined),
    port: safePort(dstPort || undefined),
    protocol: safeProto(proto || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "arkime-json",
  };
}

// Semgrep SAST JSON result
//   { "results": [{ "check_id": "...", "severity": "ERROR|WARNING|INFO", "path": "...",
//     "extra": { "message": "...", "metadata": { "cwe": "..." } } }] }
//   or single finding
export function parseSemgrepJson(obj: any): NormalizedLog | null {
  if (obj?.results && Array.isArray(obj.results)) {
    const result = obj.results[0];
    if (!result) return null;
    return parseSemgrepJson(result);
  }
  // `rule_id` is not a Semgrep field at all — Semgrep emits `check_id` — and it
  // is universal scanner vocabulary. Paired with the equally universal
  // `severity`, this gate claimed CodeQL, GitHub GHAS, Horusec, gosec, Prowler
  // and Splunk notable-event records and rendered each as "Semgrep: [HIGH] …",
  // attributing another tool's finding to Semgrep. Vulnerability management
  // dedups and reports coverage BY SCANNER, so the wrong tool name silently
  // merges unrelated findings and overstates Semgrep's reach. Accept `rule_id`
  // only inside a Semgrep-shaped record.
  if (!obj?.check_id
      && !(obj?.rule_id && (obj?.extra || obj?.semgrep || obj?.fix || obj?.paths
                            || obj?.metavars || obj?.engine_kind))) return null;
  if (!obj?.severity && !obj?.extra?.severity) return null;
  const checkId = String(obj.check_id ?? obj.rule_id ?? "");
  const severity = String(obj.severity ?? obj.extra?.severity ?? "").toUpperCase();
  const path = String(obj.path ?? obj.location?.path ?? "");
  const message = String(obj.extra?.message ?? obj.message ?? "");
  const cwe = String(obj.extra?.metadata?.cwe ?? "");
  // Semgrep's OSS scale is ERROR/WARNING/INFO, but its supply-chain and cloud
  // findings state CRITICAL/HIGH/MEDIUM/LOW, and those hit the `?? "info"`
  // default — a HIGH severity code finding arrived as informational.
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    ERROR: "error", WARNING: "warn", INFO: "info",
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info",
  };
  return {
    timestamp: vendorTime(obj.timestamp ?? Date.now()),
    source: "semgrep",
    level: sevMap[severity] ?? "info",
    category: "application_security",
    message: `Semgrep: [${severity}] ${checkId}${path ? ` in ${path}` : ""}${message ? ` — ${message.slice(0, 80)}` : ""}${cwe ? ` (${cwe})` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "semgrep-json",
  };
}

// GitLab security scan JSON (vulnerability report API)
//   { "category": "sast|dast|container_scanning|dependency_scanning", "severity": "critical|high|medium|low",
//     "name": "...", "description": "...", "location": { "file": "..." }, "identifiers": [{ "name": "...", "type": "cwe" }] }
export function parseGitLabSecurityJson(obj: any): NormalizedLog | null {
  // GitLab's security report format nests `scanner` as an OBJECT ({id, name}),
  // and carries `identifiers[]` / `location{}` as structures. A bare string
  // `scanner: "tenable"` alongside a severity and a CVE is the shape of every
  // vulnerability scanner on the market — it claimed a Tenable finding and
  // emitted "GitLab : [CRITICAL]  (CVE-2026-1234)", attributing another
  // product's scan result to GitLab with its own fields empty.
  const glScanner = obj?.scanner && typeof obj.scanner === "object" ? obj.scanner : null;
  const glShape = glScanner
    || (obj?.location && typeof obj.location === "object")
    || Array.isArray(obj?.identifiers)
    || obj?.gitlab_security || obj?.project_id || obj?.vulnerability_id;
  if (!glShape) return null;
  if (!obj?.category && !obj?.scanner) return null;
  if (!obj?.severity && !obj?.name) return null;
  if (!obj?.location && !obj?.identifiers && !obj?.cve) return null;
  const category = String(obj.category ?? obj.scanner?.id ?? "");
  const severity = String(obj.severity ?? "").toUpperCase();
  const name = String(obj.name ?? "");
  const file = String(obj.location?.file ?? obj.location?.path ?? "");
  const cve = String(obj.cve ?? obj.identifiers?.find((i: any) => i.type === "cve")?.name ?? "");
  const project = String(obj.project?.name ?? obj.project_id ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info", INFO: "info",
  };
  return {
    timestamp: vendorTime(obj.discovered_at ?? obj.created_at ?? Date.now()),
    source: "gitlab",
    level: sevMap[severity] ?? "info",
    category: "application_security",
    message: `GitLab ${category}: [${severity}] ${name}${file ? ` in ${file}` : ""}${cve ? ` (${cve})` : ""}${project ? ` — ${project}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "gitlab-security-json",
  };
}

// AWS DevOps Guru insight JSON
//   { "detail": { "insightId": "...", "insightSeverity": "HIGH", "insightStatus": "ONGOING",
//     "insightType": "REACTIVE|PROACTIVE", "resourceArn": "...", "region": "...", "accountId": "..." } }
export function parseAWSDevOpsGuru(obj: any): NormalizedLog | null {
  const detail = obj?.detail ?? obj;
  if (!detail?.insightId && !detail?.InsightId) return null;
  if (!detail?.insightSeverity && !detail?.InsightSeverity) return null;
  const insightId = String(detail.insightId ?? detail.InsightId ?? "");
  const severity = String(detail.insightSeverity ?? detail.InsightSeverity ?? "").toUpperCase();
  const status = String(detail.insightStatus ?? detail.InsightStatus ?? "");
  const type = String(detail.insightType ?? detail.InsightType ?? "");
  const resource = String(detail.resourceArn ?? detail.ResourceArn ?? "");
  const region = String(detail.region ?? detail.Region ?? "");
  const account = String(detail.accountId ?? detail.AccountId ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(obj.time ?? detail.startTime ?? Date.now()),
    source: "aws-devops-guru",
    level: sevMap[severity] ?? "info",
    category: "cloud_security",
    message: `AWS DevOps Guru: [${severity}] ${type} insight ${insightId} — ${status}${resource ? ` on ${resource}` : ""}${region ? ` in ${region}` : ""}`,
    // messageType ("NEW_INSIGHT" | "CLOSED_INSIGHT") is what distinguishes an
    // opening incident from a resolving one, and it was not even read. Without
    // it every insight looked equally live and the feed could not be closed out.
    // Stump Industries, LLC
    action: String(detail.messageType ?? detail.MessageType ?? status ?? "") || undefined,
    application: resource || type || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "aws-devops-guru-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 36 JSON parsers — Container Security, K8s, IaC, VPN, Scanners ────────

// Grype container vulnerability scanner JSON
//   { "source": { "target": { "userInput": "image:tag" } }, "matches": [{ "vulnerability": { "id": "CVE-...", "severity": "Critical" }, "artifact": { "name": "..." } }] }
export function parseGrype(obj: any): NormalizedLog | null {
  if (!obj?.matches || !Array.isArray(obj.matches)) return null;
  if (!obj?.source?.target?.userInput && !obj?.source?.type) return null;
  const image = String(obj.source?.target?.userInput ?? obj.source?.target ?? "");
  const matches = obj.matches;
  const critCount = matches.filter((m: any) => /critical/i.test(m.vulnerability?.severity ?? "")).length;
  const highCount = matches.filter((m: any) => /high/i.test(m.vulnerability?.severity ?? "")).length;
  const topMatch = matches.find((m: any) => /critical/i.test(m.vulnerability?.severity ?? "")) ?? matches[0];
  const level: "error" | "warn" | "info" = critCount > 0 ? "error" : highCount > 0 ? "warn" : "info";
  return {
    timestamp: vendorTime(obj.timestamp ?? obj.descriptor?.timestamp ?? Date.now()),
    source: "grype",
    level,
    category: "vulnerability_management",
    message: `Grype: ${image} — ${critCount} critical, ${highCount} high (${matches.length} total)${topMatch?.vulnerability?.id ? `; top: ${topMatch.vulnerability.id} in ${topMatch.artifact?.name ?? "?"}` : ""}`,
    iocs: _hashIocs(obj),
    rawLine: JSON.stringify(obj),
    parserUsed: "grype-json",
  };
}

// NeuVector container security JSON alert
//   { "category": "incident|threat|violation", "name": "...", "severity": "critical", "action": "deny",
//     "workload_name": "...", "remote_workload_name": "...", "cluster_name": "..." }
export function parseNeuVectorJson(obj: any): NormalizedLog | null {
  if (!obj?.category && !obj?.name) return null;
  if (!obj?.severity && !obj?.action) return null;
  if (!obj?.workload_name && !obj?.cluster_name) return null;
  const category = String(obj.category ?? "");
  const name = String(obj.name ?? "");
  const severity = String(obj.severity ?? "").toUpperCase();
  const action = String(obj.action ?? "");
  const workload = String(obj.workload_name ?? "");
  const cluster = String(obj.cluster_name ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(obj.reported_at ?? obj.created_at ?? Date.now()),
    source: "neuvector",
    level: sevMap[severity] ?? "warn",
    category: "container_security",
    message: `NeuVector: [${severity}] ${category} — "${name}"${workload ? ` on ${workload}` : ""}${cluster ? ` in ${cluster}` : ""}${action ? ` [${action}]` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "neuvector-json",
  };
}

// Red Hat Advanced Cluster Security (ACS) / StackRox JSON alert
//   { "alert": { "policy": { "name": "...", "severity": "HIGH_SEVERITY" }, "deployment": { "name": "...", "namespace": "..." },
//     "state": "ACTIVE" } }
export function parseStackRoxACS(obj: any): NormalizedLog | null {
  const alert = obj?.alert ?? obj;
  if (!alert?.policy?.name && !alert?.policyName) return null;
  if (!alert?.deployment && !alert?.namespace) return null;
  const policyName = String(alert.policy?.name ?? alert.policyName ?? "");
  const severity = String(alert.policy?.severity ?? alert.severity ?? "").replace(/_SEVERITY$/i, "").toUpperCase();
  const deployName = String(alert.deployment?.name ?? "");
  const namespace = String(alert.deployment?.namespace ?? alert.namespace ?? "");
  const state = String(alert.state ?? alert.lifecycleStage ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(alert.time ?? alert.firstOccurred ?? obj.timestamp ?? Date.now()),
    source: "stackrox-acs",
    level: sevMap[severity] ?? "warn",
    category: "container_security",
    message: `ACS/StackRox: [${severity}] "${policyName}"${deployName ? ` on deployment ${deployName}` : ""}${namespace ? ` in ${namespace}` : ""}${state ? ` [${state}]` : ""}`,
    // Deployment, namespace and cluster were all rendered into text and set as
    // no field, so "which cluster is violating this policy, and how often" —
    // the only question you ask of a container-security feed — needed a
    // substring search of the message. Stump Industries, LLC
    action: state || undefined,
    application: deployName ? (namespace ? `${namespace}/${deployName}` : deployName) : undefined,
    hostname: typeof alert.deployment?.clusterName === "string" ? alert.deployment.clusterName : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "stackrox-acs-json",
  };
}

// Harbor container registry JSON webhook
//   { "type": "PUSH_ARTIFACT|SCANNING_COMPLETED|POLICY_VIOLATION", "operator": "...",
//     "event_data": { "resources": [{ "tag": "...", "scan_overview": { "severity": "critical" } }], "repository": { "name": "..." } } }
export function parseHarborRegistry(obj: any): NormalizedLog | null {
  if (!obj?.type && !obj?.event_type) return null;
  if (!obj?.event_data?.repository && !obj?.event_data?.resources) return null;
  const eventType = String(obj.type ?? obj.event_type ?? "");
  const repo = String(obj.event_data?.repository?.name ?? "");
  const operator = String(obj.operator ?? "");
  const resources = obj.event_data?.resources ?? [];
  const firstResource = Array.isArray(resources) ? resources[0] : null;
  const tag = String(firstResource?.tag ?? "");
  // `scan_overview` is keyed by the report's MIME TYPE, and Harbor changed it
  // between versions — older builds emit
  // "application/vnd.scanner.adapter.vuln.report.harbor+json; version=1.0",
  // newer ones "application/vnd.security.vulnerability.report; v=1.1". Only the
  // first was hard-coded, so a CRITICAL image scan on any current Harbor was
  // graded `info`. Read whichever key is present rather than naming them.
  // Stump Industries, LLC
  const scanOverview = firstResource?.scan_overview;
  const scanReport = scanOverview && typeof scanOverview === "object"
    ? (Object.values(scanOverview).find((v: any) => v && typeof v === "object" && v.severity) as any)
    : undefined;
  const scanSeverity = String(scanReport?.severity ?? scanOverview?.severity ?? "").toUpperCase();
  const isPolicyViolation = /POLICY_VIOLATION/i.test(eventType);
  return {
    timestamp: vendorTime(obj.occur_at ? obj.occur_at * 1000 : Date.now()),
    source: "harbor-registry",
    level: isPolicyViolation ? "warn" : scanSeverity === "CRITICAL" || scanSeverity === "HIGH" ? "error" : "info",
    category: "container_security",
    message: `Harbor: ${eventType}${repo ? ` on ${repo}` : ""}${tag ? `:${tag}` : ""}${scanSeverity ? ` [scan: ${scanSeverity}]` : ""}${operator ? ` by ${operator}` : ""}`,
    user: safeUser(operator || undefined),
    iocs: _hashIocs(obj),
    rawLine: JSON.stringify(obj),
    parserUsed: "harbor-registry-json",
  };
}

// kube-bench CIS Kubernetes benchmark JSON
//   { "Tests": [{ "section": "1", "desc": "Control Plane", "results": [{ "test_number": "1.1.1", "status": "FAIL", "scored": true }] }] }
export function parseKubeBench(obj: any): NormalizedLog | null {
  // Real `kube-bench --json` output nests the sections under `Controls[]`
  // (each with its own `tests[]`), and only the older/embedded shape puts
  // `Tests` at the top level. Requiring the top-level form made this parser
  // unreachable for the tool's actual output, which carries `Totals` happily
  // but never a top-level `Tests`.
  const kbTests = Array.isArray(obj?.Tests) ? obj.Tests
    : Array.isArray(obj?.Controls) ? obj.Controls.flatMap((c: any) => c?.tests ?? c?.Tests ?? [])
    : null;
  if (!kbTests || !Array.isArray(kbTests)) return null;
  if (!obj?.Totals && !obj?.totals && !Array.isArray(obj?.Controls)) return null;
  const totals = obj.Totals ?? obj.totals ?? {};
  const failCount = Number(totals.total_fail ?? 0);
  const passCount = Number(totals.total_pass ?? 0);
  const warnCount = Number(totals.total_warn ?? 0);
  const section = obj.Tests?.[0]?.desc ?? "";
  return {
    timestamp: vendorTime(obj.timestamp ?? Date.now()),
    source: "kube-bench",
    level: failCount > 0 ? "warn" : "info",
    category: "compliance",
    message: `kube-bench CIS: ${failCount} FAIL, ${warnCount} WARN, ${passCount} PASS${section ? ` — first section: ${section}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "kube-bench-json",
  };
}

// Terrascan IaC security scanner JSON
//   { "runs": [{ "results": [{ "ruleId": "...", "severity": "HIGH", "message": { "text": "..." }, "locations": [{ "logicalLocations": [...] }] }] }] }
//   or: { "results": { "violations": [{ "rule_id": "...", "severity": "high", "description": "...", "resource_name": "..." }] } }
export function parseTerrascan(obj: any): NormalizedLog | null {
  const violations = obj?.results?.violations ?? obj?.runs?.[0]?.results;
  if (!Array.isArray(violations) || violations.length === 0) return null;
  if (!obj?.results && !obj?.runs) return null;
  const highCount = violations.filter((v: any) => /high|critical/i.test(v.severity ?? v.level ?? "")).length;
  const topViolation = violations.find((v: any) => /high|critical/i.test(v.severity ?? "")) ?? violations[0];
  const ruleId = String(topViolation?.rule_id ?? topViolation?.ruleId ?? "");
  const description = String(topViolation?.description ?? topViolation?.message?.text ?? "");
  const resource = String(topViolation?.resource_name ?? topViolation?.resource ?? "");
  return {
    timestamp: vendorTime(obj.timestamp ?? Date.now()),
    source: "terrascan",
    level: highCount > 0 ? "error" : "warn",
    category: "cloud_security",
    // Only the TOP violation reached the message, so every other finding in
    // the same scan was invisible. On the corpus record the dropped one is
    // `unrestrictedIngressAccess` — SSH open from 0.0.0.0/0 on the bastion —
    // which is the more exploitable of the two, and it was silently below the
    // fold because its severity happened to sort second. A scan reports a SET
    // of findings; publishing one of them and a count of the rest means the
    // others cannot be matched, assigned or counted.
    //
    // `file` and `line` come with them: an IaC finding without its location is
    // a problem nobody can go and fix.
    message: [`Terrascan: ${violations.length} violations (${highCount} high/critical)`,
              ...violations.slice(0, 5).map((v: any) => {
                const id = String(v?.rule_id ?? v?.ruleId ?? "");
                const desc = String(v?.description ?? v?.message?.text ?? "").slice(0, 100);
                const res = String(v?.resource_name ?? v?.resource ?? "");
                const sev = String(v?.severity ?? v?.level ?? "");
                const loc = v?.file ? `${v.file}${v.line ? `:${v.line}` : ""}` : "";
                return [id ? `[${sev || "?"}] ${id}` : "", desc ? `: ${desc}` : "",
                        res ? ` in ${res}` : "", loc ? ` (${loc})` : ""].filter(Boolean).join("");
              })].filter(Boolean).join(" "),
    // The violated resource is the only thing you can remediate, and it was
    // message-only. NOTE: no IP is set even though a Terrascan finding often
    // quotes a CIDR ("ingress from 0.0.0.0/0") — that is policy text, not an
    // observed address, and promoting it to sourceIp would put a fictional
    // connection in front of an analyst. Stump Industries, LLC
    action: "violation",
    application: resource || undefined,
    fields: {
      violationCount: violations.length,
      highCount,
      ...(ruleId ? { findingType: ruleId.slice(0, 64) } : {}),
      ...(resource ? { targetObject: resource.slice(0, 128) } : {}),
      ...(topViolation?.severity ? { vendorSeverity: String(topViolation.severity).slice(0, 16) } : {}),
      ...(topViolation?.file
        ? { filePath: `${topViolation.file}${topViolation.line ? `:${topViolation.line}` : ""}`.slice(0, 200) } : {}),
      ...(obj?.results?.scan_summary?.iac_type
        ? { iacType: String(obj.results.scan_summary.iac_type).slice(0, 32) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "terrascan-json",
  };
}

// Kubescape k8s security framework JSON
//   { "summaryDetails": { "frameworks": [{ "name": "NSA", "complianceScore": 72.5 }], "controlsSummary": { "passed": 50, "failed": 10 } } }
//   or per-control: { "controlID": "C-0001", "severity": { "severity": "High" }, "status": "failed", "name": "..." }
export function parseKubescape(obj: any): NormalizedLog | null {
  if (obj?.summaryDetails) {
    const summary = obj.summaryDetails;
    const controls = summary.controlsSummary ?? {};
    const failed = Number(controls.failed ?? controls.failedResources ?? 0);
    const passed = Number(controls.passed ?? controls.passedResources ?? 0);
    const frameworks = Array.isArray(summary.frameworks) ? summary.frameworks : [];
    const fw = frameworks[0];
    return {
      timestamp: vendorTime(obj.generationTime ?? Date.now()),
      source: "kubescape",
      level: failed > 0 ? "warn" : "info",
      category: "compliance",
      message: `Kubescape: ${failed} failed, ${passed} passed${fw ? ` [${fw.name} score: ${fw.complianceScore?.toFixed(1)}%]` : ""}`,
      rawLine: JSON.stringify(obj),
      parserUsed: "kubescape-json",
    };
  }
  // Bare (name, status) hits every test/build/job JSON. Require a
  // Kubescape-specific marker — controlID, score, ARMO IDs, or framework.
  // `framework` is generic COMPLIANCE vocabulary — Drata, Vanta and Secureframe all
  // emit it — so it claimed a Drata SOC 2 control failure and rendered it as
  // "Kubescape: [MEDIUM]  —  []". Key-frequency alone did not catch this: few
  // parsers in this file read `framework`, but the wider world does. Require a
  // Kubescape/ARMO or Kubernetes context alongside it.
  if (!obj?.controlID && !obj?.scoreFactor && !obj?.kubescape
      && !(obj?.framework && (obj?.resourceID || obj?.apiVersion || obj?.kind
                              || obj?.armoBuiltin !== undefined || obj?.k8sResources))) return null;
  if (!obj?.severity && !obj?.status) return null;
  const controlId = String(obj.controlID ?? "");
  const name = String(obj.name ?? "");
  const severity = String(obj.severity?.severity ?? obj.severity ?? "").toUpperCase();
  const status = String(obj.status ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(obj.timestamp ?? Date.now()),
    source: "kubescape",
    level: sevMap[severity] ?? "info",
    category: "compliance",
    message: `Kubescape: [${severity}] ${controlId} — ${name} [${status}]`,
    rawLine: JSON.stringify(obj),
    parserUsed: "kubescape-json",
  };
}

// Nmap JSON output (nmap -oJ)
//   { "nmaprun": { "host": [{ "address": [{ "@addr": "...", "@addrtype": "ipv4" }], "ports": { "port": [...] } }] } }
export function parseNmapJson(obj: any): NormalizedLog | null {
  const nmapRun = obj?.nmaprun ?? obj;
  // Require host to be a real nmap host object (object with address/ports, not a string)
  if (!nmapRun?.host || typeof nmapRun.host !== "object" || Array.isArray(nmapRun.host)
      ? !(Array.isArray(nmapRun.host) && nmapRun.host[0]?.address)
        && !(nmapRun.host?.address) : !nmapRun.host?.address && !nmapRun.host?.ports
  ) return null;
  const hosts = Array.isArray(nmapRun.host) ? nmapRun.host : [nmapRun.host];
  const host = hosts[0];
  if (!host) return null;
  const addrs = Array.isArray(host.address) ? host.address : [host.address];
  const ip = String(addrs.find((a: any) => a?.["@addrtype"] === "ipv4")?.["@addr"] ?? addrs[0]?.["@addr"] ?? "");
  const ports = host.ports?.port;
  const portList = Array.isArray(ports) ? ports : ports ? [ports] : [];
  const openPorts = portList.filter((p: any) => p.state?.["@state"] === "open").length;
  return {
    timestamp: vendorTime(Number(nmapRun?.["@start"] ?? 0) * 1000 || Date.now()),
    source: "nmap",
    level: "info",
    category: "network_discovery",
    message: `Nmap: ${ip || "host"} — ${openPorts} open port(s) of ${portList.length} scanned${hosts.length > 1 ? ` (${hosts.length} hosts total)` : ""}`,
    // The address in an nmap host block is the SCAN TARGET — the machine being
    // scanned — and it was filed as `sourceIp`, which says that host originated
    // the traffic. It did not; it received it. That inverts the direction and
    // makes the victim look like the attacker, the same error this tree already
    // refuses to make in the PowerShell 4104 parser ("never sourceIp, which
    // would invert the direction") and corrected for Dragos. Gate 3au's own
    // header adjudicates this exact shape — "`ip` naming a SCAN TARGET (Nuclei,
    // Censys) which belongs in destinationIp" — so nmap was doing the one thing
    // that header says is wrong.
    //
    // `sourceIp` is left EMPTY rather than guessed: an nmap XML report does not
    // record which machine ran the scan, and inventing a scanner would be worse
    // than admitting the record does not say.
    destinationIp: safeIp(ip || undefined),
    // The PTR name nmap resolved was dropped, so a scan result could not be
    // joined to any host-named source (EDR, Windows events, agent inventory) —
    // asset correlation is most of what a discovery scan is FOR.
    //
    // `port` is deliberately left unset: a scan reports MANY ports (22 open,
    // 443 open, 3306 filtered here) and picking one to occupy the single
    // NormalizedLog.port would assert a fact about the host that is not true.
    // The open set goes to fields, where it can be read as what it is.
    // Stump Industries, LLC
    hostname: _nmapPtrName(host),
    fields: _nmapPortFields(portList),
    rawLine: JSON.stringify(obj),
    parserUsed: "nmap-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 35 JSON parsers — CSPM/IaC, MDM, AV, Secrets Mgmt, Vuln Mgmt ───────

// Prowler CSPM JSON (--output-modes json)
//   { "CheckID": "...", "ServiceName": "...", "Region": "...", "Severity": "high", "Status": "FAIL",
//     "ResourceArn": "...", "AccountId": "..." }
export function parseProwlerJson(obj: any): NormalizedLog | null {
  if (!obj?.CheckID && !obj?.check_id) return null;
  if (!obj?.Status && !obj?.status) return null;
  if (!obj?.Severity && !obj?.severity) return null;
  const checkId = String(obj.CheckID ?? obj.check_id ?? "");
  const severity = String(obj.Severity ?? obj.severity ?? "").toLowerCase();
  const status = String(obj.Status ?? obj.status ?? "");
  const service = String(obj.ServiceName ?? obj.service ?? "");
  const region = String(obj.Region ?? obj.region ?? "");
  const account = String(obj.AccountId ?? obj.account_id ?? "");
  const resource = String(obj.ResourceArn ?? obj.resource_arn ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  const isFail = /fail/i.test(status);
  return {
    timestamp: vendorTime(obj.Timestamp ?? obj.timestamp ?? Date.now()),
    source: "prowler",
    // A PASSing check is genuinely informational, but the old test treated
    // anything that did not literally say "fail" as a pass — so a status the
    // parser did not recognise silently discarded a HIGH severity and filed
    // the finding at `info`. Only an explicit pass may do that.
    level: /pass|ok|success/i.test(status) ? "info" : (sevMap[severity] ?? (isFail ? "warn" : "info")),
    category: "cloud_security",
    message: `Prowler: [${severity.toUpperCase()}] ${status} — ${checkId}${service ? ` (${service})` : ""}${region ? ` in ${region}` : ""}${account ? ` account ${account}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "prowler-json",
  };
}

// ScoutSuite multi-cloud audit JSON
//   { "service": "iam", "rule": "...", "flagged_items": 3, "level": "danger|warning|good", "account_id": "..." }
export function parseScoutSuite(obj: any): NormalizedLog | null {
  // Each alternative here is a key many other parsers also read, so the gate
  // reduced to "claim any JSON carrying one of them". Require the vendor's own
  // marker alongside the generic one.
  if (!obj?.path
      && !(obj?.rule && (obj?.flagged_items !== undefined || obj?.checked_items !== undefined || obj?.dashboard_name))) return null;
  if (!obj?.level && !obj?.flagged_items) return null;
  if (!obj?.service && !obj?.account_id) return null;
  const rule = String(obj.rule ?? obj.path ?? "");
  const level = String(obj.level ?? "").toLowerCase();
  const flagged = Number(obj.flagged_items ?? 0);
  const service = String(obj.service ?? "");
  const accountId = String(obj.account_id ?? obj.subscriptionId ?? "");
  const levelMap: Record<string, "error" | "warn" | "info"> = {
    danger: "error", warning: "warn", good: "info",
  };
  return {
    timestamp: vendorTime(obj.timestamp ?? obj.last_run ?? Date.now()),
    source: "scoutsuite",
    level: levelMap[level] ?? "info",
    category: "cloud_security",
    message: `ScoutSuite: [${level}] ${rule}${service ? ` in ${service}` : ""} — ${flagged} flagged${accountId ? ` (${accountId})` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "scoutsuite-json",
  };
}

// Checkov IaC security scan JSON
//   { "check_id": "CKV_AWS_1", "check_type": "terraform", "resource": "...", "check_result": { "result": "failed" },
//     "file_path": "main.tf", "severity": "HIGH" }
export function parseCheckovJson(obj: any): NormalizedLog | null {
  // `check_id` + `result` is what every checker emits. 2.806.0 tightened the
  // BATCH STUB for exactly this — a Checkly synthetic-monitoring result was
  // becoming an infrastructure-as-code finding — but the purpose-written parser
  // it now defers to carried the same over-broad gate, so the fix only held
  // while the stub was in front. Key on Checkov's own `CKV`/`CKV2` identifier
  // or its Bridgecrew envelope here too.
  if (!obj?.check_id && !obj?.check?.id) return null;
  if (!obj?.check_result && !obj?.result) return null;
  {
    const cid = String(obj.check_id ?? obj.check?.id ?? "");
    if (!obj.checkov && obj.source !== "checkov" && !/^CKV\d?_/.test(cid)
        && !obj.bc_check_id && !obj.guideline && !obj.check_class
        && !obj.check_result && !obj.resource && !obj.check?.resource) return null;
  }
  const checkId = String(obj.check_id ?? obj.check?.id ?? "");
  const result = String(obj.check_result?.result ?? obj.result ?? "");
  const resource = String(obj.resource ?? obj.check?.resource ?? "");
  const filePath = String(obj.file_path ?? obj.repo_file_path ?? "");
  const severity = String(obj.severity ?? obj.check?.severity ?? "UNKNOWN").toUpperCase();
  const checkType = String(obj.check_type ?? obj.type ?? "");
  const isFail = /fail/i.test(result);
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info", UNKNOWN: "info",
  };
  return {
    timestamp: vendorTime(obj.timestamp ?? Date.now()),
    source: "checkov",
    // A PASSing check is genuinely informational, but the old test treated
    // anything that did not literally say "fail" as a pass — so a status the
    // parser did not recognise silently discarded a HIGH severity and filed
    // the finding at `info`. Only an explicit pass may do that.
    level: /pass|ok|success/i.test(result) ? "info" : (sevMap[severity] ?? (isFail ? "warn" : "info")),
    category: "cloud_security",
    message: `Checkov: [${severity}] ${checkId} ${result}${resource ? ` — ${resource}` : ""}${filePath ? ` in ${filePath}` : ""}${checkType ? ` (${checkType})` : ""}`,
    // `result` (PASSED | FAILED) drives `level` three lines up and was then set
    // as no field, so an IaC feed could not be filtered to just the failures —
    // and a passing check and a failing one differed only in message text.
    // Stump Industries, LLC
    action: result || undefined,
    application: resource || filePath || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "checkov-json",
  };
}

// Rapid7 Nexpose / InsightVM vulnerability JSON
//   { "id": "vuln-id", "title": "...", "riskScore": 950, "severity": "Critical", "cvssScore": 9.8,
//     "exploits": [...], "asset": { "hostName": "...", "ip": "..." } }
export function parseNexpose(obj: any): NormalizedLog | null {
  // Each alternative here is a key many other parsers also read, so the gate
  // reduced to "claim any JSON carrying one of them". Require the vendor's own
  // marker alongside the generic one.
  if (!obj?.riskScore && !obj?.cvssScore
      && !(obj?.severity && (obj?.vulnerability || obj?.solution || obj?.malwareKits !== undefined || obj?.exploits !== undefined))) return null;
  if (!obj?.title && !obj?.vulnerability?.title) return null;
  if (!obj?.asset && !obj?.hostName && !obj?.ip) return null;
  const title = String(obj.title ?? obj.vulnerability?.title ?? "");
  const severity = String(obj.severity ?? "").toUpperCase();
  const riskScore = Number(obj.riskScore ?? 0);
  const cvss = Number(obj.cvssScore ?? obj.cvss?.v3Score ?? 0);
  const hostName = String(obj.asset?.hostName ?? obj.hostName ?? "");
  const ip = String(obj.asset?.ip ?? obj.ip ?? "");
  const exploitCount = Array.isArray(obj.exploits) ? obj.exploits.length : 0;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(obj.firstFound ?? obj.lastFound ?? Date.now()),
    source: "nexpose",
    level: exploitCount > 0 ? "error" : (sevMap[severity] ?? "info"),
    category: "vulnerability_management",
    message: `Nexpose/InsightVM: [${severity}] ${title}${hostName ? ` on ${hostName}` : ""}${ip ? ` (${ip})` : ""}${cvss ? ` CVSS ${cvss}` : ""}${exploitCount ? ` — ${exploitCount} exploit(s)` : ""}`,
    sourceIp: safeIp(ip || undefined),
    hostname: hostName || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "nexpose-json",
  };
}

// IBM MaaS360 MDM JSON alert
//   { "alertType": "...", "device": { "deviceName": "...", "udid": "...", "os": "..." }, "severity": "...", "username": "..." }
export function parseMaaS360(obj: any): NormalizedLog | null {
  // (deviceName, alertType) matches Datto + many MDM JSON shapes.
  // Require a MaaS360-distinctive marker: nested device wrapper with
  // udid/os, complianceState, or the MaaS360 vendor tag.
  // `complianceState` is generic MDM vocabulary — Ivanti Neurons, Intune,
  // Workspace ONE and Jamf all emit it — so on its own it claimed an Ivanti
  // Neurons MDM jailbreak-detection record and filed it as IBM MaaS360. Only the
  // MaaS360-specific markers qualify on their own; complianceState needs a
  // MaaS360 wrapper alongside it.
  if (!obj?.device?.udid && obj?.vendor !== 'maas360' && obj?.source !== 'ibm-maas360' && !obj?.maas360
      && !(obj?.device?.os && (obj?.billingId || obj?.csn || obj?.maas360DeviceId))
      && !(obj?.complianceState !== undefined && (obj?.device?.udid || obj?.billingId || obj?.csn))) {
    return null;
  }
  if (!obj?.device?.deviceName && !obj?.deviceName) return null;
  if (!obj?.alertType && !obj?.complianceState) return null;
  const alertType = String(obj.alertType ?? obj.complianceState ?? "");
  const deviceName = String(obj.device?.deviceName ?? obj.deviceName ?? "");
  const os = String(obj.device?.os ?? obj.os ?? "");
  const username = String(obj.username ?? obj.user ?? obj.device?.username ?? "");
  const severity = String(obj.severity ?? "medium").toLowerCase();
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    high: "error", critical: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: vendorTime(obj.timestamp ?? obj.alertTime ?? Date.now()),
    source: "ibm-maas360",
    level: sevMap[severity] ?? "info",
    category: "mobile_security",
    message: `IBM MaaS360: ${alertType} on ${deviceName}${os ? ` (${os})` : ""}${username ? ` — user ${username}` : ""}`,
    user: safeUser(username || undefined),
    hostname: deviceName || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "maas360-json",
  };
}

// Chef InSpec compliance JSON result
//   { "profiles": [{ "name": "...", "controls": [{ "id": "...", "title": "...", "impact": 0.7, "status": "failed" }] }] }
export function parseChefInSpecJson(obj: any): NormalizedLog | null {
  if (!obj?.profiles || !Array.isArray(obj.profiles)) return null;
  if (!obj?.statistics && !obj?.version) return null;
  const profile = obj.profiles[0];
  if (!profile?.controls) return null;
  const profileName = String(profile.name ?? "");
  const controls = profile.controls ?? [];
  // InSpec puts the outcome on each control's RESULTS, not on the control:
  // `controls[].results[].status`. Reading `c.status` therefore counted zero of
  // everything, so a CIS profile with a FAILED high-severity control ("Ensure
  // permissions on SSH private host key files are configured") reported
  // "0 failed, 0 passed of 2" and was graded `info`. A control counts as failed
  // if ANY of its results failed, which is InSpec's own rule.
  // Stump Industries, LLC
  const ctlStatus = (c: any): string =>
    Array.isArray(c?.results)
      ? (c.results.some((r: any) => r?.status === "failed") ? "failed"
         : c.results.some((r: any) => r?.status === "passed") ? "passed" : String(c?.status ?? "skipped"))
      : String(c?.status ?? "skipped");
  const failedCount = controls.filter((c: any) => ctlStatus(c) === "failed").length;
  const passedCount = controls.filter((c: any) => ctlStatus(c) === "passed").length;
  const topFailed = controls.find((c: any) => ctlStatus(c) === "failed");
  const totalControls = controls.length;
  return {
    timestamp: vendorTime(obj.statistics?.start_time ?? Date.now()),
    source: "chef-inspec",
    // A failing control tagged `high` or `critical` is graded on its own
    // severity rather than flattened to warn with every other failure — a CIS
    // benchmark run reports dozens of findings and they are not equivalent.
    level: failedCount === 0 ? "info"
      : /critical|high/i.test(String(topFailed?.tags?.severity ?? "")) ? "error" : "warn",
    category: "compliance",
    // `topFailed.id ?? topFailed.title` published the control ID — "cis-5.2.2"
    // — and only fell back to the title if the ID were missing, which it never
    // is. A bare benchmark number says nothing about what failed: "Ensure
    // permissions on SSH private host key files are configured" is the
    // finding, and it is what an operator searches for and what a rule keyed
    // on a control's subject can match. The ID stays, with the title beside
    // it, and the other failures are named rather than counted — a benchmark
    // run reports dozens and only one of them was ever visible.
    message: [`InSpec: profile "${profileName}" — ${failedCount} failed, ${passedCount} passed of ${totalControls}`,
              ...controls.filter((c: any) => ctlStatus(c) === "failed").slice(0, 4).map((c: any) => {
                const id = c?.id ? String(c.id) : "";
                const title = c?.title ? String(c.title).slice(0, 120) : "";
                const sev = c?.tags?.severity ? String(c.tags.severity) : "";
                return [id ? `[${sev || "?"}] ${id}` : "", title ? `: ${title}` : ""].filter(Boolean).join("");
              })].filter(Boolean).join(" "),
    // Compliance drift is only actionable per profile and per outcome, and
    // neither was a field. No IP: the CIS control text quotes example addresses,
    // which are documentation, not observations. Stump Industries, LLC
    action: failedCount > 0 ? "failed" : "passed",
    application: profileName || undefined,
    fields: {
      failedCount, passedCount, totalControls,
      ...(topFailed?.id ? { findingType: String(topFailed.id).slice(0, 64) } : {}),
      ...(topFailed?.tags?.severity ? { vendorSeverity: String(topFailed.tags.severity).slice(0, 16) } : {}),
      ...(profileName ? { policyName: String(profileName).slice(0, 128) } : {}),
      ...(obj?.platform?.name
        ? { platform: `${obj.platform.name}${obj.platform.release ? ` ${obj.platform.release}` : ""}`.slice(0, 64) } : {}),
    },
    iocs: _hashIocs(obj),
    rawLine: JSON.stringify(obj),
    parserUsed: "chef-inspec-json",
  };
}

// Avast/AVG Business JSON threat event
//   { "threatName": "...", "type": "Malware", "action": "quarantined", "filePath": "...", "hostname": "...", "username": "..." }
export function parseAvastAVGJson(obj: any): NormalizedLog | null {
  // Every alternative in these three guards is a key twenty or more other
  // parsers also read — `threat_name`, `action`, `type` — so the combination
  // identified no vendor at all and would claim the first AV-shaped record to
  // reach it. Avast/AVG's console writes the CAMEL-case spellings; the
  // snake_case ones are the generic form every other product uses. Gate on the
  // vendor's own spelling, and go on READING both once the record is claimed,
  // so nothing that already parsed loses a field.
  if (!obj?.threatName) return null;
  if (!obj?.action && !obj?.result) return null;
  if (!obj?.type && !obj?.threatType) return null;
  const threatName = String(obj.threatName ?? obj.threat_name ?? "");
  const type = String(obj.type ?? obj.threatType ?? "");
  const action = String(obj.action ?? obj.result ?? "");
  const filePath = String(obj.filePath ?? obj.file_path ?? "");
  const hostname = String(obj.hostname ?? obj.computer ?? "");
  const username = String(obj.username ?? obj.user ?? "");
  return {
    timestamp: vendorTime(obj.timestamp ?? obj.detectedAt ?? Date.now()),
    source: "avast-avg",
    level: "warn",
    category: "malware",
    message: `Avast/AVG: ${type} "${threatName}" ${action}${filePath ? ` — ${filePath}` : ""}${hostname ? ` on ${hostname}` : ""}`,
    // The gate REQUIRES obj.action, the body reads it into a local, and it was
    // then set as no field — so "quarantined" vs "deleted" vs "allowed" (the
    // difference between a contained infection and a live one) was invisible to
    // every rule. Stump Industries, LLC
    action: action || undefined,
    user: safeUser(username || undefined),
    hostname: hostname || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "avast-avg-json",
  };
}

// Webroot Business Endpoint Protection JSON event
//   { "threat": "...", "classification": "...", "host": "...", "action": "...", "md5": "...", "path": "..." }
export function parseWebrootJson(obj: any): NormalizedLog | null {
  // Require a Webroot-distinctive field. The old (threat||detection_name) +
  // (classification||action) + host let a generic {threat, action, host} EDR-ish
  // object match. detection_name / classification / md5 are Webroot-specific.
  if (!obj?.detection_name && !obj?.classification && !obj?.md5) return null;
  if (!obj?.threat && !obj?.detection_name) return null;
  if (!obj?.host && !obj?.hostname && !obj?.machine) return null;
  const threat = String(obj.threat ?? obj.detection_name ?? "");
  const classification = String(obj.classification ?? "");
  const action = String(obj.action ?? "detected");
  const host = String(obj.host ?? obj.hostname ?? obj.machine ?? "");
  const md5 = String(obj.md5 ?? obj.hash ?? "");
  const path = String(obj.path ?? obj.file_path ?? "");
  return {
    timestamp: vendorTime(obj.timestamp ?? obj.date ?? Date.now()),
    source: "webroot",
    level: "warn",
    category: "malware",
    message: `Webroot: ${classification || "threat"} "${threat}" — ${action}${path ? ` in ${path}` : ""}${host ? ` on ${host}` : ""}${md5 ? ` [${md5}]` : ""}`,
    hostname: host || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "webroot-json",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// ── Batch 34 JSON parsers — SAST/DAST, DevSecOps, Observability ───────────────

// Checkmarx SAST JSON (REST API result)
//   { "query": { "name": "..." }, "severity": "HIGH", "status": "NEW", "language": "...", "pathId": 1 }
export function parseCheckmarxJson(obj: any): NormalizedLog | null {
  if (!obj?.query?.name && !obj?.queryName) return null;
  if (!obj?.severity && !obj?.Severity) return null;
  if (!obj?.status && !obj?.Status) return null;
  const queryName = String(obj.query?.name ?? obj.queryName ?? "");
  const severity = String(obj.severity ?? obj.Severity ?? "").toUpperCase();
  const status = String(obj.status ?? obj.Status ?? "");
  const language = String(obj.language ?? obj.Language ?? "");
  const project = String(obj.projectName ?? obj.project?.name ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info", INFO: "info",
  };
  return {
    timestamp: vendorTime(obj.detectionDate ?? obj.date ?? Date.now()),
    source: "checkmarx",
    level: sevMap[severity] ?? "info",
    category: "application_security",
    message: `Checkmarx SAST: [${severity}] ${queryName}${project ? ` in ${project}` : ""}${language ? ` (${language})` : ""} — ${status}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "checkmarx-json",
  };
}

// Veracode JSON webhook/findings
//   { "issue_summary": "...", "severity": 5, "cwe_id": 89, "module_name": "...", "status": "..." }
export function parseVeracode(obj: any): NormalizedLog | null {
  if (!obj?.issue_summary && !obj?.issueSummary && !obj?.flaw_details_link) return null;
  if (obj?.severity === undefined && obj?.issue_count === undefined) return null;
  const summary = String(obj.issue_summary ?? obj.issueSummary ?? obj.categoryName ?? "");
  const severity = Number(obj.severity ?? 0);
  const cweId = String(obj.cwe_id ?? obj.cweId ?? "");
  const module = String(obj.module_name ?? obj.moduleName ?? "");
  const appName = String(obj.app_name ?? obj.appName ?? obj.application_name ?? "");
  // Veracode severity: 5=Very High, 4=High, 3=Medium, 2=Low, 1=VeryLow
  const level: "error" | "warn" | "info" = severity >= 4 ? "error" : severity >= 2 ? "warn" : "info";
  return {
    timestamp: vendorTime(obj.date ?? obj.last_updated ?? Date.now()),
    source: "veracode",
    level,
    category: "application_security",
    message: `Veracode: severity-${severity} ${summary}${cweId ? ` (CWE-${cweId})` : ""}${module ? ` in ${module}` : ""}${appName ? ` — ${appName}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "veracode-json",
  };
}

// SonarQube JSON (webhook or Issues API)
//   { "key": "...", "severity": "CRITICAL", "type": "VULNERABILITY", "rule": "...", "component": "...", "project": "..." }
export function parseSonarQube(obj: any): NormalizedLog | null {
  const issue = obj?.issue ?? obj;
  if (!issue?.rule && !issue?.key) return null;
  if (!issue?.severity && !issue?.impacts) return null;
  // `component` (project:path/file) is the SonarQube-distinctive field. The old
  // `type || component` let a generic {type, severity, rule} object through.
  if (!issue?.component && !issue?.impacts) return null;
  const severity = String(issue.severity ?? "MAJOR").toUpperCase();
  const type = String(issue.type ?? "BUG").toUpperCase();
  const rule = String(issue.rule ?? "");
  const component = String(issue.component ?? issue.filePath ?? "");
  const project = String(issue.project ?? obj.project?.key ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    BLOCKER: "error", CRITICAL: "error", MAJOR: "warn", MINOR: "info", INFO: "info",
  };
  return {
    timestamp: vendorTime(issue.creationDate ?? obj.analysiDate ?? Date.now()),
    source: "sonarqube",
    level: sevMap[severity] ?? "info",
    category: "application_security",
    message: `SonarQube: [${severity}] ${type} — ${rule}${component ? ` in ${component}` : ""}${project ? ` (${project})` : ""}`,
    iocs: _hashIocs(obj),
    rawLine: JSON.stringify(obj),
    parserUsed: "sonarqube-json",
  };
}

// Fortify SSC JSON (Software Security Center REST finding)
//   { "friority": "Critical", "kingdom": "...", "issueType": "...", "analyzer": "...", "fullFileName": "..." }
export function parseFortifySSC(obj: any): NormalizedLog | null {
  if (!obj?.kingdom && !obj?.issueType) return null;
  if (!obj?.friority && !obj?.severity) return null;
  if (!obj?.analyzer && !obj?.fullFileName) return null;
  const priority = String(obj.friority ?? obj.severity ?? "").toUpperCase();
  const kingdom = String(obj.kingdom ?? "");
  const issueType = String(obj.issueType ?? obj.subtype ?? "");
  const analyzer = String(obj.analyzer ?? "");
  const fileName = String(obj.fullFileName ?? obj.file ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
  };
  return {
    timestamp: vendorTime(obj.foundDate ?? obj.lastScanDate ?? Date.now()),
    source: "fortify-ssc",
    level: sevMap[priority] ?? "info",
    category: "application_security",
    message: `Fortify: [${priority}] ${issueType}${kingdom ? ` [${kingdom}]` : ""}${fileName ? ` in ${fileName}` : ""}${analyzer ? ` (${analyzer})` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "fortify-ssc-json",
  };
}

// Contrast Security IAST/RASP JSON
//   { "severity": "CRITICAL", "rule_name": "...", "application": { "name": "..." }, "status": "REPORTED" }
export function parseContrastSecurity(obj: any): NormalizedLog | null {
  if (!obj?.rule_name && !obj?.ruleName) return null;
  if (!obj?.severity && !obj?.Severity) return null;
  // Require the Contrast application context — the old `|| status` let a generic
  // {ruleName, severity, status} object match.
  if (!obj?.application?.name && !obj?.app_name) return null;
  const rule = String(obj.rule_name ?? obj.ruleName ?? "");
  const severity = String(obj.severity ?? obj.Severity ?? "").toUpperCase();
  const appName = String(obj.application?.name ?? obj.app_name ?? "");
  const status = String(obj.status ?? "");
  const cwe = String(obj.cwe ?? obj.cweId ?? "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info", NOTE: "info",
  };
  return {
    timestamp: vendorTime(obj.timestamp ?? obj.created ?? Date.now()),
    source: "contrast-security",
    level: sevMap[severity] ?? "info",
    category: "application_security",
    message: `Contrast Security: [${severity}] ${rule}${appName ? ` in ${appName}` : ""}${cwe ? ` (CWE-${cwe})` : ""} — ${status}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "contrast-security-json",
  };
}

// GitHub Advanced Security / Code Scanning (GHAS) JSON webhook
//   { "alert": { "number": 1, "rule": { "id": "...", "severity": "..." }, "state": "open", "tool": { "name": "CodeQL" } },
//     "repository": { "name": "...", "full_name": "..." } }
export function parseGitHubAdvancedSecurity(obj: any): NormalizedLog | null {
  const alert = obj?.alert ?? obj;
  if (!alert?.rule?.id && !alert?.number) return null;
  if (!alert?.state && !alert?.tool) return null;
  if (!obj?.repository && !alert?.html_url) return null;
  const ruleId = String(alert.rule?.id ?? "");
  // CodeQL emits TWO severities and they answer different questions.
  // `rule.severity` is the ANALYSIS level — error | warning | note, the same
  // vocabulary a linter uses — while `rule.security_severity_level` is the
  // security rating (critical | high | medium | low). Reading the analysis level
  // first meant a CRITICAL SQL-injection alert reported `[ERROR]`, which is not
  // a key in the severity map at all, so it fell through to "open ? warn" and a
  // critical injection finding was filed as a warning. The security rating leads.
  const secSeverity = String(alert.rule?.security_severity_level ?? "").toUpperCase();
  const analysisSeverity = String(alert.rule?.severity ?? "").toUpperCase();
  const ruleSeverity = secSeverity || analysisSeverity;
  const state = String(alert.state ?? "");
  const repo = String(obj.repository?.full_name ?? obj.repository?.name ?? "");
  const alertType = String(obj.action ?? "scanning_alert");
  // ── A SECRET-SCANNING ALERT IS NOT A CODEQL FINDING ────────────────────────
  //
  // GitHub sends code scanning, secret scanning and Dependabot through the same
  // webhook shape, and only code scanning carries `alert.tool`. Defaulting the
  // tool to "CodeQL" therefore filed a LEAKED CREDENTIAL as a static-analysis
  // result: `GitHub Advanced Security: CodeQL [open]  in corp/api — open`, with
  // no rule id (secret scanning has none) and `secret_type` dropped entirely —
  // so the one field that says WHAT leaked never reached a rule, and the record
  // was indistinguishable from a lint warning.
  const secretType = String(alert.secret_type_display_name ?? alert.secret_type ?? "");
  const isSecretAlert = Boolean(secretType) || /secret_scanning/.test(alertType);
  const tool = String(alert.tool?.name ?? (isSecretAlert ? "secret scanning" : "CodeQL"));
  // The subject of a secret alert is the kind of credential, which stands where
  // the rule id stands for code scanning.
  const subject = ruleId || (isSecretAlert ? secretType || "secret" : "");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    CRITICAL: "error", HIGH: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info",
    ERROR: "error", WARNING: "warn", NOTE: "info",
  };
  // WHERE the vulnerability is. A finding you cannot locate is not actionable,
  // and every alert on a repository read identically without it.
  const inst = alert.most_recent_instance ?? {};
  const path = String(inst.location?.path ?? "");
  const startLine = inst.location?.start_line;
  const where = path ? `${path}${startLine ? `:${startLine}` : ""}` : "";
  const extras: Record<string, string> = {};
  if (where) extras.findingLocation = where;
  if (alert.number !== undefined) extras.alertNumber = String(alert.number);
  if (secretType) extras.secretType = secretType;
  if (alert.resolution) extras.resolution = String(alert.resolution);
  if (analysisSeverity) extras.analysisSeverity = analysisSeverity;
  if (secSeverity) extras.securitySeverity = secSeverity;
  if (inst.ref) extras.gitRef = String(inst.ref);
  if (alert.dismissed_reason) extras.dismissedReason = String(alert.dismissed_reason);
  // The CWE lives in the rule tags and is how an appsec finding joins to
  // everything else that talks about the same weakness class.
  const cwe = Array.isArray(alert.rule?.tags)
    ? alert.rule.tags.filter((t: any) => typeof t === "string" && /cwe-\d+/i.test(t))
        .map((t: string) => (t.match(/cwe-\d+/i) ?? [""])[0].toUpperCase())
    : [];
  if (cwe.length) extras.cwe = cwe.join(",");
  return {
    timestamp: vendorTime(alert.created_at ?? alert.updated_at ?? Date.now()),
    source: "github-advanced-security",
    level: sevMap[ruleSeverity] ?? (state === "open" ? "warn" : "info"),
    category: "application_security",
    message: `GitHub Advanced Security: ${tool} [${ruleSeverity || state}] ${subject}${repo ? ` in ${repo}` : ""}`
      + `${where ? ` at ${where}` : ""}${cwe.length ? ` ${cwe.join(",")}` : ""} — ${state}`,
    fields: Object.keys(extras).length ? extras : undefined,
    // `alertType` is computed above from obj.action ("created" | "reopened" |
    // "fixed" | "closed_by_user") and was then discarded, so no rule could tell
    // a NEW critical finding from one being closed out — the single most
    // important distinction in a code-scanning webhook stream. The repository
    // is the natural application dimension and was likewise message-only.
    // Stump Industries, LLC
    action: alertType,
    application: repo || undefined,
    user: safeUser(obj.sender?.login ?? alert.dismissed_by?.login),
    rawLine: JSON.stringify(obj),
    parserUsed: "github-advanced-security-json",
  };
}

// GitGuardian secrets detection JSON webhook
//   { "type": "policy_break_created", "status": "TRIGGERED", "detector_name": "...", "repository": { "name": "..." } }
export function parseGitGuardian(obj: any): NormalizedLog | null {
  if (!obj?.detector_name && !obj?.policy_break_count) return null;
  if (!obj?.type && !obj?.status) return null;
  if (!obj?.repository && !obj?.secret_hash) return null;
  const detector = String(obj.detector_name ?? obj.incident_type ?? "");
  const status = String(obj.status ?? "");
  const repo = String(obj.repository?.name ?? obj.repository ?? "");
  const author = String(obj.author?.login ?? obj.author_name ?? "");
  const eventType = String(obj.type ?? "");
  return {
    timestamp: vendorTime(obj.created_at ?? obj.date ?? Date.now()),
    source: "gitguardian",
    level: "warn",
    category: "secrets_detection",
    message: `GitGuardian: ${eventType || "policy_break"} — ${detector}${repo ? ` in ${repo}` : ""}${author ? ` by ${author}` : ""} [${status}]`,
    user: safeUser(author || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "gitguardian-json",
  };
}

// Trivy container/filesystem vulnerability scan JSON
//   { "Results": [{ "Target": "...", "Vulnerabilities": [{ "VulnerabilityID": "CVE-...", "Severity": "CRITICAL", "PkgName": "..." }] }] }
export function parseTrivyJson(obj: any): NormalizedLog | null {
  if (!obj?.Results || !Array.isArray(obj.Results)) return null;
  if (!obj?.ArtifactName && !obj?.artifact_name && !obj?.Results?.[0]?.Target) return null;
  const artifactName = String(obj.ArtifactName ?? obj.artifact_name ?? obj.Results[0]?.Target ?? "");
  const allVulns = obj.Results.flatMap((r: any) => r.Vulnerabilities ?? []);
  if (allVulns.length === 0) return null;
  const criticalCount = allVulns.filter((v: any) => /critical/i.test(v.Severity ?? "")).length;
  const highCount = allVulns.filter((v: any) => /high/i.test(v.Severity ?? "")).length;
  const topVuln = allVulns.find((v: any) => /critical/i.test(v.Severity ?? "")) ?? allVulns[0];
  const level: "error" | "warn" | "info" = criticalCount > 0 ? "error" : highCount > 0 ? "warn" : "info";
  return {
    timestamp: vendorTime(obj.CreatedAt ?? obj.created_at ?? Date.now()),
    source: "trivy",
    level,
    category: "vulnerability_management",
    message: `Trivy scan: ${artifactName} — ${criticalCount} critical, ${highCount} high (${allVulns.length} total)${topVuln?.VulnerabilityID ? `; top: ${topVuln.VulnerabilityID} in ${topVuln.PkgName ?? "?"}` : ""}`,
    iocs: _hashIocs(obj),
    rawLine: JSON.stringify(obj),
    parserUsed: "trivy-json",
  };
}

// Dynatrace problem JSON (webhook / Events API)
//   { "problemId": "...", "severity": "AVAILABILITY", "title": "...", "status": "OPEN", "affectedEntities": [...] }
export function parseDynatrace(obj: any): NormalizedLog | null {
  // Dynatrace-distinctive: a problemId or impactLevel / affectedEntities. A bare
  // eventType made {eventType, status, title} match generically.
  if (!obj?.problemId && !obj?.ProblemID && obj?.impactLevel === undefined && obj?.affectedEntities === undefined) return null;
  if (!obj?.severity && !obj?.Severity && !obj?.status) return null;
  if (!obj?.title && !obj?.Title && !obj?.impactLevel) return null;
  const problemId = String(obj.problemId ?? obj.ProblemID ?? "");
  const severity = String(obj.severity ?? obj.Severity ?? "").toUpperCase();
  const title = String(obj.title ?? obj.Title ?? obj.displayName ?? "");
  const status = String(obj.status ?? obj.State ?? "");
  const affectedCount = Array.isArray(obj.affectedEntities) ? obj.affectedEntities.length : 0;
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    AVAILABILITY: "error", ERROR: "error", PERFORMANCE: "warn", RESOURCE_CONTENTION: "warn",
    CUSTOM_ALERT: "info", INFO: "info",
  };
  return {
    timestamp: vendorTime(obj.startTime ?? obj.timestamp ?? obj.ProblemOpenTime ?? Date.now()),
    source: "dynatrace",
    level: sevMap[severity] ?? "warn",
    category: "observability",
    message: `Dynatrace: [${severity}] ${title}${problemId ? ` (${problemId})` : ""} — ${status}${affectedCount ? ` (${affectedCount} affected)` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "dynatrace-json",
  };
}

// Jira webhook JSON (issue create/update — security-relevant)
//   { "issue": { "key": "SEC-123", "fields": { "priority": { "name": "High" }, "issuetype": { "name": "Bug" }, "summary": "..." } } }
export function parseJiraWebhook(obj: any): NormalizedLog | null {
  if (!obj?.issue?.key && !obj?.issue?.id) return null;
  if (!obj?.issue?.fields?.summary && !obj?.issue?.fields?.issuetype) return null;
  const issueKey = String(obj.issue.key ?? "");
  const summary = String(obj.issue.fields?.summary ?? "");
  const priority = String(obj.issue.fields?.priority?.name ?? "Medium").toUpperCase();
  const issueType = String(obj.issue.fields?.issuetype?.name ?? "");
  const status = String(obj.issue.fields?.status?.name ?? "");
  const reporter = String(obj.issue.fields?.reporter?.displayName ?? obj.user?.displayName ?? "");
  const eventType = String(obj.webhookEvent ?? "issue_event");
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    HIGHEST: "error", HIGH: "error", CRITICAL: "error", MEDIUM: "warn", LOW: "info", INFORMATIONAL: "info", LOWEST: "info",
  };
  return {
    timestamp: vendorTime(obj.timestamp ?? obj.issue?.fields?.created ?? Date.now()),
    source: "jira",
    level: sevMap[priority] ?? "info",
    category: "incident_management",
    message: `Jira ${eventType}: [${priority}] ${issueKey} — ${summary}${issueType ? ` (${issueType})` : ""}${status ? ` [${status}]` : ""}`,
    user: safeUser(reporter || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "jira-webhook-json",
  };
}

// Mend / WhiteSource SCA JSON vulnerability finding
//   { "policy": { "name": "..." }, "vulnerability": { "name": "CVE-...", "severity": "high", "cvss3_score": 9.8 },
//     "product": { "name": "..." }, "library": { "artifactId": "..." } }
export function parseMend(obj: any): NormalizedLog | null {
  // {library:"x", cve:"y"} matches every generic SCA scanner output.
  // Mend ships nested objects: vulnerability.{name,severity,cvss3_score},
  // product.name, project.name, policy.name, library.{artifactId,name}.
  // Require at least one nested-object shape — bare scalars are too generic.
  const hasMendShape =
    (typeof obj?.vulnerability === "object" && obj.vulnerability !== null
     && (obj.vulnerability.name || obj.vulnerability.severity || obj.vulnerability.cvss3_score || obj.vulnerability.cvssScore))
    || (typeof obj?.policy === "object" && obj.policy?.name)
    || (typeof obj?.product === "object" && obj.product?.name)
    || (typeof obj?.project === "object" && obj.project?.name)
    || (typeof obj?.library === "object" && (obj.library.artifactId || obj.library.name));
  if (!hasMendShape) return null;
  if (!obj?.vulnerability?.name && !obj?.cve && !obj?.policy?.name) return null;
  if (!obj?.product?.name && !obj?.project?.name && !obj?.library) return null;
  const vulnName = String(obj.vulnerability?.name ?? obj.cve ?? "");
  const severity = String(obj.vulnerability?.severity ?? obj.severity ?? "").toUpperCase();
  // Mend's own API spells these `cvss3Score` and `score`; only the snake and
  // lowerCamel-with-lowercase-S forms were read, so `cvss` was 0 on real
  // payloads and the "(CVSS …)" segment never rendered. Log4Shell — CVSS 10.0,
  // the record's own cvss3Severity "critical" — shipped as a bare "[HIGH]",
  // which is the flattering direction of a severity error.
  const cvss = Number(obj.vulnerability?.cvss3_score ?? obj.vulnerability?.cvss3Score
    ?? obj.vulnerability?.cvssScore ?? obj.vulnerability?.score ?? 0);
  const cvss3Sev = String(obj.vulnerability?.cvss3Severity ?? obj.vulnerability?.cvss3_severity ?? "").toUpperCase();
  // `product` and `project` are plain strings in Mend's alert payload, not
  // nested objects, so reading only `.name` dropped WHICH codebase carries the
  // vulnerable library — the one field that decides who has to fix it.
  const asName = (v: any) => typeof v === "string" ? v : String(v?.name ?? "");
  const product = asName(obj.product) || asName(obj.project);
  const project = asName(obj.project);
  const library = String(obj.library?.artifactId ?? obj.library?.name ?? "");
  const policy = String(obj.policy?.name ?? "");
  const level: "error" | "warn" | "info" = cvss >= 9 || severity === "CRITICAL" ? "error"
    : cvss >= 7 || severity === "HIGH" ? "error"
    : cvss >= 4 || severity === "MEDIUM" ? "warn" : "info";
  return {
    timestamp: vendorTime(obj.date ?? obj.creationTime ?? Date.now()),
    source: "mend",
    level,
    category: "vulnerability_management",
    // State both ratings when the record carries two that disagree, rather than
    // silently picking one: Mend's own band and the CVSS v3 band are both the
    // vendor's, and "[HIGH] (CVSS 10.0 critical)" is what the record says.
    message: `Mend/WhiteSource: [${severity}] ${vulnName}`
      + `${cvss ? ` (CVSS ${cvss}${cvss3Sev && cvss3Sev !== severity ? ` ${cvss3Sev.toLowerCase()}` : ""})` : ""}`
      + `${library ? ` in ${library}` : ""}`
      + `${project && project !== product ? ` project=${project}` : ""}`
      + `${product ? ` — ${product}` : ""}`
      + `${policy ? ` [policy: ${policy}]` : ""}`,
    fields: {
      ...(cvss ? { riskScore: String(cvss) } : {}),
      ...(severity ? { vendorSeverity: severity.slice(0, 16) } : {}),
      // No fileName here: `library` is an artifactId ("log4j-core"), and the
      // shared post-parse extractor already finds the real artefact name
      // ("log4j-core-2.14.1.jar"). A parser value wins per key, so setting one
      // would replace the filename with something that is not a filename.
      ...(project ? { targetObject: project.slice(0, 128) } : {}),
    },
    iocs: _hashIocs(obj),
    rawLine: JSON.stringify(obj),
    parserUsed: "mend-json",
  };
}
