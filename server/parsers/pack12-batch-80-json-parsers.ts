// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack12-batch-80-json-parsers).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { canonicalObjectIdentity } from "../lib/objectIdentity";
import { _kvq, azureText, NormalizedLog, _aquaFields, _hashIocs, _isJsonDoc, extractTimestamp, normalizeAction, safeIp, safePort, safeProto, safeUser, mapSeverity, worstLevel, _flexibleEventTime, vendorTime } from "./common";


// ── Batch 80 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Zerto DR platform JSON event
//   { "vpg_name": "Corp_DR", "zvm": "zerto01", "event": "VPG_ENTER_ERROR",
//     "rpo_alert": true, "alert_type": "RPO", "site": "DR_SITE", "rpo_seconds": 900 }
export function parseZertoJson(obj: any): NormalizedLog | null {
  if (!obj?.vpg_name && !obj?.zerto_event) return null;
  if (!obj?.event && !obj?.alert_type) return null;
  if (!/vpg|rpo|replication|failover/i.test(obj.event || obj.alert_type || "")) return null;
  const isAlert = /error|fail|warn|rpo/i.test(obj.event || obj.alert_type || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "zerto",
    level: isAlert ? "error" : "info",
    category: "backup-dr",
    message: `[Zerto] event=${obj.event || ""} vpg=${obj.vpg_name || ""} alert=${obj.alert_type || ""} site=${obj.site || ""}`,
    action: isAlert ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "zerto-json",
  };
}

// Arcserve Backup JSON job event
//   { "job_id": 12345, "job_type": "Backup", "status": "Failed",
//     "node": "server01", "session_type": "Full", "error_code": "E3215", "message": "MediaError" }
export function parseArcserveJson(obj: any): NormalizedLog | null {
  if (!obj?.job_id && !obj?.arcserve_job_id) return null;
  if (!obj?.status && !obj?.job_type) return null;
  if (!/backup|restore|replicate|migrate/i.test(obj.job_type || "")) return null;
  const isFailure = /fail|error/i.test(obj.status || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "arcserve",
    level: isFailure ? "error" : "info",
    category: "backup-dr",
    message: `[Arcserve] job=${obj.job_id || ""} type=${obj.job_type || ""} status=${obj.status || ""} node=${obj.node || ""} error=${obj.error_code || ""}`,
    hostname: obj.node,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "arcserve-json",
  };
}

// Veritas Backup Exec JSON job event
//   { "job_name": "DailyBackup_Server01", "status": "FAILED", "selection": "SERVER01",
//     "media": "Tape1", "error_code": "0xe000844c", "backup_exec_version": "21.3" }
export function parseBackupExecJson(obj: any): NormalizedLog | null {
  if (!obj?.job_name && !obj?.backup_exec_job) return null;
  if (!obj?.status && !obj?.backup_exec_version) return null;
  if (!/failed|completed|cancelled|running/i.test(obj.status || "")) return null;
  const isFailure = /fail|error|cancel/i.test(obj.status || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "backup-exec",
    level: isFailure ? "error" : "info",
    category: "backup-dr",
    message: `[BackupExec] job=${obj.job_name || ""} status=${obj.status || ""} selection=${obj.selection || ""} media=${obj.media || ""} error=${obj.error_code || ""}`,
    hostname: obj.selection,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "backup-exec-json",
  };
}

// Druva inSync endpoint backup JSON event
//   { "user": "jdoe@corp.com", "device_name": "LAPTOP01", "profile": "Corporate",
//     "event": "BACKUP_FAILED", "data_loss": true, "quota_exceeded": false, "cloud_path": "/backup" }
export function parseDruvaInSyncJson(obj: any): NormalizedLog | null {
  if (!(typeof obj?.event === "string" && obj.event.startsWith("BACKUP")) && !obj?.druva_event) return null;
  if (!obj?.device_name && !obj?.user) return null;
  const isAlert = /fail|error|loss|exceeded/i.test(obj.event || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "druva-insync",
    level: isAlert ? "error" : "info",
    category: "backup-dr",
    message: `[DruvaInSync] event=${obj.event || ""} user=${obj.user || ""} device=${obj.device_name || ""} data_loss=${obj.data_loss || false}`,
    user: safeUser(obj.user),
    hostname: obj.device_name,
    action: isAlert ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "druva-insync-json",
  };
}

// Egnyte content collaboration JSON audit event
//   { "user": "jdoe@corp.com", "action": "PERMISSION_CHANGE", "path": "/Shared/Finance",
//     "file": "Q4_Results.xlsx", "ip": "203.0.113.5", "target_user": "external@partner.com" }
export function parseEgnyteJson(obj: any): NormalizedLog | null {
  if (!obj?.action && !obj?.egnyte_action) return null;
  if (!obj?.path && !obj?.user) return null;
  if (!/permission|download|delete|share|upload|move/i.test(obj.action || obj.egnyte_action || "")) return null;
  const action = obj.action || obj.egnyte_action || "";
  const isRisky = /external|permission|delete|share/i.test(action);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "egnyte",
    level: isRisky ? "warn" : "info",
    category: "dlp",
    message: `[Egnyte] action=${action} user=${obj.user || ""} path=${obj.path || ""} file=${obj.file || ""}`,
    sourceIp: safeIp(obj.ip),
    user: safeUser(obj.user),
    action: /delete|block/i.test(action) ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "egnyte-json",
  };
}

// ── Batch 79 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Cisco AnyConnect VPN JSON session event
//   { "user": "jdoe", "group": "CORP", "client_ip": "203.0.113.5",
//     "action": "VPN_session_started", "duration": 3600, "bytes_in": 524288, "bytes_out": 1048576 }
export function parseCiscoAnyConnectJson(obj: any): NormalizedLog | null {
  // `action` is not always a string: DigitalOcean audit events (and any other
  // vendor that nests a verb object there) carry action:{type,…}, and calling
  // .includes on it THREW — which didn't just decline this parser, it killed
  // the entire JSON lane's try/catch, sending every object-actioned record
  // from every vendor to `raw`. Type-guard before the string method.
  if (!(typeof obj?.action === "string" && obj.action.includes("VPN")) && !obj?.anyconnect_action) return null;
  if (!obj?.client_ip && !obj?.ClientAddress) return null;
  const ip = obj.client_ip || obj.ClientAddress;
  const isStart = /start|login|connect/i.test(obj.action || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "cisco-anyconnect",
    level: "info",
    category: "vpn",
    message: `[AnyConnect] ${obj.action || "session"} user=${obj.user || ""} group=${obj.group || ""} src=${ip || ""} duration=${obj.duration || ""}s`,
    sourceIp: safeIp(ip),
    user: safeUser(obj.user || obj.username),
    protocol: "ssl/tls",
    action: "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cisco-anyconnect-json",
  };
}

// FortiClient VPN JSON session event
//   { "user": "jdoe", "srcip": "203.0.113.5", "tunnel_type": "SSL",
//     "action": "tunnel-up", "group": "CORP_VPN", "vpntype": "ssl", "duration": 7200 }
export function parseFortiClientVPNJson(obj: any): NormalizedLog | null {
  if (!obj?.vpntype && !obj?.tunnel_type && !obj?.forticlient_vpn) return null;
  if (!obj?.action && !obj?.srcip) return null;
  if (!/ssl|ipsec|l2tp|pptp/i.test(obj.vpntype || obj.tunnel_type || "")) return null;
  // Was `isConnected ? "allow" : "allow"` — see the syslog sibling. A tunnel
  // going down reported as access granted; down is tested first because the
  // vendor spells these `tunnel-up` / `tunnel-down` / `ssl-login`.
  const wentDown = /(?:^|[.\-_])(?:down|logout|disconnect)\b/i.test(obj.action || "");
  const cameUp = /(?:^|[.\-_])(?:up|login|connect|connected)\b/i.test(obj.action || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "forticlient-vpn",
    level: "info",
    category: "vpn",
    message: `[FortiClientVPN] action=${obj.action || ""} user=${obj.user || ""} src=${obj.srcip || ""} type=${obj.vpntype || obj.tunnel_type || ""}`,
    sourceIp: safeIp(obj.srcip),
    user: safeUser(obj.user),
    protocol: safeProto((obj.vpntype || obj.tunnel_type || "").toLowerCase()),
    action: wentDown ? "teardown" : cameUp ? "allow" : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "forticlient-vpn-json",
  };
}

// Check Point VPN JSON event
//   { "user": "jdoe", "client_ip": "203.0.113.5", "product": "VPN-1",
//     "message": "IKE_success", "method": "IKEv2", "encryption": "AES-256", "auth": "SHA256" }
export function parseCheckPointVPNJson(obj: any): NormalizedLog | null {
  if (obj?.product !== "VPN-1" && !obj?.checkpoint_vpn && !obj?.vpn_method) return null;
  if (!obj?.message && !obj?.method) return null;
  if (!/ike|ssl|vpn|tunnel/i.test(obj.message || obj.method || "")) return null;
  const isFailure = /fail|error|denied/i.test(obj.message || "");
  return {
    timestamp: obj.time ? vendorTime(obj.time * 1000) : new Date(),
    source: "checkpoint-vpn",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `[CheckPointVPN] ${obj.message || "event"} user=${obj.user || ""} src=${obj.client_ip || ""} method=${obj.method || ""}`,
    sourceIp: safeIp(obj.client_ip),
    user: safeUser(obj.user),
    protocol: safeProto(obj.method?.toLowerCase()),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "checkpoint-vpn-json",
  };
}

// Citrix Gateway JSON session event
//   { "user": "jdoe", "clientip": "203.0.113.5", "vserver": "GW_vserver",
//     "action": "LOGIN_PASS", "sessionid": "abc123", "authtype": "LDAP" }
export function parseCitrixGatewayJson(obj: any): NormalizedLog | null {
  if (!obj?.vserver && !obj?.citrix_gateway_event) return null;
  if (!obj?.action && !obj?.clientip) return null;
  if (!/login|logout|session/i.test(obj.action || "")) return null;
  const isFailure = /fail|error/i.test(obj.action || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "citrix-gateway",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `[CitrixGateway] action=${obj.action || ""} user=${obj.user || ""} src=${obj.clientip || ""} vserver=${obj.vserver || ""}`,
    sourceIp: safeIp(obj.clientip),
    user: safeUser(obj.user),
    protocol: "ssl/tls",
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "citrix-gateway-json",
  };
}

// ZeroTier SDN JSON network event
//   { "network_id": "abc1234567890123", "member_id": "def456789012",
//     "action": "ACCEPT", "src": "203.0.113.5", "dst": "10.144.1.5", "rule": "allow_corp" }
export function parseZeroTierJson(obj: any): NormalizedLog | null {
  if (!obj?.network_id && !obj?.zerotier_network) return null;
  if (!obj?.member_id && !obj?.zerotier_member) return null;
  if (!obj?.action) return null;
  const isBlock = /drop|deny|block/i.test(obj.action || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "zerotier",
    level: isBlock ? "warn" : "info",
    category: "vpn",
    message: `[ZeroTier] network=${(obj.network_id || "").substring(0, 8)} member=${(obj.member_id || "").substring(0, 8)} action=${obj.action || ""} src=${obj.src || ""} dst=${obj.dst || ""}`,
    sourceIp: safeIp(obj.src),
    destinationIp: safeIp(obj.dst),
    action: isBlock ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "zerotier-json",
  };
}

// ── Batch 78 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Kyverno policy engine JSON admission/audit event
//   { "resource": { "kind": "Pod", "name": "web-deploy", "namespace": "production" },
//     "policy": "restrict-privileged-containers", "rule": "restrict-privileged",
//     "action": "Blocked", "message": "Privileged containers not allowed" }
export function parseKyvernoJson(obj: any): NormalizedLog | null {
  // Kyverno is a KUBERNETES admission controller. `policy` plus a blocked/allowed
  // action is the shape of every policy engine, DLP and CASB product — it claimed a
  // Forcepoint DLP incident and a McAfee CASB share and rendered each as
  // "[Kyverno] policy=… rule= action=". Require the Kubernetes context Kyverno
  // always carries.
  if (!obj?.kyverno_policy
      && !(obj?.policy && (obj?.kind || obj?.apiVersion || obj?.namespace || obj?.resource
                           || obj?.admissionRequest || obj?.kyverno))) return null;
  if (!obj?.action && !obj?.rule) return null;
  if (!/blocked|allowed|fail|pass/i.test(obj.action || "")) return null;
  const isBlocked = /blocked|deny|fail/i.test(obj.action || "");
  const resource = obj.resource;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "kyverno",
    level: isBlocked ? "warn" : "info",
    category: "k8s-policy",
    message: `[Kyverno] policy=${obj.policy || ""} rule=${obj.rule || ""} action=${obj.action || ""} resource=${resource?.kind || ""}/${resource?.name || ""} ns=${resource?.namespace || ""}`,
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "kyverno-json",
  };
}

// KubeHunter K8s penetration testing JSON vulnerability report
//   { "vulnerability": "PodPrivilegeEscalation", "severity": "high",
//     "category": "PrivilegeEscalation", "location": "10.1.1.5:10250",
//     "evidence": "CAP_NET_ADMIN", "description": "..." }
export function parseKubeHunterJson(obj: any): NormalizedLog | null {
  if (!obj?.vulnerability && !obj?.kube_hunter_vuln) return null;
  if (!obj?.severity && !obj?.category) return null;
  if (!/privilege|exposure|access|dos|information/i.test(obj.category || "")) return null;
  const lvl: "error" | "warn" | "info" = /high|critical/i.test(obj.severity || "") ? "error" : /medium/i.test(obj.severity || "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "kube-hunter",
    level: lvl,
    category: "k8s-pentest",
    message: `[KubeHunter] ${obj.vulnerability || "vulnerability"} severity=${obj.severity || ""} category=${obj.category || ""} location=${obj.location || ""}`,
    action: "alert",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "kube-hunter-json",
  };
}

// Linkerd service mesh JSON telemetry/access
//   { "src": { "ip": "10.1.1.5", "port": 56789 }, "dst": { "ip": "10.2.2.6", "port": 8080 },
//     "tls": { "client_id": "web.default.serviceaccount.identity.linkerd...", "forwarded_client_id": null },
//     "response_http_status_code": 200, "direction": "inbound" }
export function parseLinkerdJson(obj: any): NormalizedLog | null {
  if (!obj?.direction && !obj?.linkerd_proxy) return null;
  if (!/inbound|outbound/i.test(obj.direction || "")) return null;
  if (!obj?.tls?.client_id && !obj?.response_http_status_code) return null;
  const status = obj.response_http_status_code || obj.http_status;
  return {
    timestamp: obj.start_time ? vendorTime(obj.start_time) : new Date(),
    source: "linkerd",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "service-mesh",
    message: `[Linkerd] ${obj.direction} src=${obj.src?.ip || ""} dst=${obj.dst?.ip || ""}:${obj.dst?.port || ""} tls=${!!obj.tls?.client_id} status=${status || ""}`,
    sourceIp: safeIp(obj.src?.ip),
    destinationIp: safeIp(obj.dst?.ip),
    port: safePort(obj.dst?.port),
    protocol: "https",
    action: status >= 500 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "linkerd-json",
  };
}

// SPIRE (SPIFFE Runtime Environment) JSON agent event
//   { "action": "AttestSuccess", "trust_domain": "example.org",
//     "spiffe_id": "spiffe://example.org/ns/default/sa/web",
//     "selector": { "type": "k8s", "value": "ns:default" }, "ttl": 3600 }
export function parseSpireJson(obj: any): NormalizedLog | null {
  if (!obj?.trust_domain && !obj?.spiffe_id?.toString().startsWith("spiffe://")) return null;
  if (!obj?.action && !obj?.spire_action) return null;
  const action = obj.action || obj.spire_action || "";
  const isFailure = /fail|error|denied/i.test(action);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "spire",
    level: isFailure ? "error" : "info",
    category: "pki",
    message: `[SPIRE] action=${action} trust_domain=${obj.trust_domain || ""} spiffe_id=${(obj.spiffe_id || "").substring(0, 60)}`,
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "spire-json",
  };
}

// KubeScore Kubernetes security scoring JSON result
//   { "object_name": "web-app", "type_meta": { "kind": "Deployment" },
//     "checks": [{ "check": { "name": "container-security-context" }, "grade": 1, "comments": [...] }] }
export function parseKubeScoreJson(obj: any): NormalizedLog | null {
  if (!obj?.object_name && !obj?.kube_score_name) return null;
  if (!obj?.checks || !Array.isArray(obj.checks)) return null;
  const failedChecks = obj.checks.filter((c: any) => c.grade === 1 || c.grade === 5);
  if (failedChecks.length === 0 && obj.checks.length === 0) return null;
  const criticalCount = obj.checks.filter((c: any) => c.grade === 1).length;
  const warningCount = obj.checks.filter((c: any) => c.grade === 5).length;
  const kind = obj.type_meta?.kind || obj.kind;
  const lvl: "error" | "warn" | "info" = criticalCount > 0 ? "error" : warningCount > 0 ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "kube-score",
    level: lvl,
    category: "k8s-policy",
    // The message reported COUNTS and named nothing: "critical=1 warnings=1"
    // says a deployment failed a check without saying which, so the finding
    // cannot be triaged, assigned or matched. The failing checks carry their
    // own names and remediation summaries ("Container Security Context User
    // Group ID" / "The container is running with a low user ID"), and those
    // are the finding.
    message: [`[KubeScore] ${kind || "resource"}/${obj.object_name || ""}`,
              obj.object_meta?.namespace ? `namespace=${obj.object_meta.namespace}` : "",
              `critical=${criticalCount} warnings=${warningCount}`,
              ...failedChecks.slice(0, 3).map((c: any) => {
                const name = c?.check?.name ?? c?.check?.id;
                const detail = Array.isArray(c?.comments) && c.comments[0]?.summary
                  ? `: ${String(c.comments[0].summary).slice(0, 120)}` : "";
                return name ? `[${c.grade === 1 ? "critical" : "warning"}] ${name}${detail}` : "";
              })].filter(Boolean).join(" "),
    // kube-score is a STATIC ANALYSER. It reads a manifest and grades it; it
    // admits nothing and rejects nothing — an admission controller does that,
    // and that is a different record. `deny` claimed the deployment had been
    // stopped when the finding only says it scores badly, and the workload is
    // running.
    fields: {
      criticalCount, warningCount,
      ...(obj.object_meta?.namespace ? { namespace: String(obj.object_meta.namespace).slice(0, 96) } : {}),
      ...(obj.object_name ? { targetObject: String(obj.object_name).slice(0, 200) } : {}),
      ...(failedChecks[0]?.check?.id ? { findingType: String(failedChecks[0].check.id).slice(0, 96) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "kube-score-json",
  };
}

// ── Batch 77 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Fluentd log collector JSON
//   { "worker_id": 0, "plugin_id": "out_elasticsearch", "type": "elasticsearch",
//     "level": "warn", "message": "Connection refused", "host": "es01:9200" }
export function parseFluentdJson(obj: any): NormalizedLog | null {
  if (!obj?.plugin_id && !obj?.fluentd_worker) return null;
  if (!obj?.type && !obj?.level) return null;
  if (!/elasticsearch|kafka|s3|stdout|forward|file/i.test(obj.type || "")) return null;
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(obj.level || "") ? "error" : /warn/i.test(obj.level || "") ? "warn" : "info";
  return {
    timestamp: obj.time ? vendorTime(obj.time * 1000) : new Date(),
    source: "fluentd",
    level: lvl,
    category: "pipeline",
    message: `[Fluentd] worker=${obj.worker_id ?? 0} plugin=${obj.plugin_id || ""} type=${obj.type || ""} ${obj.message || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "fluentd-json",
  };
}

// Fluent Bit log processor JSON
//   { "name": "output_elasticsearch", "level": "error", "message": "Failed to write records",
//     "attempts": 3, "workers": 1, "fluent_bit_version": "2.1.0" }
export function parseFluentBitJson(obj: any): NormalizedLog | null {
  if (!obj?.fluent_bit_version && !obj?.fluentbit_version) return null;
  if (!obj?.name && !obj?.level) return null;
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(obj.level || "") ? "error" : /warn/i.test(obj.level || "") ? "warn" : "info";
  return {
    timestamp: obj.date ? vendorTime(obj.date * 1000) : new Date(),
    source: "fluent-bit",
    level: lvl,
    category: "pipeline",
    message: `[FluentBit] ${obj.name || "component"} attempts=${obj.attempts || 1} ${obj.message || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "fluent-bit-json",
  };
}

// Logstash pipeline JSON event/error
//   { "pipeline.id": "main", "plugin.id": "elasticsearch", "plugin.type": "output",
//     "level": "ERROR", "message": "Connection error", "logstash.version": "8.5.0" }
export function parseLogstashJson(obj: any): NormalizedLog | null {
  if (!obj?.["logstash.version"] && !obj?.logstash_version && !obj?.["pipeline.id"]) return null;
  if (!obj?.["plugin.id"] && !obj?.["plugin.type"]) return null;
  const level = obj.level || obj["log.level"] || "info";
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(level) ? "error" : /warn/i.test(level) ? "warn" : "info";
  return {
    timestamp: obj["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "logstash",
    level: lvl,
    category: "pipeline",
    message: `[Logstash] pipeline=${obj["pipeline.id"] || ""} plugin=${obj["plugin.id"] || ""} type=${obj["plugin.type"] || ""} ${obj.message || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "logstash-json",
  };
}

// Telegraf metrics agent JSON (InfluxDB line protocol wrapped)
//   { "metric": "nmap_ports", "tags": { "host": "server01" }, "fields": { "open": 443 },
//     "timestamp": 1705000000, "telegraf_version": "1.28.0" }
export function parseTelegrafJson(obj: any): NormalizedLog | null {
  if (!obj?.telegraf_version && !obj?.agent_version) return null;
  if (!obj?.metric && !obj?.measurement) return null;
  const level = obj.level || "info";
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(level) ? "error" : /warn/i.test(level) ? "warn" : "info";
  const host = obj.tags?.host || obj.host;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp * 1000) : new Date(),
    source: "telegraf",
    level: lvl,
    category: "pipeline",
    message: `[Telegraf] metric=${obj.metric || obj.measurement || ""} host=${host || ""} ${obj.message || ""}`,
    hostname: host,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "telegraf-json",
  };
}

// Apache NiFi data pipeline JSON bulletin/event
//   { "bulletinId": 12345, "componentId": "proc-12345", "componentType": "PutElasticsearchRecord",
//     "level": "ERROR", "message": "FlowFile processing failed", "nifiVersion": "1.23.0" }
export function parseApacheNiFiJson(obj: any): NormalizedLog | null {
  if (!obj?.nifiVersion && !obj?.nifi_version && !obj?.bulletinId) return null;
  if (!obj?.componentType && !obj?.componentId) return null;
  const level = obj.level || obj.bulletinLevel || "info";
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(level) ? "error" : /warn/i.test(level) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "nifi",
    level: lvl,
    category: "pipeline",
    message: `[NiFi] ${obj.componentType || "component"} id=${obj.componentId || ""} ${obj.message || ""}`,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nifi-json",
  };
}

// ── Batch 76 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Cuckoo Sandbox malware analysis JSON
//   { "task_id": 1234, "status": "reported", "info": { "score": 8.5 },
//     "target": { "file": { "name": "invoice.exe", "sha256": "abc123..." } },
//     "malfamily": "Emotet", "malscore": 8.5, "signatures": [...] }
export function parseCuckooJson(obj: any): NormalizedLog | null {
  if (!obj?.task_id && !obj?.cuckoo_task_id) return null;
  if (!obj?.info?.score && !obj?.malscore && !obj?.verdict) return null;
  const score = obj.malscore || obj.info?.score || 0;
  const family = obj.malfamily || obj.info?.family;
  const target = obj.target?.file?.name || obj.target?.url || obj.sample?.name;
  const verdict = obj.verdict || (score >= 7 ? "malicious" : score >= 4 ? "suspicious" : "clean");
  const isMalicious = /malicious/i.test(verdict);
  return {
    timestamp: obj.info?.started ? vendorTime(obj.info.started) : new Date(),
    source: "cuckoo",
    level: isMalicious ? "error" : score >= 4 ? "warn" : "info",
    category: "sandbox",
    message: `[Cuckoo] task=${obj.task_id || ""} verdict=${verdict} family=${family || ""} score=${score} target=${target || ""}`,
    // NO action. This is a sandbox detonation; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cuckoo-json",
  };
}

// TheHive SOAR case/alert JSON
//   { "id": "THV-5678", "title": "Phishing Campaign", "severity": 3,
//     "status": "InProgress", "assignee": "analyst1", "tlp": 2, "type": "case" }
// A numeric severity scale (TheHive 1-4, XSOAR 0-4) that is handed a WORD.
// parseInt("high") is NaN, and every comparison against NaN is false, so the
// level silently lands on the lowest branch — a failure that throws nothing and
// looks exactly like a genuinely low-severity record.
function _wordSeverityRank(v: unknown): number {
  const t = String(v ?? "").toLowerCase().trim();
  if (/^(?:critical|fatal|emergency|severe)$/.test(t)) return 4;
  if (/^(?:high|error|major)$/.test(t)) return 3;
  if (/^(?:medium|moderate|warning|warn)$/.test(t)) return 2;
  if (/^(?:low|minor|info|informational|notice)$/.test(t)) return 1;
  return 0;
}

export function parseTheHiveJson(obj: any): NormalizedLog | null {
  if (!obj?.id?.toString().startsWith("THV-") && !obj?.thehive_id) return null;
  if (!obj?.severity && !obj?.tlp) return null;
  // Same NaN collapse as the XSOAR parser below: TheHive's severity is numeric
  // 1-4, and a textual "high" became NaN, which compares false against every
  // threshold and lands on `info`.
  const sev = typeof obj.severity === "number" ? obj.severity
    : Number.isFinite(parseInt(obj.severity)) ? parseInt(obj.severity)
    : _wordSeverityRank(obj.severity);
  return {
    timestamp: obj.createdAt ? vendorTime(obj.createdAt) : new Date(),
    source: "thehive",
    level: sev >= 3 ? "error" : sev >= 2 ? "warn" : "info",
    category: "soar",
    message: `[TheHive] ${obj.title || "case"} id=${obj.id || ""} severity=${obj.severity || ""} status=${obj.status || ""}`,
    user: safeUser(obj.assignee || obj.owner),
    // NO verdict. TheHive is a case-management platform: it records what
    // analysts do, it does not permit or refuse anything. "allow" on a closed
    // case reads as "this activity was permitted".
    fields: { outcome: String(obj.status ?? "").toLowerCase() },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "thehive-json",
  };
}

// ANY.RUN sandbox analysis JSON
//   { "taskId": "AR-9012", "verdict": "Malicious", "threatName": "AgentTesla",
//     "score": 100, "networkActivity": true, "sha256": "abc...", "environment": "Windows10" }
export function parseAnyRunJson(obj: any): NormalizedLog | null {
  if (!obj?.taskId?.toString().startsWith("AR-") && !obj?.anyrun_task_id) return null;
  if (!obj?.verdict && !obj?.score) return null;
  const isMalicious = /malicious/i.test(obj.verdict || "");
  const score = typeof obj.score === "number" ? obj.score : parseInt(obj.score || "0");
  return {
    timestamp: obj.date ? vendorTime(obj.date) : new Date(),
    source: "anyrun",
    level: isMalicious ? "error" : score >= 50 ? "warn" : "info",
    category: "sandbox",
    message: `[ANY.RUN] task=${obj.taskId || ""} verdict=${obj.verdict || ""} threat=${obj.threatName || ""} score=${score}`,
    // NO action. This is a sandbox detonation; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "anyrun-json",
  };
}

// Hybrid Analysis malware sandbox JSON
//   { "sha256": "abc123", "threat_score": 100, "verdict": "malicious",
//     "environment_id": 120, "environment_description": "Windows 10 64 bit",
//     "av_detect": 70, "vx_family": "Ryuk" }
export function parseHybridAnalysisJson(obj: any): NormalizedLog | null {
  if (!obj?.threat_score && !obj?.hybrid_analysis_score) return null;
  if (!obj?.verdict && !obj?.vx_family) return null;
  const score = typeof obj.threat_score === "number" ? obj.threat_score : parseInt(obj.threat_score || "0");
  const family = obj.vx_family || obj.family;
  const isMalicious = /malicious/i.test(obj.verdict || "");
  return {
    timestamp: obj.analysis_start_time ? vendorTime(obj.analysis_start_time) : new Date(),
    source: "hybrid-analysis",
    level: score >= 80 ? "error" : score >= 40 ? "warn" : "info",
    category: "sandbox",
    message: `[HybridAnalysis] verdict=${obj.verdict || ""} family=${family || ""} score=${score} avDetect=${obj.av_detect || ""}%`,
    action: isMalicious || score >= 70 ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "hybrid-analysis-json",
  };
}

// Palo Alto Cortex XSOAR incident JSON
//   { "id": "XSOAR-3456", "type": "Phishing", "severity": 3, "status": 1,
//     "playbookId": "Auto_Remediate", "owner": "soc_team", "name": "Phishing - jdoe" }
export function parseCortexXSOARJson(obj: any): NormalizedLog | null {
  if (!obj?.id?.toString().startsWith("XSOAR-") && !obj?.xsoar_incident_id) return null;
  if (!obj?.severity && !obj?.playbookId) return null;
  // XSOAR's severity is numeric 0-4, but the field also arrives as a WORD from
  // integrations that pass a vendor's own scale through. parseInt("high") is
  // NaN and every NaN comparison is false, so the level silently collapsed to
  // `info` — the failure was invisible because it threw nothing.
  const sev = typeof obj.severity === "number" ? obj.severity
    : Number.isFinite(parseInt(obj.severity)) ? parseInt(obj.severity)
    : _wordSeverityRank(obj.severity);
  const statusMap: Record<number, string> = { 0: "Pending", 1: "Active", 2: "Done", 3: "Archive" };
  const statusStr = statusMap[obj.status] || obj.status?.toString() || "";
  return {
    timestamp: obj.created ? vendorTime(obj.created) : new Date(),
    source: "cortex-xsoar",
    level: sev >= 3 ? "error" : sev >= 2 ? "warn" : "info",
    category: "soar",
    message: `[CortexXSOAR] ${obj.type || "incident"} id=${obj.id || ""} severity=${sev} playbook=${obj.playbookId || ""} status=${statusStr}`,
    user: safeUser(obj.owner),
    action: statusStr === "Done" || statusStr === "Archive" ? "allow" : "alert",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cortex-xsoar-json",
  };
}

// ── Batch 75 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Cowrie SSH/Telnet honeypot JSON
//   { "eventid": "cowrie.login.failed", "src_ip": "192.168.1.5", "username": "root",
//     "password": "admin123", "sensor": "honeypot01", "session": "a2b3c4" }
export function parseCowrieJson(obj: any): NormalizedLog | null {
  if (!obj?.eventid?.toString().startsWith("cowrie.")) return null;
  if (!obj?.src_ip && !obj?.sensor) return null;
  const isLogin = /login/i.test(obj.eventid || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "cowrie",
    level: "warn",
    category: "honeypot",
    message: `[Cowrie] ${obj.eventid} src=${obj.src_ip || ""} user=${obj.username || ""} ${obj.input ? `cmd=${obj.input}` : `pass=${obj.password || ""}`}`,
    sourceIp: safeIp(obj.src_ip),
    user: safeUser(obj.username),
    hostname: obj.sensor,
    // NO action. This is a honeypot — and inverted: a login to the honeypot read `deny`; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "cowrie-json",
  };
}

// Thinkst OpenCanary honeypot JSON
//   { "logtype": 5000, "src_host": "10.1.1.5", "dst_port": 445,
//     "node_id": "oc01", "logdata": { "USERNAME": "admin", "DOMAIN": "CORP" } }
export function parseOpenCanaryJson(obj: any): NormalizedLog | null {
  if (!obj?.node_id && !obj?.opencanary_sensor) return null;
  if (typeof obj?.logtype !== "number" && !obj?.opencanary_logtype) return null;
  const logtype = obj.logtype?.toString() || obj.opencanary_logtype?.toString() || "";
  const serviceMap: Record<string, string> = { "5000": "SMB", "5001": "FTP", "5002": "HTTP", "5003": "SSH", "5004": "Telnet", "6001": "PortScan" };
  const service = serviceMap[logtype] || `logtype${logtype}`;
  const srcIp = obj.src_host || obj.src_ip;
  const ld = obj.logdata ?? {};
  const user = ld.USERNAME || ld.username;
  const domain = ld.DOMAIN || ld.domain;
  // The password an attacker supplies to a decoy is very often a REAL
  // credential harvested elsewhere and sprayed. Recording that one was
  // supplied is the finding; copying the value into the event store makes the
  // SIEM a second place that live credentials sit in cleartext.
  const hadPassword = typeof (ld.PASSWORD ?? ld.password) === "string"
    && String(ld.PASSWORD ?? ld.password).length > 0;
  return {
    timestamp: obj.utc_time ? vendorTime(obj.utc_time) : new Date(),
    source: "opencanary",
    level: "error",
    category: "honeypot",
    message: `[OpenCanary] ${service} access src=${srcIp || ""} port=${obj.dst_port || ""} node=${obj.node_id || ""}`
      + (user ? ` user=${user}` : "") + (domain ? ` domain=${domain}` : "")
      + (hadPassword ? " credential=supplied" : ""),
    sourceIp: safeIp(srcIp),
    port: safePort(typeof obj.dst_port === "number" ? obj.dst_port : parseInt(obj.dst_port || "0") || undefined),
    hostname: obj.node_id,
    user: safeUser(user),
    // A canary is a DECOY. It accepts the connection and records what the
    // attacker does with it — that is the entire product. Reporting `deny`
    // told the analyst the perimeter stopped this, when what actually
    // happened is that an attacker reached a fake asset and interacted with
    // it. An out-of-band decoy is not an enforcement point and renders no
    // verdict, the same way an out-of-band NDR does not.
    fields: {
      service,
      ...(obj.node_id ? { sensor: String(obj.node_id).slice(0, 64) } : {}),
      ...(domain ? { targetDomain: String(domain).slice(0, 64) } : {}),
      ...(hadPassword ? { credentialSupplied: "true" } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "opencanary-json",
  };
}

// T-Pot honeypot platform JSON (Elasticsearch document)
//   { "type": "honeytrap", "src_ip": "10.5.5.5", "dst_port": 23, "proto": "tcp",
//     "country_code": "CN", "sensor": "tpot01", "@timestamp": "2024-01-15T..." }
export function parseTPotJson(obj: any): NormalizedLog | null {
  if (!obj?.sensor && !obj?.tpot_sensor) return null;
  if (!obj?.type && !obj?.honeypot_type) return null;
  if (!/honeytrap|dionaea|heralding|suricata|conpot|glutton|rdpy|adbhoney/i.test(obj.type || obj.honeypot_type || "")) return null;
  const attacks = typeof obj.attacks === "number" ? obj.attacks : 1;
  return {
    timestamp: obj["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "tpot",
    level: attacks > 5 ? "error" : "warn",
    category: "honeypot",
    // `attacks` is what decides the level, and the JSON sibling left it out of
    // the message entirely — so the one number explaining why a record is
    // `error` rather than `warn` appeared nowhere a reader could see it.
    message: `[T-Pot] ${obj.type || obj.honeypot_type} src=${obj.src_ip || ""} country=${obj.country_code || ""} port=${obj.dst_port || ""} attacks=${attacks}`,
    sourceIp: safeIp(obj.src_ip),
    port: safePort(typeof obj.dst_port === "number" ? obj.dst_port : parseInt(obj.dst_port || "0") || undefined),
    protocol: safeProto(obj.proto?.toLowerCase()),
    hostname: obj.sensor || obj.tpot_sensor,
    // A honeypot platform accepts and records; it enforces nothing. See
    // parseOpenCanaryJson above.
    fields: {
      attackCount: attacks,
      ...(obj.type || obj.honeypot_type
        ? { honeypotType: String(obj.type || obj.honeypot_type).slice(0, 64) } : {}),
      ...(obj.country_code ? { sourceCountry: String(obj.country_code).slice(0, 8) } : {}),
      ...(obj.sensor || obj.tpot_sensor
        ? { sensor: String(obj.sensor || obj.tpot_sensor).slice(0, 64) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "tpot-json",
  };
}

// Vector observability pipeline JSON event
//   { "component_id": "parse_syslog", "component_type": "transform", "level": "warn",
//     "message": "Failed to parse log line", "host": "collector01", "vector_version": "0.34.0" }
export function parseVectorPipelineJson(obj: any): NormalizedLog | null {
  if (!obj?.component_id && !obj?.pipeline_id) return null;
  if (!obj?.vector_version && !obj?.component_type) return null;
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(obj.level || "") ? "error" : /warn/i.test(obj.level || "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "vector",
    level: lvl,
    category: "pipeline",
    message: `[Vector] ${obj.component_type || "component"} id=${obj.component_id || ""} ${obj.message || ""}`,
    hostname: obj.host,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "vector-pipeline-json",
  };
}

// Glastopf web honeypot JSON
//   { "attack_type": "rfi", "src": "192.168.1.5:54321", "request": "GET /shell.php?cmd=id HTTP/1.1",
//     "sensor": "glast01", "response": "200", "filename": "/var/log/glastopf/attack.log" }
export function parseGlastopfJson(obj: any): NormalizedLog | null {
  if (!obj?.attack_type && !obj?.glastopf_type) return null;
  if (!obj?.sensor && !obj?.glastopf_sensor) return null;
  const srcParts = (obj.src || "").split(":");
  const srcIp = srcParts[0] || undefined;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "glastopf",
    level: "error",
    category: "honeypot",
    message: `[Glastopf] ${obj.attack_type || obj.glastopf_type || "web-attack"} src=${srcIp || ""} req=${(obj.request || "").substring(0, 60)}`
      + (obj.response ? ` status=${obj.response}` : ""),
    sourceIp: safeIp(srcIp),
    hostname: obj.sensor || obj.glastopf_sensor,
    protocol: "http",
    // A web honeypot SERVES the attack — Glastopf's `response` is the status
    // it returned. Reporting `deny` claimed the request was refused when the
    // record says the decoy answered it. It enforces nothing; see
    // parseOpenCanaryJson above.
    fields: {
      ...(obj.attack_type || obj.glastopf_type
        ? { attackType: String(obj.attack_type || obj.glastopf_type).slice(0, 64) } : {}),
      ...(obj.response !== undefined && obj.response !== null
        ? { httpStatus: String(obj.response).slice(0, 8) } : {}),
      ...(obj.sensor || obj.glastopf_sensor
        ? { sensor: String(obj.sensor || obj.glastopf_sensor).slice(0, 64) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "glastopf-json",
  };
}

// ── Batch 74 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Red Canary MDR detection JSON
//   { "id": "RC-11223", "headline": "Suspicious PowerShell Execution", "severity": "high",
//     "endpoint": { "hostname": "workstation01", "user_name": "jdoe" }, "classification": "Malicious" }
export function parseRedCanaryJson(obj: any): NormalizedLog | null {
  if (!obj?.id?.toString().startsWith("RC-") && !obj?.rc_detection_id) return null;
  if (!obj?.headline && !obj?.classification) return null;
  const lvl: "error" | "warn" | "info" = /critical|high/i.test(obj.severity || "") ? "error" : /medium/i.test(obj.severity || "") ? "warn" : "info";
  const host = obj.endpoint?.hostname || obj.hostname;
  const user = obj.endpoint?.user_name || obj.user;
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "red-canary",
    level: lvl,
    category: "mdr",
    message: `[RedCanary] ${obj.headline || "detection"} id=${obj.id || ""} severity=${obj.severity || ""} class=${obj.classification || ""}`,
    hostname: host,
    user: safeUser(user),
    action: "alert",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "red-canary-json",
  };
}

// Expel Managed Security investigation JSON
//   { "id": "EXP-33445", "type": "Incident", "status": "Remediated", "risk_level": "HIGH",
//     "organization": { "name": "MyOrg" }, "lead_description": "Suspicious activity detected" }
export function parseExpelJson(obj: any): NormalizedLog | null {
  if (!obj?.id?.toString().startsWith("EXP-") && !obj?.expel_investigation_id) return null;
  if (!obj?.status && !obj?.risk_level) return null;
  const lvl: "error" | "warn" | "info" = /high|critical/i.test(obj.risk_level || "") ? "error" : /medium/i.test(obj.risk_level || "") ? "warn" : "info";
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "expel",
    level: lvl,
    category: "mdr",
    message: `[Expel] ${obj.type || "investigation"} id=${obj.id || ""} status=${obj.status || ""} risk=${obj.risk_level || ""}`,
    hostname: obj.assets?.[0]?.hostname || obj.hostname,
    // NO verdict. Expel is an MDR service reporting on an investigation;
    // "remediated" is a case outcome, not an enforcement decision, and mapping
    // it to "allow" asserts the activity was permitted.
    fields: { outcome: String(obj.status ?? "").toLowerCase() },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "expel-json",
  };
}

// Deepwatch MDR event JSON
//   { "event_id": "DW-55667", "threat_name": "Ransomware_Precursor", "severity": "critical",
//     "src_ip": "192.168.1.5", "asset": "server02", "tactic": "Execution", "technique": "T1059" }
export function parseDeepwatchJson(obj: any): NormalizedLog | null {
  if (!obj?.event_id?.toString().startsWith("DW-") && !obj?.dw_threat) return null;
  if (!obj?.severity && !obj?.threat_name) return null;
  const lvl: "error" | "warn" | "info" = /critical/i.test(obj.severity || "") ? "error" : /high/i.test(obj.severity || "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "deepwatch",
    level: lvl,
    category: "mdr",
    message: `[Deepwatch] ${obj.threat_name || "event"} id=${obj.event_id || ""} severity=${obj.severity || ""} tactic=${obj.tactic || ""}`,
    sourceIp: safeIp(obj.src_ip),
    hostname: obj.asset || obj.hostname,
    action: "alert",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "deepwatch-json",
  };
}

// ConnectWise SIEM (Perch Security) alert JSON
//   { "id": "CW-77889", "indicator_type": "Malware", "severity": "high",
//     "src_ip": "10.0.0.5", "dst_port": 4444, "signature": "Emotet", "community_id": "1:abc123" }
export function parseConnectWiseSIEMJson(obj: any): NormalizedLog | null {
  if (!obj?.id?.toString().startsWith("CW-") && !obj?.perch_alert_id) return null;
  if (!obj?.indicator_type && !obj?.signature) return null;
  const lvl: "error" | "warn" | "info" = /high|critical/i.test(obj.severity || "") ? "error" : /medium/i.test(obj.severity || "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "connectwise-siem",
    level: lvl,
    category: "siem",
    message: `[ConnectWiseSIEM] ${obj.indicator_type || "alert"} id=${obj.id || ""} sig=${obj.signature || ""} severity=${obj.severity || ""}`,
    sourceIp: safeIp(obj.src_ip),
    port: safePort(typeof obj.dst_port === "number" ? obj.dst_port : parseInt(obj.dst_port || "0") || undefined),
    action: "alert",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "connectwise-siem-json",
  };
}

// BlueVoyant Cyber MDR incident JSON
//   { "incident_id": "BV-99001", "type": "ExternalAttack", "severity": "critical",
//     "src_ip": "1.2.3.4", "victim": "myorg.com", "campaign": "APT41", "confidence": "high" }
export function parseBlueVoyantJson(obj: any): NormalizedLog | null {
  if (!obj?.incident_id?.toString().startsWith("BV-") && !obj?.bv_incident_id) return null;
  if (!obj?.severity && !obj?.type) return null;
  const lvl: "error" | "warn" | "info" = /critical/i.test(obj.severity || "") ? "error" : /high/i.test(obj.severity || "") ? "warn" : "info";
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "bluevoyant",
    level: lvl,
    category: "mdr",
    message: `[BlueVoyant] ${obj.type || "incident"} id=${obj.incident_id || ""} severity=${obj.severity || ""} campaign=${obj.campaign || ""}`,
    sourceIp: safeIp(obj.src_ip),
    action: "alert",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "bluevoyant-json",
  };
}

// ── Batch 73 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Stellar Cyber Open XDR alert JSON
//   { "alert_id": "SC-12345", "xdr_kill_chain": "Lateral Movement", "score": 92, "tactic": "Discovery",

// Hunters.ai SOC Platform lead JSON
//   { "lead_id": "HNT-56789", "rule": "Lateral_Movement_via_SMB", "severity": "critical",
//     "entity": { "type": "user", "email": "jdoe@corp.com" }, "src_ip": "10.1.1.5" }
export function parseHuntersJson(obj: any): NormalizedLog | null {
  if (!obj?.lead_id?.toString().startsWith("HNT-") && !obj?.hunter_rule) return null;
  if (!obj?.severity && !obj?.rule) return null;
  const lvl: "error" | "warn" | "info" = /critical/i.test(obj.severity || "") ? "error" : /high/i.test(obj.severity || "") ? "warn" : "info";
  const entity = obj.entity?.email || obj.entity?.name || obj.entity;
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "hunters-ai",
    level: lvl,
    category: "siem",
    message: `[Hunters] ${obj.rule || obj.hunter_rule || "lead"} id=${obj.lead_id || ""} severity=${obj.severity || ""} entity=${entity || ""}`,
    sourceIp: safeIp(obj.src_ip),
    user: safeUser(typeof entity === "string" ? entity : undefined),
    action: "alert",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "hunters-ai-json",
  };
}

// Code42 Incydr insider threat JSON
//   { "eventId": "C42-78901", "type": "FILE_EXFILTRATION", "riskScore": 85,
//     "user": { "userUid": "u123", "email": "jdoe@corp.com" }, "file": { "fileName": "Q4_strategy.xlsx" },
//     "destination": { "category": "Cloud Storage", "name": "Dropbox" } }
export function parseCode42IncydrJson(obj: any): NormalizedLog | null {
  if (!obj?.eventId?.toString().startsWith("C42-") && !obj?.riskScore) return null;
  if (!obj?.type && !obj?.file?.fileName) return null;
  const score = typeof obj.riskScore === "number" ? obj.riskScore : parseInt(obj.riskScore || "0");
  const userEmail = obj.user?.email || obj.userEmail;
  const fileName = obj.file?.fileName || obj.fileName;
  const dest = obj.destination?.name || obj.destination?.category || obj.dest;
  return {
    timestamp: obj.eventTimestamp ? vendorTime(obj.eventTimestamp) : new Date(),
    source: "code42-incydr",
    level: score >= 80 ? "error" : score >= 50 ? "warn" : "info",
    category: "dlp",
    // Incydr's riskScore is the product's whole triage model — it is what an
    // analyst sorts the queue by — and it decided `level` here while reaching
    // no output field at all. Two exfiltration events at 88 and 81 both land on
    // "error" and were then indistinguishable, so the ranking the product exists
    // to provide could not be reconstructed downstream.
    message: [`[Code42] ${obj.type || "event"}`,
              obj.eventId ? `id=${obj.eventId}` : "", userEmail ? `user=${userEmail}` : "",
              fileName ? `file=${fileName}` : "", dest ? `dest=${dest}` : "",
              Number.isFinite(score) && score > 0 ? `riskScore=${score}` : ""].filter(Boolean).join(" "),
    user: safeUser(userEmail),
    action: /exfiltration|upload|sync/i.test(obj.type || "") ? "deny" : "allow",
    fields: {
      ...(fileName ? { fileName: String(fileName).slice(0, 300) } : {}),
      ...(Number.isFinite(score) && score > 0 ? { riskScore: String(score) } : {}),
      ...(dest ? { targetObject: String(dest).slice(0, 128) } : {}),
    },
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "code42-incydr-json",
  };
}

// ThreatConnect threat intelligence JSON
//   { "id": "TC-11223", "type": "Address", "summary": "192.168.1.1", "rating": 5,
//     "confidence": 75, "owner": { "name": "MyOrg" }, "threatAssessRating": 4.5 }
export function parseThreatConnectJson(obj: any): NormalizedLog | null {
  if (!obj?.id?.toString().startsWith("TC-") && !obj?.threatAssessRating) return null;
  if (!obj?.summary && !obj?.type) return null;
  const rating = typeof obj.rating === "number" ? obj.rating : parseFloat(obj.rating || "0");
  const confidence = typeof obj.confidence === "number" ? obj.confidence : parseInt(obj.confidence || "0");
  return {
    timestamp: obj.dateAdded ? vendorTime(obj.dateAdded) : new Date(),
    source: "threatconnect",
    level: rating >= 4 ? "error" : rating >= 2 ? "warn" : "info",
    category: "threat-intel",
    message: `[ThreatConnect] ${obj.type || "indicator"} id=${obj.id || ""} value=${obj.summary || ""} rating=${obj.rating || ""} confidence=${confidence}`,
    sourceIp: safeIp(/address|ip/i.test(obj.type || "") ? obj.summary : undefined),
    // NO action. This is an intel-platform rating; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "threatconnect-json",
  };
}

// Arctic Wolf Networks MDR observation JSON
//   { "observation_id": "AW-44556", "type": "Escalation", "severity": "critical",
//     "tactic": "Persistence", "src_ip": "10.5.5.5", "user": "admin", "asset": "dc01.corp.com" }
export function parseArcticWolfJson(obj: any): NormalizedLog | null {
  if (!obj?.observation_id?.toString().startsWith("AW-") && !obj?.mdr_alert) return null;
  if (!obj?.severity && !obj?.tactic) return null;
  const lvl: "error" | "warn" | "info" = /critical/i.test(obj.severity || "") ? "error" : /high/i.test(obj.severity || "") ? "warn" : "info";
  return {
    timestamp: obj.created_at ? vendorTime(obj.created_at) : new Date(),
    source: "arctic-wolf",
    level: lvl,
    category: "mdr",
    message: `[ArcticWolf] ${obj.type || "observation"} id=${obj.observation_id || ""} severity=${obj.severity || ""} tactic=${obj.tactic || ""}`,
    sourceIp: safeIp(obj.src_ip),
    hostname: obj.asset || obj.hostname,
    user: safeUser(obj.user),
    action: "alert",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "arctic-wolf-json",
  };
}

// ── Batch 72 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Splunk Enterprise Security JSON (notable event)
//   { "notable_id": "SA-ThreatIntel-1234", "search_name": "Suspicious_File_Access", "risk_score": 68, "status": "New", "host": "server01", "user": "jdoe" }
export function parseSplunkESJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const notableId = obj.notable_id ?? obj.notableId ?? obj.event_id ?? "";
  const searchName = obj.search_name ?? obj.searchName ?? obj.rule ?? "";
  const riskScore = obj.risk_score ?? obj.riskScore ?? 0;
  const status = obj.status ?? "";
  const host = obj.host ?? obj.hostname ?? "";
  const user = obj.user ?? obj.username ?? "";
  if (!searchName || !notableId) return null;
  if (!/\b(?:SA-ThreatIntel|splunk.*es|notable|risk_score|SplunkES)\b/i.test(String(notableId) + String(obj.source ?? "") + String(searchName))) return null;
  const score = typeof riskScore === "number" ? riskScore : parseInt(String(riskScore), 10);
  const level = score >= 80 ? "error" : score >= 60 ? "error" : score >= 40 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "splunk-es",
    level,
    category: "siem",
    // `src` and `dest` are Splunk's Common Information Model field names — the
    // two ends of whatever the notable is about — and neither was read. On a
    // "Brute Force Access Behavior Detected" notable that is the attacking
    // address and the host it reached, so the one notable whose entire purpose
    // is naming a source arrived with no address at all.
    message: [`Splunk ES: ${searchName}`,
              riskScore ? `risk=${riskScore}` : "",
              status ? `status=${status}` : "",
              host ? `host=${host}` : "",
              user ? `user=${user}` : "",
              obj.src ? `src=${obj.src}` : "",
              obj.dest ? `dest=${obj.dest}` : ""].filter(Boolean).join(" "),
    user: safeUser(String(user) || undefined),
    hostname: String(host) || undefined,
    sourceIp: safeIp(obj.src ?? obj.src_ip ?? obj.source_ip),
    destinationIp: safeIp(obj.dest ?? obj.dest_ip ?? obj.destination_ip),
    fields: {
      ...(obj.security_domain ? { findingType: String(obj.security_domain).slice(0, 64) } : {}),
      ...(obj.urgency ? { vendorSeverity: String(obj.urgency).slice(0, 16) } : {}),
      ...(notableId ? { detectionId: String(notableId).slice(0, 96) } : {}),
      ...(obj.status_label ? { outcome: String(obj.status_label).slice(0, 32) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSplunkESJson",
  };
}

// Microsoft Defender XDR JSON
//   { "id": "da1234567890", "title": "SuspiciousPowerShellExec", "category": "Execution", "severity": "High", "devices": [{"deviceName": "WORKST-01"}], "mitreTechniques": ["T1059"] }
export function parseMSDefenderXDRJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const alertId = obj.id ?? obj.alertId ?? "";
  const title = obj.title ?? obj.displayName ?? "";
  const severity = obj.severity ?? "";
  const category = obj.category ?? "";
  // The /api/alerts payload — the shape this parser's own `da637…` id guard is
  // written for — names the machine `computerDnsName`, not `deviceName`. Reading
  // only deviceName meant a High-severity credential-dumping alert landed with NO
  // device attribution at all: no host to isolate, no join to that machine's other
  // telemetry, no per-asset risk contribution.
  // Microsoft Graph's alerts_v2 puts the device and the account inside
  // `evidence[]` as typed entries — deviceEvidence.deviceDnsName,
  // userEvidence.userAccount.{userPrincipalName, accountName}. Neither was read,
  // so the alert Graph actually returns had no host and no user.
  const gEv: any[] = Array.isArray(obj.evidence) ? obj.evidence : [];
  const gDevice = gEv.find((e: any) => typeof e?.deviceDnsName === "string" && e.deviceDnsName);
  const gUser = gEv.find((e: any) => e?.userAccount && typeof e.userAccount === "object")?.userAccount
    ?? gDevice?.loggedOnUsers?.[0];
  const deviceName = obj.devices?.[0]?.deviceName ?? obj.deviceName ?? obj.device?.name ?? gDevice?.deviceDnsName
    ?? obj.computerDnsName ?? obj.machineId ?? "";
  const mitreTechniques = (obj.mitreTechniques ?? []).join(",");
  const userName = obj.relatedUser?.userName ?? obj.userName
    ?? (Array.isArray(obj.evidence) ? obj.evidence.find((e: any) => e?.accountName)?.accountName : undefined)
    ?? gUser?.userPrincipalName ?? gUser?.accountName ?? "";
  // evidence[] carries the file hashes, and the post-parse IOC sweep only scans
  // `message` — so the sha256 of the tool that ran was in the record and in no
  // field threat-intel enrichment or a hash pivot could reach.
  const ev = Array.isArray(obj.evidence) ? obj.evidence : [];
  const evIocs: string[] = [];
  for (const e of ev.slice(0, 20)) {
    if (typeof e?.sha256 === "string" && /^[0-9a-f]{64}$/i.test(e.sha256)) evIocs.push(`sha256:${e.sha256}`);
    if (typeof e?.sha1 === "string" && /^[0-9a-f]{40}$/i.test(e.sha1)) evIocs.push(`sha1:${e.sha1}`);
    if (typeof e?.ipAddress === "string") evIocs.push(`ip:${e.ipAddress}`);
  }
  const evFile = ev.find((e: any) => e?.fileName)?.fileName;
  // evidence[].processCommandLine is the command that ran, and it reached the
  // message nowhere: the alert titled "Suspicious PowerShell command line",
  // whose evidence is
  // `powershell.exe -NoP -NonI -W Hidden -Enc JABzAD0ATgBlAHcA…`, was searchable
  // only by its title. Nearly every shipped rule condition reads `message`, so
  // "Encoded PowerShell Execution" — which matches on `-Enc` — could not see the
  // alert Defender raised for exactly that.
  const evCmd = ev.find((e: any) => typeof e?.processCommandLine === "string"
    && e.processCommandLine.trim())?.processCommandLine;
  if (!alertId || !title) return null;
  if (!/^da[0-9a-f]{10}/i.test(String(alertId)) && !/\b(?:ExecutionAlert|DefenderXDR|mdefender|T\d{4})\b/i.test(String(mitreTechniques) + String(category))) return null;
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: obj.createdDateTime ? vendorTime(obj.createdDateTime) : new Date(),
    source: "mdefender-xdr",
    level: sevMap[String(severity).toLowerCase()] ?? "warn",
    category: "edr",
    // …and the same holds for the FILE the evidence names and for Defender's own
    // `description`. On the corpus alert the title is "Suspicious credential
    // dumping activity" — which contains neither "lsass" nor a tool name — while
    // evidence[0].fileName is `procdump64.exe` and the description reads "A
    // process was observed accessing LSASS memory…". "LSASS Process Memory
    // Accessed" (critical) needs BOTH `lsass` and a dumping indicator, and this
    // message carried neither: a genuine credential-dump detection, with the
    // tool named in the record, was dark to the rule written for it. The command
    // line above was only half the evidence.
    message: `Defender XDR: ${title}${severity ? ` severity=${severity}` : ""}${category ? ` category=${category}` : ""}${mitreTechniques ? ` MITRE=${mitreTechniques}` : ""}${deviceName ? ` device=${deviceName}` : ""}${evFile ? ` file=${String(evFile).slice(0, 300)}` : ""}${evCmd ? ` cmd=${String(evCmd).slice(0, 500)}` : ""}${obj.description ? ` — ${String(obj.description).slice(0, 400)}` : ""}`,
    user: safeUser(userName || undefined),
    hostname: deviceName || undefined,
    sourceIp: safeIp(ev.find((e: any) => typeof e?.ipAddress === "string")?.ipAddress) ?? safeIp(gDevice?.ipInterfaces?.[0]),
    // `status` (New / InProgress / Resolved) is the alert's disposition and never
    // reached `action`, so triage queries could not filter on it.
    action: obj.status ?? obj.classification ?? undefined,
    iocs: evIocs.length ? Array.from(new Set(evIocs)) : undefined,
    fields: {
      ...(evFile ? { fileName: String(evFile).slice(0, 300) } : {}),
      ...(evCmd ? { commandLine: String(evCmd).slice(0, 500) } : {}),
      ...(obj.mitreTechniques?.[0] ? { mitreTechniqueId: String(obj.mitreTechniques[0]) } : {}),
      ...(obj.incidentId != null ? { incidentId: String(obj.incidentId) } : {}),
      ...(obj.detectionSource ? { detectionSource: String(obj.detectionSource) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseMSDefenderXDRJson",
  };
}

// SentinelOne JSON
//   { "threatInfo": { "threatId": "S1-THREAT-7890", "threatName": "Ransomware.WannaCry", "confidenceLevel": "malicious", "mitigationStatus": "quarantined" }, "agentDetectionInfo": { "computerName": "LAPTOP-05" } }
export function parseSentinelOneJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const threatInfo = obj.threatInfo ?? obj;
  const threatId = threatInfo.threatId ?? obj.id ?? "";
  const threatName = threatInfo.threatName ?? threatInfo.name ?? "";
  const confidence = threatInfo.confidenceLevel ?? obj.confidence ?? "";
  const mitigation = threatInfo.mitigationStatus ?? obj.mitigation_status ?? "";
  const deviceName = obj.agentDetectionInfo?.computerName ?? obj.computerName ?? obj.device ?? "";
  if (!threatId || !threatName) return null;
  // `id` + `name` + `confidence` is universal VULNERABILITY vocabulary, not
  // SentinelOne's: a GitLab SAST report-schema vulnerability object carries all
  // three (GitLab's `confidence` is "High"/"Medium"), so a static-analysis
  // finding was reported as an EDR threat detection — wrong product, wrong
  // category, and the file, line and CWE all dropped. Require SentinelOne's own
  // envelope: the nested threatInfo/agentDetectionInfo objects, its threat-id
  // prefix, or a mitigation status.
  const s1Shape = obj.threatInfo != null || obj.agentDetectionInfo != null
    || obj.sentinelone != null || obj.agentRealtimeInfo != null
    || /^S1-THREAT-/i.test(String(threatId)) || !!mitigation;
  if (!s1Shape) return null;
  const isMalicious = /\b(malicious|suspicious)\b/i.test(String(confidence));
  return {
    timestamp: obj.createdAt ? vendorTime(obj.createdAt) : new Date(),
    source: "sentinelone",
    level: isMalicious ? "error" : "warn",
    category: "edr",
    message: `SentinelOne: ${threatName}${confidence ? ` confidence=${confidence}` : ""}${mitigation ? ` mitigation=${mitigation}` : ""}${deviceName ? ` device=${deviceName}` : ""}${threatId ? ` id=${threatId}` : ""}`,
    hostname: deviceName || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSentinelOneJson",
  };
}

// Trellix (McAfee ePO) JSON
//   { "event_id": "TRELLIX-5000", "threat_name": "Generic.Trojan", "device": "PC-001", "severity": "High", "rule": "DetectTrojan", "action": "Quarantined" }
export function parseTrellixJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Trellix ePO/ENS emits PascalCase — ThreatName, TargetHostName,
  // ThreatSeverity, ThreatActionTaken, AnalyzerName — and only the lowerCamel
  // API spellings were read, so a genuine Endpoint Security detection fell
  // through to the generic JSON fallback and came out as category
  // "application" with no action at all.
  const eventId = obj.event_id ?? obj.eventId ?? obj.EventID ?? obj.AnalyzerName ?? "";
  const threatName = obj.threat_name ?? obj.threatName ?? obj.ThreatName ?? obj.name ?? "";
  const device = obj.device ?? obj.hostname ?? obj.TargetHostName ?? "";
  const severity = obj.severity ?? obj.ThreatSeverity ?? "";
  const action = obj.action ?? obj.mitigation ?? obj.ThreatActionTaken ?? "";
  const rule = obj.rule ?? obj.ruleName ?? "";
  if (!threatName || !eventId) return null;
  if (!/^TRELLIX-/i.test(String(eventId))
      && !/\b(?:McAfee|trellix|ePO|EPO_Agent)\b/i.test(String(obj.source ?? "") + String(rule) + String(obj.AnalyzerName ?? ""))) return null;
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "trellix",
    level: sevMap[String(severity).toLowerCase()] ?? "warn",
    category: "endpoint_protection",
    action: normalizeAction(String(action)) || undefined,
    message: `Trellix: ${threatName}${severity ? ` severity=${severity}` : ""}${action ? ` action=${action}` : ""}${device ? ` device=${device}` : ""}`,
    hostname: device || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseTrellixJson",
  };
}

// ── Batch 71 JSON parsers ─────────────────────────────────────────────────────────────────────────

// IBM QRadar JSON (offense export)
//   { "id": 12345, "description": "Multiple Login Failures", "magnitude": 8, "categories": ["Authentication"], "source_address_ids": [...], "offense_source": "10.0.0.5" }
export function parseIBMQRadarJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const offenseId = obj.id ?? obj.offense_id ?? "";
  const description = obj.description ?? obj.event_name ?? "";
  const magnitude = obj.magnitude ?? 0;
  const categories = Array.isArray(obj.categories) ? obj.categories.join(",") : (obj.category ?? "");
  const offenseSource = obj.offense_source ?? obj.source_ip ?? "";
  if (!offenseId || !description) return null;
  if (!magnitude && !categories) return null;
  if (!/\b(?:QRadar|qradar|offense|magnitude|source_address)\b/i.test(String(obj.source ?? "") + String(description) + String(Object.keys(obj).join(",")))) return null;
  const mag = typeof magnitude === "number" ? magnitude : parseInt(String(magnitude), 10);
  const sev = typeof obj.severity === "number" ? obj.severity : NaN;
  // Magnitude is QRadar's own roll-up of severity/credibility/relevance and is
  // the number the offence list sorts on, so it leads; severity is the fallback
  // for the /siem/offenses shapes that omit it.
  const rank = Number.isFinite(mag) ? mag : sev;
  const level = rank >= 6 ? "error" : rank >= 4 ? "warn" : "info";
  // An offence carries a disposition, and dropping it made a triaged-and-closed
  // offence arrive indistinguishable from a live one — the analyst re-works a
  // case QRadar already settled. status is OPEN | HIDDEN | CLOSED; a closing
  // reason only exists once someone has closed it.
  const status = typeof obj.status === "string" ? obj.status.toUpperCase() : "";
  const closed = status === "CLOSED" || obj.close_time != null;
  const extras: Record<string, string> = {};
  if (status) extras.offenseStatus = status;
  if (Number.isFinite(sev)) extras.offenseSeverity = String(sev);
  if (typeof obj.credibility === "number") extras.offenseCredibility = String(obj.credibility);
  if (typeof obj.relevance === "number") extras.offenseRelevance = String(obj.relevance);
  if (typeof obj.event_count === "number") extras.eventCount = String(obj.event_count);
  if (typeof obj.offense_type === "number") extras.offenseType = String(obj.offense_type);
  if (obj.follow_up === true) extras.followUp = "true";
  // assigned_to is the ANALYST who owns the case, not the actor in the event —
  // putting it in `user` would make the responder look like the subject.
  if (typeof obj.assigned_to === "string" && obj.assigned_to) extras.assignedTo = obj.assigned_to;
  return {
    timestamp: obj.start_time ? vendorTime(obj.start_time) : new Date(),
    source: "qradar",
    level,
    category: "siem",
    message: `QRadar: ${String(description).replace(/\s+/g, " ").trim()}${offenseId ? ` offense=${offenseId}` : ""}${magnitude ? ` magnitude=${magnitude}` : ""}${categories ? ` categories=${categories}` : ""}${status ? ` status=${status}` : ""}`,
    sourceIp: safeIp(String(offenseSource) || undefined),
    // `action` is the verdict field 225 shipped rule predicates key on, and an
    // offence used to reach storage with none — invisible to every outcome
    // filter. Match the convention the sibling parseQRadarJson already ships so
    // a rule behaves the same whichever twin claims the record.
    // NO derived verdict. A QRadar OFFENSE is a correlation result; QRadar
    // permits and refuses nothing, so computing allow/deny from the offense
    // magnitude asserted an enforcement that never happened — and filed every
    // CLOSED offense as "allow", which reads as "this was permitted". The
    // offense's own status is the fact worth carrying.
    // NO action at all. `status` normalises to a VERDICT at the choke point —
    // "OPEN" becomes "allow" — which is worse than the magnitude-derived value
    // it replaced. The offense's status belongs in a field of its own, not in
    // the verdict column of a product that enforces nothing.
    // The offense's own status belongs in a field of its own, never in the
    // verdict column: `status` normalises to a VERDICT at the choke point —
    // "OPEN" becomes "allow" — so carrying it as `action` was worse than the
    // magnitude-derived value it replaced.
    fields: Object.keys(extras).length || typeof obj.status === "string"
      ? { ...extras, ...(typeof obj.status === "string" ? { outcome: obj.status.toLowerCase() } : {}) }
      : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseIBMQRadarJson",
  };
}

// Securonix UEBA JSON
//   { "spotter_id": "SEC-4567", "threat_model": "AccountCompromise", "risk_score": 92, "user": "jdoe", "violator_ip": "10.0.0.5", "policy": "RareActivity" }
export function parseSecuronixJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const spotterId = obj.spotter_id ?? obj.spotterId ?? "";
  const threatModel = obj.threat_model ?? obj.threatModel ?? obj.rule ?? "";
  const riskScore = obj.risk_score ?? obj.riskScore ?? 0;
  const user = obj.user ?? obj.username ?? "";
  const ip = obj.violator_ip ?? obj.source_ip ?? "";
  const policy = obj.policy ?? "";
  if (!threatModel || !user) return null;
  if (!/^SEC-/i.test(String(spotterId)) && !policy && !riskScore) return null;
  const score = typeof riskScore === "number" ? riskScore : parseInt(String(riskScore), 10);
  const level = score >= 80 ? "error" : score >= 60 ? "error" : score >= 40 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "securonix",
    level,
    category: "ueba",
    message: `Securonix: ${threatModel}${user ? ` user=${user}` : ""}${riskScore ? ` risk=${riskScore}` : ""}${policy ? ` policy=${policy}` : ""}${spotterId ? ` id=${spotterId}` : ""}`,
    sourceIp: safeIp(ip || undefined),
    user: safeUser(user || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseSecuronixJson",
  };
}

// ── Batch 70 JSON parsers ─────────────────────────────────────────────────────────────────────────

// ServiceNow ITSM JSON
//   { "incident_id": "INC0012345", "event": "IncidentCreated", "priority": "1", "category": "Security", "assignment_group": "SOC_Team", "user": "jsmith" }
export function parseServiceNowJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const event = obj.event ?? obj.eventType ?? obj.type ?? "";
  const incidentId = obj.incident_id ?? obj.number ?? obj.sys_id ?? "";
  const priority = String(obj.priority ?? obj.urgency ?? "");
  const category = obj.category ?? obj.subcategory ?? "";
  const user = obj.user ?? obj.opened_by ?? obj.caller_id ?? "";
  const assignmentGroup = obj.assignment_group ?? obj.assigned_to ?? "";
  if (!event || (!incidentId && !assignmentGroup)) return null;
  // The three values were CONCATENATED with no separator, so the junction
  // destroyed the word boundaries the pattern depends on: an event of
  // "IncidentCreated" followed by an id of "INC0012345" produced
  // "IncidentCreatedINC0012345…", where neither \bINC\b nor
  // \bIncidentCreated\b can match. Join on a delimiter.
  if (!/\b(?:IncidentCreated|IncidentResolved|ChangeRequest|Problem|ServiceNow|SNOW|INC|CHG)\b/i
        .test([event, incidentId, obj.source ?? ""].map(String).join(" "))) return null;
  // `critical` is NOT a legal level. The schema is error|warn|info|debug, and
  // anything outside it sails through to storage where every severity filter
  // and threshold comparison silently fails to match — the record is stored
  // but is invisible to the alerting that should have seen it first.
  const sevMap: Record<string, string> = { "1": "error", "2": "error", "3": "warn", "4": "info", "5": "info" };
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "servicenow",
    level: sevMap[priority] ?? "info",
    category: "itsm",
    message: `ServiceNow: ${event}${incidentId ? ` id=${incidentId}` : ""}${priority ? ` priority=${priority}` : ""}${category ? ` category=${category}` : ""}${assignmentGroup ? ` group=${assignmentGroup}` : ""}`,
    user: safeUser(String(user) || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseServiceNowJson",
  };
}

// PagerDuty JSON (webhook event)
//   { "event": { "data": { "id": "Q1234ABCD5678", "title": "High CPU", "service": { "name": "SecurityAlert" }, "urgency": "high", "escalation_policy": { "name": "SOC_OnCall" } } } }
export function parsePagerDutyJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const eventType = obj.event?.event_type ?? obj.event_type ?? obj.event ?? "";
  const data = obj.event?.data ?? obj.data ?? obj;
  const incidentId = data.id ?? obj.id ?? "";
  const title = data.title ?? data.summary ?? "";
  const service = data.service?.name ?? data.service ?? "";
  const urgency = data.urgency ?? obj.urgency ?? "";
  const policy = data.escalation_policy?.name ?? data.escalation_policy ?? "";
  if (!incidentId || !title) return null;
  if (!/\b(?:pagerduty|trigger|resolve|acknowledge|incident|escalate)\b/i.test(String(eventType) + String(obj.integration_key ?? "") + String(incidentId))) return null;
  const sevMap: Record<string, string> = { critical: "error", high: "error", low: "warn" };
  return {
    timestamp: obj.event?.occurred_at ? vendorTime(obj.event.occurred_at) : new Date(),
    source: "pagerduty",
    level: sevMap[String(urgency).toLowerCase()] ?? "warn",
    category: "incident_management",
    message: `PagerDuty: ${eventType || "alert"}${service ? ` service=${service}` : ""}${urgency ? ` urgency=${urgency}` : ""}${policy ? ` policy=${policy}` : ""}${incidentId ? ` id=${incidentId}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "parsePagerDutyJson",
  };
}

// ── Batch 69 JSON parsers ─────────────────────────────────────────────────────────────────────────

// CyberArk EPM JSON
//   { "event": "ElevationRequest", "app": "cmd.exe", "user": "jdoe", "policy": "Elevate_Approved", "machine": "WORKST-01", "agent_id": "EPM-1234" }
export function parseCyberArkEPMJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const event = obj.event ?? obj.eventType ?? "";
  const app = obj.app ?? obj.application ?? "";
  const user = obj.user ?? obj.username ?? "";
  const policy = obj.policy ?? "";
  const machine = obj.machine ?? obj.hostname ?? "";
  const agentId = obj.agent_id ?? obj.agentId ?? "";
  if (!event || !user) return null;
  if (!/^EPM-/i.test(String(agentId)) && !/\b(Elevation|EPM|Privilege|Endpoint)\b/i.test(String(event) + String(policy))) return null;
  // The verdict is not in `event`. `event` names the request ("Elevation
  // Request"); whether EPM allowed or refused it lives in `action` / `result` /
  // `status`. Testing only `event` meant a BLOCKED elevation of an executable
  // from a Downloads folder was scored `info` and carried no `action` at all —
  // invisible to every outcome filter, which is the one question anyone asks of
  // a privilege-management product.
  const verdict = String(obj.action ?? obj.result ?? obj.status ?? obj.decision ?? "");
  const isDenied = /\b(Denied|Blocked|Rejected|Deny|Block)\b/i.test(event + " " + verdict);
  const isAllowed = !isDenied && /\b(Allowed|Elevated|Permitted|Granted|Success)\b/i.test(event + " " + verdict);
  const extras: Record<string, string> = {};
  if (verdict) extras.epmVerdict = verdict;
  if (policy) extras.epmPolicy = String(policy);
  if (obj.reason) extras.epmReason = String(obj.reason);
  // The hash is a direct IOC and was dropped, so a blocked binary could not be
  // pivoted against threat intel or matched to the same file seen elsewhere.
  if (typeof obj.hash === "string") extras.fileHash = obj.hash;
  else if (typeof obj.sha256 === "string") extras.fileHash = obj.sha256;
  if (obj.publisher) extras.publisher = String(obj.publisher);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "cyberark-epm",
    level: isDenied ? "warn" : "info",
    category: "privilege_management",
    message: `CyberArk EPM: ${event}${verdict ? ` verdict=${verdict}` : ""}${app ? ` app=${app}` : ""}${user ? ` user=${user}` : ""}${policy ? ` policy=${policy}` : ""}${machine ? ` host=${machine}` : ""}${obj.reason ? ` reason=${obj.reason}` : ""}`,
    user: safeUser(user || undefined),
    hostname: machine || undefined,
    application: (typeof obj.application === "string" && obj.application) || undefined,
    action: isDenied ? "deny" : isAllowed ? "allow" : (verdict || undefined),
    fields: Object.keys(extras).length ? extras : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCyberArkEPMJson",
  };
}

// ── Batch 68 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Cisco IOS/IOS-XE JSON (structured syslog export via EEM/streaming telemetry)
//   { "facility": "SEC_LOGIN", "severity": 5, "mnemonic": "LOGIN_SUCCESS", "user": "admin", "source_ip": "192.168.1.1" }
export function parseCiscoIOSJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const facility = obj.facility ?? obj.Facility ?? "";
  const severityNum = obj.severity ?? obj.Severity ?? 0;
  const mnemonic = obj.mnemonic ?? obj.Mnemonic ?? "";
  const description = obj.description ?? obj.Description ?? obj.msg ?? "";
  const user = obj.user ?? obj.username ?? "";
  const srcIp = obj.source_ip ?? obj.src_ip ?? obj.sourceIp ?? "";
  if (!facility || !mnemonic) return null;
  if (!/\b(?:ios|SEC_LOGIN|LINEPROTO|BGP|OSPF|EIGRP|AAA|LINK|SYS)\b/i.test(String(facility))) return null;
  // `critical` is not a legal level — see the syslog sibling. Cisco IOS
  // severities 0-2 (emergency/alert/critical) are the most severe records the
  // device emits, and they were the ones no severity filter could match.
  const numMap: Record<number, string> = { 0: "error", 1: "error", 2: "error", 3: "error", 4: "warn", 5: "info", 6: "info", 7: "info" };
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "cisco-ios",
    level: numMap[Number(severityNum)] ?? "info",
    category: "network",
    message: `Cisco IOS: %${facility}-${severityNum}-${mnemonic}: ${String(description).slice(0, 120)}`,
    sourceIp: safeIp(srcIp || undefined),
    user: safeUser(user || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCiscoIOSJson",
  };
}

// Arista EOS JSON (CloudVision telemetry / event export)

// Dell EMC PowerScale (Isilon) JSON
//   { "audit_type": "protocol", "event": "write", "path": "/ifs/data/finance.xlsx", "user": "jdoe", "client_ip": "10.0.0.5", "bytes": 102400 }
export function parseDellEMCPowerScaleJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const auditType = obj.audit_type ?? obj.auditType ?? "";
  const event = obj.event ?? obj.operation ?? "";
  const path = obj.path ?? "";
  const user = obj.user ?? obj.username ?? "";
  const clientIp = obj.client_ip ?? obj.clientIp ?? "";
  const bytes = obj.bytes ?? 0;
  const success = obj.success ?? obj.result ?? "";
  if (!auditType || !event) return null;
  if (!/^\/ifs\//i.test(String(path)) && !auditType) return null;
  if (!/\b(?:protocol|data_access|smb|nfs)\b/i.test(String(auditType) + String(obj.source ?? ""))) return null;
  const isFailure = success === false || /\b(false|failure|deny|error)\b/i.test(String(success));
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "powerscale",
    level: isFailure ? "warn" : "info",
    category: "data_access",
    message: `PowerScale: ${event}${path ? ` path=${path}` : ""}${user ? ` user=${user}` : ""}${bytes ? ` bytes=${bytes}` : ""}`,
    sourceIp: safeIp(clientIp || undefined),
    user: safeUser(user || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseDellEMCPowerScaleJson",
  };
}

// NetApp ONTAP JSON
//   { "sv_type": "audit", "event": "file_create", "path": "/vol/vol0/data/report.xlsx", "user": "jdoe@corp", "client_ip": "10.0.0.5", "result": "success" }
export function parseNetAppONTAPJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const svType = obj.sv_type ?? obj.svType ?? "";
  const event = obj.event ?? obj.operation ?? "";
  const path = obj.path ?? "";
  const user = obj.user ?? obj.username ?? "";
  const clientIp = obj.client_ip ?? obj.clientIp ?? "";
  const result = obj.result ?? "";
  if (!event || !path) return null;
  // `^/vol/` is one literal spelling of an ONTAP junction path. Real audit
  // records name the volume directly ("/vol_payroll/2026/Q3"), so a DENIED
  // delete on a payroll volume failed this test and was stored unparsed.
  // An ONTAP-specific companion identifies the record far better than the
  // shape of its path does.
  const ontapMarker = obj.ontap_version ?? obj.vserver ?? obj.svm ?? obj.node
    ?? obj.volume ?? obj.netapp ?? svType;
  if (!ontapMarker && !/^\/vol\//i.test(String(path))) return null;
  const isFailure = /\b(failure|deny|denied|error)\b/i.test(String(result));
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "netapp-ontap",
    // ONTAP states its own severity on EMS events; it was ignored entirely.
    level: worstLevel(isFailure ? "warn" : "info",
      mapSeverity(String(obj.severity ?? "info"))),
    category: "data_access",
    // The storage VM and the volume are how a filer's records are grouped —
    // one filer serves many tenants — and neither reached the message.
    message: [`NetApp ONTAP: ${event}`,
              obj.vserver ? `vserver=${obj.vserver}` : "",
              obj.volume ? `volume=${obj.volume}` : "",
              path ? `path=${path}` : "",
              user ? `user=${user}` : "",
              result ? `result=${result}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(clientIp || undefined),
    // A denied operation is a verdict, and it was never set.
    action: isFailure ? "deny" : (typeof obj.operation === "string" ? obj.operation : undefined),
    hostname: typeof obj.node === "string" ? obj.node : undefined,
    user: safeUser(user || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseNetAppONTAPJson",
  };
}

// ── Batch 67 JSON parsers ─────────────────────────────────────────────────────────────────────────

// VMware vSphere / vCenter JSON
//   { "event": "UserLoggedIn", "user": "VSPHERE.LOCAL\\admin", "vm": "WebServer-01", "host": "esx-01.corp", "dc": "Datacenter1" }
export function parseVMwarevSphereJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const event = obj.event ?? obj.eventType ?? obj.type ?? "";
  const user = obj.user ?? obj.userName ?? "";
  // vCenter's event API nests every managed object as `{ name, <moref> }` — it
  // does NOT hand you a string. Reading them raw rendered "host=[object Object]
  // dc=[object Object]" in the message and put an OBJECT in `hostname`, so the
  // ESXi host a failed login was aimed at could not be read or grouped on.
  const _name = (v: unknown): string =>
    typeof v === "string" ? v
    : (v && typeof v === "object" && typeof (v as any).name === "string") ? (v as any).name
    : "";
  const vm = _name(obj.vm) || _name(obj.vmName);
  const host = _name(obj.host) || _name(obj.hostname) || _name(obj.hostName);
  const dc = _name(obj.dc) || _name(obj.datacenter);
  const srcIp = obj.ipAddress ?? obj.ip ?? obj.sourceIp;
  if (!event || (!vm && !host && !srcIp)) return null;
  if (!/\b(?:vim\.|Vsphere|vCenter|vpxd|UserLogged|LoginFail|VmReconfigured|DvsPort|Snapshot)\b/i.test(String(event) + String(obj.source ?? "") + String(obj.product ?? ""))) return null;
  // vCenter does not spell failure "LoginFail". A refused logon is
  // BadUsernameSessionEvent or NoAccessUserEvent, and neither matched, so a
  // failed root login from an external address was filed as `info` — a
  // brute-force against vCenter looked exactly like routine activity.
  const sev = String(obj.severity ?? "").toLowerCase();
  const isFailure = /\b(LoginFail|BadUsername|NoAccess|NoPermission|InvalidLogin|AccountLocked|Error|Failed|Fault|Denied)\b/i.test(event)
    || sev === "error";
  const isWarn = !isFailure && (sev === "warning" || /\b(Alarm|Warning)\b/i.test(event));
  const formatted = typeof obj.fullFormattedMessage === "string" ? obj.fullFormattedMessage : "";
  const extras: Record<string, string> = {};
  if (dc) extras.vsphereDatacenter = dc;
  if (vm) extras.vsphereVm = vm;
  if (obj.key !== undefined) extras.vsphereEventKey = String(obj.key);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp)
      : obj.createdTime ? vendorTime(obj.createdTime) : new Date(),
    source: "vsphere",
    level: isFailure ? "error" : isWarn ? "warn" : "info",
    category: "virtualization",
    message: `vSphere: ${event}${vm ? ` vm=${vm}` : ""}${host ? ` host=${host}` : ""}${dc ? ` dc=${dc}` : ""}${user ? ` user=${user}` : ""}${srcIp ? ` from=${srcIp}` : ""}${formatted ? ` — ${formatted}` : ""}`,
    user: safeUser(user || undefined),
    hostname: host || undefined,
    // A failed logon with no source address cannot be counted per-origin, so the
    // brute-force threshold rule had no group key to accumulate against.
    sourceIp: safeIp(typeof srcIp === "string" ? srcIp : undefined),
    action: isFailure ? "deny" : /UserLoginSessionEvent|SessionEvent/i.test(event) ? "allow" : undefined,
    fields: Object.keys(extras).length ? extras : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseVMwarevSphereJson",
  };
}

// HPE Aruba / ClearPass JSON

// ── Batch 66 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Claroty ICS/OT JSON
//   { "asset": "Historian-01", "ip": "10.20.1.5", "AlertType": "CriticalProtocol", "zone": "OT", "protocol": "EtherNet/IP", "severity": "high" }
export function parseClarotyJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const alertType = obj.AlertType ?? obj.alert_type ?? obj.event ?? "";
  const asset = obj.asset ?? "";
  const ip = obj.ip ?? obj.src_ip ?? "";
  const zone = obj.zone ?? "";
  const protocol = obj.protocol ?? "";
  const severity = obj.severity ?? "";
  const sessionId = obj.session_id ?? "";
  if (!alertType || !asset) return null;
  if (!zone && !protocol && !/\b(?:OT|ICS|SCADA|PLC)\b/i.test(String(zone) + String(obj.network ?? "") + String(obj.segment ?? ""))) return null;
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  // An OT alert is about one asset reaching another — an engineering workstation
  // writing to a PLC, an HMI issuing a stop. Only the SOURCE side was kept, so
  // "Unauthorized PLC Write" named who did it and never what they did it to: the
  // controller that actually moves the plant. Both halves, or the record cannot
  // be acted on.
  const dstAsset = obj.destination_asset ?? obj.dst_asset ?? obj.target_asset ?? "";
  const dstIp = obj.dst_ip ?? obj.destination_ip ?? obj.dest_ip ?? "";
  const extras: Record<string, string> = {};
  if (asset) extras.otSourceAsset = String(asset);
  if (dstAsset) extras.otTargetAsset = String(dstAsset);
  if (zone) extras.otZone = String(zone);
  if (obj.site) extras.otSite = String(obj.site);
  if (sessionId) extras.otSessionId = String(sessionId);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "claroty",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "ot_security",
    message: `Claroty: ${alertType}${asset ? ` asset=${asset}` : ""}${dstAsset ? ` target=${dstAsset}` : ""}${zone ? ` zone=${zone}` : ""}${protocol ? ` proto=${protocol}` : ""}${obj.site ? ` site=${obj.site}` : ""}${sessionId ? ` session=${sessionId}` : ""}`,
    sourceIp: safeIp(ip || undefined),
    destinationIp: safeIp(String(dstIp) || undefined),
    protocol: typeof protocol === "string" && protocol ? protocol.toLowerCase() : undefined,
    // An unauthorized write that Claroty saw is an observation, not a block —
    // it detects, it does not enforce. Say what it says rather than inventing a
    // verdict the product never rendered.
    action: /unauthorized|denied|blocked|refused/i.test(String(alertType)) ? "deny" : undefined,
    fields: Object.keys(extras).length ? extras : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseClarotyJson",
  };
}

// Dragos ICS/OT threat detection JSON
//   { "activity_group": "ELECTRUM", "indicator_type": "command-and-control", "asset": "SCADA-01", "ip": "192.168.100.5", "confidence": "high", "severity": "critical" }
export function parseDragosJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const group = obj.activity_group ?? obj.group ?? "";
  // Only accept Dragos's own indicator_type — generic obj.type ('f' in
  // Auth0 logs, 'request' in others) is too common and would steal any
  // JSON with an 'ip' field. Likewise require obj.activity_group to be
  // present (Dragos-specific) rather than the broad obj.group.
  const indicatorType = obj.indicator_type ?? "";
  const asset = obj.asset ?? "";
  const assetName = typeof (obj.asset ?? obj.asset_hostname ?? obj.asset_name) === "string"
    ? String(obj.asset ?? obj.asset_hostname ?? obj.asset_name) : "";
  // `src_ip`/`dst_ip` are what Dragos' notification JSON actually emits; only
  // `ip`/`source_ip` were read, so an OT detection naming both ends of a
  // PLC conversation arrived with neither. On an ICS network the asset is the
  // host, and the industrial protocol is the pivot. Stump Industries, LLC
  const ip = obj.ip ?? obj.source_ip ?? obj.src_ip ?? "";
  const confidence = obj.confidence ?? "";
  const severity = obj.severity ?? "";
  // The notification API names the detection `title` and describes what the
  // adversary did in `threat_behavior`; neither was read, so a Modbus write to
  // a SAFETY controller rendered as the bare word "ICSAlert" — the same string
  // every other Dragos detection produces.
  const event = obj.event ?? obj.detection ?? obj.title ?? obj.detection_name ?? "ICSAlert";
  // Demand at least one Dragos-distinctive field — without this the parser
  // happily claims any '{ip,type}' log (Auth0, generic Node JSON, …).
  if (!obj.activity_group && !indicatorType && !obj.detection_quad && !obj.icsAlert) return null;
  if (!asset && !ip) return null;
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "dragos",
    // Dragos grades severity NUMERICALLY (1-5), and (4).toLowerCase() throws a
    // TypeError. The whole JSON chain sits inside one try/catch, so that threw
    // the record away AND skipped every parser after this one — a Modbus write
    // to a safety controller was discarded rather than merely mis-levelled.
    // The type-fuzz gate could not have found this: it mutates fields the
    // CORPUS contains, and no corpus record reaches this parser.
    level: sevMap[String(severity ?? "").toLowerCase()]
      ?? (Number(severity) >= 4 ? "error" : Number(severity) >= 3 ? "warn"
        : Number.isFinite(Number(severity)) && String(severity).trim() !== "" ? "info" : "warn"),
    category: "ot_security",
    message: [`Dragos: ${event}`,
              obj.threat_behavior ? `behavior=${obj.threat_behavior}` : "",
              group ? `group=${group}` : "",
              indicatorType ? `type=${indicatorType}` : "",
              obj.detection_quad ? `quad=${obj.detection_quad}` : "",
              assetName ? `asset=${assetName}` : "",
              confidence ? `confidence=${confidence}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(ip || undefined),
    // The asset under attack is named `asset_ip`/`asset_hostname` on the
    // notification API; only the bare `asset` spelling was read, so an OT
    // detection arrived with no destination and no host. On an ICS network the
    // asset IS the thing that matters.
    destinationIp: safeIp(obj.dst_ip ?? obj.destination_ip ?? obj.asset_ip),
    protocol: typeof obj.protocol === "string" ? obj.protocol.toLowerCase() : undefined,
    hostname: assetName || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseDragosJson",
  };
}

// Veritas NetBackup backup job JSON
//   { "job_id": "NB-10042", "client": "server01.corp", "policy": "DailyBackup", "schedule": "Full", "status": "FAILED", "exit_code": 196 }
export function parseVeritasNetBackupJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const jobId = obj.job_id ?? obj.jobId ?? "";
  const client = obj.client ?? obj.hostname ?? "";
  const policy = obj.policy ?? "";
  const schedule = obj.schedule ?? "";
  const status = obj.status ?? "";
  const exitCode = obj.exit_code ?? obj.exitCode ?? 0;
  if (!jobId || !policy) return null;
  if (!/^NB-/i.test(String(jobId)) && !schedule) return null;
  const isFailed = /\b(FAILED|ABORTED|ERROR)\b/i.test(String(status));
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "netbackup",
    level: isFailed ? "error" : "info",
    category: "backup",
    message: `NetBackup: ${status || "JobEvent"}${client ? ` client=${client}` : ""}${policy ? ` policy=${policy}` : ""}${schedule ? ` schedule=${schedule}` : ""}${exitCode ? ` exit=${exitCode}` : ""}${jobId ? ` job=${jobId}` : ""}`,
    hostname: client || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseVeritasNetBackupJson",
  };
}

// Commvault backup/data protection JSON
//   { "job_id": "CV-98765", "client": "fileserver02", "subclient": "Default", "operation": "Backup", "level": "Full", "status": "Completed" }
export function parseCommvaultJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const jobId = obj.job_id ?? obj.jobId ?? "";
  const client = obj.client ?? obj.clientName ?? "";
  const subclient = obj.subclient ?? obj.subClientName ?? "";
  const operation = obj.operation ?? obj.operationType ?? "";
  const level = obj.level ?? obj.backupLevel ?? "";
  const status = obj.status ?? obj.jobStatus ?? "";
  const bytes = obj.bytes_transferred ?? obj.bytesTransferred ?? 0;
  if (!jobId || !operation) return null;
  if (!/^CV-/i.test(String(jobId)) && !subclient) return null;
  const isFailed = /\b(Failed|Error|Killed|Suspended)\b/i.test(String(status));
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "commvault",
    level: isFailed ? "error" : "info",
    category: "backup",
    message: `Commvault: ${operation}${level ? ` ${level}` : ""}${status ? ` status=${status}` : ""}${client ? ` client=${client}` : ""}${bytes ? ` bytes=${bytes}` : ""}${jobId ? ` job=${jobId}` : ""}`,
    hostname: client || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCommvaultJson",
  };
}

// ── Batch 65 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Tenable.ot OT vulnerability JSON
//   { "asset": "PLC-01", "ip": "192.168.10.5", "cve": "CVE-2021-34527", "severity": "High", "vendor": "Siemens", "protocol": "S7" }
export function parseTenableOTJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const asset = obj.asset ?? "";
  const ip = obj.ip ?? "";
  const cve = obj.cve ?? "";
  const severity = obj.severity ?? "";
  const vendor = obj.vendor ?? "";
  const model = obj.model ?? "";
  const protocol = obj.protocol ?? "";
  // Must have asset or ip plus at least one OT-specific field
  if ((!asset && !ip) || (!cve && !protocol && !vendor)) return null;
  // Distinguish from generic Tenable.sc — OT-specific protocols or vendor
  if (!protocol && !vendor && !obj.protocol && !obj.vendor) return null;
  // `ip` + `vendor` is not a Tenable OT record — `vendor` is the single most
  // generic field in the file. A SentinelOne Ranger device-discovery record was
  // claimed, and it names SentinelOne in its own payload. Require Tenable's own
  // marker or an OT/ICS signal a generic asset inventory would not carry.
  if (!obj.tenable && !obj.tenable_ot && !obj.plc && !obj.scada && !obj.purdue_level
      && !obj.ot_protocol && !obj.controller && !obj.firmware_version
      && !obj.plugin_id && !cve) return null;
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "tenable-ot",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "info",
    category: "ot_security",
    // Tenable.ot names the event `event_type`; only `event` was read, so the
    // literal fallback "Vulnerability" ALWAYS won and the vendor's own words
    // were discarded. On the corpus record that turned
    // event_type="Unauthorized Configuration Change" — someone reprogramming a
    // Siemens S7-1500 at Purdue level 2 — into "Tenable.ot: Vulnerability", a
    // different and far less urgent event. The parser also guards on
    // purdue_level / controller / firmware_version three lines up and then emits
    // none of them: the OT facts that make an OT record worth having.
    message: `Tenable.ot: ${obj.event_type ?? obj.event ?? "Vulnerability"}${asset ? ` asset=${asset}` : ""}${cve ? ` ${cve}` : ""}${vendor ? ` vendor=${vendor}` : ""}${model ? ` model=${model}` : ""}${protocol ? ` proto=${protocol}` : ""}${obj.controller ? ` controller=${obj.controller}` : ""}${obj.firmware_version ? ` firmware=${obj.firmware_version}` : ""}${obj.purdue_level !== undefined ? ` purdue=${obj.purdue_level}` : ""}`,
    sourceIp: safeIp(ip || undefined),
    fields: {
      ...(obj.event_type ? { findingType: String(obj.event_type).slice(0, 96) } : {}),
      ...(asset ? { targetObject: String(asset).slice(0, 128) } : {}),
      ...(severity ? { vendorSeverity: String(severity).slice(0, 16) } : {}),
      ...(obj.firmware_version ? { firmwareVersion: String(obj.firmware_version).slice(0, 64) } : {}),
      ...(obj.purdue_level !== undefined ? { purdueLevel: String(obj.purdue_level).slice(0, 8) } : {}),
      ...(obj.controller ? { deviceModel: String(obj.controller).slice(0, 96) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseTenableOTJson",
  };
}

// ForeScout NAC JSON
//   { "event": "DeviceQuarantined", "mac": "AA:BB:CC:DD:EE:FF", "ip": "10.0.0.55", "policy": "CompliancePolicy", "reason": "NoAgent" }
export function parseForeScoutJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const event = obj.event ?? "";
  const mac = obj.mac ?? "";
  const ip = obj.ip ?? obj.device_ip ?? "";
  const policy = obj.policy ?? "";
  const reason = obj.reason ?? "";
  if (!mac || !event) return null;
  if (!/\b(?:Device|NAC|Compliance|Policy|Quarantine|Forescout|CounterACT)\b/i.test(String(event) + String(obj.source ?? "") + String(obj.product ?? ""))) return null;
  const isBlock = /\b(Quarantined|NonCompliant|Blocked)\b/i.test(event);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "forescout",
    level: isBlock ? "warn" : "info",
    category: "network_access_control",
    message: `ForeScout: ${event}${mac ? ` mac=${mac}` : ""}${policy ? ` policy=${policy}` : ""}${reason ? ` reason=${reason}` : ""}`,
    sourceIp: safeIp(ip || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseForeScoutJson",
  };
}

// Shodan Alert JSON
//   { "alert_id": "abc123", "ip_str": "1.2.3.4", "port": 22, "vulns": { "CVE-2021-44228": {...} }, "tags": ["cloud"] }
export function parseShodanAlertJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // (id, ip, port) is a vast space of generic JSON. Require ip_str
  // (Shodan canonical key) AND at least one Shodan-distinctive signal:
  // vulns map, tags array, hostnames list, data, or shodan envelope.
  // (alert_id alone matches CB Cloud / Wiz / generic alerting JSON.)
  const alertId = obj.alert_id ?? "";
  const ipStr = obj.ip_str ?? "";
  const port = obj.port ?? 0;
  const vulns = obj.vulns ?? {};
  const tags = obj.tags ?? [];
  if (!ipStr && obj.vendor !== 'shodan' && obj.source !== 'shodan' && !obj.shodan) return null;
  if (Object.keys(vulns).length === 0 && tags.length === 0
      && !obj.hostnames && !obj.data && !obj.shodan) return null;
  const cveList = Object.keys(vulns).slice(0, 3).join(", ");
  const hasVulns = cveList.length > 0;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "shodan",
    level: hasVulns ? "warn" : "info",
    category: "threat_intelligence",
    message: `Shodan: Alert ${alertId} ip=${ipStr}${port ? ` port=${port}` : ""}${cveList ? ` vulns=${cveList}` : ""}${tags.length ? ` tags=${tags.join(",")}` : ""}`,
    sourceIp: safeIp(ipStr || undefined),
    port: safePort(port || undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseShodanAlertJson",
  };
}

// Zeek JSON log (conn/http/dns)
export function parseZeekJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const ts = obj.ts ?? 0;
  // files.log has no connection of its own — it names the file (fuid), who sent
  // it and who received it. It carried no uid, so it fell through to the generic
  // JSON fallback and the one fact it exists for, the file's type, reached no rule.
  if (ts && typeof obj.fuid === "string" && Array.isArray(obj.tx_hosts) && Array.isArray(obj.rx_hosts)) {
    const tx = String(obj.tx_hosts[0] ?? ""), rx = String(obj.rx_hosts[0] ?? "");
    const hash = obj.sha256 ?? obj.sha1 ?? obj.md5;
    return {
      timestamp: _flexibleEventTime(ts) ?? (Number.isFinite(Number(ts)) ? vendorTime(Number(ts) * 1000) : new Date()),
      source: "zeek", level: "info", category: "network",
      message: [`Zeek [files] fuid=${obj.fuid}`, obj.source ? `via=${obj.source}` : "", obj.mime_type ? `mime=${obj.mime_type}` : "",
                obj.filename ? `filename=${String(obj.filename).slice(0, 200)}` : "", tx ? `src=${tx}` : "", rx ? `dst=${rx}` : "",
                obj.total_bytes ?? obj.seen_bytes ? `bytes=${obj.total_bytes ?? obj.seen_bytes}` : "", hash ? `hash=${hash}` : ""].filter(Boolean).join(" "),
      sourceIp: safeIp(tx || undefined), destinationIp: safeIp(rx && rx !== tx ? rx : undefined),
      action: "seen",
      fields: { ...(obj.mime_type ? { mimeType: String(obj.mime_type) } : {}), ...(obj.filename ? { fileName: String(obj.filename).slice(0, 300) } : {}), ...(hash ? { fileHash: String(hash) } : {}) },
      rawLine: JSON.stringify(obj), parserUsed: "parseZeekJson",
    };
  }
  const uid = obj.uid ?? "";
  if (!uid || !ts) return null;
  const origH = obj["id.orig_h"] ?? obj.id?.orig_h ?? "";
  const respH = obj["id.resp_h"] ?? obj.id?.resp_h ?? "";
  if (!origH && !respH) return null;
  const proto = obj.proto ?? "";
  const respPort = obj["id.resp_p"] ?? obj.id?.resp_p ?? 0;
  const isNotice = typeof obj.note === "string";
  const query = typeof obj.query === "string" ? obj.query : undefined;
  const logType = obj._path ?? (isNotice ? "notice" : obj.method ? "http" : query || obj.qtype_name ? "dns" : "conn");
  const action = isNotice ? obj.note : obj.conn_state ?? obj.method ?? obj.qtype_name ?? "seen";
  // notice.log IS Zeek's alert stream — SSH::Password_Guessing at "info"
  // with the note unread meant the one log written to be acted on wasn't.
  const lvl: "error" | "warn" | "info" = isNotice ? "warn"
    : /REJ|RSTO|OTH|S0/i.test(String(obj.conn_state ?? "")) ? "warn" : "info";
  const msg = isNotice
    ? `Zeek notice ${obj.note}: ${obj.msg ?? ""} src=${origH}`.trim()
    : query
      ? `Zeek dns query=${query}${obj.qtype_name ? ` type=${obj.qtype_name}` : ""}${obj.rcode_name ? ` rcode=${obj.rcode_name}` : ""} src=${origH}`
      // What an http or conn record is about — the request, the agent that made
      // it, how long the session lasted — is what the network rules read, and the
      // line carried only the endpoints (with an empty `proto=` on http).
      : [`Zeek [${logType}] uid=${uid} src=${origH} dst=${respH}:${respPort}`, proto ? `proto=${proto}` : "", `state=${action}`,
         typeof obj.duration === "number" ? `duration=${obj.duration}` : "",
         typeof obj.orig_bytes === "number" ? `bytesOut=${obj.orig_bytes}` : "", typeof obj.resp_bytes === "number" ? `bytesIn=${obj.resp_bytes}` : "",
         obj.method && obj.host ? `host=${String(obj.host).slice(0, 253)}` : "", obj.method && obj.uri ? `uri=${String(obj.uri).slice(0, 400)}` : "",
         obj.method && obj.status_code ? `status=${obj.status_code}` : "", obj.method && obj.user_agent ? `ua="${String(obj.user_agent).slice(0, 200).replace(/"/g, "'")}"` : "",
        ].filter(Boolean).join(" ");
  return {
    // Zeek's default `ts` is epoch seconds, but the Elastic/Filebeat module
    // default (LogAscii::json_timestamps=JSON::TS_ISO8601) writes ISO-8601;
    // Number("2024-08-02T…") is NaN and the event was stamped with ingest time.
    timestamp: _flexibleEventTime(ts) ?? (ts && Number.isFinite(Number(ts)) ? vendorTime(Number(ts) * 1000) : new Date()),
    source: "zeek",
    level: lvl,
    category: isNotice ? "ids" : "network",
    message: msg,
    sourceIp: safeIp(origH),
    destinationIp: safeIp(respH),
    port: safePort(Number(respPort) || undefined),
    protocol: safeProto(proto),
    action: String(action),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseZeekJson",
  };
}

// RSA NetWitness JSON
export function parseRSANetWitnessJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const deviceClass = obj.device_class ?? obj.deviceClass ?? "";
  const alertName = obj.alert_name ?? obj.alertName ?? obj.rule_name ?? "";
  // `device_class` is RSA's own meta key; `alert_name`/`rule_name` plus an address
  // is every network security product on the market, and on that pair this parser
  // claimed Palo Alto Panorama, Check Point Infinity, ntopng and Varonis records
  // and rendered each as `NetWitness action=… src=… alert="…"`. Require RSA's own
  // key, or an alert name alongside a NetWitness marker.
  // …and `device_class` on its own is not RSA's key either: it is the standard
  // asset field for every IoT/medical-device platform — Asimily, Armis, Ordr,
  // Medigate — so an infusion pump alert with an mds_score was rendered as a
  // NetWitness NETWORK event, losing the device, the manufacturer and the CVE
  // count that make it a medical-device finding. Pair it, as alertName already is.
  const nwMarker = obj.session_id || obj.nwe_callback_id || obj.netwitness
    || obj.meta || obj.decoder_source;
  if (!(deviceClass && nwMarker) && !(alertName && nwMarker)) return null;
  if (!obj.source_ip && !obj.src_ip && !obj.session_id) return null;
  const action = obj.action ?? obj.verdict ?? "";
  const srcIp = obj.source_ip ?? obj.src_ip ?? "";
  const dstIp = obj.destination_ip ?? obj.dst_ip ?? "";
  const dstPort = obj.destination_port ?? obj.dst_port ?? 0;
  const score = Number(obj.score ?? obj.risk_score ?? obj.mds_score ?? 0);
  // The level came from the numeric score ALONE, and the medical-device
  // feed spells that score `mds_score`, so a HIGH-severity anomaly on an
  // infusion pump scored 78 fell through both tests and arrived as `info`.
  // Take the worse of the score band and the severity the record states.
  const lvl: "error" | "warn" | "info" = worstLevel(
    score >= 75 ? "warn" : "info",
    mapSeverity(String(obj.severity ?? "info"))) as "error" | "warn" | "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "rsa-netwitness",
    level: lvl,
    category: "network",
    message: `NetWitness ${deviceClass} action=${action} src=${srcIp} dst=${dstIp}:${dstPort} alert="${alertName}" score=${score}`,
    sourceIp: safeIp(String(srcIp)),
    destinationIp: safeIp(String(dstIp)),
    port: safePort(Number(dstPort) || undefined),
    action: String(action),
    // On a medical/OT device feed the DEVICE is the subject of the alert — an
    // infusion pump contacting an unapproved endpoint is only actionable if you
    // can say which pump. It was rendered into the message and keyed nowhere.
    // Stump Industries, LLC
    hostname: typeof obj.device_name === "string" ? obj.device_name
      : typeof obj.device === "string" ? obj.device
      : typeof obj.hostname === "string" ? obj.hostname : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseRSANetWitnessJson",
  };
}

// ── Batch 63 — Kubernetes Audit, containerd, Istio, Aqua Security ──────────────────────────────

// Kubernetes API server audit log syslog
//   kube-apiserver: verb=create resource=pods namespace=default user=system:serviceaccount:kube-system:coredns srcip=10.0.0.1 code=201 name=nginx-pod
export function parseKubeAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:kube[.\-]apiserver|kube-audit|k8s-audit)\b/i.test(line)) return null;
  if (!/\b(?:verb=|resource=|namespace=|code=\d{3}|user=system:)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const verb = /verb=(\S+)/i.exec(line)?.[1] ?? "";
  const resource = _kvq(line, "resource") ?? "";
  const namespace = /namespace=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const code = /code=(\d{3})/i.exec(line)?.[1] ?? "";
  const name = /\bname=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /srcip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const codeNum = parseInt(code || "200", 10);
  const lvl: "error" | "warn" | "info" = codeNum >= 400 || /delete|exec|escalat/i.test(verb) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "kube-apiserver",
    level: lvl,
    category: "security",
    message: `K8s Audit ${verb} ${resource}/${name} ns=${namespace} user=${user} src=${srcIp} code=${code}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: verb,
    rawLine: line,
    parserUsed: "parseKubeAuditSyslog",
  };
}

// containerd runtime syslog
//   containerd: event=ContainerStarted id=abc123def456 image=nginx:1.25-alpine namespace=production pod=web-7d4f9b-xxxx runtime=runc pid=12345
export function parseContainerdSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcontainerd\b/i.test(line)) return null;
  if (!/\b(?:ContainerStart|ContainerStop|ContainerKill|image=|runtime=runc|pid=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const containerId = /\bid=([a-f0-9]{12,64})/i.exec(line)?.[1] ?? "";
  const image = /image=(\S+)/i.exec(line)?.[1] ?? "";
  const namespace = /namespace=(\S+)/i.exec(line)?.[1] ?? "";
  const pod = /pod=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /Kill|OOM|privileged|root/i.test(event + user) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "containerd",
    level: lvl,
    category: "security",
    message: `containerd ${event} container=${containerId.slice(0, 12)} image=${image} ns=${namespace} pod=${pod} user=${user}`,
    user: safeUser(user),
    action: event,
    rawLine: line,
    parserUsed: "parseContainerdSyslog",
  };
}

// Istio service mesh syslog
//   istio: response_code=403 method=POST path=/api/v1/admin src_workload=frontend dst_workload=admin-svc src_ip=10.0.1.5
export function parseIstioSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bistio\b/i.test(line)) return null;
  if (!/\b(?:src_workload=|dst_workload=|response_code=|x-forwarded-for=|istio.*policy)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const code = /response_code=(\d{3})/i.exec(line)?.[1] ?? "";
  const method = /method=(\S+)/i.exec(line)?.[1] ?? "";
  const path = _kvq(line, "path") ?? "";
  const srcWorkload = /src_workload=(\S+)/i.exec(line)?.[1] ?? "";
  const dstWorkload = /dst_workload=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /src_ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = parseInt(code || "200", 10) >= 400 ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "istio",
    level: lvl,
    category: "network",
    message: `Istio ${method} ${path} code=${code} src=${srcWorkload} dst=${dstWorkload} ip=${srcIp}`,
    sourceIp: safeIp(srcIp),
    action: method,
    rawLine: line,
    parserUsed: "parseIstioSyslog",
  };
}

// Aqua Security container security syslog
//   aqua-security: event=BlockedExec container_id=abc123 image=nginx:latest user=nobody cmd="curl http://attacker.com" action=blocked risk=critical
export function parseAquaSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aqua[.\-]security|aqua.*policy|aqua.*runtime)\b/i.test(line)) return null;
  if (!/\b(?:BlockedExec|container_id=|image=|policy=.*Policy|action=blocked)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const containerId = /container_id=([a-f0-9]{12,64})/i.exec(line)?.[1] ?? "";
  const image = /image=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const cmd = /cmd="([^"]+)"/i.exec(line)?.[1] ?? /cmd=(\S+)/i.exec(line)?.[1] ?? "";
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "";
  const risk = /risk=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /critical|high|blocked/i.test(risk + action) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "aqua-security",
    level: lvl,
    category: "security",
    message: `Aqua ${event} container=${containerId.slice(0, 12)} image=${image} user=${user} cmd="${cmd}" action=${action} risk=${risk}`,
    user: safeUser(user),
    action,
    rawLine: line,
    parserUsed: "parseAquaSecuritySyslog",
  };
}

// Kubernetes Audit JSON
export function parseKubeAuditJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const kind = obj.kind ?? "";
  if (kind !== "Event" && kind !== "EventList") return null;
  const verb = obj.verb ?? "";
  if (!verb) return null;
  const resource = obj.objectRef?.resource ?? obj.resource ?? "";
  const namespace = obj.objectRef?.namespace ?? obj.namespace ?? "";
  const name = obj.objectRef?.name ?? obj.name ?? "";
  const user = obj.user?.username ?? obj.userAgent ?? "";
  const code = obj.responseStatus?.code ?? obj.statusCode ?? 0;
  const srcIp = Array.isArray(obj.sourceIPs) ? obj.sourceIPs[0] : (obj.sourceIPs ?? "");
  const lvl: "error" | "warn" | "info" = (Number(code) >= 400) || /delete|exec|escalat/i.test(verb) ? "warn" : "info";
  // THE REQUEST OBJECT IS WHERE THE SECURITY CONTENT OF A K8S AUDIT EVENT LIVES,
  // and it was thrown away. A Service being changed from ClusterIP to LoadBalancer
  // — the single action that puts an internal service on the internet — composed
  // as:
  //
  //   K8s Audit update services/redis ns=prod user=jdoe src= code=200
  //
  // identical, to the character, to the update that changes it BACK. Measured: no
  // rule in the library could tell the two apart, because the only difference was
  // `requestObject.spec.type`, which never reached the message. The same held for
  // the port, so `redis` on 6379 and `web` on 443 were also indistinguishable.
  //
  // Only the few fields that decide whether an event is a finding are read —
  // service type, the ports, privileged containers, hostNetwork and hostPID — and
  // each is named the way the manifest names it, so a rule reads what an operator
  // would type.
  const spec = obj.requestObject?.spec;
  const svcType = typeof spec?.type === "string" ? spec.type : "";
  const ports = Array.isArray(spec?.ports)
    ? spec.ports.map((x: any) => x?.port ?? x?.containerPort).filter((x: any) => x != null).slice(0, 6).join(",")
    : "";
  const containers = Array.isArray(spec?.containers) ? spec.containers : [];
  const privileged = containers.some((c: any) => c?.securityContext?.privileged === true);
  const specBits = [
    svcType ? `type=${svcType}` : "",
    ports ? `ports=${ports}` : "",
    privileged ? "privileged=true" : "",
    spec?.hostNetwork === true ? "hostNetwork=true" : "",
    spec?.hostPID === true ? "hostPID=true" : "",
  ].filter(Boolean).join(" ");
  return {
    timestamp: obj.requestReceivedTimestamp ? vendorTime(obj.requestReceivedTimestamp) : obj.stageTimestamp ? vendorTime(obj.stageTimestamp) : new Date(),
    source: "kube-apiserver",
    level: lvl,
    category: "security",
    message: `K8s Audit ${verb} ${resource}/${name} ns=${namespace} user=${user} src=${srcIp} code=${code}${specBits ? ` ${specBits}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(String(srcIp)),
    // A 403 Forbidden on `create pods` in a production namespace is a
    // privilege-escalation attempt; with `action: verb` it read as "create",
    // identical to the request that succeeded. The apiserver states the refusal
    // in `responseStatus.code`, which no generic extractor reads.
    action: Number(code) >= 400
      ? (Number(code) === 401 || Number(code) === 403 ? "block" : "fail")
      : verb,
    fields: { operation: String(verb ?? ""), outcome: Number(code) >= 400 ? "failure" : "success" },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseKubeAuditJson",
  };
}

// containerd runtime JSON
export function parseContainerdJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const topic = obj.topic ?? obj.Topic ?? "";
  if (!topic.startsWith("/tasks/") && !topic.startsWith("/containers/") && !obj.containerId) return null;
  const event = topic.split("/").pop() ?? obj.event ?? "";
  const containerId = obj.id ?? obj.containerId ?? obj.container_id ?? "";
  const namespace = obj.namespace ?? obj.Namespace ?? "";
  const image = obj.image ?? obj.Image ?? "";
  const pid = obj.pid ?? obj.Pid ?? 0;
  const lvl: "error" | "warn" | "info" = /kill|oom|exit/i.test(String(event)) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "containerd",
    level: lvl,
    category: "security",
    message: `containerd ${event} container=${String(containerId).slice(0, 12)} ns=${namespace} image=${image} pid=${pid}`,
    action: String(event),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseContainerdJson",
  };
}

// Istio access/policy JSON
export function parseIstioJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const responseCode = obj.response_code ?? obj.responseCode ?? 0;
  const method = obj.method ?? obj.request_method ?? "";
  if (!responseCode && !method) return null;
  if (!obj.destination_workload && !obj.dst_workload && !obj.upstream_cluster) return null;
  const path = obj.path ?? obj.request_url_path ?? "";
  const srcWorkload = obj.source_workload ?? obj.src_workload ?? "";
  const dstWorkload = obj.destination_workload ?? obj.dst_workload ?? "";
  // Istio's access log names the caller `downstream_remote_address`, as
  // "ip:port", and forwards the original client in `x-forwarded-for` (hyphens,
  // not underscores). Neither spelling was read, so an RBAC-denied call to
  // Vault's secrets API arrived with no source address at all — and in a mesh
  // the calling address is what identifies the workload that tried.
  const _istioDsr = String(obj.downstream_remote_address ?? "");
  const _istioXff = String(obj["x-forwarded-for"] ?? obj.x_forwarded_for ?? "").split(",")[0].trim();
  const srcIp = obj.source_address ?? obj.source_ip ?? (_istioXff
    || (_istioDsr.includes(":") ? _istioDsr.slice(0, _istioDsr.lastIndexOf(":")) : _istioDsr));
  const duration = obj.duration ?? obj.response_duration ?? 0;
  const lvl: "error" | "warn" | "info" = Number(responseCode) >= 400 ? "warn" : "info";
  return {
    timestamp: obj.start_time ? vendorTime(obj.start_time) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "istio",
    level: lvl,
    category: "network",
    message: `Istio ${method} ${path} code=${responseCode} src=${srcWorkload} dst=${dstWorkload} ip=${srcIp} duration=${duration}ms`,
    sourceIp: safeIp(String(srcIp)),
    // The HTTP METHOD is not a verdict — this is the Squid defect in a service
    // mesh. A 403 with response_flags=RBAC is Istio's authorization policy
    // REFUSING the call, which is the single most interesting thing a mesh
    // emits, and it read as "POST" exactly like the request that succeeded.
    action: Number(responseCode) >= 400
      ? (Number(responseCode) === 401 || Number(responseCode) === 403 ? "block" : "fail")
      : method,
    fields: { operation: String(method ?? ""), httpStatus: Number(responseCode) || 0,
              outcome: Number(responseCode) >= 400 ? "failure" : "success" },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseIstioJson",
  };
}

// Aqua Security JSON
export function parseAquaSecurityJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const category = obj.category ?? obj.type ?? "";
  if (!/runtime|network|drift|malware|compliance/i.test(String(category))) return null;
  const containerId = obj.container_id ?? obj.containerId ?? "";
  const image = obj.image ?? obj.image_name ?? "";
  if (!containerId && !image) return null;
  const user = obj.user ?? obj.process_user ?? "";
  const cmd = obj.cmd ?? obj.command ?? obj.process_name ?? "";
  const action = obj.action ?? obj.result ?? "";
  const risk = obj.risk ?? obj.severity ?? "";
  const lvl: "error" | "warn" | "info" = /critical|high|block/i.test(String(risk) + String(action)) ? "warn" : "info";
  return {
    timestamp: obj.date ? vendorTime(obj.date) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "aqua-security",
    level: lvl,
    category: "security",
    message: `Aqua ${category} container=${String(containerId).slice(0, 12)} image=${image} user=${user} cmd="${cmd}" action=${action} risk=${risk}`,
    user: safeUser(user),
    action: String(action),
    // A runtime-policy BLOCK named the node in `host_name`, its address in
    // `host_ip` and the offending binary in `process_name`, and all three were
    // dropped — so "which node blocked netcat, and how often" could not be
    // asked of the one event class Aqua exists to produce. The image is the
    // application dimension a container fleet is grouped by.
    // Stump Industries, LLC
    hostname: typeof obj.host_name === "string" ? obj.host_name
      : typeof obj.hostname === "string" ? obj.hostname : undefined,
    sourceIp: safeIp(obj.host_ip ?? obj.hostIp ?? obj.src_ip),
    application: image ? String(image) : undefined,
    fields: _aquaFields(obj),
    iocs: _hashIocs(obj),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAquaSecurityJson",
  };
}

// ── Batch 62 — AWS S3, Azure Blob, Databricks, Snowflake, Redshift ──────────────────────────────

// AWS S3 CloudTrail audit syslog
//   aws-s3: event=GetObject bucket=finance-data key=reports/q4-2024.xlsx requester=alice@corp.com src_ip=203.0.113.5 status=200 bytes=524288 region=us-east-1
export function parseAWSS3Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\baws[.\-]s3\b/i.test(line)) return null;
  if (!/\b(?:bucket=|GetObject|PutObject|DeleteObject|ListBucket|key=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const bucket = /bucket=(\S+)/i.exec(line)?.[1] ?? "";
  const key = /key=(\S+)/i.exec(line)?.[1] ?? "";
  const requester = /requester=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const srcIp = /src_ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const status = /status=(\d+)/i.exec(line)?.[1] ?? "";
  const bytes = /bytes=(\d+)/i.exec(line)?.[1] ?? "0";
  const lvl: "error" | "warn" | "info" = /Delete|403|401/i.test(event + status) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "aws-s3",
    level: lvl,
    category: "cloud",
    message: `AWS S3 ${event} bucket=${bucket} key=${key} requester=${requester} src=${srcIp} status=${status} bytes=${bytes}`,
    user: safeUser(requester),
    sourceIp: safeIp(srcIp),
    action: event,
    rawLine: line,
    parserUsed: "parseAWSS3Syslog",
  };
}

// Azure Blob Storage diagnostic log syslog
//   azure-blob: operation=GetBlob container=financial-data blob=reports/q4.xlsx ip=10.0.1.5 user=alice@corp.com status=200 bytes=524288 account=storageacct01
export function parseAzureBlobSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:azure[.\-]blob|StorageBlobLogs)\b/i.test(line)) return null;
  if (!/\b(?:container=|blob=|operation=GetBlob|operation=PutBlob|operation=DeleteBlob|account=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const operation = /operation=(\S+)/i.exec(line)?.[1] ?? "";
  const container = /container=(\S+)/i.exec(line)?.[1] ?? "";
  const blob = /blob=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const srcIp = /ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const status = /status=(\d+)/i.exec(line)?.[1] ?? "";
  const account = /account=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /Delete|403|401/i.test(operation + status) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "azure-blob",
    level: lvl,
    category: "cloud",
    message: `Azure Blob ${operation} account=${account} container=${container} blob=${blob} user=${user} src=${srcIp} status=${status}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: operation,
    rawLine: line,
    parserUsed: "parseAzureBlobSyslog",
  };
}

// Databricks audit log syslog
//   databricks: event=runCreate workspace_id=1234567890 user=data-engineer@corp.com cluster_id=0101-abc123 job_id=JOB-42 notebook_path=/Shared/ETL/pipeline src_ip=10.0.1.5
export function parseDatabricksSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bdatabricks\b/i.test(line)) return null;
  if (!/\b(?:workspace_id=|cluster_id=|notebook_path=|runCreate|job_id=|mlflow)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const workspaceId = /workspace_id=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const clusterId = /cluster_id=(\S+)/i.exec(line)?.[1] ?? "";
  const notebookPath = /notebook_path=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /src_ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /delete|fail|denied|admin/i.test(event) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "databricks",
    level: lvl,
    category: "cloud",
    message: `Databricks ${event} workspace=${workspaceId} cluster=${clusterId} notebook=${notebookPath} user=${user} src=${srcIp}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: event,
    rawLine: line,
    parserUsed: "parseDatabricksSyslog",
  };
}

// Snowflake query audit syslog
//   snowflake: event=QUERY_COMPLETED user=analyst@corp.com database=PROD_DB warehouse=COMPUTE_WH query_type=SELECT rows_produced=150000 execution_ms=4200 query_id=01a2b3c4
export function parseSnowflakeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsnowflake\b/i.test(line)) return null;
  if (!/\b(?:database=|warehouse=|query_id=|QUERY_COMPLETED|rows_produced=|execution_ms=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const database = /database=(\S+)/i.exec(line)?.[1] ?? "";
  const warehouse = /warehouse=(\S+)/i.exec(line)?.[1] ?? "";
  const queryType = /query_type=(\S+)/i.exec(line)?.[1] ?? "";
  const rows = /rows_produced=(\d+)/i.exec(line)?.[1] ?? "0";
  const execMs = /execution_ms=(\d+)/i.exec(line)?.[1] ?? "0";
  const lvl: "error" | "warn" | "info" = /DROP|DELETE|GRANT|COPY/i.test(queryType + event) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "snowflake",
    level: lvl,
    category: "cloud",
    message: `Snowflake ${event} db=${database} warehouse=${warehouse} type=${queryType} rows=${rows} ms=${execMs} user=${user}`,
    user: safeUser(user),
    action: queryType || event,
    rawLine: line,
    parserUsed: "parseSnowflakeSyslog",
  };
}

// Amazon Redshift audit syslog
//   redshift: event=Query cluster=prod-cluster database=analytics user=etl-user query_type=COPY rows=1000000 execution_s=45 src_ip=10.0.1.5 table=events
export function parseRedshiftSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bredshift\b/i.test(line)) return null;
  if (!/\b(?:cluster=|database=|query_type=|rows=|table=|connection_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const cluster = /cluster=(\S+)/i.exec(line)?.[1] ?? "";
  const database = /database=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const queryType = /query_type=(\S+)/i.exec(line)?.[1] ?? "";
  const table = /table=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /src_ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /DROP|DELETE|GRANT|fail/i.test(queryType + event) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "redshift",
    level: lvl,
    category: "cloud",
    message: `Redshift ${event} cluster=${cluster} db=${database} user=${user} type=${queryType} table=${table} src=${srcIp}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: queryType || event,
    rawLine: line,
    parserUsed: "parseRedshiftSyslog",
  };
}

// ── Batch 61 — Zendesk, Confluence, Bitbucket, AWS IAM, Zoom ───────────────────────────────────

// Zendesk support/security audit syslog

// Confluence audit log syslog
//   confluence: event=PageCreated space=SECURITY title="Incident Response Runbook" author=bob@corp.com page_id=98765 ip=10.0.1.5
export function parseConfluenceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bconfluence\b/i.test(line)) return null;
  if (!/\b(?:space=|page_id=|PageCreated|SpacePermission|UserLogin|author=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const space = /space=(\S+)/i.exec(line)?.[1] ?? "";
  const title = /title="([^"]+)"/i.exec(line)?.[1] ?? /title=(\S+)/i.exec(line)?.[1] ?? "";
  const author = /author=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const pageId = /page_id=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /Permission|Denied|Delete|Admin/i.test(event) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "confluence",
    level: lvl,
    category: "security",
    message: `Confluence ${event} space=${space} page=${pageId} title="${title}" author=${author} src=${srcIp}`,
    user: safeUser(author),
    sourceIp: safeIp(srcIp),
    action: event,
    rawLine: line,
    parserUsed: "parseConfluenceSyslog",
  };
}

// Bitbucket Server/Cloud audit syslog
//   bitbucket: event=RepoPushForce repo=security-tools branch=main user=dave@corp.com commits=5 ip=10.0.2.3 project=INFRA
export function parseBitbucketSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bbitbucket\b/i.test(line)) return null;
  if (!/\b(?:repo=|RepoPush|PullRequest|branch=|project=|commits=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const repo = /repo=(\S+)/i.exec(line)?.[1] ?? "";
  const branch = /branch=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const project = /project=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /force|delete|admin|secret/i.test(event + branch) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "bitbucket",
    level: lvl,
    category: "security",
    message: `Bitbucket ${event} repo=${repo} branch=${branch} user=${user} project=${project} src=${srcIp}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: event,
    rawLine: line,
    parserUsed: "parseBitbucketSyslog",
  };
}

// AWS IAM policy/key event syslog
//   aws-iam: event=CreateAccessKey user=svc-deploy key_id=AKIAIOSFODNN7EXAMPLE account=123456789 region=us-east-1 source_ip=10.0.1.5 status=Success
export function parseAWSIAMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\baws[.\-]iam\b/i.test(line)) return null;
  if (!/\b(?:CreateAccessKey|DeleteUser|AttachPolicy|PutRolePolicy|CreateRole|key_id=AKIA)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const keyId = /key_id=(\S+)/i.exec(line)?.[1] ?? "";
  const account = /account=(\S+)/i.exec(line)?.[1] ?? "";
  const region = /region=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /source_ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const status = /status=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /Delete|Detach|Deny|fail/i.test(event + status) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "aws-iam",
    level: lvl,
    category: "identity",
    message: `AWS IAM ${event} user=${user} keyId=${keyId} account=${account} region=${region} src=${srcIp} status=${status}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: event,
    rawLine: line,
    parserUsed: "parseAWSIAMSyslog",
  };
}

// Zoom meeting/security event syslog
//   zoom: event=MeetingJoined meeting_id=123456789 user=carol@corp.com role=Attendee join_type=WebClient ip=203.0.113.5 recording=false password_protected=true
export function parseZoomSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bzoom\b/i.test(line)) return null;
  if (!/\b(?:meeting_id=|MeetingJoined|MeetingEnded|ScreenShared|RecordingStarted|join_type=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const meetingId = /meeting_id=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const role = /role=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const recording = /recording=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /Record|Share|Bomb|removed/i.test(event) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "zoom",
    level: lvl,
    category: "security",
    message: `Zoom ${event} meeting=${meetingId} user=${user} role=${role} src=${srcIp} recording=${recording}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: event,
    rawLine: line,
    parserUsed: "parseZoomSyslog",
  };
}

// ── Batch 61 JSON parsers — Zendesk, Confluence, Bitbucket, AWS IAM, Zoom ───────────────────────


export function parseConfluenceJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Confluence audit JSON: type/eventType + author + spaceKey + page.title/id
  const eventType = obj.type ?? obj.eventType ?? obj.event ?? "";
  // `author`, `page`, `content` and `space` are read as OBJECTS, and Confluence
  // sends them as plain strings on the audit shape. `obj.author?.accountId` on a
  // string is undefined, so the chain fell through to `userId` — a NUMBER — and
  // the record reported `author=1` while `user` stayed empty, because a numeric
  // id is not a user. The record named the person and the parser reported a row
  // number. `page` and `content` failed the same way, so the page an audit
  // record exists to identify came out as `page=""`.
  const _str1 = (v: any) => typeof v === "string" && v.trim() ? v.trim() : undefined;
  const author = _str1(obj.author?.accountId) ?? _str1(obj.author?.username)
    ?? _str1(obj.author?.displayName) ?? _str1(obj.author)
    ?? _str1(obj.username) ?? (obj.userId != null ? String(obj.userId) : "");
  const authorName = _str1(obj.author?.username) ?? _str1(obj.author?.displayName)
    ?? _str1(obj.author) ?? _str1(obj.username);
  if (!eventType && !author) return null;
  if (!obj.spaceKey && !obj.space && !obj.page && !obj.content) return null;
  const space = _str1(obj.spaceKey) ?? _str1(obj.space?.key) ?? _str1(obj.space) ?? "";
  const pageTitle = _str1(obj.page?.title) ?? _str1(obj.content?.title)
    ?? _str1(obj.page) ?? _str1(obj.content) ?? "";
  const pageId = obj.page?.id ?? obj.content?.id ?? "";
  const srcIp = obj.remoteAddress ?? obj.ip ?? "";
  const lvl: "error" | "warn" | "info" = /Permission|Delete|Admin|Restrict/i.test(String(eventType)) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "confluence",
    level: lvl,
    category: "security",
    message: [`Confluence ${eventType}`,
              space ? `space=${space}` : "",
              pageTitle ? `page="${pageTitle}"` : "",
              pageId ? `id=${pageId}` : "",
              author ? `author=${author}` : "",
              srcIp ? `src=${srcIp}` : "",
             ].filter(Boolean).join(" ").slice(0, 500),
    // The NAME, never the numeric id — `safeUser` rejects a bare number, so the
    // user column was empty on every record that carried a userId.
    user: safeUser(authorName),
    sourceIp: safeIp(srcIp),
    action: String(eventType),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseConfluenceJson",
  };
}

export function parseBitbucketJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Bitbucket webhook JSON: event_type (repo:push, pullrequest:created) + actor + repository.name
  const eventType = obj.event_type ?? obj.eventType ?? obj.event_key ?? "";
  const actor = obj.actor?.username ?? obj.actor?.displayName ?? obj.user?.username ?? "";
  if (!eventType && !actor) return null;
  if (!obj.repository && !obj.repo && !obj.pullrequest) return null;
  const repo = obj.repository?.full_name ?? obj.repository?.name ?? obj.repo?.name ?? "";
  const project = obj.repository?.project?.key ?? obj.project?.key ?? "";
  const branch = obj.push?.changes?.[0]?.new?.name ?? obj.pullrequest?.source?.branch?.name ?? "";
  const srcIp = obj.actor_ip ?? obj.ip ?? "";
  const lvl: "error" | "warn" | "info" = /force|delete|secret/i.test(String(eventType) + String(branch)) ? "warn" : "info";
  return {
    timestamp: obj.created_on ? vendorTime(obj.created_on) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "bitbucket",
    level: lvl,
    category: "security",
    message: `Bitbucket ${eventType} repo=${repo} branch=${branch} actor=${actor} project=${project}`,
    user: safeUser(actor),
    sourceIp: safeIp(srcIp),
    action: String(eventType),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseBitbucketJson",
  };
}

export function parseAWSIAMJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // AWS IAM CloudTrail JSON: eventName (IAM-specific) + requestParameters.userName/roleName + errorCode
  const eventName = obj.eventName ?? "";
  if (!/^(?:Create|Delete|Attach|Detach|Put|Add|Remove|Update|Tag|Untag|Enable|Disable)(?:User|Role|Policy|Group|AccessKey|LoginProfile|VirtualMFADevice|MFADevice|InstanceProfile)/i.test(eventName)) return null;
  const user = obj.requestParameters?.userName ?? obj.requestParameters?.roleName ?? obj.userIdentity?.arn ?? "";
  const account = obj.recipientAccountId ?? obj.userIdentity?.accountId ?? "";
  const region = obj.awsRegion ?? "";
  const srcIp = obj.sourceIPAddress ?? "";
  const errorCode = obj.errorCode ?? "";
  const status = errorCode ? "Failure" : "Success";
  const lvl: "error" | "warn" | "info" = /Delete|Detach|fail/i.test(eventName + errorCode) ? "warn" : "info";
  return {
    timestamp: obj.eventTime ? vendorTime(obj.eventTime) : new Date(),
    source: "aws-iam",
    level: lvl,
    category: "identity",
    message: `AWS IAM ${eventName} user/role=${user} account=${account} region=${region} src=${srcIp} status=${status} error=${errorCode}`,
    user: safeUser(String(user)),
    sourceIp: safeIp(srcIp),
    action: eventName,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAWSIAMJson",
  };
}

export function parseZoomJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Zoom webhook JSON: event (meeting.started/ended/participant_joined) + payload.object.id + payload.operator
  const event = obj.event ?? obj.event_type ?? "";
  if (!event || !/^(?:meeting|webinar|recording|user)\./i.test(event)) return null;
  // Without the Zoom-shaped payload wrapper the prefixes 'user.' /
  // 'meeting.' are too generic — any app emitting `{"event":"user.login"}`
  // would be mis-attributed to Zoom. Require at least one Zoom-distinctive
  // payload field.
  if (!obj.payload?.object && !obj.payload?.operator && !obj.payload?.account_id
      && !obj.account_id && !obj.event_ts) return null;
  const meetingId = obj.payload?.object?.id ?? obj.meeting_id ?? "";
  // participant_joined/left events carry the principal under
  // payload.object.participant rather than operator/host_email.
  const participant = obj.payload?.object?.participant;
  const user = obj.payload?.operator ?? obj.payload?.object?.host_email
    ?? participant?.email ?? participant?.user_name ?? "";
  const topic = obj.payload?.object?.topic ?? obj.topic ?? "";
  const joinUrl = !!obj.payload?.object?.join_url;
  const recording = /recording/i.test(event);
  const lvl: "error" | "warn" | "info" = recording || /removed|bomb/i.test(event) ? "warn" : "info";
  return {
    timestamp: obj.event_ts ? vendorTime(Number(obj.event_ts)) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "zoom",
    level: lvl,
    category: "security",
    message: `Zoom ${event} meeting=${meetingId} topic="${topic}" user=${user} recording=${recording}`,
    user: safeUser(user),
    action: event,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseZoomJson",
  };
}

// ── Batch 62 JSON parsers — AWS S3, Azure Blob, Databricks, Snowflake, Redshift ─────────────────

export function parseAWSS3Json(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // AWS S3 CloudTrail JSON: eventSource=s3.amazonaws.com + eventName (GetObject/PutObject/DeleteObject)
  const eventSource = obj.eventSource ?? "";
  if (eventSource !== "s3.amazonaws.com") return null;
  const eventName = obj.eventName ?? "";
  if (!eventName) return null;
  const bucket = obj.requestParameters?.bucketName ?? obj.bucket ?? "";
  const key = obj.requestParameters?.key ?? obj.key ?? "";
  const requester = obj.userIdentity?.arn ?? obj.userIdentity?.principalId ?? "";
  const srcIp = obj.sourceIPAddress ?? "";
  const errorCode = obj.errorCode ?? "";
  const lvl: "error" | "warn" | "info" = /Delete|403|fail/i.test(eventName + errorCode) ? "warn" : "info";
  return {
    timestamp: obj.eventTime ? vendorTime(obj.eventTime) : new Date(),
    source: "aws-s3",
    level: lvl,
    category: "cloud",
    // Every clause was unconditional, so a SUCCESSFUL GetObject — the most
    // common record S3 emits — ended `error=` with nothing after it, claiming an
    // empty error rather than no error. Same for an anonymous read (`requester=`)
    // and a bucket-level call with no key (`key=`). A clause is dropped when the
    // record does not carry the value.
    message: [`AWS S3 ${eventName}`,
              bucket ? `bucket=${bucket}` : "",
              key ? `key=${key}` : "",
              requester ? `requester=${requester}` : "",
              srcIp ? `src=${srcIp}` : "",
              errorCode ? `error=${errorCode}` : "",
             ].filter(Boolean).join(" "),
    user: safeUser(requester),
    sourceIp: safeIp(srcIp),
    action: eventName,
    // …and the object identity reached no field at all, so `file.path` was
    // empty and a rule counting distinct objects downloaded counted zero. See
    // the same fix in the CloudTrail composer.
    fields: {
      ...(bucket ? { bucket: String(bucket) } : {}),
      // Identity, not display — the same M-05 fix as the CloudTrail composer.
      // A record can reach EITHER S3 composer, so both must resolve distinct
      // objects the same way or the rule counts differently depending on shape.
      ...(key ? { objectKey: canonicalObjectIdentity(String(key)) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAWSS3Json",
  };
}

export function parseAzureBlobJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Azure Blob Storage diagnostic JSON: category=StorageRead/Write/Delete + operationName + callerIpAddress
  // azureText, not `?? ""`. The Activity Log's REST/CLI export wraps `category`
  // as `{value, localizedValue}`, and `.startsWith` on that object THREW —
  // unwinding the whole Azure parser chain from inside parseAzureLog's
  // deferral, so every such record fell to the generic JSON reader with no
  // user, no action and the raw document as its message.
  const category = azureText(obj.category);
  const operationName = azureText(obj.operationName ?? obj.operation_name);
  if (!category.startsWith("Storage") && !/^(GetBlob|PutBlob|DeleteBlob|ListBlobs)/i.test(operationName)) return null;
  if (!operationName) return null;
  // WHAT THE RECORD ACTUALLY CARRIES. An Azure Storage resource log names the
  // blob in `uri` — `https://acct.blob.core.windows.net/<container>/<blob>` —
  // and the two keys read here (`properties.containerName`, `properties.objectKey`)
  // are not fields Azure emits for a blob read at all. Measured on a real
  // `GetBlob`: container and blob both came out empty, so the composed message
  // was `Azure Blob GetBlob container= blob= user= src=203.0.113.7 status=` —
  // four clauses claiming an empty value where the record simply had none, and
  // the object's identity, which was sitting in `uri` the whole time, reached
  // nothing. The explicit keys keep priority; the URI is the fallback.
  const firstStr = (...vals: unknown[]): string => {
    for (const v of vals) if (typeof v === "string" && v) return v;
    return "";
  };
  const uri = firstStr(obj.uri, obj.requestUrl, obj.properties?.uri);
  const uriParts = /^[a-z][a-z0-9+.-]*:\/\/[^/]+\/([^/?#]+)(?:\/([^?#]*))?/i.exec(uri);
  const container = firstStr(obj.properties?.containerName, obj.container, uriParts?.[1]);
  const blobPath = firstStr(obj.properties?.objectKey, obj.blob, uriParts?.[2]);
  const user = firstStr(obj.identity?.claims?.["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"],
    obj.identity?.claim?.upn, obj.callerObjectId);
  const srcIp = firstStr(obj.callerIpAddress, obj.caller_ip);
  const status = firstStr(obj.resultType, obj.statusCode, typeof obj.statusCode === "number" ? String(obj.statusCode) : "");
  const lvl: "error" | "warn" | "info" = /Delete|fail|4[0-9]{2}/i.test(operationName + String(status)) ? "warn" : "info";
  return {
    timestamp: obj.time ? vendorTime(obj.time) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "azure-blob",
    level: lvl,
    category: "cloud",
    message: [`Azure Blob ${operationName}`,
              container ? `container=${container}` : "",
              blobPath ? `blob=${blobPath}` : "",
              user ? `user=${user}` : "",
              srcIp ? `src=${srcIp}` : "",
              status ? `status=${status}` : "",
             ].filter(Boolean).join(" "),
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: operationName,
    // `blobName` is one of the cloud-storage spellings `resolveFilePath` maps to
    // `file.path`, which is how a rule counting distinct objects read finds an
    // identity to count. Without it every Azure Blob candidate resolved to "".
    fields: {
      ...(container ? { container } : {}),
      ...(blobPath ? { blobName: canonicalObjectIdentity(blobPath) } : {}), // identity, not display — see M-05
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAzureBlobJson",
  };
}

export function parseDatabricksJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Databricks audit JSON: workspaceId + serviceName + actionName + requestParams.userId
  const workspaceId = obj.workspaceId ?? obj.workspace_id ?? "";
  const serviceName = obj.serviceName ?? obj.service_name ?? "";
  const actionName = obj.actionName ?? obj.action_name ?? obj.event ?? "";
  if (!workspaceId && !serviceName) return null;
  if (!actionName && !obj.requestParams) return null;
  const user = obj.userIdentity?.email ?? obj.requestParams?.userId ?? obj.userId ?? "";
  const clusterId = obj.requestParams?.clusterId ?? obj.cluster_id ?? "";
  const srcIp = obj.requestParams?.remoteAddress ?? obj.sourceIPAddress ?? "";
  const lvl: "error" | "warn" | "info" = /delete|fail|denied|admin/i.test(String(actionName)) ? "warn" : "info";
  // WHICH data object. A Unity Catalog audit record exists to say which table
  // a credential was minted for; `generateTemporaryTableCredential` on
  // prod.finance.cardholder and on a scratch table produced identical lines,
  // and the message printed an empty `cluster=` where the answer should have
  // been. A fixed key list of NAME-bearing fields, never a broad dump of
  // requestParams, so no parameter VALUE can ride along.
  const rp = obj.requestParams ?? {};
  const dataObject = rp.table_full_name ?? rp.securable_full_name ?? rp.full_name_arg
    ?? rp.catalog_name ?? rp.schema_name ?? rp.notebook_path ?? rp.path ?? rp.name;
  const grant = typeof rp.operation === "string" ? rp.operation : undefined;
  return {
    timestamp: obj.timestamp ?? obj.eventTime ? vendorTime(obj.timestamp ?? obj.eventTime) : new Date(),
    source: "databricks",
    level: lvl,
    category: "cloud",
    message: [`Databricks ${serviceName}/${actionName}`,
              `workspace=${workspaceId}`,
              clusterId ? `cluster=${clusterId}` : "",
              typeof dataObject === "string" && dataObject ? `object=${dataObject.slice(0, 120)}` : "",
              grant ? `grant=${grant}` : "",
              `user=${user}`, `src=${srcIp}`].filter(Boolean).join(" "),
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: actionName,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseDatabricksJson",
  };
}

export function parseRedshiftJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  // Redshift audit JSON: clusterIdentifier + database + username + queryType + tableName
  const clusterId = obj.clusterIdentifier ?? obj.cluster_identifier ?? obj.cluster ?? "";
  const database = obj.database ?? obj.databaseName ?? "";
  if (!clusterId && !database) return null;
  if (!obj.username && !obj.query && !obj.queryType) return null;
  const user = obj.username ?? obj.user ?? "";
  const queryType = obj.queryType ?? obj.query_type ?? obj.eventType ?? "";
  const table = obj.tableName ?? obj.table_name ?? "";
  const srcIp = obj.remoteHost ?? obj.sourceIPAddress ?? "";
  const lvl: "error" | "warn" | "info" = /DROP|DELETE|GRANT|fail/i.test(String(queryType)) ? "warn" : "info";
  return {
    timestamp: obj.recordTime ? vendorTime(obj.recordTime) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "redshift",
    level: lvl,
    category: "cloud",
    message: `Redshift ${queryType} cluster=${clusterId} db=${database} user=${user} table=${table} src=${srcIp}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    action: String(queryType),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseRedshiftJson",
  };
}

// ── Batch 60 — Cisco ASA, FortiGate, SonicWall, Azure NSG Flow, GCP VPC Flow ───────────────────

// Cisco ASA / ASAv firewall syslog (detailed %ASA- message format)
//   %ASA-6-302013: Built outbound TCP connection 12345 for outside:203.0.113.5/443 to inside:10.0.1.5/58321
export function parseCiscoASASyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/%ASA-\d-\d{6}/.test(line)) return null;
  const ts = extractTimestamp(line);
  const msgCode = /%ASA-(\d)-(\d{6})/.exec(line);
  const severity = msgCode?.[1] ?? "6";
  const msgId = msgCode?.[2] ?? "";
  const action = /Built|Teardown|Denied|Permitted|allow|drop/i.exec(line)?.[0] ?? "";
  const srcIpPort = /for \w+:([\d.]+)\/(\d+)/.exec(line);
  const dstIpPort = /to \w+:([\d.]+)\/(\d+)/.exec(line);
  const srcIp = srcIpPort?.[1] ?? "";
  const srcPort = srcIpPort?.[2] ?? "";
  const dstIp = dstIpPort?.[1] ?? "";
  const dstPort = dstIpPort?.[2] ?? "";
  const proto = /\b(TCP|UDP|ICMP)\b/i.exec(line)?.[1] ?? "";
  const sevNum = parseInt(severity, 10);
  const lvl: "error" | "warn" | "info" = sevNum <= 2 ? "error" : sevNum <= 4 ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "cisco-asa",
    level: lvl,
    category: "network",
    message: `Cisco ASA %ASA-${severity}-${msgId} ${action} ${proto} src=${srcIp}:${srcPort} dst=${dstIp}:${dstPort}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(dstPort, 10) : undefined),
    protocol: safeProto(proto.toLowerCase()),
    action,
    rawLine: line,
    parserUsed: "parseCiscoASASyslog",
  };
}

// FortiGate NGFW syslog (key=value log format)
//   date=2024-01-15 time=10:30:00 devname=FG-CORP-01 logid=0000000013 type=traffic subtype=forward action=deny srcip=10.0.1.5 dstip=8.8.8.8 dstport=853 proto=17 policyname=BlockDNS-over-TLS
export function parseFortiGateSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:devname=FG|type=traffic|type=utm|logid=\d{10})\b/i.test(line)) return null;
  if (!/\b(?:srcip=|dstip=|action=|policyid=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const devname = /devname=(\S+)/i.exec(line)?.[1] ?? "";
  const logType = /type=(\S+)/i.exec(line)?.[1] ?? "";
  const subtype = /subtype=(\S+)/i.exec(line)?.[1] ?? "";
  const action = /\baction=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /srcip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const dstIp = /dstip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const dstPort = /dstport=(\d+)/i.exec(line)?.[1] ?? "";
  const proto = /proto=(\d+)/i.exec(line)?.[1] ?? "";
  const policy = /policyname=(\S+)/i.exec(line)?.[1] ?? /policyid=(\d+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /deny|block|drop|virus|attack/i.test(action + subtype) ? "warn" : "info";
  const protoName = proto === "6" ? "tcp" : proto === "17" ? "udp" : proto === "1" ? "icmp" : proto;
  return {
    timestamp: ts ?? new Date(),
    source: "fortigate",
    level: lvl,
    category: "network",
    message: `FortiGate ${logType}/${subtype} action=${action} src=${srcIp} dst=${dstIp}:${dstPort} policy=${policy} dev=${devname}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(dstPort, 10) : undefined),
    protocol: safeProto(protoName),
    action,
    rawLine: line,
    parserUsed: "parseFortiGateSyslog",
  };
}

// Azure NSG Flow Log syslog forwarded
//   azure-nsg: resourceGroup=prod nsg=NSG-EAST rule=DenyAll action=D direction=I srcip=203.0.113.1 dstip=10.0.0.5 srcport=54321 dstport=22 protocol=T
export function parseAzureNSGFlowSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:azure[.\-]nsg|nsg.*flow|NetworkSecurityGroupFlowEvent)\b/i.test(line)) return null;
  if (!/\b(?:resourceGroup=|nsg=|action=[DA]|direction=[IO])\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const nsg = /nsg=(\S+)/i.exec(line)?.[1] ?? "";
  const rule = _kvq(line, "rule") ?? "";
  const actionCode = /\baction=([DA])/i.exec(line)?.[1] ?? "";
  const action = actionCode === "D" ? "deny" : actionCode === "A" ? "allow" : actionCode;
  const direction = /direction=([IO])/i.exec(line)?.[1] === "I" ? "inbound" : "outbound";
  const srcIp = /srcip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const dstIp = /dstip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const dstPort = /dstport=(\d+)/i.exec(line)?.[1] ?? "";
  const protocol = /protocol=([TU])/i.exec(line)?.[1] === "T" ? "tcp" : "udp";
  const lvl: "error" | "warn" | "info" = action === "deny" ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "azure-nsg",
    level: lvl,
    category: "network",
    message: `Azure NSG ${nsg} rule=${rule} ${action} ${direction} ${protocol} src=${srcIp} dst=${dstIp}:${dstPort}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(dstPort, 10) : undefined),
    protocol: safeProto(protocol),
    action,
    rawLine: line,
    parserUsed: "parseAzureNSGFlowSyslog",
  };
}

// Cisco ASA JSON export (via FMC or syslog-to-JSON)
export function parseCiscoASAJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const msgCode = obj.message_code ?? obj.msg_code ?? obj.cisco_asa_message_code ?? "";
  if (!msgCode || !/ASA-\d-\d{6}/i.test(String(msgCode))) return null;
  const action = obj.action ?? obj.disposition ?? "";
  const srcIp = obj.src_ip ?? obj.source_ip ?? obj.src ?? "";
  const dstIp = obj.dst_ip ?? obj.destination_ip ?? obj.dst ?? "";
  const dstPort = obj.dst_port ?? obj.destination_port ?? obj.port ?? 0;
  const proto = obj.protocol ?? obj.transport ?? "";
  const sevMatch = /ASA-(\d)-/.exec(String(msgCode));
  const sevNum = parseInt(sevMatch?.[1] ?? "6", 10);
  const lvl: "error" | "warn" | "info" = sevNum <= 2 ? "error" : sevNum <= 4 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "cisco-asa",
    level: lvl,
    category: "network",
    message: `Cisco ASA ${msgCode} ${action} ${proto} src=${srcIp} dst=${dstIp}:${dstPort}`,
    sourceIp: safeIp(String(srcIp)),
    destinationIp: safeIp(String(dstIp)),
    port: safePort(Number(dstPort) || undefined),
    protocol: safeProto(String(proto).toLowerCase()),
    action: String(action),
    rawLine: JSON.stringify(obj),
    parserUsed: "parseCiscoASAJson",
  };
}

// FortiGate NGFW JSON (FortiAnalyzer export)
export function parseFortiGateJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const devname = String(obj.devname ?? obj.device_name ?? "");
  const logId = String(obj.logid ?? obj.log_id ?? "");
  if (!logId.match(/^\d{10}$/) && !devname.startsWith("FG")) return null;
  if (!obj.srcip && !obj.src_ip) return null;
  const logType = obj.type ?? "";
  const subtype = obj.subtype ?? "";
  const action = obj.action ?? "";
  const srcIp = obj.srcip ?? obj.src_ip ?? "";
  const dstIp = obj.dstip ?? obj.dst_ip ?? "";
  const dstPort = obj.dstport ?? obj.dst_port ?? 0;
  const proto = obj.proto ?? obj.protocol ?? 0;
  const policy = obj.policyname ?? obj.policy_name ?? obj.policyid ?? "";
  // `proto ?? 0` then String(0) handed safeProto the IP protocol NUMBER 0,
  // which is HOPOPT — so every FortiGate record that omits `proto` (UTM/IPS
  // records routinely do) asserted an IPv6 hop-by-hop extension header as its
  // transport. A fabricated protocol is worse than none: it is a value a
  // protocol filter will group and count.
  const protoRaw = obj.proto ?? obj.protocol;
  const protoName = protoRaw === undefined || protoRaw === null || protoRaw === ""
    ? undefined
    : protoRaw === 6 ? "tcp" : protoRaw === 17 ? "udp" : protoRaw === 1 ? "icmp" : String(protoRaw);
  // The signature is the finding. `attack: "SQL.Injection"` reached nothing, so
  // an IPS record said a connection was dropped and never what it was dropped
  // FOR, and no rule keyed on an attack name could match.
  const attack = obj.attack ?? obj.attackname ?? obj.attack_name ?? obj.virus ?? obj.appname;
  // `level` came only from a verb list while the record states its severity
  // TWICE — FortiOS's own `level` (emergency…debug) and `severity`. A dropped
  // SQL injection graded `critical` by the device arrived as `warn`, because
  // "dropped" is all the heuristic looked at. Take the worse of the two: the
  // heuristic may still raise a record the vendor called informational, but a
  // stated critical can no longer be filed below it.
  const fgSev = String(obj.severity ?? "") + " " + String(obj.level ?? "");
  const heuristic: "error" | "warn" | "info" =
    /deny|block|drop|virus|attack/i.test(String(action) + String(subtype)) ? "warn" : "info";
  const lvl: "error" | "warn" | "info" =
    /\b(?:critical|emergency|alert|fatal)\b/i.test(fgSev) ? "error"
    : /\b(?:error|high)\b/i.test(fgSev) ? "error"
    : /\b(?:warning|warn|medium)\b/i.test(fgSev) ? "warn"
    : heuristic;
  return {
    // FortiOS JSON syslog NEVER emits a `timestamp` key. It emits
    // `eventtime` (epoch, nanoseconds on 6.2+ and seconds on older builds) plus
    // separate `date` / `time` / `tz` fields. Reading only `timestamp` meant
    // EVERY FortiGate record — one of the most widely deployed firewalls there
    // is — was stamped with ingest time, silently moving it into the wrong
    // correlation window and retention bucket.
    timestamp: (() => {
      const et = obj.eventtime ?? obj.event_time;
      if (et != null && et !== "") {
        const n = Number(et);
        if (isFinite(n) && n > 0) {
          // ns -> ms -> s, by magnitude.
          const ms = n > 1e17 ? n / 1e6 : n > 1e14 ? n / 1e3 : n > 1e11 ? n : n * 1000;
          const d = vendorTime(ms);
          if (!isNaN(d.getTime())) return d;
        }
      }
      if (obj.date && obj.time) {
        const tz = String(obj.tz ?? "").trim();
        const off = /^[+-]\d{4}$/.test(tz) ? `${tz.slice(0, 3)}:${tz.slice(3)}` : "Z";
        const d = vendorTime(`${obj.date}T${obj.time}${off}`);
        if (!isNaN(d.getTime())) return d;
      }
      return obj.timestamp ? vendorTime(obj.timestamp) : new Date();
    })(),
    source: "fortigate",
    level: lvl,
    category: "network",
    message: [`FortiGate ${logType}/${subtype}`,
              attack ? `attack=${attack}` : "",
              obj.severity ? `severity=${obj.severity}` : "",
              action ? `action=${action}` : "",
              srcIp ? `src=${srcIp}` : "",
              dstIp ? `dst=${dstIp}${Number(dstPort) ? `:${dstPort}` : ""}` : "",
              policy ? `policy=${policy}` : "",
              devname ? `dev=${devname}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(String(srcIp)),
    destinationIp: safeIp(String(dstIp)),
    port: safePort(Number(dstPort) || undefined),
    protocol: protoName ? safeProto(protoName) : undefined,
    action: String(action),
    fields: {
      ...(attack ? { findingType: String(attack).slice(0, 128) } : {}),
      ...(obj.severity ? { vendorSeverity: String(obj.severity).slice(0, 16) } : {}),
      ...(obj.attackid !== undefined && obj.attackid !== null
        ? { signatureId: String(obj.attackid).slice(0, 32) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "parseFortiGateJson",
  };
}

// Azure NSG Flow Log JSON (Log Analytics / Storage export)
export function parseAzureNSGFlowJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const category = obj.category ?? obj.Category ?? "";
  if (category !== "NetworkSecurityGroupFlowEvent" && !obj.nsgName && !obj.nsg_name) return null;
  const nsgName = obj.nsgName ?? obj.nsg_name ?? String(obj.resourceId ?? "").split("/").pop() ?? "";
  const flows = obj.properties?.flows ?? obj.flows ?? [];
  if (flows.length === 0 && !obj.srcIp && !obj.src_ip) return null;
  const firstTuple = String(flows[0]?.flows?.[0]?.flowTuples?.[0] ?? "");
  const parts = firstTuple.split(",");
  const srcIp = parts[1] ?? obj.srcIp ?? obj.src_ip ?? "";
  const dstIp = parts[2] ?? obj.dstIp ?? obj.dst_ip ?? "";
  const srcPort = parts[3] ?? "";
  const dstPort = parts[4] ?? obj.dstPort ?? 0;
  const proto = parts[5] === "T" ? "tcp" : parts[5] === "U" ? "udp" : "tcp";
  const actionCode = parts[7] ?? "";
  const action = actionCode === "D" ? "deny" : "allow";
  const rule = flows[0]?.rule ?? obj.rule ?? "";
  const lvl: "error" | "warn" | "info" = action === "deny" ? "warn" : "info";
  return {
    timestamp: obj.time ? vendorTime(obj.time) : obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "azure-nsg",
    level: lvl,
    category: "network",
    message: `Azure NSG ${nsgName} rule=${rule} ${action} ${proto} src=${srcIp}:${srcPort} dst=${dstIp}:${dstPort}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(Number(dstPort) || undefined),
    protocol: safeProto(proto),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseAzureNSGFlowJson",
  };
}

// GCP VPC Flow Log JSON
export function parseGCPVPCFlowJson(obj: any): NormalizedLog | null {
  if (!obj) return null;
  const resourceType = obj.resource?.type ?? "";
  const jsonPayload = obj.jsonPayload ?? obj.json_payload ?? obj;
  const connection = jsonPayload.connection ?? {};
  if (!connection.src_ip && !connection.dest_ip && resourceType !== "gce_subnetwork") return null;
  if (!connection.src_ip && !connection.dest_ip) return null;
  const srcIp = connection.src_ip ?? "";
  const dstIp = connection.dest_ip ?? "";
  const srcPort = connection.src_port ?? 0;
  const dstPort = connection.dest_port ?? 0;
  const protoNum = connection.protocol;
  const proto = protoNum === 6 ? "tcp" : protoNum === 17 ? "udp" : protoNum === 1 ? "icmp" : String(protoNum ?? "");
  const reporter = jsonPayload.reporter ?? "";
  const disposition = jsonPayload.disposition ?? "ALLOWED";
  const action = disposition === "DENIED" ? "deny" : "allow";
  const lvl: "error" | "warn" | "info" = action === "deny" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "gcp-vpc-flow",
    level: lvl,
    category: "network",
    message: `GCP VPC Flow ${action} ${proto} src=${srcIp}:${srcPort} dst=${dstIp}:${dstPort} reporter=${reporter}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(Number(dstPort) || undefined),
    protocol: safeProto(proto),
    action,
    rawLine: JSON.stringify(obj),
    parserUsed: "parseGCPVPCFlowJson",
  };
}

// ── Batch 59 — Sectigo, DigiCert, AppViewX, cert-manager, Let's Encrypt / Venafi PKI ───────────

// Sectigo Certificate Manager syslog
//   sectigo: event=CertificateIssued cn="app.corp.com" serial=0A1B2C3D validTo=2025-12-31 template=WebServer requester=alice@corp.com ca=Sectigo-SubCA
export function parseSectigoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsectigo\b/i.test(line)) return null;
  if (!/\b(?:CertificateIssued|CertificateRevoked|cn=|serial=|validTo=|template=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const cn = /cn="([^"]+)"/i.exec(line)?.[1] ?? /cn=(\S+)/i.exec(line)?.[1] ?? "";
  const serial = /serial=(\S+)/i.exec(line)?.[1] ?? "";
  const validTo = /validTo=(\S+)/i.exec(line)?.[1] ?? "";
  const template = /template=(\S+)/i.exec(line)?.[1] ?? "";
  const requester = /requester=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /revoked|expired|denied/i.test(event) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "sectigo",
    level: lvl,
    category: "security",
    message: `Sectigo ${event} cn="${cn}" serial=${serial} validTo=${validTo} template=${template} requester=${requester}`,
    user: safeUser(requester),
    action: event,
    rawLine: line,
    parserUsed: "parseSectigoSyslog",
  };
}

// DigiCert CertCentral syslog
//   digicert: event=OrderApproved order_id=OD-12345 cn="api.corp.com" product_type=OV-SSL requester=bob@corp.com status=issued expiry=2025-06-30
export function parseDigiCertSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bdigicert\b/i.test(line)) return null;
  if (!/\b(?:order_id=|OrderApproved|OrderRevoked|product_type=|expiry=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const orderId = /order_id=(\S+)/i.exec(line)?.[1] ?? "";
  const cn = /cn="([^"]+)"/i.exec(line)?.[1] ?? /cn=(\S+)/i.exec(line)?.[1] ?? "";
  const product = /product_type=(\S+)/i.exec(line)?.[1] ?? "";
  const requester = /requester=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const status = /status=(\w+)/i.exec(line)?.[1] ?? "";
  const expiry = /expiry=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /revok|deny|fail|expired/i.test(event + status) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "digicert",
    level: lvl,
    category: "security",
    message: [`DigiCert ${event}`.trim(),
              orderId ? `order=${orderId}` : "", cn ? `cn="${cn}"` : "",
              product ? `product=${product}` : "", requester ? `requester=${requester}` : "",
              status ? `status=${status}` : "", expiry ? `expiry=${expiry}` : ""].filter(Boolean).join(" "),
    user: safeUser(requester),
    action: event,
    rawLine: line,
    parserUsed: "parseDigiCertSyslog",
  };
}

// AppViewX certificate lifecycle management syslog
//   appviewx: event=CertRenewalTriggered cert_id=CRT-999 cn="db.corp.com" days_to_expiry=15 owner=sre@corp.com workflow=AutoRenew status=initiated
export function parseAppViewXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bappviewx\b/i.test(line)) return null;
  if (!/\b(?:cert_id=|days_to_expiry=|CertRenewal|workflow=|owner=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const certId = /cert_id=(\S+)/i.exec(line)?.[1] ?? "";
  const cn = /cn="([^"]+)"/i.exec(line)?.[1] ?? /cn=(\S+)/i.exec(line)?.[1] ?? "";
  const days = /days_to_expiry=(\d+)/i.exec(line)?.[1] ?? "";
  const owner = /owner=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const workflow = /workflow=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = parseInt(days || "100", 10) <= 30 ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "appviewx",
    level: lvl,
    category: "security",
    message: `AppViewX ${event} cert=${certId} cn="${cn}" days_left=${days} owner=${owner} workflow=${workflow}`,
    user: safeUser(owner),
    action: event,
    rawLine: line,
    parserUsed: "parseAppViewXSyslog",
  };
}

// Kubernetes cert-manager syslog
//   cert-manager: namespace=production name=api-tls issuer=letsencrypt-prod reason=Issued message="Certificate issued successfully" duration=30s not_after=2025-09-01
export function parseCertManagerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcert[.\-]manager\b/i.test(line)) return null;
  if (!/\b(?:issuer=|not_after=|Certificate.*issued|CertificateRequest|namespace=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const namespace = /namespace=(\S+)/i.exec(line)?.[1] ?? "";
  const name = /\bname=(\S+)/i.exec(line)?.[1] ?? "";
  const issuer = /issuer=(\S+)/i.exec(line)?.[1] ?? "";
  const reason = /reason=(\S+)/i.exec(line)?.[1] ?? "";
  const notAfter = /not_after=(\S+)/i.exec(line)?.[1] ?? "";
  const msg = /message="([^"]+)"/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /fail|error|denied|expired/i.test(reason + msg) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "cert-manager",
    level: lvl,
    category: "security",
    message: `cert-manager namespace=${namespace} cert=${name} issuer=${issuer} reason=${reason} notAfter=${notAfter} ${msg}`,
    action: reason,
    rawLine: line,
    parserUsed: "parseCertManagerSyslog",
  };
}

// Let's Encrypt / ACME challenge syslog
//   letsencrypt: domain=app.corp.com challenge_type=http-01 status=valid order_url=https://acme-v02... expiry=2025-07-15 renew_before=30
export function parseLetsEncryptSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:letsencrypt|let.*encrypt|acme[.\-]v\d|certbot)\b/i.test(line)) return null;
  if (!/\b(?:challenge_type=|order_url=|renew_before=|acme.*challenge|certbot.*renew)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const domain = /domain=(\S+)/i.exec(line)?.[1] ?? "";
  const challenge = /challenge_type=(\S+)/i.exec(line)?.[1] ?? "";
  const status = /status=(\w+)/i.exec(line)?.[1] ?? "";
  const expiry = /expiry=(\S+)/i.exec(line)?.[1] ?? "";
  const renewBefore = /renew_before=(\d+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /fail|invalid|error/i.test(status) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "letsencrypt",
    level: lvl,
    category: "security",
    message: `Let's Encrypt domain=${domain} challenge=${challenge} status=${status} expiry=${expiry} renewBefore=${renewBefore}`,
    action: status,
    rawLine: line,
    parserUsed: "parseLetsEncryptSyslog",
  };
}

// ── Batch 58 — Sumo Logic, Coralogix, Graylog Enterprise, Cribl, Devo ───────────────────────────

// Sumo Logic SIEM syslog
//   sumologic: _collector=prod-collector _source=apache category=security_alerts event=AlertFired alertName="Brute Force Login" severity=High srcip=10.0.5.1
export function parseSumoLogicSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:sumologic|sumo[.\-]logic)\b/i.test(line)) return null;
  if (!/\b(?:_collector=|_source=|alertName=|_view=|logReduce)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const collector = /_collector=(\S+)/i.exec(line)?.[1] ?? "";
  const source = /_source=(\S+)/i.exec(line)?.[1] ?? "";
  const alertName = /alertName="([^"]+)"/i.exec(line)?.[1] ?? /alertName=(\S+)/i.exec(line)?.[1] ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "";
  const srcIp = /srcip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /critical|high/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "sumo-logic",
    level: lvl,
    category: "siem",
    message: `Sumo Logic ${event} alert="${alertName}" severity=${severity} collector=${collector} source=${source} src=${srcIp}`,
    sourceIp: safeIp(srcIp),
    action: event,
    rawLine: line,
    parserUsed: "parseSumoLogicSyslog",
  };
}

// Coralogix log management platform syslog
//   coralogix: applicationName=payments subsystemName=checkout severity=4 category=security text="SQL injection attempt detected" computerName=app-server-1
export function parseCoralogixSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcoralogix\b/i.test(line)) return null;
  if (!/\b(?:applicationName=|subsystemName=|computerName=|coralogix.*severity)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const appName = /applicationName=(\S+)/i.exec(line)?.[1] ?? "";
  const subsystem = /subsystemName=(\S+)/i.exec(line)?.[1] ?? "";
  const severity = /severity=(\d)/i.exec(line)?.[1] ?? "";
  const computer = /computerName=(\S+)/i.exec(line)?.[1] ?? "";
  const category = /category=(\S+)/i.exec(line)?.[1] ?? "";
  const text = /text="([^"]+)"/i.exec(line)?.[1] ?? "";
  const sevNum = parseInt(severity || "0", 10);
  const lvl: "error" | "warn" | "info" = sevNum >= 4 ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "coralogix",
    level: lvl,
    category: "siem",
    message: `Coralogix app=${appName} subsystem=${subsystem} severity=${severity} category=${category} host=${computer} text="${text}"`,
    hostname: computer,
    rawLine: line,
    parserUsed: "parseCoralogixSyslog",
  };
}

// Cribl Stream log pipeline syslog
//   cribl: pipeline=security_enrichment worker_id=W-001 event_type=RouteBlocked source=syslog-tcp dest=splunk bytes_in=1024 bytes_out=0 reason=PolicyDrop
export function parseCriblSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcribl\b/i.test(line)) return null;
  if (!/\b(?:pipeline=|worker_id=|RouteBlocked|bytes_in=|dest=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const pipeline = /pipeline=(\S+)/i.exec(line)?.[1] ?? "";
  const eventType = /event_type=(\S+)/i.exec(line)?.[1] ?? "";
  const srcField = /source=(\S+)/i.exec(line)?.[1] ?? "";
  const dest = /dest=(\S+)/i.exec(line)?.[1] ?? "";
  const bytesIn = /bytes_in=(\d+)/i.exec(line)?.[1] ?? "0";
  const reason = /reason=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /blocked|drop|error/i.test(eventType + reason) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "cribl",
    level: lvl,
    category: "siem",
    message: `Cribl ${eventType} pipeline=${pipeline} source=${srcField} dest=${dest} bytes=${bytesIn} reason=${reason}`,
    action: eventType,
    rawLine: line,
    parserUsed: "parseCriblSyslog",
  };
}

// Devo (formerly Logtrust) SIEM platform syslog

// ── Batch 57 — Rapid7 InsightIDR, Carbon Black App Control, Ivanti EPMM, Jamf, Absolute ─────────

// Rapid7 InsightIDR (SIEM/UEBA) syslog
//   rapid7-insightidr: event_type=Authentication user=alice src_ip=192.168.5.10 hostname=CORP-PC1 asset_id=AS-001 result=Failed rule=Brute_Force
export function parseRapid7InsightIDRSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:rapid7[.\-]insightidr|insightidr|rapid7.*idr)\b/i.test(line)) return null;
  if (!/\b(?:event_type=|asset_id=|rule=|attacker=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const eventType = /event_type=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /src_ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const hostname = /hostname=(\S+)/i.exec(line)?.[1] ?? "";
  const result = /result=(\w+)/i.exec(line)?.[1] ?? "";
  const rule = _kvq(line, "rule") ?? "";
  const lvl: "error" | "warn" | "info" = /fail|deny|block|alert/i.test(result || rule) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "rapid7-insightidr",
    level: lvl,
    category: "siem",
    message: `Rapid7 InsightIDR ${eventType} user=${user} src=${srcIp} host=${hostname} result=${result} rule=${rule}`,
    sourceIp: safeIp(srcIp),
    hostname,
    user: safeUser(user),
    action: result,
    rawLine: line,
    parserUsed: "parseRapid7InsightIDRSyslog",
  };
}

// Carbon Black App Control (allowlisting) syslog
//   cb-appcontrol: event=FileBlocked computer=WS-BOB file="C:\Temp\exploit.exe" rule="Block Unapproved Software" user=bob hash=abc123 policy=LockDown
export function parseCarbonBlackAppControlSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cb[.\-]appcontrol|carbonblack.*app.*control|cb.*bit9)\b/i.test(line)) return null;
  if (!/\b(?:FileBlocked|FileApproved|rule=|policy=|hash=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const computer = /computer=(\S+)/i.exec(line)?.[1] ?? "";
  const file = /file="([^"]+)"/i.exec(line)?.[1] ?? _kvq(line, "file") ?? "";
  const rule = _kvq(line, "rule") ?? _kvq(line, "rule") ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const hash = /hash=(\S+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const lvl: "error" | "warn" | "info" = /Blocked|Denied/i.test(event) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "cb-app-control",
    level: lvl,
    category: "endpoint",
    message: `CB App Control ${event} file="${file}" rule="${rule}" user=${user} computer=${computer} hash=${hash} policy=${policy}`,
    hostname: computer,
    user: safeUser(user),
    action: event,
    rawLine: line,
    parserUsed: "parseCarbonBlackAppControlSyslog",
  };
}

// Ivanti EPMM (Endpoint and Mobile Management, formerly MobileIron) syslog
//   ivanti-epmm: event=DeviceBlocked device_id=DEV-001 platform=iOS user=carol@corp.com policy=MDM-Baseline reason=JailbreakDetected compliance=false
export function parseIvantiEPMMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:ivanti[.\-]epmm|mobileiron|ivanti.*epmm)\b/i.test(line)) return null;
  if (!/\b(?:device_id=|platform=|compliance=|JailbreakDetected|enrollment)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const deviceId = /device_id=(\S+)/i.exec(line)?.[1] ?? "";
  const platform = /platform=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const reason = /reason=(\S+)/i.exec(line)?.[1] ?? "";
  const compliance = /compliance=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /false|block|denied|jailbreak/i.test(compliance + reason) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "ivanti-epmm",
    level: lvl,
    category: "endpoint",
    message: `Ivanti EPMM ${event} device=${deviceId} platform=${platform} user=${user} compliance=${compliance} reason=${reason}`,
    user: safeUser(user),
    action: event,
    rawLine: line,
    parserUsed: "parseIvantiEPMMSyslog",
  };
}

// Jamf Pro MDM (Apple device management) syslog
//   jamf: event=PolicyCompleted computer=MacBook-Alice serial=C02XY1234 policy="Security Baseline" user=alice status=success category=Security
export function parseJamfSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bjamf\b/i.test(line)) return null;
  if (!/\b(?:serial=|policy=|mdm.*command|device_enrollment|management_id=|computer=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const computer = /computer=(\S+)/i.exec(line)?.[1] ?? "";
  const serial = /serial=(\S+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? _kvq(line, "policy") ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const status = /status=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /fail|error|denied/i.test(status) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "jamf",
    level: lvl,
    category: "endpoint",
    message: `Jamf ${event} computer=${computer} serial=${serial} policy="${policy}" user=${user} status=${status}`,
    hostname: computer,
    user: safeUser(user),
    action: event,
    rawLine: line,
    parserUsed: "parseJamfSyslog",
  };
}

// Absolute Security (Persistence / Device Control) syslog
//   absolute: event=DeviceFreezeIssued device_id=ABS-001 user=dave@corp.com os=Windows10 freeze_reason=DataBreach location=Unknown status=sent
export function parseAbsoluteSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:absolute[.\-]security|absolute.*dds|computrace)\b/i.test(line)) return null;
  if (!/\b(?:DeviceFreeze|freeze_reason=|device_id=|computrace|firmware_persistence)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const deviceId = /device_id=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const reason = /freeze_reason=(\S+)/i.exec(line)?.[1] ?? /reason=(\S+)/i.exec(line)?.[1] ?? "";
  const location = /location=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const status = /status=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /freeze|breach|stolen/i.test(event + reason) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "absolute-security",
    level: lvl,
    category: "endpoint",
    message: `Absolute ${event} device=${deviceId} user=${user} reason=${reason} location=${location} status=${status}`,
    user: safeUser(user),
    action: event,
    rawLine: line,
    parserUsed: "parseAbsoluteSecuritySyslog",
  };
}

// ── Batch 56 — Tenable.sc, Qualys VMDR, Nessus, ESET Endpoint, KnowBe4 ─────────────────────────

// Tenable.sc (SecurityCenter) on-premises vulnerability management syslog

// Qualys VMDR (Vulnerability Management Detection & Response) syslog

// Nessus vulnerability scanner syslog output
//   nessus: host=10.0.0.5 port=443 protocol=TCP plugin_id=51192 severity=CRITICAL name="SSL Certificate Cannot Be Trusted" family=General cvss_base_score=6.4
export function parseNessusScanSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bnessus\b/i.test(line)) return null;
  if (!/\b(?:plugin_id=|severity=|cvss_base_score=|plugin_name=|name=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = /host=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const port = /port=(\d+)/i.exec(line)?.[1] ?? "";
  const pluginId = /plugin_id=(\d+)/i.exec(line)?.[1] ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "";
  const name = /name="([^"]+)"/i.exec(line)?.[1] ?? /name=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const cvss = /cvss_base_score=([\d.]+)/i.exec(line)?.[1] ?? "";
  const lvl = /critical/i.test(severity) ? "error" : /high/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "nessus",
    level: lvl,
    category: "vulnerability",
    message: `Nessus plugin=${pluginId} "${name}" severity=${severity} cvss=${cvss} host=${host} port=${port}`,
    sourceIp: safeIp(host),
    port: safePort(port ? parseInt(port, 10) : undefined),
    rawLine: line,
    parserUsed: "parseNessusScanSyslog",
  };
}

// ESET Endpoint Security / ESET Protect syslog
//   eset: THREAT_FOUND computer=WS-ALICE user=alice threat="Win32/Filecoder.AO" object="C:\Temp\bad.exe" action=cleaned scanner=OnAccess
export function parseEsetEndpointSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:eset|nod32|eset.*protect|eset.*endpoint)\b/i.test(line)) return null;
  if (!/\b(?:threat=|THREAT_FOUND|scanner=|computer=|action=cleaned|action=quarantined)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const computer = /computer=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const threat = /threat="([^"]+)"/i.exec(line)?.[1] ?? /threat=(\S+)/i.exec(line)?.[1] ?? "";
  const object = /object="([^"]+)"/i.exec(line)?.[1] ?? /object=(\S+)/i.exec(line)?.[1] ?? "";
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "";
  const scanner = /scanner=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl = threat ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "eset-endpoint",
    level: lvl,
    category: "endpoint",
    message: `ESET threat="${threat}" object="${object}" action=${action} computer=${computer} user=${user} scanner=${scanner}`,
    hostname: computer,
    user: safeUser(user),
    action,
    rawLine: line,
    parserUsed: "parseEsetEndpointSyslog",
  };
}

// KnowBe4 Security Awareness Training syslog
//   knowbe4: event=PhishingSimulation user=bob@corp.com campaign="Q2 Phish Test" result=clicked_link risk_score=85 training_assigned=true
export function parseKnowBe4Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bknowbe4\b/i.test(line)) return null;
  if (!/\b(?:campaign=|phish|training_assigned=|risk_score=|result=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const campaign = /campaign="([^"]+)"/i.exec(line)?.[1] ?? /campaign=(\S+)/i.exec(line)?.[1] ?? "";
  const result = /result=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const riskScore = /risk_score=(\d+)/i.exec(line)?.[1] ?? "";
  const training = /training_assigned=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl = /clicked|reported_phish/i.test(result) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "knowbe4",
    level: lvl,
    category: "security",
    message: `KnowBe4 ${event} user=${user} campaign="${campaign}" result=${result} risk=${riskScore} training=${training}`,
    user: safeUser(user),
    action: result,
    rawLine: line,
    parserUsed: "parseKnowBe4Syslog",
  };
}

// ── Batch 55 — SailPoint IdentityNow, BeyondTrust PAM, One Identity, Saviynt, Entrust HSM ──────

// SailPoint IdentityNow (cloud IGA) syslog
//   identitynow: event=ProvisioningComplete identity=bob.smith entitlement=SalesforceAdmin approver=alice action=granted
export function parseSailPointINowSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:identitynow|sailpoint.*cloud|SailPoint.*IdentityNow)\b/i.test(line)) return null;
  if (!/\b(?:event=|identity=|entitlement=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const identity = /identity=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const entitlement = /entitlement=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const approver = /approver=(\S+)/i.exec(line)?.[1] ?? "";
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const lvl = /revoke|reject|violation/i.test(action + event) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "sailpoint-identitynow",
    level: lvl,
    category: "identity",
    message: `IdentityNow ${event} identity=${identity} entitlement=${entitlement} approver=${approver} action=${action} policy=${policy}`,
    user: safeUser(identity),
    action,
    rawLine: line,
    parserUsed: "parseSailPointINowSyslog",
  };
}

// BeyondTrust PAM / Privileged Remote Access syslog
//   beyondtrust: session_id=S123 user=alice target=PROD-DB-01 protocol=RDP duration=30m action=recorded policy=PrivAccess
export function parseBeyondTrustSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:beyondtrust|BeyondTrust|BT-PAM)\b/i.test(line)) return null;
  if (!/\b(?:session_id=|target=|protocol=RDP|protocol=SSH)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const sessionId = /session_id=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const target = /target=(\S+)/i.exec(line)?.[1] ?? "";
  const protocol = /protocol=(\w+)/i.exec(line)?.[1] ?? "";
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const lvl = /denied|blocked|failed/i.test(action) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "beyondtrust-pam",
    level: lvl,
    category: "identity",
    message: `BeyondTrust ${action} ${protocol} user=${user} target=${target} session=${sessionId} policy=${policy}`,
    user: safeUser(user),
    hostname: target,
    protocol: safeProto(protocol),
    action,
    rawLine: line,
    parserUsed: "parseBeyondTrustSyslog",
  };
}

// One Identity Safeguard / Active Roles syslog
//   oneidentity: event_type=PasswordRequest user=alice asset=WIN-SRV01 account=Administrator ticket=TKT-42 result=approved
export function parseOneIdentitySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:oneidentity|one.*identity|safeguard|active.*roles)\b/i.test(line)) return null;
  if (!/\b(?:event_type=|asset=|account=|ticket=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const eventType = /event_type=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const asset = /asset=(\S+)/i.exec(line)?.[1] ?? "";
  const account = /account=(\S+)/i.exec(line)?.[1] ?? "";
  const ticket = /ticket=(\S+)/i.exec(line)?.[1] ?? "";
  const result = /result=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl = /denied|rejected|failed/i.test(result) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "one-identity",
    level: lvl,
    category: "identity",
    message: `OneIdentity ${eventType} user=${user} asset=${asset} account=${account} ticket=${ticket} result=${result}`,
    user: safeUser(user),
    hostname: asset,
    action: eventType,
    rawLine: line,
    parserUsed: "parseOneIdentitySyslog",
  };
}

// Entrust HSM / nShield syslog
//   entrust-hsm: module=nShield operation=KeyGeneration key_id=KEY-001 user=hsm-admin status=success audit_log=enabled
export function parseEntrustHSMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:entrust.*hsm|nshield|nShield|luna.*hsm|thales.*luna)\b/i.test(line)) return null;
  if (!/\b(?:operation=|key_id=|module=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const module = /module=(\S+)/i.exec(line)?.[1] ?? "";
  const operation = /operation=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const keyId = /key_id=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const status = /status=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl = /fail|error|tamper/i.test(status + operation) ? "error" : /KeyDeletion|KeyExport/i.test(operation) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "entrust-hsm",
    level: lvl,
    category: "identity",
    message: `Entrust HSM ${operation} module=${module} key=${keyId} user=${user} status=${status}`,
    user: safeUser(user),
    action: operation,
    rawLine: line,
    parserUsed: "parseEntrustHSMSyslog",
  };
}

// ── Batch 54 — Cisco Meraki, Palo Alto Panorama, Checkpoint, Juniper Mist, New Relic ───────────

// Cisco Meraki MX/MR syslog
//   meraki: flows src=10.1.2.3 dst=8.8.8.8 port=443 proto=tcp pattern=deny mac=aa:bb:cc:dd:ee:ff
export function parseCiscoMerakiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:meraki|cisco.*meraki)\b/i.test(line)) return null;
  if (!/\b(?:src=|dst=|pattern=|flows)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const srcIp = /src=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const dstIp = /dst=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const port = /port=(\d+)/i.exec(line)?.[1] ?? "";
  const proto = /proto=(\w+)/i.exec(line)?.[1] ?? "";
  const pattern = /pattern=(\w+)/i.exec(line)?.[1] ?? "";
  const mac = /mac=([\da-f:]+)/i.exec(line)?.[1] ?? "";
  const action = pattern || "flow";
  const lvl = /deny|block/i.test(pattern) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "cisco-meraki",
    level: lvl,
    category: "network",
    message: `Meraki ${action} ${proto} ${srcIp}→${dstIp}:${port} mac=${mac}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(port ? parseInt(port, 10) : undefined),
    protocol: safeProto(proto),
    action,
    rawLine: line,
    parserUsed: "parseCiscoMerakiSyslog",
  };
}

// Palo Alto Panorama / NGFW aggregate syslog
//   panorama: type=THREAT subtype=vulnerability serial=PA-001 src=1.2.3.4 dst=5.6.7.8 rule=DenyAll severity=critical
export function parsePaloAltoPanoramaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:panorama|palo.*alto.*panorama|PANORAMA)\b/i.test(line)) return null;
  if (!/\b(?:type=THREAT|type=TRAFFIC|serial=|subtype=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const type = /type=(\w+)/i.exec(line)?.[1] ?? "";
  const subtype = /subtype=(\w+)/i.exec(line)?.[1] ?? "";
  const serial = /serial=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /src=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const dstIp = /dst=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const rule = _kvq(line, "rule") ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "informational";
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "";
  const lvl = /critical|high/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "paloalto-panorama",
    level: lvl,
    category: type === "THREAT" ? "threat" : "network",
    message: `Panorama ${type}/${subtype} serial=${serial} src=${srcIp}→${dstIp} rule=${rule} severity=${severity}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: action || rule,
    rawLine: line,
    parserUsed: "parsePaloAltoPanoramaSyslog",
  };
}

// Check Point Infinity / SmartConsole syslog
//   checkpoint: action=Drop src=1.2.3.4 dst=5.6.7.8 proto=6 dport=22 rule_name=BlockSSH blade=Firewall policy=Corporate
export function parseCheckPointInfinitySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:checkpoint|check.*point|SmartConsole|blade=)\b/i.test(line)) return null;
  if (!/\b(?:blade=|policy=|rule_name=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const action = /action=(\w+)/i.exec(line)?.[1] ?? "";
  const srcIp = /src=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const dstIp = /dst=([\d.a-f:]+)/i.exec(line)?.[1] ?? "";
  const dport = /dport=(\d+)/i.exec(line)?.[1] ?? "";
  const ruleName = _kvq(line, "rule_name") ?? "";
  const blade = /blade=(\S+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const lvl = /Drop|Reject|Block/i.test(action) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "checkpoint-infinity",
    level: lvl,
    category: "network",
    message: `Checkpoint ${action} src=${srcIp}→${dstIp}:${dport} rule=${ruleName} blade=${blade} policy=${policy}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dport ? parseInt(dport, 10) : undefined),
    action,
    rawLine: line,
    parserUsed: "parseCheckPointInfinitySyslog",
  };
}

// Juniper Mist (wireless/SD-WAN) syslog
//   juniper-mist: event_type=CLIENT_SESSION user=alice mac=aa:bb:cc ssid=Corp ap=AP001 site=HQ vlan=100 auth=802.1X
export function parseJuniperMistSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:juniper.*mist|mist.*juniper|mist.*wireless|mist.*ai)\b/i.test(line)) return null;
  if (!/\b(?:event_type=|ssid=|ap=|site=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const eventType = /event_type=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const mac = /mac=([\da-f:]+)/i.exec(line)?.[1] ?? "";
  const ssid = /ssid=(\S+)/i.exec(line)?.[1] ?? "";
  const ap = /ap=(\S+)/i.exec(line)?.[1] ?? "";
  const site = /site=(\S+)/i.exec(line)?.[1] ?? "";
  const auth = /auth=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl = /DISCONNECT|FAIL|BLOCK/i.test(eventType) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "juniper-mist",
    level: lvl,
    category: "network",
    message: `Mist ${eventType} user=${user} mac=${mac} ssid=${ssid} ap=${ap} site=${site} auth=${auth}`,
    user: safeUser(user),
    action: eventType,
    rawLine: line,
    parserUsed: "parseJuniperMistSyslog",
  };
}

// New Relic NRQL security syslog
//   newrelic: alert_name=HighErrorRate policy=Production condition=ErrorRate threshold=5 actual=12 account_id=123456
export function parseNewRelicSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:newrelic|new.*relic|NRQL)\b/i.test(line)) return null;
  if (!/\b(?:alert_name=|condition=|threshold=|account_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const alertName = /alert_name=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const condition = /condition=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const threshold = /threshold=(\S+)/i.exec(line)?.[1] ?? "";
  const actual = /actual=(\S+)/i.exec(line)?.[1] ?? "";
  const accountId = /account_id=(\d+)/i.exec(line)?.[1] ?? "";
  const lvl = "warn";
  return {
    timestamp: ts ?? new Date(),
    source: "newrelic",
    level: lvl,
    category: "threat",
    message: [`NewRelic ${alertName}`.trim(),
              policy ? `policy=${policy}` : "", condition ? `condition=${condition}` : "",
              threshold ? `threshold=${threshold}` : "", actual ? `actual=${actual}` : "",
              accountId ? `account=${accountId}` : ""].filter(Boolean).join(" "),
    action: alertName || condition,
    rawLine: line,
    parserUsed: "parseNewRelicSecuritySyslog",
  };
}

// ── Batch 53 — Falco, Trivy, OWASP ZAP, Semgrep, Datadog Security, Orca Security ───────────────

// Falco runtime security syslog
//   falco: rule=Write+below+etc priority=WARNING output="File below /etc opened for writing. user=root" proc.name=bash
export function parseFalcoRuntimeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bfalco\b/i.test(line)) return null;
  if (!/\b(?:rule=|priority=|proc\.name=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const rule = _kvq(line, "rule")?.replace(/\+/g, " ") ?? "";
  const priority = /priority=(\w+)/i.exec(line)?.[1] ?? "warning";
  const procName = /proc\.name=(\S+)/i.exec(line)?.[1] ?? "";
  const user = /user=(\S+)/i.exec(line)?.[1] ?? "";
  const container = /container\.id=(\S+)/i.exec(line)?.[1] ?? "";
  const image = /container\.image=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl = /CRITICAL|ERROR/i.test(priority) ? "error" : /WARNING/i.test(priority) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "falco",
    level: lvl,
    category: "threat",
    message: `Falco [${priority}] ${rule} proc=${procName} user=${user} container=${container} image=${image}`,
    user: safeUser(user),
    action: rule,
    rawLine: line,
    parserUsed: "parseFalcoRuntimeSyslog",
  };
}

// Trivy container / IaC scan syslog
//   trivy: target=nginx:latest severity=CRITICAL vuln_id=CVE-2023-1234 pkg=openssl installed=1.0.2k fixed=1.1.1q
export function parseTrivySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\btrivy\b/i.test(line)) return null;
  if (!/\b(?:vuln_id=|severity=CRITICAL|severity=HIGH|pkg=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const target = /target=(\S+)/i.exec(line)?.[1] ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const vulnId = /vuln_id=(\S+)/i.exec(line)?.[1] ?? "";
  const pkg = /pkg=(\S+)/i.exec(line)?.[1] ?? "";
  const installed = /installed=(\S+)/i.exec(line)?.[1] ?? "";
  const fixed = /fixed=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl = /CRITICAL/i.test(severity) ? "error" : /HIGH/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "trivy",
    level: lvl,
    category: "vulnerability",
    message: `Trivy ${vulnId} severity=${severity} target=${target} pkg=${pkg} installed=${installed} fixed=${fixed}`,
    action: vulnId,
    rawLine: line,
    parserUsed: "parseTrivySyslog",
  };
}

// OWASP ZAP dynamic scan syslog
//   zap: alert=SQL+Injection risk=High url=http://target/login param=id evidence=1%27 cweid=89 wascid=19
export function parseOWASPZAPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:zap|owasp.*zap|zaproxy)\b/i.test(line)) return null;
  if (!/\b(?:alert=|risk=|cweid=|evidence=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const alert = /alert=([^\s,]+)/i.exec(line)?.[1]?.replace(/\+/g, " ") ?? "";
  const risk = /risk=(\w+)/i.exec(line)?.[1] ?? "medium";
  const url = _kvq(line, "url") ?? "";
  const param = /param=(\S+)/i.exec(line)?.[1] ?? "";
  const cweId = /cweid=(\d+)/i.exec(line)?.[1] ?? "";
  const evidence = /evidence=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl = /High|Critical/i.test(risk) ? "error" : /Medium/i.test(risk) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "owasp-zap",
    level: lvl,
    category: "vulnerability",
    message: `ZAP [${risk}] ${alert} url=${String(url).slice(0, 80)} param=${param} cwe=${cweId} evidence=${evidence}`,
    action: alert,
    rawLine: line,
    parserUsed: "parseOWASPZAPSyslog",
  };
}

// Datadog Security Monitoring / CSPM syslog
//   datadog: rule_name=BruteForce severity=high signal_id=AQ123 service=auth host=web01 env=prod tags=attacker
export function parseDatadogSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bdatadog\b/i.test(line)) return null;
  if (!/\b(?:signal_id=|rule_name=|service=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const ruleName = _kvq(line, "rule_name") ?? "";
  const severity = /severity=(\w+)/i.exec(line)?.[1] ?? "medium";
  const signalId = /signal_id=(\S+)/i.exec(line)?.[1] ?? "";
  const service = /service=(\S+)/i.exec(line)?.[1] ?? "";
  const host = /host=(\S+)/i.exec(line)?.[1] ?? "";
  const env = /env=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl = /high|critical/i.test(severity) ? "error" : /medium/i.test(severity) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "datadog-security",
    level: lvl,
    category: "threat",
    message: `Datadog ${ruleName} severity=${severity} signal=${signalId} service=${service} host=${host} env=${env}`,
    hostname: host,
    action: ruleName || signalId,
    rawLine: line,
    parserUsed: "parseDatadogSecuritySyslog",
  };
}
