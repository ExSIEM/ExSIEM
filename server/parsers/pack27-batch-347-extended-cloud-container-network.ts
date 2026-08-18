// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack27-batch-347-extended-cloud-container-network).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import {
  NormalizedLog, _extRiskLevel, _extSyslogBody, _isJsonDoc, _msgOrSummary, _parseJsonMemo, extractHostname, extractTimestamp,
  mapSeverity, safeIp, safeUser,
} from "./common";


// ── Batch 347: Extended Cloud Container Network ──────────────────────────────

export function parseCiliumNetworkPolicyAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CiliumNetworkPolicyAudit") && !line.includes("Cilium NetworkPolicy Audit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CiliumNetworkPolicyAudit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseCiliumNetworkPolicyAuditSyslog",
  } as any;
}

export function parseCiliumNetworkPolicyAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cilium_network_policy_audit && obj.product !== "CiliumNetworkPolicyAudit") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CiliumNetworkPolicyAudit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCiliumNetworkPolicyAuditJson",
    } as any;
  } catch { return null; }
}

export function parseCalicoCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CalicoCloud") && !line.includes("Calico Cloud")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CalicoCloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseCalicoCloudSyslog",
  } as any;
}

export function parseCalicoCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.calico_cloud && obj.product !== "CalicoCloud") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CalicoCloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCalicoCloudJson",
    } as any;
  } catch { return null; }
}

export function parseAWSAppMeshControlPlaneSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AWSAppMeshControlPlane") && !line.includes("AWS App Mesh Control Plane")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWSAppMeshControlPlane",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAWSAppMeshControlPlaneSyslog",
  } as any;
}

export function parseAWSAppMeshControlPlaneJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.aws_app_mesh_control_plane && obj.product !== "AWSAppMeshControlPlane") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWSAppMeshControlPlane",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAWSAppMeshControlPlaneJson",
    } as any;
  } catch { return null; }
}

export function parseAzureServiceFabricMeshSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AzureServiceFabricMesh") && !line.includes("Azure Service Fabric Mesh")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AzureServiceFabricMesh",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAzureServiceFabricMeshSyslog",
  } as any;
}

export function parseAzureServiceFabricMeshJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.azure_service_fabric_mesh && obj.product !== "AzureServiceFabricMesh") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AzureServiceFabricMesh",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureServiceFabricMeshJson",
    } as any;
  } catch { return null; }
}

export function parseGCPCloudServiceMeshSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("GCPCloudServiceMesh") && !line.includes("GCP Cloud Service Mesh")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GCPCloudServiceMesh",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseGCPCloudServiceMeshSyslog",
  } as any;
}

export function parseGCPCloudServiceMeshJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.gcp_cloud_service_mesh && obj.product !== "GCPCloudServiceMesh") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GCPCloudServiceMesh",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGCPCloudServiceMeshJson",
    } as any;
  } catch { return null; }
}

// ── Batch 348: Extended Application Performance Security ─────────────────────

export function parseNewRelicVulnMgmtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("NewRelicVulnMgmt") && !line.includes("New Relic Vulnerability Management")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "NewRelicVulnMgmt",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseNewRelicVulnMgmtSyslog",
  } as any;
}

export function parseNewRelicVulnMgmtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.newrelic_vuln_mgmt && obj.product !== "NewRelicVulnMgmt") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "NewRelicVulnMgmt",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNewRelicVulnMgmtJson",
    } as any;
  } catch { return null; }
}

export function parseDatadogASMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("DatadogASM") && !line.includes("Datadog ASM")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "DatadogASM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseDatadogASMSyslog",
  } as any;
}

export function parseDatadogASMJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.datadog_asm && obj.product !== "DatadogASM") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "DatadogASM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDatadogASMJson",
    } as any;
  } catch { return null; }
}

export function parseAppDynamicsCiscoSecureSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AppDynamicsCiscoSecure") && !line.includes("AppDynamics Cisco Secure")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AppDynamicsCiscoSecure",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAppDynamicsCiscoSecureSyslog",
  } as any;
}

export function parseAppDynamicsCiscoSecureJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.appdynamics_cisco_secure && obj.product !== "AppDynamicsCiscoSecure") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AppDynamicsCiscoSecure",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAppDynamicsCiscoSecureJson",
    } as any;
  } catch { return null; }
}

export function parseDynatraceAppSecSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("DynatraceAppSec") && !line.includes("Dynatrace AppSec")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "DynatraceAppSec",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseDynatraceAppSecSyslog",
  } as any;
}

export function parseDynatraceAppSecJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.dynatrace_appsec && obj.product !== "DynatraceAppSec") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "DynatraceAppSec",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDynatraceAppSecJson",
    } as any;
  } catch { return null; }
}

export function parseSumoLogicAppObsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("SumoLogicAppObs") && !line.includes("Sumo Logic Application Observability")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SumoLogicAppObs",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseSumoLogicAppObsSyslog",
  } as any;
}

export function parseSumoLogicAppObsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sumologic_app_obs && obj.product !== "SumoLogicAppObs") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SumoLogicAppObs",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSumoLogicAppObsJson",
    } as any;
  } catch { return null; }
}

// ── Batch 349: Extended Cloud Multi-Cloud Posture ────────────────────────────

export function parseWizMultiCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("WizMultiCloud") && !line.includes("Wiz Multi-Cloud")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "WizMultiCloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseWizMultiCloudSyslog",
  } as any;
}

export function parseWizMultiCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.wiz_multicloud && obj.product !== "WizMultiCloud") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "WizMultiCloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseWizMultiCloudJson",
    } as any;
  } catch { return null; }
}

export function parseOrcaMultiCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OrcaMultiCloud") && !line.includes("Orca Multi-Cloud")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OrcaMultiCloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseOrcaMultiCloudSyslog",
  } as any;
}

export function parseOrcaMultiCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.orca_multicloud && obj.product !== "OrcaMultiCloud") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OrcaMultiCloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOrcaMultiCloudJson",
    } as any;
  } catch { return null; }
}

export function parseLaceworkMultiCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("LaceworkMultiCloud") && !line.includes("Lacework Multi-Cloud")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "LaceworkMultiCloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseLaceworkMultiCloudSyslog",
  } as any;
}

export function parseLaceworkMultiCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.lacework_multicloud && obj.product !== "LaceworkMultiCloud") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "LaceworkMultiCloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseLaceworkMultiCloudJson",
    } as any;
  } catch { return null; }
}

export function parsePrismaCloudMultiCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("PrismaCloudMultiCloud") && !line.includes("Prisma Cloud Multi-Cloud")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "PrismaCloudMultiCloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parsePrismaCloudMultiCloudSyslog",
  } as any;
}

export function parsePrismaCloudMultiCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.prisma_cloud_multicloud && obj.product !== "PrismaCloudMultiCloud") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "PrismaCloudMultiCloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePrismaCloudMultiCloudJson",
    } as any;
  } catch { return null; }
}

export function parseCrowdStrikeFalconCloudSecSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CrowdStrikeFalconCloudSec") && !line.includes("CrowdStrike Falcon Cloud Security")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CrowdStrikeFalconCloudSec",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseCrowdStrikeFalconCloudSecSyslog",
  } as any;
}

export function parseCrowdStrikeFalconCloudSecJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.crowdstrike_falcon_cloud_sec && obj.product !== "CrowdStrikeFalconCloudSec") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CrowdStrikeFalconCloudSec",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCrowdStrikeFalconCloudSecJson",
    } as any;
  } catch { return null; }
}

// ── Batch 350: Universal Coverage Final Pass (MILESTONE) ─────────────────────

export function parseOpenSourceSIEMFedSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OpenSourceSIEMFed") && !line.includes("Open Source SIEM Federation")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OpenSourceSIEMFed",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseOpenSourceSIEMFedSyslog",
  } as any;
}

export function parseOpenSourceSIEMFedJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.open_source_siem_fed && obj.product !== "OpenSourceSIEMFed") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OpenSourceSIEMFed",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOpenSourceSIEMFedJson",
    } as any;
  } catch { return null; }
}

export function parseCrossCloudAuditAggSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CrossCloudAuditAgg") && !line.includes("Cross-Cloud Audit Aggregation")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CrossCloudAuditAgg",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseCrossCloudAuditAggSyslog",
  } as any;
}

export function parseCrossCloudAuditAggJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cross_cloud_audit_agg && obj.product !== "CrossCloudAuditAgg") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CrossCloudAuditAgg",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCrossCloudAuditAggJson",
    } as any;
  } catch { return null; }
}

export function parseUnifiedIdentityRiskSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("UnifiedIdentityRisk") && !line.includes("Unified Identity Risk Score")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "UnifiedIdentityRisk",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseUnifiedIdentityRiskSyslog",
  } as any;
}

export function parseUnifiedIdentityRiskJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.unified_identity_risk && obj.product !== "UnifiedIdentityRisk") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "UnifiedIdentityRisk",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseUnifiedIdentityRiskJson",
    } as any;
  } catch { return null; }
}

export function parseUniversalAssetTelemetrySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("UniversalAssetTelemetry") && !line.includes("Universal Asset Telemetry")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "UniversalAssetTelemetry",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseUniversalAssetTelemetrySyslog",
  } as any;
}

export function parseUniversalAssetTelemetryJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.universal_asset_telemetry && obj.product !== "UniversalAssetTelemetry") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "UniversalAssetTelemetry",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseUniversalAssetTelemetryJson",
    } as any;
  } catch { return null; }
}

export function parseFederatedThreatIntelSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("FederatedThreatIntel") && !line.includes("Federated Threat Intelligence Mesh")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "FederatedThreatIntel",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseFederatedThreatIntelSyslog",
  } as any;
}

export function parseFederatedThreatIntelJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.federated_threat_intel && obj.product !== "FederatedThreatIntel") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "FederatedThreatIntel",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFederatedThreatIntelJson",
    } as any;
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 351 — Quantum Resistant Cryptography Telemetry
// ══════════════════════════════════════════════════════════════════════════════

export function parseNistPqcSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("NistPqc") && !line.includes("NIST-PQC") && !line.includes("PQC-Audit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "NistPqc",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseNistPqcSyslog",
  } as any;
}

export function parseNistPqcJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nist_pqc && obj.product !== "NistPqc" && obj.algorithm_family !== "PQC") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "NistPqc",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNistPqcJson",
    } as any;
  } catch { return null; }
}

export function parseCrystalsKyberSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CrystalsKyber") && !line.includes("CRYSTALS-Kyber") && !line.includes("Kyber-KEM")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CrystalsKyber",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseCrystalsKyberSyslog",
  } as any;
}

export function parseCrystalsKyberJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.crystals_kyber && obj.product !== "CrystalsKyber" && obj.kem_algorithm !== "Kyber") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CrystalsKyber",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCrystalsKyberJson",
    } as any;
  } catch { return null; }
}

export function parseFalconSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("FalconSig") && !line.includes("FALCON-Signature") && !line.includes("FALCON-PQC")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "FalconSignature",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseFalconSyslog",
  } as any;
}

export function parseFalconJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.falcon_signature && obj.product !== "FalconSignature" && obj.signature_algorithm !== "FALCON") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "FalconSignature",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFalconJson",
    } as any;
  } catch { return null; }
}

export function parseSphincsPlusSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("SphincsPlus") && !line.includes("SPHINCS+") && !line.includes("SPHINCS-PLUS")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SphincsPlus",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseSphincsPlusSyslog",
  } as any;
}

export function parseSphincsPlusJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sphincs_plus && obj.product !== "SphincsPlus" && obj.hash_signature !== "SPHINCS+") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SphincsPlus",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSphincsPlusJson",
    } as any;
  } catch { return null; }
}

export function parseBikeHqcSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("BikeHqc") && !line.includes("BIKE-HQC") && !line.includes("CodeBasedCrypto")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BikeHqc",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseBikeHqcSyslog",
  } as any;
}

export function parseBikeHqcJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bike_hqc && obj.product !== "BikeHqc" && obj.code_based_kem !== "BIKE" && obj.code_based_kem !== "HQC") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BikeHqc",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBikeHqcJson",
    } as any;
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 352 — Distributed Ledger Audit
// ══════════════════════════════════════════════════════════════════════════════

export function parseHyperledgerFabricSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("HyperledgerFabric") && !line.includes("Hyperledger-Fabric") && !line.includes("fabric-peer")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "HyperledgerFabric",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseHyperledgerFabricSyslog",
  } as any;
}

export function parseHyperledgerFabricJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.hyperledger_fabric && obj.product !== "HyperledgerFabric" && obj.chaincode_id === undefined && obj.fabric_channel === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "HyperledgerFabric",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHyperledgerFabricJson",
    } as any;
  } catch { return null; }
}

export function parseR3CordaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("R3Corda") && !line.includes("R3-Corda") && !line.includes("CordaNode")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "R3Corda",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseR3CordaSyslog",
  } as any;
}

export function parseR3CordaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.r3_corda && obj.product !== "R3Corda" && obj.corda_flow === undefined && obj.notary_id === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "R3Corda",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseR3CordaJson",
    } as any;
  } catch { return null; }
}

export function parseEthereumEnterpriseSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("EthereumEnterprise") && !line.includes("Ethereum-Enterprise") && !line.includes("EthEnterprise")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "EthereumEnterprise",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseEthereumEnterpriseSyslog",
  } as any;
}

export function parseEthereumEnterpriseJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ethereum_enterprise && obj.product !== "EthereumEnterprise" && obj.eth_block_number === undefined && obj.smart_contract === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "EthereumEnterprise",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseEthereumEnterpriseJson",
    } as any;
  } catch { return null; }
}

export function parseQuorumSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ConsenSysQuorum") && !line.includes("Quorum-ConsenSys") && !line.includes("GoQuorum")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ConsenSysQuorum",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseQuorumSyslog",
  } as any;
}

export function parseQuorumJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.consensys_quorum && obj.product !== "ConsenSysQuorum" && obj.quorum_node === undefined && obj.private_tx === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ConsenSysQuorum",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseQuorumJson",
    } as any;
  } catch { return null; }
}

export function parseHederaHashgraphSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("HederaHashgraph") && !line.includes("Hedera-Hashgraph") && !line.includes("HCS-Audit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "HederaHashgraph",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseHederaHashgraphSyslog",
  } as any;
}

export function parseHederaHashgraphJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.hedera_hashgraph && obj.product !== "HederaHashgraph" && obj.hcs_topic === undefined && obj.hbar_account === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "HederaHashgraph",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHederaHashgraphJson",
    } as any;
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 353 — Confidential Computing Audit
// ══════════════════════════════════════════════════════════════════════════════

export function parseIntelSgxSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("IntelSgx") && !line.includes("Intel-SGX") && !line.includes("SGX-Attestation")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IntelSgx",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseIntelSgxSyslog",
  } as any;
}

export function parseIntelSgxJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.intel_sgx && obj.product !== "IntelSgx" && obj.enclave_id === undefined && obj.attestation_quote === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IntelSgx",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIntelSgxJson",
    } as any;
  } catch { return null; }
}

export function parseAmdSevSnpSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AmdSevSnp") && !line.includes("AMD-SEV-SNP") && !line.includes("SEV-SNP-Audit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AmdSevSnp",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAmdSevSnpSyslog",
  } as any;
}

export function parseAmdSevSnpJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.amd_sev_snp && obj.product !== "AmdSevSnp" && obj.sev_guest_id === undefined && obj.snp_attestation === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AmdSevSnp",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAmdSevSnpJson",
    } as any;
  } catch { return null; }
}

export function parseAzureConfidentialVmSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AzureConfidentialVM") && !line.includes("Azure-Confidential-VM") && !line.includes("AzCvmAudit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AzureConfidentialVM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAzureConfidentialVmSyslog",
  } as any;
}

export function parseAzureConfidentialVmJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.azure_confidential_vm && obj.product !== "AzureConfidentialVM" && obj.cvm_id === undefined && obj.maa_attestation === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AzureConfidentialVM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureConfidentialVmJson",
    } as any;
  } catch { return null; }
}

export function parseAwsNitroEnclavesSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AwsNitroEnclaves") && !line.includes("AWS-Nitro-Enclaves") && !line.includes("NitroEnclaveAudit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AwsNitroEnclaves",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAwsNitroEnclavesSyslog",
  } as any;
}

export function parseAwsNitroEnclavesJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // nitro-cli describes enclaves in PascalCase (`EnclaveID`, `EnclaveCID`,
    // `EnclaveName`, `State`); the gate only knew the snake_case spellings, so
    // it matched nothing the tooling actually writes.
    const enclaveId = obj.EnclaveID ?? obj.EnclaveId ?? obj.enclave_id;
    const cid = obj.EnclaveCID ?? obj.enclave_cid;
    if (!obj.aws_nitro_enclaves && obj.product !== "AwsNitroEnclaves"
        && cid === undefined && enclaveId === undefined
        && obj.nitro_attestation === undefined) return null;
    const state = String(obj.State ?? obj.state ?? "");
    const reason = String(obj.reason ?? obj.Reason ?? "");
    // An enclave exists to attest. An attestation failure, or a termination that
    // nobody asked for, is the entire security signal — and both used to arrive
    // as `info` with the raw record as the message.
    const bad = /fail|denied|invalid|error/i.test(reason)
      || (/TERMINATED/i.test(state) && reason.length > 0);
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AwsNitroEnclaves",
      level: bad ? "error" : mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: enclaveId || cid !== undefined
        ? `Nitro Enclave: ${obj.EnclaveName ?? obj.enclave_name ?? enclaveId ?? `cid=${cid}`}`
          + `${state ? ` state=${state}` : ""}${reason ? ` reason=${reason}` : ""}`
          + `${enclaveId ? ` id=${enclaveId}` : ""}`
        : _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsNitroEnclavesJson",
    } as any;
  } catch { return null; }
}

export function parseGcpConfidentialVmSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("GcpConfidentialVM") && !line.includes("GCP-Confidential-VM") && !line.includes("GcpCvmAudit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GcpConfidentialVM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseGcpConfidentialVmSyslog",
  } as any;
}

export function parseGcpConfidentialVmJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.gcp_confidential_vm && obj.product !== "GcpConfidentialVM" && obj.gcp_cvm_id === undefined && obj.vtpm_quote === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GcpConfidentialVM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGcpConfidentialVmJson",
    } as any;
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 354 — Extended Industrial Cybersecurity
// ══════════════════════════════════════════════════════════════════════════════

export function parseTxOneNetworksSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("TXOneNetworks") && !line.includes("TXOne-Networks") && !line.includes("TXOneEdgeIPS")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "TXOneNetworks",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseTxOneNetworksSyslog",
  } as any;
}

export function parseTxOneNetworksJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.txone_networks && obj.product !== "TXOneNetworks" && obj.edge_ips_id === undefined && obj.ot_protocol === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "TXOneNetworks",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTxOneNetworksJson",
    } as any;
  } catch { return null; }
}

export function parseOtorioRam2Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OtorioRam2") && !line.includes("Otorio-RAM2") && !line.includes("OtorioOTSec")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OtorioRam2",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseOtorioRam2Syslog",
  } as any;
}

export function parseOtorioRam2Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.otorio_ram2 && obj.product !== "OtorioRam2" && obj.ram2_risk_score === undefined && obj.ot_asset_id === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OtorioRam2",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOtorioRam2Json",
    } as any;
  } catch { return null; }
}

export function parseMissionSecureSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("MissionSecure") && !line.includes("Mission-Secure") && !line.includes("MSiPlatform")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MissionSecure",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseMissionSecureSyslog",
  } as any;
}

export function parseMissionSecureJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mission_secure && obj.product !== "MissionSecure" && obj.msi_platform === undefined && obj.ot_segment === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "MissionSecure",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMissionSecureJson",
    } as any;
  } catch { return null; }
}

export function parseOpswatIndustrialSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OpswatIndustrial") && !line.includes("OPSWAT-Industrial") && !line.includes("OpswatNeuralyzer")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OpswatIndustrial",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseOpswatIndustrialSyslog",
  } as any;
}

export function parseOpswatIndustrialJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.opswat_industrial && obj.product !== "OpswatIndustrial" && obj.neuralyzer_scan === undefined && obj.metaaccess_check === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OpswatIndustrial",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOpswatIndustrialJson",
    } as any;
  } catch { return null; }
}

export function parseOwlCyberDefenseSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OwlCyberDefense") && !line.includes("Owl-Cyber-Defense") && !line.includes("OwlDataDiode")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OwlCyberDefense",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseOwlCyberDefenseSyslog",
  } as any;
}

export function parseOwlCyberDefenseJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.owl_cyber_defense && obj.product !== "OwlCyberDefense" && obj.data_diode_id === undefined && obj.unidirectional_xfer === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OwlCyberDefense",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOwlCyberDefenseJson",
    } as any;
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 355 — Edge Computing Security
// ══════════════════════════════════════════════════════════════════════════════

export function parseAwsIotGreengrassSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AwsIotGreengrass") && !line.includes("AWS-IoT-Greengrass") && !line.includes("GreengrassCore")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AwsIotGreengrass",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAwsIotGreengrassSyslog",
  } as any;
}

export function parseAwsIotGreengrassJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.aws_iot_greengrass && obj.product !== "AwsIotGreengrass" && obj.greengrass_core === undefined && obj.gg_component === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AwsIotGreengrass",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsIotGreengrassJson",
    } as any;
  } catch { return null; }
}

export function parseAzureIotEdgeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AzureIotEdge") && !line.includes("Azure-IoT-Edge") && !line.includes("IotEdgeRuntime")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AzureIotEdge",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAzureIotEdgeSyslog",
  } as any;
}

export function parseAzureIotEdgeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.azure_iot_edge && obj.product !== "AzureIotEdge" && obj.edge_module_id === undefined && obj.edge_hub === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AzureIotEdge",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureIotEdgeJson",
    } as any;
  } catch { return null; }
}

export function parseGoogleEdgeCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("GoogleEdgeCloud") && !line.includes("Google-Distributed-Cloud-Edge") && !line.includes("GdceEdge")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GoogleEdgeCloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseGoogleEdgeCloudSyslog",
  } as any;
}

export function parseGoogleEdgeCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.google_edge_cloud && obj.product !== "GoogleEdgeCloud" && obj.gdce_cluster === undefined && obj.edge_node_id === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GoogleEdgeCloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGoogleEdgeCloudJson",
    } as any;
  } catch { return null; }
}

export function parseCiscoEdgeIntelSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CiscoEdgeIntelligence") && !line.includes("Cisco-Edge-Intelligence") && !line.includes("CiscoEdgeIntel")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CiscoEdgeIntelligence",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseCiscoEdgeIntelSyslog",
  } as any;
}

export function parseCiscoEdgeIntelJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cisco_edge_intelligence && obj.product !== "CiscoEdgeIntelligence" && obj.edge_intel_id === undefined && obj.iox_app === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CiscoEdgeIntelligence",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCiscoEdgeIntelJson",
    } as any;
  } catch { return null; }
}

export function parseCloudflareWorkersSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CloudflareWorkers") && !line.includes("Cloudflare-Workers-Audit") && !line.includes("CfWorkerAudit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CloudflareWorkers",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseCloudflareWorkersSyslog",
  } as any;
}

export function parseCloudflareWorkersJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cloudflare_workers && obj.product !== "CloudflareWorkers" && obj.worker_script_id === undefined && obj.cf_worker_event === undefined) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CloudflareWorkers",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCloudflareWorkersJson",
    } as any;
  } catch { return null; }
}

// ── Batch 356 — Extended Application Workload Protection ────────────────────────

export function parseAquaWorkloadSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/aqua[-_]?workload|AquaSec/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Aqua Security Workload",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAquaWorkloadSyslog",
  } as any;
}

export function parseAquaWorkloadJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.aqua_workload && !obj.aqua_runtime && obj.product !== "aqua-workload") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Aqua Security Workload",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAquaWorkloadJson",
    } as any;
  } catch { return null; }
}

export function parseSysdigFalcoWorkloadSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/sysdig[-_]?falco[-_]?workload|falco[-_]?workload/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/priority[=:]\s*(\w+)/i) || line.match(/severity[=:]\s*(\w+)/i);
  const msgMatch = line.match(/output[=:]\s*"?([^"]+)"?/i) || line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sysdig Falco Workload",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseSysdigFalcoWorkloadSyslog",
  } as any;
}

export function parseSysdigFalcoWorkloadJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!obj.falco_workload && obj.source !== "falco-workload"
        && !(obj.rule && (obj.priority || obj.output_fields || obj.workload_id))) return null;
    if (obj.rule && !/workload|container|k8s|pod/i.test(JSON.stringify(obj))) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Sysdig Falco Workload",
      level: mapSeverity(obj.priority || obj.severity || obj.level || "info"),
      category: "security",
      message: obj.output || obj.message || obj.msg || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSysdigFalcoWorkloadJson",
    } as any;
  } catch { return null; }
}

export function parseCrowdStrikeFalconWorkloadSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/falcon[-_]?workload|crowdstrike[-_]?workload/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CrowdStrike Falcon for Workloads",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseCrowdStrikeFalconWorkloadSyslog",
  } as any;
}

export function parseCrowdStrikeFalconWorkloadJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.falcon_workload && obj.product !== "falcon-workload" && obj.event_simpleName !== "WorkloadDetect") return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "CrowdStrike Falcon for Workloads",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.ComputerName,
      rawLine: line,
      parserUsed: "parseCrowdStrikeFalconWorkloadJson",
    } as any;
  } catch { return null; }
}

export function parseDefenderForServersSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/defender[-_]?for[-_]?servers|MDfS/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Microsoft Defender for Servers",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseDefenderForServersSyslog",
  } as any;
}

export function parseDefenderForServersJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.productName !== "Microsoft Defender for Servers" && !obj.defender_for_servers && obj.SignalType !== "DefenderForServers") return null;
    return {
      timestamp: obj.timestamp ?? obj.TimeGenerated ?? new Date().toISOString(),
      source: "Microsoft Defender for Servers",
      level: mapSeverity(obj.severity || obj.Severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.AlertDisplayName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.ComputerName,
      rawLine: line,
      parserUsed: "parseDefenderForServersJson",
    } as any;
  } catch { return null; }
}

export function parseTrendMicroWorkloadSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/trend[-_]?micro[-_]?workload|deep[-_]?security/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Trend Micro Workload Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseTrendMicroWorkloadSecuritySyslog",
  } as any;
}

export function parseTrendMicroWorkloadSecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.trendmicro_workload && obj.product !== "TrendMicro-WorkloadSecurity" && obj.vendor !== "TrendMicro") return null;
    return {
      timestamp: obj.timestamp ?? obj.LogGenerationTime ?? new Date().toISOString(),
      source: "Trend Micro Workload Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTrendMicroWorkloadSecurityJson",
    } as any;
  } catch { return null; }
}

// ── Batch 357 — Extended Cloud SOAR ─────────────────────────────────────────────

export function parseSentinelSoarSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/sentinel[-_]?soar|MS[-_]?Sentinel[-_]?SOAR/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Microsoft Sentinel SOAR",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseSentinelSoarSyslog",
  } as any;
}

export function parseSentinelSoarJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sentinel_soar && obj.product !== "Sentinel-SOAR" && obj.PlaybookName === undefined) return null;
    return {
      timestamp: obj.timestamp ?? obj.TimeGenerated ?? new Date().toISOString(),
      source: "Microsoft Sentinel SOAR",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.PlaybookName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSentinelSoarJson",
    } as any;
  } catch { return null; }
}

export function parseSplunkSoarCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/splunk[-_]?soar[-_]?cloud|phantom[-_]?cloud/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Splunk SOAR Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseSplunkSoarCloudSyslog",
  } as any;
}

export function parseSplunkSoarCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.splunk_soar_cloud && obj.product !== "Splunk-SOAR-Cloud" && !obj.phantom_cloud) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Splunk SOAR Cloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSplunkSoarCloudJson",
    } as any;
  } catch { return null; }
}

export function parseCortexXsoarCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cortex[-_]?xsoar[-_]?cloud|xsoar[-_]?cloud/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cortex XSOAR Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseCortexXsoarCloudSyslog",
  } as any;
}

export function parseCortexXsoarCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cortex_xsoar_cloud && obj.product !== "Cortex-XSOAR-Cloud" && !obj.xsoar_cloud) return null;
    return {
      timestamp: obj.timestamp ?? obj.created ?? new Date().toISOString(),
      source: "Cortex XSOAR Cloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCortexXsoarCloudJson",
    } as any;
  } catch { return null; }
}

export function parseIbmSoarCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ibm[-_]?soar[-_]?cloud|resilient[-_]?cloud/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IBM SOAR Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseIbmSoarCloudSyslog",
  } as any;
}

export function parseIbmSoarCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ibm_soar_cloud && obj.product !== "IBM-SOAR-Cloud" && !obj.resilient_cloud) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IBM SOAR Cloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIbmSoarCloudJson",
    } as any;
  } catch { return null; }
}

export function parseServiceNowSecOpsSoarCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/servicenow[-_]?secops[-_]?soar|SN[-_]?SecOps[-_]?SOAR/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ServiceNow Security Operations SOAR Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseServiceNowSecOpsSoarCloudSyslog",
  } as any;
}

export function parseServiceNowSecOpsSoarCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.servicenow_secops_soar && obj.product !== "ServiceNow-SecOps-SOAR" && !obj.sn_si_incident) return null;
    return {
      timestamp: obj.timestamp ?? obj.sys_created_on ?? new Date().toISOString(),
      source: "ServiceNow Security Operations SOAR Cloud",
      level: mapSeverity(obj.severity || obj.level || obj.priority || "info"),
      category: "security",
      message: obj.message || obj.short_description || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseServiceNowSecOpsSoarCloudJson",
    } as any;
  } catch { return null; }
}

// ── Batch 358 — Extended Public Cloud DLP ───────────────────────────────────────

export function parseAwsMacieExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/aws[-_]?macie[-_]?ext|macie[-_]?classification/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS Macie",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAwsMacieExtSyslog",
  } as any;
}

export function parseAwsMacieExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.source !== "aws.macie" && !obj.macie_classification && obj.serviceName !== "Macie") return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "AWS Macie",
      // Macie arrives wrapped in an EventBridge envelope: everything real lives
      // under `detail`, and this parser only looked at the top level — so the
      // message was the EMPTY STRING on every finding, and the severity always
      // defaulted to info regardless of the actual score. A "SensitiveData:
      // S3Object/Personal" high finding was indistinguishable from noise.
      // Stump Industries, LLC
      level: mapSeverity(obj.detail?.severity?.description || obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.title
        || obj.detail?.title || obj.detail?.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      action: typeof obj.detail?.type === "string" ? obj.detail.type : undefined,
      application: typeof obj.detail?.resourcesAffected?.s3Bucket?.name === "string"
        ? obj.detail.resourcesAffected.s3Bucket.name : undefined,
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsMacieExtJson",
    } as any;
  } catch { return null; }
}

export function parseAzureInfoProtCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/azure[-_]?info[-_]?prot|AIP[-_]?Cloud/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure Information Protection Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAzureInfoProtCloudSyslog",
  } as any;
}

export function parseAzureInfoProtCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.azure_info_protection && obj.product !== "AIP-Cloud" && obj.LogService !== "AzureInformationProtection") return null;
    return {
      timestamp: obj.timestamp ?? obj.TimeGenerated ?? new Date().toISOString(),
      source: "Azure Information Protection Cloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.UserId),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureInfoProtCloudJson",
    } as any;
  } catch { return null; }
}

export function parseGcpDlpDiscoverySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/gcp[-_]?dlp[-_]?discovery|cloud[-_]?dlp[-_]?discovery/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Google Cloud DLP Discovery",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseGcpDlpDiscoverySyslog",
  } as any;
}

export function parseGcpDlpDiscoveryJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.gcp_dlp_discovery && obj.product !== "GCP-DLP-Discovery" && (obj.serviceName !== "dlp.googleapis.com" || !obj.discovery)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Google Cloud DLP Discovery",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGcpDlpDiscoveryJson",
    } as any;
  } catch { return null; }
}

export function parseOracleCloudDataSafeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/oracle[-_]?cloud[-_]?data[-_]?safe|data[-_]?safe[-_]?oci/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Oracle Cloud Data Safe",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseOracleCloudDataSafeSyslog",
  } as any;
}

export function parseOracleCloudDataSafeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.oracle_data_safe && obj.product !== "Oracle-Cloud-Data-Safe" && obj.eventSource !== "datasafe") return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "Oracle Cloud Data Safe",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOracleCloudDataSafeJson",
    } as any;
  } catch { return null; }
}

export function parseIbmCpsDlpSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ibm[-_]?cps[-_]?dlp|cloud[-_]?pak[-_]?security[-_]?dlp/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IBM Cloud Pak for Security DLP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseIbmCpsDlpSyslog",
  } as any;
}

export function parseIbmCpsDlpJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ibm_cps_dlp && obj.product !== "IBM-CloudPak-Security-DLP" && !obj.cloud_pak_dlp) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IBM Cloud Pak for Security DLP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIbmCpsDlpJson",
    } as any;
  } catch { return null; }
}

// ── Batch 359 — Extended Cloud Container Build ──────────────────────────────────

export function parseSysdigImageScannerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/sysdig[-_]?image[-_]?scan|sysdig[-_]?secure[-_]?scan/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sysdig Image Scanner",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseSysdigImageScannerSyslog",
  } as any;
}

export function parseSysdigImageScannerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sysdig_image_scan && obj.product !== "Sysdig-Image-Scanner" && obj.scanner !== "sysdig") return null;
    return {
      timestamp: obj.timestamp ?? obj.scan_time ?? new Date().toISOString(),
      source: "Sysdig Image Scanner",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.image || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSysdigImageScannerJson",
    } as any;
  } catch { return null; }
}

export function parseAquaImageScannerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/aqua[-_]?image[-_]?scan|aqua[-_]?trivy/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Aqua Security Image Scanner",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAquaImageScannerSyslog",
  } as any;
}

export function parseAquaImageScannerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.aqua_image_scan && obj.product !== "Aqua-Image-Scanner" && obj.scanner !== "aqua") return null;
    return {
      timestamp: obj.timestamp ?? obj.scan_time ?? new Date().toISOString(),
      source: "Aqua Security Image Scanner",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.image || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAquaImageScannerJson",
    } as any;
  } catch { return null; }
}

export function parseSnykContainerImageSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/snyk[-_]?container[-_]?image|snyk[-_]?image[-_]?scan/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Snyk Container Image",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseSnykContainerImageSyslog",
  } as any;
}

export function parseSnykContainerImageJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.snyk_container && obj.product !== "Snyk-Container-Image" && obj.scanner !== "snyk-container") return null;
    return {
      timestamp: obj.timestamp ?? obj.scan_time ?? new Date().toISOString(),
      source: "Snyk Container Image",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.image || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSnykContainerImageJson",
    } as any;
  } catch { return null; }
}

export function parseAnchoreContainerImageSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/anchore[-_]?container|anchore[-_]?engine|anchore[-_]?image/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Anchore Container Image",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAnchoreContainerImageSyslog",
  } as any;
}

export function parseAnchoreContainerImageJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.anchore_container && obj.product !== "Anchore-Container-Image" && obj.scanner !== "anchore") return null;
    return {
      timestamp: obj.timestamp ?? obj.scan_time ?? new Date().toISOString(),
      source: "Anchore Container Image",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.image || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAnchoreContainerImageJson",
    } as any;
  } catch { return null; }
}

export function parseTwistlockImagePrismaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/twistlock[-_]?image|prisma[-_]?image[-_]?scan/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Twistlock Image (Prisma)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseTwistlockImagePrismaSyslog",
  } as any;
}

export function parseTwistlockImagePrismaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.twistlock_image && obj.product !== "Twistlock-Image-Prisma" && obj.scanner !== "twistlock") return null;
    return {
      timestamp: obj.timestamp ?? obj.scan_time ?? new Date().toISOString(),
      source: "Twistlock Image (Prisma)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.image || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTwistlockImagePrismaJson",
    } as any;
  } catch { return null; }
}

// ── Batch 360 — Extended Cloud Audit Visualization ──────────────────────────────

export function parseAwsSecurityHubFindingsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/aws[-_]?security[-_]?hub[-_]?finding|securityhub[-_]?finding/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS Security Hub Findings",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAwsSecurityHubFindingsSyslog",
  } as any;
}

export function parseAwsSecurityHubFindingsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.security_hub_finding && obj.source !== "aws.securityhub" && !obj.Findings) return null;
    return {
      timestamp: obj.timestamp ?? obj.UpdatedAt ?? new Date().toISOString(),
      source: "AWS Security Hub Findings",
      level: mapSeverity(obj.severity || obj.Severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.Title || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsSecurityHubFindingsJson",
    } as any;
  } catch { return null; }
}

export function parseAzureDefenderRecommendationsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/azure[-_]?defender[-_]?recommendation|defender[-_]?recommendation/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure Defender Recommendations",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseAzureDefenderRecommendationsSyslog",
  } as any;
}

export function parseAzureDefenderRecommendationsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.defender_recommendation && obj.product !== "Azure-Defender-Recommendations" && obj.recommendationName === undefined) return null;
    return {
      timestamp: obj.timestamp ?? obj.TimeGenerated ?? new Date().toISOString(),
      source: "Azure Defender Recommendations",
      level: mapSeverity(obj.severity || obj.Severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.recommendationName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureDefenderRecommendationsJson",
    } as any;
  } catch { return null; }
}

export function parseGcpSccFindingsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/gcp[-_]?scc[-_]?finding|security[-_]?command[-_]?center[-_]?finding/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GCP Security Command Center Findings",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseGcpSccFindingsSyslog",
  } as any;
}

export function parseGcpSccFindingsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.scc_finding && obj.product !== "GCP-SCC-Findings" && obj.findingClass === undefined) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "GCP Security Command Center Findings",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.category || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGcpSccFindingsJson",
    } as any;
  } catch { return null; }
}

export function parseFalcoSidekickVizSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/falco[-_]?sidekick[-_]?viz|falcosidekick[-_]?ui/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/severity[=:]\s*(\w+)/i) || line.match(/priority[=:]\s*(\w+)/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Falco Sidekick Visualization",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseFalcoSidekickVizSyslog",
  } as any;
}

export function parseFalcoSidekickVizJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.falco_sidekick_viz && obj.product !== "FalcoSidekick-Visualization" && obj.source !== "falcosidekick") return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Falco Sidekick Visualization",
      level: mapSeverity(obj.priority || obj.severity || obj.level || "info"),
      category: "security",
      message: obj.output || obj.message || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFalcoSidekickVizJson",
    } as any;
  } catch { return null; }
}
