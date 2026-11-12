// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack24-batch-296-extended-cloud-compliance).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { NormalizedLog, _extActor, _extRiskLevel, _extSyslogBody, _extVerdict, _isJsonDoc, _msgOrSummary, _parseJsonMemo, extractHostname, extractTimestamp, mapSeverity, safeIp, safePort, safeProto, safeUser } from "./common";


// ══════════════════════════════════════════════════════════════════════════════
// BATCH 296 — Extended Cloud Compliance
// ══════════════════════════════════════════════════════════════════════════════

export function parseAWSAuditManagerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AuditManager") && !line.includes("auditmanager")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS Audit Manager",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "compliance",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseAWSAuditManagerSyslog",
  };
}

export function parseAWSAuditManagerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.eventSource !== "auditmanager.amazonaws.com" && !obj.assessmentId && !obj.auditManagerEvent && obj.service !== "AuditManager") return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "AWS Audit Manager",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "compliance",
      message: obj.message || obj.eventName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sourceIPAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.userIdentity?.userName),
      hostname: obj.hostname || obj.host || obj.recipientAccountId,
      rawLine: line,
      parserUsed: "parseAWSAuditManagerJson",
    };
  } catch { return null; }
}

export function parseAzureComplianceManagerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ComplianceManager") && !line.includes("AzureCompliance")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure Compliance Manager",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "compliance",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseAzureComplianceManagerSyslog",
  };
}

export function parseAzureComplianceManagerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.service !== "ComplianceManager" && obj.category !== "ComplianceAssessment" && !obj.complianceManagerEvent && !obj.assessmentName) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Azure Compliance Manager",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "compliance",
      message: obj.message || obj.operationName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.callerIpAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.identity?.claims?.name),
      hostname: obj.hostname || obj.host || obj.resourceId,
      rawLine: line,
      parserUsed: "parseAzureComplianceManagerJson",
    };
  } catch { return null; }
}

export function parseGCPSCCComplianceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("SCCCompliance") && !line.includes("securitycenter") && !line.includes("SCC-Compliance")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GCP Security Command Center Compliance",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "compliance",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGCPSCCComplianceSyslog",
  };
}

export function parseGCPSCCComplianceJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.service !== "securitycenter.googleapis.com" && !obj.complianceFinding && obj.findingClass !== "COMPLIANCE" && !obj.sccComplianceEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "GCP Security Command Center Compliance",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "compliance",
      message: obj.message || obj.description || obj.category || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sourceProperties?.sourceIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.principalEmail),
      hostname: obj.hostname || obj.host || obj.resourceName,
      rawLine: line,
      parserUsed: "parseGCPSCCComplianceJson",
    };
  } catch { return null; }
}

export function parseOracleCloudComplianceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OCICompliance") && !line.includes("OracleCompliance") && !line.includes("oci-compliance")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Oracle Cloud Compliance",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "compliance",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOracleCloudComplianceSyslog",
  };
}

export function parseOracleCloudComplianceJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.source !== "OCICompliance" && !obj.ociComplianceEvent && obj.eventType !== "com.oraclecloud.compliance" && !obj.complianceCheckId) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "Oracle Cloud Compliance",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "compliance",
      message: obj.message || obj.eventName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.data?.identity?.ipAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.data?.identity?.principalName),
      hostname: obj.hostname || obj.host || obj.compartmentId,
      rawLine: line,
      parserUsed: "parseOracleCloudComplianceJson",
    };
  } catch { return null; }
}

export function parseIBMCloudSCCSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("IBMCloudSCC") && !line.includes("ibm-scc") && !line.includes("SCCenter")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IBM Cloud Security and Compliance Center",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "compliance",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIBMCloudSCCSyslog",
  };
}

export function parseIBMCloudSCCJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.service !== "ibm-scc" && obj.source !== "IBMCloudSCC" && !obj.ibmSccEvent && !obj.profileId && !obj.attachmentId) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "IBM Cloud Security and Compliance Center",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "compliance",
      message: obj.message || obj.description || obj.event_name || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.iam_id),
      hostname: obj.hostname || obj.host || obj.account_id,
      rawLine: line,
      parserUsed: "parseIBMCloudSCCJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 297 — Extended Privileged Access Audit
// ══════════════════════════════════════════════════════════════════════════════

export function parseCyberArkAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CyberArk") && !line.includes("PVWA") && !line.includes("EPV")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CyberArk Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "privileged-access",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseCyberArkAuditSyslog",
  };
}

export function parseCyberArkAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `PolicyID` was in this list and is not CyberArk's — it is a field name
    // Cloudflare, Zscaler, Netskope and every cloud policy engine also use. A
    // Cloudflare Gateway HTTP log carrying `PolicyID` was therefore claimed
    // here and reported as a CyberArk privileged-access audit event: a blocked
    // request to a C2 domain arrived at `info` with the message "block" and no
    // user, no address and no policy. `SafeName` stays — a Safe is CyberArk's
    // own container concept and nothing else names one.
    if (obj.product !== "CyberArk" && obj.source !== "CyberArkAudit" && !obj.cyberArkAuditEvent && !obj.SafeName) return null;
    return {
      timestamp: obj.timestamp ?? obj.Time ?? new Date().toISOString(),
      source: "CyberArk Audit",
      level: mapSeverity(obj.severity || obj.level || obj.Severity || "info"),
      category: "privileged-access",
      message: obj.message || obj.Action || obj.Reason || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.SourceIPAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.DestinationAddress),
      user: safeUser(obj.user || obj.username || obj.UserName),
      hostname: obj.hostname || obj.host || obj.MachineName,
      rawLine: line,
      parserUsed: "parseCyberArkAuditJson",
    };
  } catch { return null; }
}

export function parseBeyondTrustSmartRulesSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("BeyondTrust") && !line.includes("SmartRule")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BeyondTrust SmartRules",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "privileged-access",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseBeyondTrustSmartRulesSyslog",
  };
}

export function parseBeyondTrustSmartRulesJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "BeyondTrust" && !obj.smartRuleId && !obj.SmartRuleName && !obj.beyondTrustSmartRuleEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "BeyondTrust SmartRules",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "privileged-access",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sourceAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.AccountName),
      hostname: obj.hostname || obj.host || obj.AssetName,
      rawLine: line,
      parserUsed: "parseBeyondTrustSmartRulesJson",
    };
  } catch { return null; }
}

export function parseCentrifyAuditTrailSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Centrify") && !line.includes("CentrifyAudit") && !line.includes("DirectAudit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Centrify Audit Trail",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "privileged-access",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseCentrifyAuditTrailSyslog",
  };
}

export function parseCentrifyAuditTrailJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Centrify" && obj.source !== "CentrifyAudit" && !obj.centrifyAuditEvent && obj.EventType !== "Centrify.Audit" && !obj.AuditTrailId) return null;
    return {
      timestamp: obj.timestamp ?? obj.WhenOccurred ?? new Date().toISOString(),
      source: "Centrify Audit Trail",
      level: mapSeverity(obj.severity || obj.level || obj.Level || "info"),
      category: "privileged-access",
      message: obj.message || obj.EventMessage || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.FromIPAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.UserName || obj.NormalizedUser),
      hostname: obj.hostname || obj.host || obj.MachineName,
      rawLine: line,
      parserUsed: "parseCentrifyAuditTrailJson",
    };
  } catch { return null; }
}

export function parseSenhaseguraAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Senhasegura") && !line.includes("senhasegura")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Senhasegura Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "privileged-access",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseSenhaseguraAuditSyslog",
  };
}

export function parseSenhaseguraAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Senhasegura" && obj.source !== "SenhaseguraAudit" && !obj.senhaseguraEvent && !obj.pam_session_id) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Senhasegura Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "privileged-access",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.target_ip),
      user: safeUser(obj.user || obj.username || obj.operator_username),
      hostname: obj.hostname || obj.host || obj.target_hostname,
      rawLine: line,
      parserUsed: "parseSenhaseguraAuditJson",
    };
  } catch { return null; }
}

export function parseWallixAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Wallix") && !line.includes("WAB") && !line.includes("BastionAudit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Wallix Privileged Access Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "privileged-access",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseWallixAuditSyslog",
  };
}

export function parseWallixAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Wallix" && obj.source !== "WallixBastion" && !obj.wallixAuditEvent && !obj.session_id_wab) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Wallix Privileged Access Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "privileged-access",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.target_ip),
      user: safeUser(obj.user || obj.username || obj.primary_user),
      hostname: obj.hostname || obj.host || obj.target_host,
      rawLine: line,
      parserUsed: "parseWallixAuditJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 298 — Extended Vulnerability Assessment
// ══════════════════════════════════════════════════════════════════════════════

export function parseTenableLuminSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("TenableLumin") && !line.includes("Tenable Lumin") && !line.includes("Lumin")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tenable Lumin",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "vulnerability",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTenableLuminSyslog",
  };
}

export function parseTenableLuminJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "TenableLumin" && obj.source !== "Lumin" && !obj.luminEvent && !obj.cyber_exposure_score) return null;
    return {
      timestamp: obj.timestamp ?? obj.last_seen ?? new Date().toISOString(),
      source: "Tenable Lumin",
      level: mapSeverity(obj.severity || obj.level || obj.risk_level || "info"),
      category: "vulnerability",
      message: obj.message || obj.plugin_name || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.asset_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.asset_fqdn,
      rawLine: line,
      parserUsed: "parseTenableLuminJson",
    };
  } catch { return null; }
}

export function parseQualysVMDRB298Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("QualysVMDR") && !line.includes("Qualys VMDR") && !line.includes("QUALYS_VMDR")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Qualys VMDR",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "vulnerability",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseQualysVMDRB298Syslog",
  };
}

export function parseQualysVMDRB298Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "QualysVMDR" && obj.source !== "QualysVMDR" && !obj.qualysVMDREvent && !obj.QID) return null;
    return {
      timestamp: obj.timestamp ?? obj.LAST_FOUND ?? new Date().toISOString(),
      source: "Qualys VMDR",
      level: mapSeverity(obj.severity || obj.level || obj.SEVERITY || "info"),
      category: "vulnerability",
      message: obj.message || obj.TITLE || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.IP),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.DNS,
      rawLine: line,
      parserUsed: "parseQualysVMDRB298Json",
    };
  } catch { return null; }
}

export function parseRapid7InsightVMB298Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("InsightVM") && !line.includes("Rapid7VM") && !line.includes("Rapid7 InsightVM")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Rapid7 InsightVM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "vulnerability",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRapid7InsightVMB298Syslog",
  };
}

export function parseRapid7InsightVMB298Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "InsightVM" && obj.source !== "Rapid7InsightVM" && !obj.insightVMEvent && !obj.vulnerabilityId) return null;
    return {
      timestamp: obj.timestamp ?? obj.lastScanDate ?? new Date().toISOString(),
      source: "Rapid7 InsightVM",
      level: mapSeverity(obj.severity || obj.level || obj.riskScore || "info"),
      category: "vulnerability",
      message: obj.message || obj.title || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.assetIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.assetHostname,
      rawLine: line,
      parserUsed: "parseRapid7InsightVMB298Json",
    };
  } catch { return null; }
}

export function parseTripwireIP360Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("TripwireIP360") && !line.includes("IP360") && !line.includes("Tripwire IP360")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tripwire IP360",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "vulnerability",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTripwireIP360Syslog",
  };
}

export function parseTripwireIP360Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "TripwireIP360" && obj.source !== "IP360" && !obj.ip360Event && !obj.vulnId) return null;
    return {
      timestamp: obj.timestamp ?? obj.scanDate ?? new Date().toISOString(),
      source: "Tripwire IP360",
      level: mapSeverity(obj.severity || obj.level || obj.score || "info"),
      category: "vulnerability",
      message: obj.message || obj.vulnName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.deviceIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.deviceName,
      rawLine: line,
      parserUsed: "parseTripwireIP360Json",
    };
  } catch { return null; }
}

export function parseFrontlineCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("FrontlineCloud") && !line.includes("Frontline.Cloud") && !line.includes("DigitalDefense")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Frontline.Cloud Digital Defense",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "vulnerability",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseFrontlineCloudSyslog",
  };
}

export function parseFrontlineCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "FrontlineCloud" && obj.source !== "DigitalDefense" && !obj.frontlineCloudEvent && !obj.vuln_signature) return null;
    return {
      timestamp: obj.timestamp ?? obj.detected_date ?? new Date().toISOString(),
      source: "Frontline.Cloud Digital Defense",
      level: mapSeverity(obj.severity || obj.level || obj.cvss_score || "info"),
      category: "vulnerability",
      message: obj.message || obj.vuln_name || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.asset_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.asset_name,
      rawLine: line,
      parserUsed: "parseFrontlineCloudJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 299 — Cloud-Native Application Protection Platform (CNAPP)
// ══════════════════════════════════════════════════════════════════════════════

export function parseWizCNAPPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("WizCNAPP") && !line.includes("Wiz.io") && !line.includes("WizSecurity")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Wiz CNAPP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "cloud-security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseWizCNAPPSyslog",
  };
}

export function parseWizCNAPPJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "WizCNAPP" && obj.source !== "Wiz" && !obj.wizCnappEvent && !obj.wizIssueId && !obj.cloudAccountId) return null;
    return {
      timestamp: obj.timestamp ?? obj.createdAt ?? new Date().toISOString(),
      source: "Wiz CNAPP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "cloud-security",
      message: obj.message || obj.title || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.entitySnapshot?.externalIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actorEmail),
      hostname: obj.hostname || obj.host || obj.entitySnapshot?.name,
      rawLine: line,
      parserUsed: "parseWizCNAPPJson",
    };
  } catch { return null; }
}

export function parseOrcaCNAPPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OrcaCNAPP") && !line.includes("OrcaSecurity") && !line.includes("Orca.Security")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Orca CNAPP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "cloud-security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOrcaCNAPPSyslog",
  };
}

export function parseOrcaCNAPPJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (obj.product !== "OrcaCNAPP" && obj.source !== "OrcaSecurity" && !obj.orcaCnappEvent
        && !(obj.alert_id && (obj.asset_type || obj.orca_score || obj.cloud_account_id))) return null;
    return {
      timestamp: obj.timestamp ?? obj.created_at ?? new Date().toISOString(),
      source: "Orca CNAPP",
      // `risk_level` is ORCA'S OWN severity field — critical / high / medium /
      // informational — and it was not in this chain at all, so every Orca
      // finding fell to the `"info"` default. A `critical` "Publicly
      // accessible database" on a production RDS instance rendered
      // informational, below every alerting threshold, on a product whose
      // whole job is ranking cloud exposure.
      level: mapSeverity(obj.risk_level || obj.severity || obj.level || obj.priority || "info"),
      category: "cloud-security",
      // `type_string` is the finding CLASS. Without it the message was
      // whatever prose `description` happened to hold, and a record with
      // neither rendered empty.
      message: [obj.type_string || obj.alert_type || "",
                obj.message || obj.description || "",
                obj.asset_name || obj.asset?.asset_name ? `asset=${obj.asset_name ?? obj.asset.asset_name}` : "",
                obj.cloud_provider ? `cloud=${obj.cloud_provider}` : "",
                obj.risk_level ? `risk=${obj.risk_level}` : ""].filter(Boolean).join(" — "),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.asset?.public_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      // Orca puts the asset name at the TOP level; only the nested spelling
      // was read, so the resource a finding is about had no host column.
      hostname: obj.hostname || obj.host || obj.asset_name || obj.asset?.asset_name,
      fields: {
        ...(obj.alert_id ? { detectionId: String(obj.alert_id).slice(0, 64) } : {}),
        ...(obj.type_string ? { findingType: String(obj.type_string).slice(0, 128) } : {}),
        ...(obj.risk_level ? { vendorSeverity: String(obj.risk_level).slice(0, 16) } : {}),
        ...(obj.cloud_account_id ? { accountId: String(obj.cloud_account_id).slice(0, 64) } : {}),
        ...(obj.asset_unique_id ? { targetObject: String(obj.asset_unique_id).slice(0, 256) } : {}),
        ...(obj.state?.status ? { outcome: String(obj.state.status).slice(0, 32) } : {}),
      },
      rawLine: line,
      parserUsed: "parseOrcaCNAPPJson",
    };
  } catch { return null; }
}

export function parseLaceworkCNAPPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("LaceworkCNAPP") && !line.includes("Lacework") && !line.includes("LW-CNAPP")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Lacework CNAPP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "cloud-security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseLaceworkCNAPPSyslog",
  };
}

export function parseLaceworkCNAPPJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "LaceworkCNAPP" && obj.source !== "Lacework" && !obj.laceworkCnappEvent && !obj.EVENT_ID) return null;
    return {
      timestamp: obj.timestamp ?? obj.START_TIME ?? new Date().toISOString(),
      source: "Lacework CNAPP",
      level: mapSeverity(obj.severity || obj.level || obj.SEVERITY || "info"),
      category: "cloud-security",
      message: obj.message || obj.EVENT_NAME || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.SRC_IP_ADDR),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.DST_IP_ADDR),
      user: safeUser(obj.user || obj.username || obj.USERNAME),
      hostname: obj.hostname || obj.host || obj.HOSTNAME,
      rawLine: line,
      parserUsed: "parseLaceworkCNAPPJson",
    };
  } catch { return null; }
}

export function parsePrismaCloudCNAPPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("PrismaCloudCNAPP") && !line.includes("PrismaCloud") && !line.includes("Prisma Cloud")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Prisma Cloud CNAPP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "cloud-security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePrismaCloudCNAPPSyslog",
  };
}

export function parsePrismaCloudCNAPPJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "PrismaCloudCNAPP" && obj.source !== "PrismaCloud" && !obj.prismaCloudCnappEvent && !obj.policyId) return null;
    return {
      timestamp: obj.timestamp ?? obj.alertTime ?? new Date().toISOString(),
      source: "Prisma Cloud CNAPP",
      level: mapSeverity(obj.severity || obj.level || obj.policySeverity || "info"),
      category: "cloud-security",
      message: obj.message || obj.policyName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.resource?.publicIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actorEmail),
      hostname: obj.hostname || obj.host || obj.resource?.name,
      rawLine: line,
      parserUsed: "parsePrismaCloudCNAPPJson",
    };
  } catch { return null; }
}

export function parseSysdigSecureCNAPPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("SysdigSecure") && !line.includes("SysdigCNAPP") && !line.includes("Sysdig Secure")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sysdig Secure CNAPP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "cloud-security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSysdigSecureCNAPPSyslog",
  };
}

export function parseSysdigSecureCNAPPJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare `ruleName` or `policyId` is DLP/CASB/EPM vocabulary as much as CNAPP —
    // it claimed a Microsoft Purview DLP block ({policyName:"PII Egress",
    // ruleName:"SSN Pattern", action:"BlockAccess"}) and emitted just "SSN Pattern".
    if (obj.product !== "SysdigSecure" && obj.source !== "SysdigCNAPP" && !obj.sysdigCnappEvent
        && !((obj.policyId || obj.ruleName)
             && (obj.sysdig || obj.containerId || obj.imageName || obj.clusterName || obj.agentId))) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "Sysdig Secure CNAPP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "cloud-security",
      message: obj.message || obj.ruleName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.fields?.["fd.cip"]),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.fields?.["fd.sip"]),
      user: safeUser(obj.user || obj.username || obj.fields?.["user.name"]),
      hostname: obj.hostname || obj.host || obj.containerName,
      rawLine: line,
      parserUsed: "parseSysdigSecureCNAPPJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 300 — Universal Log Coverage Wrap-Up (Milestone)
// ══════════════════════════════════════════════════════════════════════════════

export function parseSuricataIDSAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("SuricataIDS") && !line.includes("suricata-audit") && !line.includes("Suricata Audit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const dstMatch = line.match(/dst[=:]\s*([\d.]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Suricata IDS Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "ids",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    destinationIp: safeIp(dstMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSuricataIDSAuditSyslog",
  };
}

export function parseSuricataIDSAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `event_type: "audit"` alone is not a Suricata marker — Suricata's EVE has
    // no such type, and Nomad's audit device writes exactly that. It is accepted
    // only alongside something that says Suricata.
    const namesSuricata = obj.source === "SuricataAudit" || !!obj.suricataAuditEvent || obj.engine === "suricata-audit"
      || /suricata/i.test(String(obj.app ?? obj.program ?? obj.product ?? obj.sensor ?? ""));
    if (!namesSuricata) return null;
    return {
      timestamp: obj.timestamp ?? obj["@timestamp"] ?? new Date().toISOString(),
      source: "Suricata IDS Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "ids",
      message: obj.message || obj.alert?.signature || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      port: safePort(obj.port || obj.dest_port),
      protocol: safeProto(obj.protocol || obj.proto),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSuricataIDSAuditJson",
    };
  } catch { return null; }
}

export function parseZeekBroAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ZeekAudit") && !line.includes("BroAudit") && !line.includes("zeek-audit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const dstMatch = line.match(/dst[=:]\s*([\d.]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Zeek/Bro Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "ids",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    destinationIp: safeIp(dstMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseZeekBroAuditSyslog",
  };
}

export function parseZeekBroAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.source !== "ZeekAudit" && obj["_path"] !== "audit" && !obj.zeekAuditEvent && obj.engine !== "zeek-audit") return null;
    return {
      timestamp: obj.timestamp ?? obj.ts ?? new Date().toISOString(),
      source: "Zeek/Bro Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "ids",
      message: obj.message || obj.note || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj["id.orig_h"]),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj["id.resp_h"]),
      port: safePort(obj.port || obj["id.resp_p"]),
      protocol: safeProto(obj.protocol || obj.proto),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseZeekBroAuditJson",
    };
  } catch { return null; }
}

export function parseGraylogAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("GraylogAudit") && !line.includes("graylog-audit") && !line.includes("Graylog Audit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Graylog Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "siem",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseGraylogAuditSyslog",
  };
}

export function parseGraylogAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
  // Each alternative here is a key many other parsers also read, so the gate
  // reduced to "claim any JSON carrying one of them". Require the vendor's own
  // marker alongside the generic one.
    if (obj.source !== "GraylogAudit" && obj.product !== "Graylog" && !obj.graylogAuditEvent
        && !(obj.actor && (obj.graylog || obj.node_id || obj.object || obj.namespace))) return null;
    return {
      timestamp: obj.timestamp ?? obj["@timestamp"] ?? new Date().toISOString(),
      source: "Graylog Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "siem",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.remote_address),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host || obj.node_id,
      rawLine: line,
      parserUsed: "parseGraylogAuditJson",
    };
  } catch { return null; }
}

export function parseElasticStackAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ElasticStackAudit") && !line.includes("elastic-audit") && !line.includes("ElasticAudit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Elastic Stack Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "siem",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseElasticStackAuditSyslog",
  };
}

export function parseElasticStackAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.source !== "ElasticStackAudit" && obj["event.dataset"] !== "elasticsearch.audit" && !obj.elasticStackAuditEvent && obj["event.module"] !== "elasticsearch") return null;
    return {
      timestamp: obj.timestamp ?? obj["@timestamp"] ?? new Date().toISOString(),
      source: "Elastic Stack Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "siem",
      message: obj.message || obj["event.action"] || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj["source.ip"] || obj["origin.address"]),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj["destination.ip"]),
      user: safeUser(obj.user || obj.username || obj["user.name"]),
      hostname: obj.hostname || obj.host || obj["host.name"] || obj["node.name"],
      rawLine: line,
      parserUsed: "parseElasticStackAuditJson",
    };
  } catch { return null; }
}

// ── Batch 301 — Extended Build Pipeline Security ────

export function parseJenkinsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("jenkins")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  // The audit-trail plugin does not write `user=` or `src_ip=` — it writes the
  // requested URI followed by `by <user>` and, when configured to log the client
  // address, ` from <ip>`. Nothing here looked for that shape, so every audited
  // Jenkins action arrived with no actor and no source address: the generic
  // key-value extractors found nothing to read.
  const jkTrail = line.match(/(\/[^\s]*)\s+by\s+([^\s,]+)(?:\s+from\s+((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,45}))?/);
  const jkUri = jkTrail?.[1];
  // `/script` and `/scriptText` are the Groovy script console: arbitrary code on
  // the Jenkins controller, running as the controller's own account, with
  // access to every credential the instance holds. It read at `info`, the same
  // level as a job being viewed. Credential and agent-launch endpoints are the
  // adjacent ones worth separating from routine traffic.
  const jkPrivileged = jkUri !== undefined
    && /^\/(?:script(?:Text)?\b|manage\b|credentials\b|computer\/[^/]*\/(?:script|launch)|pluginManager\/)/i.test(jkUri);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Jenkins",
    level: sevMatch ? mapSeverity(sevMatch[1])
      : jkPrivileged ? "warn"
      : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1] ?? jkTrail?.[3]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line) ?? jkTrail?.[2]),
    fields: jkUri ? { requestUrl: jkUri.slice(0, 500) } : undefined,
    rawLine: line,
    parserUsed: "parseJenkinsSyslog",
  };
}

export function parseJenkinsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.jenkins_event && !obj.jenkins_job && obj.product !== "jenkins") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Jenkins",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseJenkinsJson",
    };
  } catch { return null; }
}

export function parseCircleCIAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("circleci")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CircleCI Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCircleCIAuditSyslog",
  };
}

export function parseCircleCIAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.circleci_audit && obj.product !== "circleci" && !obj.workflow_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CircleCI Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCircleCIAuditJson",
    };
  } catch { return null; }
}

export function parseGitHubActionsAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("github-actions") && !line.includes("gh-actions")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GitHub Actions Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGitHubActionsAuditSyslog",
  };
}

export function parseGitHubActionsAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.gh_actions_audit && obj.product !== "github-actions" && !obj.workflow_run_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GitHub Actions Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGitHubActionsAuditJson",
    };
  } catch { return null; }
}

export function parseGitLabCIAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("gitlab-ci") && !line.includes("gitlab_ci")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GitLab CI Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGitLabCIAuditSyslog",
  };
}

export function parseGitLabCIAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `pipeline_id` is CI vocabulary shared by every CD platform, so it claimed a
    // Harness deployment — a FAILED production pipeline whose approval step was
    // rejected — and reported it as GitLab CI.
    if (!obj.gitlab_ci_audit && obj.product !== "gitlab-ci"
        && !(obj.pipeline_id && (obj.gitlab || obj.project_path || obj.ref
             || /^gitlab/i.test(String(obj.vendor ?? ""))))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GitLab CI Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGitLabCIAuditJson",
    };
  } catch { return null; }
}

export function parseBuildkiteAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("buildkite")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Buildkite Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBuildkiteAuditSyslog",
  };
}

export function parseBuildkiteAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.buildkite_audit && obj.product !== "buildkite" && !obj.build_uuid) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Buildkite Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBuildkiteAuditJson",
    };
  } catch { return null; }
}

// ── Batch 302 — Extended Secrets Management ────

export function parseHashiCorpVaultB302Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("vault-audit") && !line.includes("hashicorp-vault")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "HashiCorp Vault",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseHashiCorpVaultB302Syslog",
  };
}

export function parseHashiCorpVaultB302Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.vault_audit_extended && obj.product !== "hashicorp-vault-ext") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "HashiCorp Vault",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHashiCorpVaultB302Json",
    };
  } catch { return null; }
}

export function parseAWSSecretsManagerB302Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("aws-secretsmanager-ext") && !line.includes("secretsmanager-extended")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS Secrets Manager",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAWSSecretsManagerB302Syslog",
  };
}

export function parseAWSSecretsManagerB302Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.eventSource !== "secretsmanager.amazonaws.com" && !obj.aws_secretsmanager_ext) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "AWS Secrets Manager",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.eventName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sourceIPAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.userIdentity?.userName),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAWSSecretsManagerB302Json",
    };
  } catch { return null; }
}

export function parseAzureKeyVaultB302Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("azure-keyvault-ext") && !line.includes("keyvault-extended")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure Key Vault",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureKeyVaultB302Syslog",
  };
}

export function parseAzureKeyVaultB302Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.resourceType !== "Microsoft.KeyVault/vaults" && !obj.azure_keyvault_ext) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Azure Key Vault",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.operationName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.callerIpAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.identity?.claim?.upn),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureKeyVaultB302Json",
    };
  } catch { return null; }
}

export function parseGCPSecretManagerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("gcp-secretmanager") && !line.includes("secretmanager.googleapis")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GCP Secret Manager",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGCPSecretManagerSyslog",
  };
}

export function parseGCPSecretManagerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    const svc = obj.protoPayload?.serviceName || obj.serviceName;
    if (svc !== "secretmanager.googleapis.com" && !obj.gcp_secretmanager) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GCP Secret Manager",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.protoPayload?.methodName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.protoPayload?.requestMetadata?.callerIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.protoPayload?.authenticationInfo?.principalEmail),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGCPSecretManagerJson",
    };
  } catch { return null; }
}

export function parseDopplerSecretsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("doppler")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Doppler Secrets",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDopplerSecretsSyslog",
  };
}

export function parseDopplerSecretsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.doppler_event && obj.product !== "doppler" && !obj.workplace_id) return null;
    // Doppler names the principal `actor` and the address `ip`. A secret.read
    // by a non-deploy principal is exactly the event a rule wants to group by
    // user and by IP, and both were dropped: the parser read `user`/`src_ip`,
    // neither of which appears in a Doppler activity record. doppler_event
    // ("secret.read") is the action.
    // Stump Industries, LLC
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Doppler Secrets",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      action: typeof obj.doppler_event === "string" ? obj.doppler_event : undefined,
      user: safeUser(obj.actor || obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDopplerSecretsJson",
    };
  } catch { return null; }
}

// ── Batch 303 — Extended Threat Modeling ────

export function parseMicrosoftThreatModelingToolSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ms-threat-modeling") && !line.includes("microsoft-tmt")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Microsoft Threat Modeling Tool",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMicrosoftThreatModelingToolSyslog",
  };
}

export function parseMicrosoftThreatModelingToolJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ms_tmt_event && obj.product !== "ms-tmt" && !obj.threat_model_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Microsoft Threat Modeling Tool",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMicrosoftThreatModelingToolJson",
    };
  } catch { return null; }
}

export function parseOWASPThreatDragonSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("threat-dragon") && !line.includes("owasp-td")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OWASP Threat Dragon",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOWASPThreatDragonSyslog",
  };
}

export function parseOWASPThreatDragonJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.threat_dragon_event && obj.product !== "threat-dragon") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OWASP Threat Dragon",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOWASPThreatDragonJson",
    };
  } catch { return null; }
}

export function parseIriusRiskSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("iriusrisk") && !line.includes("irius-risk")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IriusRisk",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIriusRiskSyslog",
  };
}

export function parseIriusRiskJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `threat_id` names no product. It appears in Akamai ETP, Carbon Black Cloud
    // and Abnormal Security records in the corpus, all of which this parser
    // claimed while winning none of its own.
    if (!obj.iriusrisk_event && obj.product !== "iriusrisk"
        && !/iriusrisk/i.test(String(obj.vendor ?? obj.source ?? ""))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IriusRisk",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIriusRiskJson",
    };
  } catch { return null; }
}

export function parseThreatModelerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("threatmodeler") && !line.includes("threat-modeler")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ThreatModeler",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseThreatModelerSyslog",
  };
}

export function parseThreatModelerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.threatmodeler_event && obj.product !== "threatmodeler") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ThreatModeler",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseThreatModelerJson",
    };
  } catch { return null; }
}

export function parseSDElementsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("sd-elements") && !line.includes("sdelements") && !line.includes("security-compass")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SD Elements",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSDElementsSyslog",
  };
}

export function parseSDElementsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sd_elements_event && obj.product !== "sd-elements" && obj.vendor !== "security-compass") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SD Elements",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSDElementsJson",
    };
  } catch { return null; }
}

// ── Batch 304 — Extended Cloud Networking ────

export function parseAWSTransitGatewayLogsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("aws-tgw") && !line.includes("transit-gateway")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS Transit Gateway",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAWSTransitGatewayLogsSyslog",
  };
}

export function parseAWSTransitGatewayLogsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tgw_id && !obj.transit_gateway_id && obj.product !== "aws-tgw") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWS Transit Gateway",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcaddr),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.dstaddr),
      // A Transit Gateway flow record names both ports and the protocol, and
      // none was read — so a TGW feed could not be joined to the service a
      // flow actually reached, which is the only reason to ship flow logs.
      // AWS spells them srcport/dstport (no separator) in the v6 schema.
      // Stump Industries, LLC
      port: safePort(obj.dstport ?? obj.dst_port ?? obj.destination_port),
      protocol: safeProto(obj.protocol ?? obj.proto),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAWSTransitGatewayLogsJson",
    };
  } catch { return null; }
}

export function parseAzureVirtualWANLogsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("virtual-wan") && !line.includes("azure-vwan")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure Virtual WAN",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureVirtualWANLogsSyslog",
  };
}

export function parseAzureVirtualWANLogsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.resourceType !== "Microsoft.Network/virtualWans" && !obj.azure_vwan) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Azure Virtual WAN",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: obj.message || obj.msg || obj.description || obj.operationName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.callerIpAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureVirtualWANLogsJson",
    };
  } catch { return null; }
}

export function parseGCPCloudRouterLogsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("gcp-cloud-router") && !line.includes("cloudrouter")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GCP Cloud Router",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGCPCloudRouterLogsSyslog",
  };
}

export function parseGCPCloudRouterLogsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    const svc = obj.protoPayload?.serviceName || obj.serviceName;
    if (svc !== "compute.googleapis.com" || !(obj.resource?.type === "gce_router" || obj.gcp_cloud_router)) {
      if (!obj.gcp_cloud_router) return null;
    }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GCP Cloud Router",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: obj.message || obj.msg || obj.description || obj.protoPayload?.methodName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.protoPayload?.requestMetadata?.callerIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.protoPayload?.authenticationInfo?.principalEmail),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGCPCloudRouterLogsJson",
    };
  } catch { return null; }
}

export function parseAWSDirectConnectLogsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("direct-connect") && !line.includes("aws-dx")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS Direct Connect",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAWSDirectConnectLogsSyslog",
  };
}

export function parseAWSDirectConnectLogsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.eventSource !== "directconnect.amazonaws.com" && !obj.aws_dx_event && !obj.connectionId) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "AWS Direct Connect",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: obj.message || obj.msg || obj.description || obj.eventName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sourceIPAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.userIdentity?.userName),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAWSDirectConnectLogsJson",
    };
  } catch { return null; }
}

export function parseAzureExpressRouteLogsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("expressroute") && !line.includes("express-route")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure ExpressRoute",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureExpressRouteLogsSyslog",
  };
}

export function parseAzureExpressRouteLogsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.resourceType !== "Microsoft.Network/expressRouteCircuits" && !obj.azure_expressroute) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Azure ExpressRoute",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: obj.message || obj.msg || obj.description || obj.operationName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.callerIpAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureExpressRouteLogsJson",
    };
  } catch { return null; }
}

// ── Batch 305 — Extended IAM Privilege ────

export function parseAWSPermissionBoundariesAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("permission-boundary") && !line.includes("permissions-boundary")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS Permission Boundaries",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAWSPermissionBoundariesAuditSyslog",
  };
}

export function parseAWSPermissionBoundariesAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.permissionsBoundary && !obj.permission_boundary && obj.eventName !== "PutRolePermissionsBoundary") return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "AWS Permission Boundaries",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.eventName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sourceIPAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.userIdentity?.userName),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAWSPermissionBoundariesAuditJson",
    };
  } catch { return null; }
}

export function parseAzureRBACAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("azure-rbac") && !line.includes("rbac-audit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure RBAC Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureRBACAuditSyslog",
  };
}

export function parseAzureRBACAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    const op = obj.operationName || "";
    if (!op.includes("Microsoft.Authorization/roleAssignments") && !obj.azure_rbac_audit) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Azure RBAC Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || op,
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.callerIpAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.caller),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureRBACAuditJson",
    };
  } catch { return null; }
}

export function parseGCPIAMConditionsAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("iam-conditions") && !line.includes("gcp-iam-cond")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GCP IAM Conditions",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGCPIAMConditionsAuditSyslog",
  };
}

export function parseGCPIAMConditionsAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    const svc = obj.protoPayload?.serviceName || obj.serviceName;
    const hasCondition = !!(obj.protoPayload?.request?.policy?.bindings?.some?.((b: any) => b.condition));
    if (svc !== "iam.googleapis.com" && !obj.gcp_iam_conditions && !hasCondition) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GCP IAM Conditions",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.protoPayload?.methodName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.protoPayload?.requestMetadata?.callerIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.protoPayload?.authenticationInfo?.principalEmail),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGCPIAMConditionsAuditJson",
    };
  } catch { return null; }
}

export function parseCyclopsIdentityVerificationSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("cyclops") && !line.includes("cyclops-identity")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cyclops Identity Verification",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCyclopsIdentityVerificationSyslog",
  };
}

export function parseCyclopsIdentityVerificationJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cyclops_event && obj.product !== "cyclops" && obj.vendor !== "cyclops") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cyclops Identity Verification",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCyclopsIdentityVerificationJson",
    };
  } catch { return null; }
}

export function parseVezaAuthorizationPlatformSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("veza")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Veza Authorization Platform",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVezaAuthorizationPlatformSyslog",
  };
}

export function parseVezaAuthorizationPlatformJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.veza_event && obj.product !== "veza" && obj.vendor !== "veza") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Veza Authorization Platform",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVezaAuthorizationPlatformJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 306: Extended Cryptocurrency Forensics
// ══════════════════════════════════════════════════════════════════════════════

export function parseCrystalBlockchainSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("crystal")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Crystal Blockchain (Bitfury)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCrystalBlockchainSyslog",
  };
}

export function parseCrystalBlockchainJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.crystal_event && obj.product !== "crystal" && obj.vendor !== "bitfury") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Crystal Blockchain (Bitfury)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCrystalBlockchainJson",
    };
  } catch { return null; }
}

export function parseMerkleScienceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("merkle")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Merkle Science",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMerkleScienceSyslog",
  };
}

export function parseMerkleScienceJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.merkle_event && obj.product !== "merkle_science" && obj.vendor !== "merkle_science") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Merkle Science",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMerkleScienceJson",
    };
  } catch { return null; }
}

export function parseCoinpathSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("coinpath")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Coinpath (Bitquery)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCoinpathSyslog",
  };
}

export function parseCoinpathJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.coinpath_event && obj.product !== "coinpath" && obj.vendor !== "bitquery") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Coinpath (Bitquery)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCoinpathJson",
    };
  } catch { return null; }
}

export function parseWhaleAlertSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("whale_alert")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Whale Alert",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseWhaleAlertSyslog",
  };
}

export function parseWhaleAlertJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.whale_alert_event && obj.product !== "whale_alert" && obj.vendor !== "whale_alert") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Whale Alert",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseWhaleAlertJson",
    };
  } catch { return null; }
}

export function parseGlassnodeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("glassnode")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Glassnode On-Chain",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGlassnodeSyslog",
  };
}

export function parseGlassnodeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.glassnode_event && obj.product !== "glassnode" && obj.vendor !== "glassnode") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Glassnode On-Chain",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGlassnodeJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 307: Extended Mobile Threat Defense
// ══════════════════════════════════════════════════════════════════════════════

export function parseLookoutMTDExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("lookout_mtd_ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Lookout MTD (extended)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseLookoutMTDExtSyslog",
  };
}

export function parseLookoutMTDExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.lookout_mtd_ext_event && obj.product !== "lookout_mtd_ext" && obj.vendor !== "lookout") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Lookout MTD (extended)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseLookoutMTDExtJson",
    };
  } catch { return null; }
}

export function parseZimperiumMTDExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("zimperium_mtd_ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Zimperium MTD (extended)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseZimperiumMTDExtSyslog",
  };
}

export function parseZimperiumMTDExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.zimperium_mtd_ext_event && obj.product !== "zimperium_mtd_ext" && obj.vendor !== "zimperium") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Zimperium MTD (extended)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseZimperiumMTDExtJson",
    };
  } catch { return null; }
}

export function parsePradeoMobileSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("pradeo")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Pradeo Mobile Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePradeoMobileSyslog",
  };
}

export function parsePradeoMobileJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.pradeo_event && obj.product !== "pradeo" && obj.vendor !== "pradeo") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Pradeo Mobile Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePradeoMobileJson",
    };
  } catch { return null; }
}

export function parseBetterMobileSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("better_mobile")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Better Mobile Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBetterMobileSyslog",
  };
}

export function parseBetterMobileJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.better_mobile_event && obj.product !== "better_mobile" && obj.vendor !== "better") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Better Mobile Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBetterMobileJson",
    };
  } catch { return null; }
}

export function parseWanderaJamfMTDExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("wandera_jamf_mtd_ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Wandera/Jamf MTD (extended)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseWanderaJamfMTDExtSyslog",
  };
}

export function parseWanderaJamfMTDExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.wandera_jamf_mtd_ext_event && obj.product !== "wandera_jamf_mtd_ext" && obj.vendor !== "jamf") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Wandera/Jamf MTD (extended)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseWanderaJamfMTDExtJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 308: Extended SaaS Audit
// ══════════════════════════════════════════════════════════════════════════════

export function parseDocuSignAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("docusign")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "DocuSign Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDocuSignAuditSyslog",
  };
}

export function parseDocuSignAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // Those three are markers no DocuSign deployment sends. The Connect
    // webhook — the shape a SIEM receives — identifies itself with an
    // `envelopeId` under `data` and a `/restapi/` uri, so a completed envelope
    // reached the generic JSON handler: a wire-authorization document signed by
    // an external address, with the sender, the subject and the signer all
    // unread.
    const dsData = obj.data ?? {};
    const isConnect = typeof dsData.envelopeId === "string"
      || (typeof obj.uri === "string" && /\/restapi\//.test(obj.uri) && typeof obj.event === "string");
    if (!obj.docusign_audit_event && obj.product !== "docusign" && obj.vendor !== "docusign"
        && !isConnect) return null;
    const dsSummary = dsData.envelopeSummary ?? {};
    const dsSender = dsSummary.sender ?? {};
    const dsSigners: any[] = Array.isArray(dsSummary.recipients?.signers) ? dsSummary.recipients.signers : [];
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "DocuSign Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: isConnect
        ? [obj.event ?? "envelope event",
           dsSummary.status ? `status=${dsSummary.status}` : "",
           dsSummary.emailSubject ? `subject="${String(dsSummary.emailSubject).slice(0, 200)}"` : "",
           dsSender.userName ? `sender=${dsSender.userName}` : "",
           dsSigners.length
             ? `signers=${dsSigners.map((r: any) => r?.email).filter(Boolean).slice(0, 5).join(",")}` : "",
           dsData.envelopeId ? `envelope=${dsData.envelopeId}` : ""].filter(Boolean).join(" ")
        : _msgOrSummary(obj),
      // The SENDER is the principal in our directory; the signers are external
      // parties named in the message rather than promoted to the user column.
      sourceIp: safeIp(obj.src_ip || obj.source_ip || dsSender.ipAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || dsSender.userName),
      hostname: obj.hostname || obj.host,
      action: isConnect && typeof obj.event === "string" ? obj.event : undefined,
      fields: isConnect ? {
        ...(dsData.envelopeId ? { targetObject: String(dsData.envelopeId).slice(0, 128) } : {}),
        ...(dsSummary.status ? { disposition: String(dsSummary.status).slice(0, 64) } : {}),
        ...(dsSigners.length
          ? { recipientAddress: dsSigners.map((r: any) => r?.email).filter(Boolean).slice(0, 5).join(",").slice(0, 320) }
          : {}),
      } : undefined,
      rawLine: line,
      parserUsed: "parseDocuSignAuditJson",
    };
  } catch { return null; }
}

export function parseBoxEnterpriseAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("box_enterprise")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Box Enterprise Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBoxEnterpriseAuditSyslog",
  };
}

export function parseBoxEnterpriseAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.box_enterprise_audit_event && obj.product !== "box_enterprise" && obj.vendor !== "box") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Box Enterprise Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBoxEnterpriseAuditJson",
    };
  } catch { return null; }
}

export function parseEgnyteAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("egnyte")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Egnyte Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseEgnyteAuditSyslog",
  };
}

export function parseEgnyteAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.egnyte_audit_event && obj.product !== "egnyte" && obj.vendor !== "egnyte") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Egnyte Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseEgnyteAuditJson",
    };
  } catch { return null; }
}

export function parseCitrixShareFileAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("sharefile")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Citrix ShareFile Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCitrixShareFileAuditSyslog",
  };
}

export function parseCitrixShareFileAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sharefile_audit_event && obj.product !== "sharefile" && obj.vendor !== "citrix") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Citrix ShareFile Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCitrixShareFileAuditJson",
    };
  } catch { return null; }
}

export function parseAsanaEnterpriseAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("asana_enterprise")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Asana Enterprise Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAsanaEnterpriseAuditSyslog",
  };
}

export function parseAsanaEnterpriseAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.asana_enterprise_audit_event && obj.product !== "asana_enterprise" && obj.vendor !== "asana") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Asana Enterprise Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAsanaEnterpriseAuditJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 309: Extended IoT Threat Detection
// ══════════════════════════════════════════════════════════════════════════════

export function parseDefenderIoTExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("defender_iot_ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Microsoft Defender for IoT (extended analytics)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDefenderIoTExtSyslog",
  };
}

export function parseDefenderIoTExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `vendor === "microsoft"` is a COMPANY, not a product: this claimed every
    // Microsoft record that carried a vendor tag — a Teams channel event was
    // reported as "Microsoft Defender for IoT (extended analytics)". Require
    // this product's own marker, or the vendor tag alongside an OT/IoT signal.
    if (!obj.defender_iot_ext_event && obj.product !== "defender_iot_ext"
        && !(obj.vendor === "microsoft" && (obj.iot_device || obj.sensor_id || obj.ot_protocol
                                            || obj.defender_iot || obj.device_zone
                                            || obj.iot_hub))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Microsoft Defender for IoT (extended analytics)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDefenderIoTExtJson",
    };
  } catch { return null; }
}

export function parseArmisExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("armis_ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Armis (extended analytics)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseArmisExtSyslog",
  };
}

export function parseArmisExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.armis_ext_event && obj.product !== "armis_ext" && obj.vendor !== "armis") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Armis (extended analytics)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseArmisExtJson",
    };
  } catch { return null; }
}

export function parseForescoutEyeInspectExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("forescout_eyeinspect_ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Forescout eyeInspect (extended analytics)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseForescoutEyeInspectExtSyslog",
  };
}

export function parseForescoutEyeInspectExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.forescout_eyeinspect_ext_event && obj.product !== "forescout_eyeinspect_ext" && obj.vendor !== "forescout") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Forescout eyeInspect (extended analytics)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseForescoutEyeInspectExtJson",
    };
  } catch { return null; }
}

export function parseClarotyXDomeExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("claroty_xdome_ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Claroty xDome (extended analytics)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseClarotyXDomeExtSyslog",
  };
}

export function parseClarotyXDomeExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.claroty_xdome_ext_event && obj.product !== "claroty_xdome_ext" && obj.vendor !== "claroty") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Claroty xDome (extended analytics)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseClarotyXDomeExtJson",
    };
  } catch { return null; }
}

export function parseNozomiVantageExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("nozomi_vantage_ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Nozomi Networks Vantage (extended analytics)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNozomiVantageExtSyslog",
  };
}

export function parseNozomiVantageExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nozomi_vantage_ext_event && obj.product !== "nozomi_vantage_ext" && obj.vendor !== "nozomi") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Nozomi Networks Vantage (extended analytics)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNozomiVantageExtJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// Batch 310: Extended Vulnerability Disclosure
// ══════════════════════════════════════════════════════════════════════════════

export function parseHackerOneSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("hackerone")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "HackerOne",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseHackerOneSyslog",
  };
}

export function parseHackerOneJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.hackerone_event && obj.product !== "hackerone" && obj.vendor !== "hackerone") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "HackerOne",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHackerOneJson",
    };
  } catch { return null; }
}

export function parseBugcrowdSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("bugcrowd")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Bugcrowd",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBugcrowdSyslog",
  };
}

export function parseBugcrowdJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bugcrowd_event && obj.product !== "bugcrowd" && obj.vendor !== "bugcrowd") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Bugcrowd",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBugcrowdJson",
    };
  } catch { return null; }
}

export function parseSynackSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("synack")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Synack",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSynackSyslog",
  };
}

export function parseSynackJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.synack_event && obj.product !== "synack" && obj.vendor !== "synack") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Synack",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSynackJson",
    };
  } catch { return null; }
}

export function parseIntigritiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("intigriti")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Intigriti",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIntigritiSyslog",
  };
}

export function parseIntigritiJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.intigriti_event && obj.product !== "intigriti" && obj.vendor !== "intigriti") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Intigriti",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIntigritiJson",
    };
  } catch { return null; }
}

export function parseYesWeHackSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("yeswehack")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "YesWeHack",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseYesWeHackSyslog",
  };
}

export function parseYesWeHackJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.yeswehack_event && obj.product !== "yeswehack" && obj.vendor !== "yeswehack") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "YesWeHack",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseYesWeHackJson",
    };
  } catch { return null; }
}

// ── Batch 311: Extended Authentication Tokens ────────────────────────────────

export function parseJwtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("jwt_audit_ext") && !line.includes("jwt-extended")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "JWT-Audit-Extended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseJwtSyslog",
  } as any;
}

export function parseJwtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.jwt_audit_extended && obj.product !== "jwt-audit-ext") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "JWT-Audit-Extended",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseJwtJson",
    } as any;
  } catch { return null; }
}

export function parseOauthTokenSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("oauth_token_audit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OAuth-Token-Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseOauthTokenSyslog",
  } as any;
}

export function parseOauthTokenJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.oauth_token_audit && obj.product !== "oauth-token-audit") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OAuth-Token-Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOauthTokenJson",
    } as any;
  } catch { return null; }
}

export function parseOidcTokenSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("oidc_token_audit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OIDC-Token-Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseOidcTokenSyslog",
  } as any;
}

export function parseOidcTokenJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.oidc_token_audit && obj.product !== "oidc-token-audit") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OIDC-Token-Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOidcTokenJson",
    } as any;
  } catch { return null; }
}

export function parseSamlSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("saml_audit_ext") && !line.includes("saml-extended")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SAML-Audit-Extended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseSamlSyslog",
  } as any;
}

export function parseSamlJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.saml_audit_extended && obj.product !== "saml-audit-ext") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SAML-Audit-Extended",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSamlJson",
    } as any;
  } catch { return null; }
}

export function parseKerberosSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("kerberos_audit_ext") && !line.includes("kerberos-extended")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Kerberos-Audit-Extended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseKerberosSyslog",
  } as any;
}

export function parseKerberosJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.kerberos_audit_extended && obj.product !== "kerberos-audit-ext") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Kerberos-Audit-Extended",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseKerberosJson",
    } as any;
  } catch { return null; }
}

// ── Batch 312: Extended Database Auditing ────────────────────────────────────

export function parseOracleDbVaultSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("oracle_db_vault") && !line.includes("dbvault")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Oracle-DB-Vault",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseOracleDbVaultSyslog",
  } as any;
}

export function parseOracleDbVaultJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.oracle_db_vault && obj.product !== "oracle-db-vault") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Oracle-DB-Vault",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOracleDbVaultJson",
    } as any;
  } catch { return null; }
}

export function parseMysqlEnterpriseAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("mysql_enterprise_audit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MySQL-Enterprise-Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseMysqlEnterpriseAuditSyslog",
  } as any;
}

export function parseMysqlEnterpriseAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mysql_enterprise_audit && obj.product !== "mysql-enterprise-audit") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "MySQL-Enterprise-Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMysqlEnterpriseAuditJson",
    } as any;
  } catch { return null; }
}

export function parsePostgresqlAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("pgaudit_ext") && !line.includes("postgresql_audit_extended")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "PostgreSQL-Audit-Extended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parsePostgresqlAuditSyslog",
  } as any;
}

export function parsePostgresqlAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.pgaudit_extended && obj.product !== "postgresql-audit-ext") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "PostgreSQL-Audit-Extended",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePostgresqlAuditJson",
    } as any;
  } catch { return null; }
}

export function parseMongoDbAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("mongodb_audit_ext") && !line.includes("mongodb-extended")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MongoDB-Audit-Extended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseMongoDbAuditSyslog",
  } as any;
}

export function parseMongoDbAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mongodb_audit_extended && obj.product !== "mongodb-audit-ext") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "MongoDB-Audit-Extended",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMongoDbAuditJson",
    } as any;
  } catch { return null; }
}

export function parseMssqlAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("mssql_audit_ext") && !line.includes("sqlserver-extended")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MSSQL-Audit-Extended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseMssqlAuditSyslog",
  } as any;
}

export function parseMssqlAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mssql_audit_extended && obj.product !== "mssql-audit-ext") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "MSSQL-Audit-Extended",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMssqlAuditJson",
    } as any;
  } catch { return null; }
}
