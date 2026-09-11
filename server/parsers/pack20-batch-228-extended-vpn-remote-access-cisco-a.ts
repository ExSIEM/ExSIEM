// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack20-batch-228-extended-vpn-remote-access-cisco-a).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { NormalizedLog, _extActor, _extRiskLevel, _extSyslogBody, _extVerdict, _hashIocs, _isJsonDoc, _msgOrSummary, _parseJsonMemo, extractHostname, extractTimestamp, mapSeverity, safeIp, safePort, safeProto, safeUser } from "./common";


// ── Batch 228: Extended VPN / Remote Access — Cisco AnyConnect (ext), GlobalProtect (ext), Pulse Secure (ext), Fortinet SSL-VPN (ext), Citrix Gateway (ext) ──

export function parseCiscoAnyConnectB228Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // `line.includes("ASA-")` claimed EVERY ASA syslog message, and AnyConnect is
  // one function of an ASA among many: %ASA-6-611102 is a plain AAA
  // authentication failure with no VPN in it, and this parser claimed it. 17
  // corpus records belonging to other Cisco parsers matched here against 0 of
  // its own. AnyConnect/WebVPN messages are a specific set of message IDs —
  // 113xxx (AAA for tunnel groups), 716xxx (WebVPN session), 722xxx (SVC/
  // AnyConnect tunnel) — so name those rather than the whole appliance.
  const anyConnectMsgId = /%ASA-\d-(?:113\d{3}|716\d{3}|722\d{3})\b/.test(line);
  if (!/anyconnect/i.test(line) && !anyConnectMsgId) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cisco AnyConnect",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCiscoAnyConnectB228Syslog",
  };
}

export function parseCiscoAnyConnectB228Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.anyconnect_session && !obj.vpn_session_id && !obj.tunnel_group) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "Cisco AnyConnect",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.reason || obj.description || "",
      sourceIp: safeIp(obj.public_ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.assigned_ip || obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.username || obj.user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCiscoAnyConnectB228Json",
    };
  } catch { return null; }
}

export function parseGlobalProtectB228Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("globalprotect") && !line.includes("GlobalProtect") && !line.includes("GP-") ) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Palo Alto GlobalProtect",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGlobalProtectB228Syslog",
  };
}

export function parseGlobalProtectB228Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.gp_gateway && !obj.globalprotect_event && !obj.gateway_name) return null;
    return {
      timestamp: obj.timestamp || obj.receive_time || new Date().toISOString(),
      source: "Palo Alto GlobalProtect",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.stage || obj.message || obj.description || "",
      sourceIp: safeIp(obj.public_ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.private_ip || obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.srcuser || obj.username),
      hostname: obj.machine || obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGlobalProtectB228Json",
    };
  } catch { return null; }
}

export function parsePulseSecureB228Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("pulsesecure") && !line.includes("PulseSecure") && !line.includes("pulse_secure") && !line.includes("ivanti.*vpn")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Pulse Secure VPN",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePulseSecureB228Syslog",
  };
}

export function parsePulseSecureB228Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.pulsesecure_session && !obj.ivanti_vpn_session && !obj.realm_name) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "Pulse Secure VPN",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.reason || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.client_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePulseSecureB228Json",
    };
  } catch { return null; }
}

export function parseFortinetSslVpnSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("sslvpn") && !line.includes("ssl-vpn") && !line.includes("SSLVPN") ) return null;
  if (!line.includes("fortigate") && !line.includes("FortiGate") && !line.includes("fortinet")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/level[=:]\s*(\w+)/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/srcip[=:]\s*([\d.]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Fortinet SSL-VPN",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    rawLine: line,
    parserUsed: "parseFortinetSslVpnSyslog",
  };
}

export function parseFortinetSslVpnJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.type !== "vpn" && obj.subtype !== "sslvpn" && !obj.ssl_vpn_tunnel) return null;
    if (!obj.devname && !obj.fortigate_sn) return null;
    return {
      timestamp: obj.eventtime || obj.timestamp || new Date().toISOString(),
      source: "Fortinet SSL-VPN",
      level: mapSeverity(obj.level || obj.severity || "info"),
      category: "security",
      message: obj.msg || obj.message || obj.action || "",
      sourceIp: safeIp(obj.srcip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.tunnelip || obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.uname),
      hostname: obj.devname || obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFortinetSslVpnJson",
    };
  } catch { return null; }
}

export function parseCitrixGatewayB228Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("citrix") && !line.includes("Citrix") && !line.includes("netscaler")) return null;
  if (!line.includes("gateway") && !line.includes("Gateway") && !line.includes("vpn")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Citrix Gateway",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCitrixGatewayB228Syslog",
  };
}

export function parseCitrixGatewayB228Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.citrix_gateway && !obj.netscaler_gateway && !obj.vpn_session_guid) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "Citrix Gateway",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.event_type || obj.description || "",
      sourceIp: safeIp(obj.client_ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCitrixGatewayB228Json",
    };
  } catch { return null; }
}

// ── Batch 229: HR / Workforce Systems — Workday Security, SAP SuccessFactors, Oracle HCM Cloud, ADP Workforce Now, UKG Pro ──

export function parseWorkdaySecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("workday") && !line.includes("Workday")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Workday Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseWorkdaySecuritySyslog",
  };
}

export function parseWorkdaySecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.workday_tenant && !obj.wd_task_name && !obj.system_account) return null;
    return {
      timestamp: obj.timestamp || obj.entry_time || new Date().toISOString(),
      source: "Workday Security",
      level: mapSeverity(obj.severity || obj.alert_severity || "info"),
      category: "security",
      message: obj.task_display_name || obj.activity || obj.message || "",
      sourceIp: safeIp(obj.ip_address || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.target_name || obj.user_name || obj.user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseWorkdaySecurityJson",
    };
  } catch { return null; }
}

export function parseSapSuccessFactorsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("successfactors") && !line.includes("SuccessFactors") && !line.includes("sap.*hcm")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SAP SuccessFactors",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSapSuccessFactorsSyslog",
  };
}

export function parseSapSuccessFactorsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `operationType` ALONE is any vendor's audit record — it claimed Nutanix
    // VM-delete audits and rendered them as "SAP SuccessFactors: Delete" with
    // no user. Require SF's own markers, or operationType with an SF actor key.
    if (!obj.sf_company_id && !obj.successfactors_event
        && !(obj.operationType && (obj.changedBy || obj.sf_user_id))) return null;
    return {
      timestamp: obj.timestamp || obj.createdDate || new Date().toISOString(),
      source: "SAP SuccessFactors",
      level: mapSeverity(obj.severity || obj.alert_level || "info"),
      category: "security",
      message: obj.operationType || obj.event_type || obj.message || "",
      sourceIp: safeIp(obj.ip_address || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.changedBy || obj.userId || obj.user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSapSuccessFactorsJson",
    };
  } catch { return null; }
}

export function parseOracleHcmSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("oracle_hcm") && !line.includes("OracleHCM") && !line.includes("oracle.*hcm")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Oracle HCM Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOracleHcmSyslog",
  };
}

export function parseOracleHcmJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.oracle_hcm_event && !obj.hcm_pod_name && !obj.fusion_app) return null;
    return {
      timestamp: obj.timestamp || obj.event_date || new Date().toISOString(),
      source: "Oracle HCM Cloud",
      level: mapSeverity(obj.severity || obj.alert_severity || "info"),
      category: "security",
      message: obj.event_type || obj.activity || obj.message || "",
      sourceIp: safeIp(obj.ip_address || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.username || obj.user_id || obj.user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOracleHcmJson",
    };
  } catch { return null; }
}

export function parseAdpWorkforceNowSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("adp_workforce") && !line.includes("ADP_Workforce") && !line.includes("adp.*workforce")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ADP Workforce Now",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAdpWorkforceNowSyslog",
  };
}

export function parseAdpWorkforceNowJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.adp_company_code && !obj.workforce_now_event && !obj.adp_event_id) return null;
    return {
      timestamp: obj.timestamp || obj.event_datetime || new Date().toISOString(),
      source: "ADP Workforce Now",
      level: mapSeverity(obj.severity || obj.alert_level || "info"),
      category: "security",
      message: obj.event_type || obj.action || obj.message || "",
      sourceIp: safeIp(obj.ip_address || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.associate_id || obj.user_name || obj.user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAdpWorkforceNowJson",
    };
  } catch { return null; }
}

export function parseUkgProSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ukg_pro") && !line.includes("UKGPro") && !line.includes("ukg.*pro") && !line.includes("kronos.*workforce")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "UKG Pro",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseUkgProSyslog",
  };
}

export function parseUkgProJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ukg_tenant_id && !obj.ukg_pro_event && !obj.kronos_event_id) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "UKG Pro",
      level: mapSeverity(obj.severity || obj.alert_level || "info"),
      category: "security",
      message: obj.event_name || obj.action || obj.message || "",
      sourceIp: safeIp(obj.ip_address || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.person_number || obj.username || obj.user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseUkgProJson",
    };
  } catch { return null; }
}

// ── Batch 230: Extended Compliance — Qualys Policy Compliance (ext), Tenable SC (ext), Rapid7 Nexpose (ext), Tripwire IP360 (ext), Nessus Network Monitor (ext) ──

export function parseQualysPolicyComplianceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("qualys") && !line.includes("Qualys")) return null;
  if (!line.includes("policy") && !line.includes("compliance") && !line.includes("PC_")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Qualys Policy Compliance",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseQualysPolicyComplianceSyslog",
  };
}

export function parseQualysPolicyComplianceJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `compliance_status` is emitted by every posture, CSPM and asset-inventory
    // product, so on its own it claimed an Axonius asset record — a
    // production host flagged for a MISSING EDR AGENT — and reported it as
    // Qualys Policy Compliance. Require Qualys's own key alongside it.
    if (!obj.qualys_control_id && !obj.policy_id
        && !(obj.compliance_status && (obj.qualys || obj.qualys_version || obj.qid
             || /^qualys$/i.test(String(obj.vendor ?? ""))))) return null;
    return {
      timestamp: obj.timestamp || obj.scan_datetime || new Date().toISOString(),
      source: "Qualys Policy Compliance",
      level: mapSeverity(obj.severity || (obj.compliance_status === "FAIL" ? "high" : "info")),
      category: "security",
      message: obj.control_statement || obj.policy_name || obj.message || "",
      sourceIp: safeIp(obj.ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.dns || obj.host,
      rawLine: line,
      parserUsed: "parseQualysPolicyComplianceJson",
    };
  } catch { return null; }
}

export function parseTenableSCB230Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("tenable") && !line.includes("Tenable") && !line.includes("SecurityCenter")) return null;
  if (!line.includes("sc_") && !line.includes("SecurityCenter") && !line.includes("tsc_")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tenable SC",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTenableSCB230Syslog",
  };
}

export function parseTenableSCB230Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tenable_sc_id && !obj.sc_scan_id && !obj.pluginID) return null;
    return {
      timestamp: obj.timestamp || obj.firstSeen || new Date().toISOString(),
      source: "Tenable SC",
      level: mapSeverity(obj.severity === "4" || obj.severity === "critical" ? "error" :
             obj.severity === "3" || obj.severity === "high" ? "high" :
             obj.severity === "2" ? "medium" : "info"),
      category: "security",
      message: obj.pluginName || obj.name || obj.message || "",
      sourceIp: safeIp(obj.ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.dnsName || obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTenableSCB230Json",
    };
  } catch { return null; }
}

export function parseRapid7NexposeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("nexpose") && !line.includes("Nexpose") && !line.includes("rapid7.*nexpose")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Rapid7 Nexpose",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRapid7NexposeSyslog",
  };
}

export function parseRapid7NexposeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nexpose_id && !obj.vulnerability_id && !obj.rapid7_scan_id) return null;
    return {
      timestamp: obj.timestamp || obj.last_modified || new Date().toISOString(),
      source: "Rapid7 Nexpose",
      // Precedence bug (same class): obj.severity was a truthiness GATE, so any
      // Nexpose event carrying a severity string was forced to "error"/HIGH lane
      // regardless of its real value or a low risk_score. Use severity's value, with
      // the risk_score bands only as the fallback when severity is absent.
      level: mapSeverity(obj.severity || (obj.risk_score >= 9 ? "error" :
             obj.risk_score >= 7 ? "high" : "info")),
      category: "security",
      message: obj.title || obj.vulnerability_title || obj.message || "",
      sourceIp: safeIp(obj.asset_ip || obj.ip || obj.src_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.asset_hostname || obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRapid7NexposeJson",
    };
  } catch { return null; }
}

export function parseTripwireIp360Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("tripwire") && !line.includes("Tripwire")) return null;
  if (!line.includes("ip360") && !line.includes("IP360") && !line.includes("nCircle")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tripwire IP360",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTripwireIp360Syslog",
  };
}

export function parseTripwireIp360Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tripwire_ip360 && !obj.ncircle_id && !obj.vne_id) return null;
    return {
      timestamp: obj.timestamp || obj.scan_date || new Date().toISOString(),
      source: "Tripwire IP360",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.vulnerability_name || obj.title || obj.message || "",
      sourceIp: safeIp(obj.ip_address || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.asset_name || obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTripwireIp360Json",
    };
  } catch { return null; }
}

export function parseNessusNetworkMonitorSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("nessus") && !line.includes("Nessus")) return null;
  if (!line.includes("nnm") && !line.includes("NNM") && !line.includes("network_monitor") && !line.includes("passive")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Nessus Network Monitor",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNessusNetworkMonitorSyslog",
  };
}

export function parseNessusNetworkMonitorJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nnm_plugin_id && !obj.nessus_network_monitor && !obj.passive_scan_id) return null;
    return {
      timestamp: obj.timestamp || obj.first_seen || new Date().toISOString(),
      source: "Nessus Network Monitor",
      level: mapSeverity(obj.severity === "Critical" ? "error" :
             obj.severity === "High" ? "high" :
             obj.severity === "Medium" ? "medium" : "info"),
      category: "security",
      message: obj.plugin_name || obj.title || obj.message || "",
      sourceIp: safeIp(obj.ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNessusNetworkMonitorJson",
    };
  } catch { return null; }
}

// ── Batch 231: Cloud Security Posture Extended — Wiz CSPM, Orca CSPM, Tenable Cloud Security, Lacework CSPM, Prisma Cloud CSPM ──

export function parseWizB231Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("WizCSPM") && !line.includes("wiz_cspm") && !line.includes("wiz.io")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Wiz CSPM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseWizB231Syslog",
  };
}

export function parseWizB231Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.wiz_issue_id && !obj.wiz_finding_id && !obj.wizCloudProvider) return null;
    return {
      timestamp: obj.timestamp || obj.created_at || new Date().toISOString(),
      source: "Wiz CSPM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.title || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.resource_name,
      rawLine: line,
      parserUsed: "parseWizB231Json",
    };
  } catch { return null; }
}

export function parseOrcaB231Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OrcaCSPM") && !line.includes("orca_cspm") && !line.includes("orca.security")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Orca CSPM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOrcaB231Syslog",
  };
}

export function parseOrcaB231Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.orca_alert_id && !obj.orca_finding && !obj.orca_score) return null;
    return {
      timestamp: obj.timestamp || obj.alert_time || new Date().toISOString(),
      source: "Orca CSPM",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.message || obj.alert_title || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.asset_name || obj.host,
      rawLine: line,
      parserUsed: "parseOrcaB231Json",
    };
  } catch { return null; }
}

export function parseTenableCloudSecSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("TenableCS") && !line.includes("tenable_cloud") && !line.includes("tenable.cs")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tenable Cloud Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTenableCloudSecSyslog",
  };
}

export function parseTenableCloudSecJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tenable_cs_finding_id && !obj.cloud_security_finding && !obj.tenable_cloud_finding) return null;
    return {
      timestamp: obj.timestamp || obj.created_at || new Date().toISOString(),
      source: "Tenable Cloud Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.title || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.resource_id || obj.host,
      rawLine: line,
      parserUsed: "parseTenableCloudSecJson",
    };
  } catch { return null; }
}

export function parseLaceworkB231Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("LaceworkCSPM") && !line.includes("lacework_cspm") && !line.includes("lacework.net/cspm")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Lacework CSPM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseLaceworkB231Syslog",
  };
}

export function parseLaceworkB231Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.lacework_policy_id && !obj.lacework_cspm_alert && !obj.lw_policy_eval_guid) return null;
    return {
      timestamp: obj.timestamp || obj.start_time || new Date().toISOString(),
      source: "Lacework CSPM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.policy_title || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.account_id || obj.host,
      rawLine: line,
      parserUsed: "parseLaceworkB231Json",
    };
  } catch { return null; }
}

export function parsePrismaCloudB231Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("PrismaCSPM") && !line.includes("prisma_cspm") && !line.includes("prismacloud.io/cspm")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Palo Alto Prisma Cloud CSPM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePrismaCloudB231Syslog",
  };
}

export function parsePrismaCloudB231Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.prisma_cspm_alert_id && !obj.prisma_policy_id && !obj.cspm_alert_id) return null;
    return {
      timestamp: obj.timestamp || obj.alertTime || new Date().toISOString(),
      source: "Palo Alto Prisma Cloud CSPM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.policyName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.resourceName || obj.host,
      rawLine: line,
      parserUsed: "parsePrismaCloudB231Json",
    };
  } catch { return null; }
}

// ── Batch 232: Microsegmentation — Illumio ASP, Guardicore (Akamai), Cisco TetrationAnalytics, ColorTokens Xshield, Edgewise Networks ──

export function parseIllumioB232Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("IllumioASP") && !line.includes("illumio_asp") && !line.includes("illumio.com/asp")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Illumio ASP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIllumioB232Syslog",
  };
}

export function parseIllumioB232Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.illumio_event_id && !obj.illumio_asp_event && !obj.pce_fqdn) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "Illumio ASP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.event_type || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.workload_name || obj.host,
      rawLine: line,
      parserUsed: "parseIllumioB232Json",
    };
  } catch { return null; }
}

export function parseGuardicoreSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Guardicore") && !line.includes("guardicore") && !line.includes("GUARDICORE")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Guardicore (Akamai)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGuardicoreSyslog",
  };
}

export function parseGuardicoreJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.guardicore_incident_id && !obj.guardicore_event && !obj.gc_agent_id) return null;
    return {
      timestamp: obj.timestamp || obj.start_time || new Date().toISOString(),
      source: "Guardicore (Akamai)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.incident_description || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.vm_name || obj.host,
      rawLine: line,
      parserUsed: "parseGuardicoreJson",
    };
  } catch { return null; }
}

export function parseCiscoTetrationSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("TetrationAnalytics") && !line.includes("tetration") && !line.includes("Tetration")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cisco TetrationAnalytics",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCiscoTetrationSyslog",
  };
}

export function parseCiscoTetrationJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tetration_alert_id && !obj.tetration_scope && !obj.cisco_tetration) return null;
    return {
      timestamp: obj.timestamp || obj.alert_time || new Date().toISOString(),
      source: "Cisco TetrationAnalytics",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.alert_name || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.sensor_name || obj.host,
      rawLine: line,
      parserUsed: "parseCiscoTetrationJson",
    };
  } catch { return null; }
}

export function parseColorTokensSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ColorTokens") && !line.includes("Xshield") && !line.includes("colortokens")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ColorTokens Xshield",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseColorTokensSyslog",
  };
}

export function parseColorTokensJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.colortokens_alert_id && !obj.xshield_event && !obj.colortokens_policy) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "ColorTokens Xshield",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.alert_title || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.workload_name || obj.host,
      rawLine: line,
      parserUsed: "parseColorTokensJson",
    };
  } catch { return null; }
}

export function parseEdgewiseSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Edgewise") && !line.includes("edgewise") && !line.includes("EDGEWISE")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Edgewise Networks",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseEdgewiseSyslog",
  };
}

export function parseEdgewiseJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.edgewise_flow_id && !obj.edgewise_policy_violation && !obj.edgewise_connection) return null;
    return {
      timestamp: obj.timestamp || obj.flow_time || new Date().toISOString(),
      source: "Edgewise Networks",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.violation_reason || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.endpoint_name || obj.host,
      rawLine: line,
      parserUsed: "parseEdgewiseJson",
    };
  } catch { return null; }
}

// ── Batch 233: Extended Email Security — Mimecast, Proofpoint, Abnormal Security, Barracuda Email Security, Ironscales ──

export function parseMimecastB233Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("MimecastSEG") && !line.includes("mimecast_seg") && !line.includes("mimecast.com/seg")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Mimecast",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMimecastB233Syslog",
  };
}

export function parseMimecastB233Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mimecast_message_id && !obj.mimecast_threat_feed && !obj.mimecast_seg_id) return null;
    return {
      timestamp: obj.timestamp || obj.datetime || new Date().toISOString(),
      source: "Mimecast",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.subject || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.senderIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.sender),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMimecastB233Json",
    };
  } catch { return null; }
}

// Proofpoint Protection Server (PPS) filter log — the MTA's own decision record.
//   <iso-ts> mx1 filter_instance1[24815]: rprt s=abcd1234 mod=session cmd=data
//   connection=e5f6a1b2 hops-ip=203.0.113.45 module=access rule=allowed action=continue
//
// This had no parser. The nearest Proofpoint syslog parsers are for OTHER
// products — TAP, Security Awareness, and Essentials (`ProofpointESSEG`) — and
// widening one of those to swallow a PPS record would be the wrong-product claim
// this tree has already had to unwind several times. So: its own parser, gated
// on PPS's own `rprt`/`mod=`/`module=` reporting vocabulary, which no other
// vendor here emits. Before this, both labelled corpus records reached the
// generic key-value parser, where a `rule=reject` on a recipient-unknown probe
// looked like any other line.
export function parseProofpointPpsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:filter_instance\d*|pfilter)\[\d+\]:/i.test(line)) return null;
  if (!/\brprt\s+s=/i.test(line) || !/\bmod=\w+/i.test(line) || !/\bmodule=\w+/i.test(line)) return null;
  const kv = (k: string) => line.match(new RegExp(`\\b${k}=\\s*"([^"]*)"`, "i"))?.[1]
    ?? line.match(new RegExp(`\\b${k}=([^\\s]+)`, "i"))?.[1];
  const rule = kv("rule");
  const action = kv("action");
  const reason = kv("reason") ?? line.match(/\breason="([^"]*)"/i)?.[1];
  const hopsIp = line.match(/\bhops-ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const cmd = kv("cmd");
  const sessionId = line.match(/\brprt\s+s=(\S+)/i)?.[1];
  // PPS states its own verdict in `action` / `rule`. `continue` means the
  // message carried on through the pipeline; reject/discard/quarantine are
  // refusals. This is reported, not inferred.
  const refused = /reject|discard|quarantin|block|defer/i.test(`${action ?? ""} ${rule ?? ""}`);
  return {
    timestamp: extractTimestamp(line),
    source: "proofpoint-pps",
    level: refused ? "warn" : "info",
    category: "email_security",
    message: ["Proofpoint PPS",
              cmd ? `cmd=${cmd}` : "",
              kv("module") ? `module=${kv("module")}` : "",
              rule ? `rule=${rule}` : "",
              action ? `action=${action}` : "",
              hopsIp ? `hops-ip=${hopsIp}` : "",
              reason ? `reason="${reason.slice(0, 200)}"` : "",
             ].filter(Boolean).join(" ").slice(0, 500),
    // hops-ip is the CONNECTING MTA — the sending side of the SMTP conversation,
    // and the address a mail-abuse rule pivots on.
    sourceIp: safeIp(hopsIp),
    hostname: extractHostname(line),
    action: refused ? "block" : action ? "allow" : undefined,
    fields: {
      ...(rule ? { policyName: rule.slice(0, 64) } : {}),
      ...(reason ? { failureReason: reason.slice(0, 200) } : {}),
      ...(sessionId ? { sessionId: sessionId.slice(0, 64) } : {}),
      ...(cmd ? { operation: cmd.slice(0, 32) } : {}),
      ...(refused ? { outcome: "blocked" } : {}),
    },
    rawLine: line,
    parserUsed: "parseProofpointPpsSyslog",
  };
}

export function parseProofpointB233Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ProofpointESSEG") && !line.includes("proofpoint_esseg") && !line.includes("proofpoint.com/esseg")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Proofpoint",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseProofpointB233Syslog",
  };
}

export function parseProofpointB233Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.proofpoint_esseg_id && !obj.proofpoint_threat_score && !obj.pfpt_message_id) return null;
    return {
      timestamp: obj.timestamp || obj.messageTime || new Date().toISOString(),
      source: "Proofpoint",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.subject || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.senderIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.sender),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseProofpointB233Json",
    };
  } catch { return null; }
}

export function parseAbnormalB233Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AbnormalSec") && !line.includes("abnormal_security_ext") && !line.includes("abnormalsecurity.com/ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Abnormal Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAbnormalB233Syslog",
  };
}

export function parseAbnormalB233Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.abnormal_threat_id && !obj.abnormal_analysis && !obj.abnormal_case_id) return null;
    return {
      timestamp: obj.timestamp || obj.first_observed || new Date().toISOString(),
      source: "Abnormal Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.threat_description || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sender_ip_address),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.recipient_address),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAbnormalB233Json",
    };
  } catch { return null; }
}

export function parseBarracudaB233Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("BarracudaESS") && !line.includes("barracuda_ess") && !line.includes("barracudanetworks.com/ess")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Barracuda Email Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBarracudaB233Syslog",
  };
}

export function parseBarracudaB233Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.barracuda_ess_id && !obj.barracuda_email_threat && !obj.bess_message_id) return null;
    return {
      timestamp: obj.timestamp || obj.received_time || new Date().toISOString(),
      source: "Barracuda Email Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.subject || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sender_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      // Barracuda Email Security records a THREAT. `user`/`username` name a
      // principal of the tenant and stay; the `|| obj.sender` tail did not — on
      // a blocked phish that address is the attacker's, so the fallback quietly
      // turned an adversary into the account the record is about. Prefer the
      // recipient where the product names one, and otherwise leave the identity
      // empty rather than fill it with the sender.
      user: safeUser(obj.user || obj.username || obj.recipient || obj.rcpt_to),
      ...(obj.sender ? { fields: { senderAddress: String(obj.sender).slice(0, 320) } } : {}),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBarracudaB233Json",
    };
  } catch { return null; }
}

export function parseIronscalesB233Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("IronscalesExt") && !line.includes("ironscales_ext") && !line.includes("ironscales.com/ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Ironscales",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIronscalesB233Syslog",
  };
}

export function parseIronscalesB233Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ironscales_ext_incident_id && !obj.ironscales_campaign_id && !obj.irs_threat_analysis) return null;
    return {
      timestamp: obj.timestamp || obj.incident_time || new Date().toISOString(),
      source: "Ironscales",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.threat_type || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sender_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.mailbox),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIronscalesB233Json",
    };
  } catch { return null; }
}

// ── Batch 234: Extended Cloud Identity — Google Cloud Identity, AWS IAM, Azure Entra, Okta Workflows, JumpCloud ──

export function parseGoogleCloudIdentitySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("GoogleCloudIdentity") && !line.includes("cloudidentity.google") && !line.includes("google_cloud_identity")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Google Cloud Identity",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGoogleCloudIdentitySyslog",
  };
}

export function parseGoogleCloudIdentityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cloud_identity_event && !obj.google_workspace_event && !obj.gci_actor) return null;
    return {
      timestamp: obj.timestamp || obj.id?.time || new Date().toISOString(),
      source: "Google Cloud Identity",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.events?.[0]?.name || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.ipAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.actor?.email || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGoogleCloudIdentityJson",
    };
  } catch { return null; }
}

export function parseAwsIamB234Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AWSIAMExt") && !line.includes("aws_iam_ext") && !line.includes("iam.amazonaws.com/ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS IAM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAwsIamB234Syslog",
  };
}

export function parseAwsIamB234Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.iam_policy_change_id && !obj.iam_role_assumption && !obj.aws_iam_ext_event) return null;
    return {
      timestamp: obj.timestamp || obj.eventTime || new Date().toISOString(),
      source: "AWS IAM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.eventName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sourceIPAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.userIdentity?.userName || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsIamB234Json",
    };
  } catch { return null; }
}

export function parseAzureEntraB234Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AzureEntraExt") && !line.includes("azure_entra_ext") && !line.includes("entra.microsoft.com/ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure Entra ID",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureEntraB234Syslog",
  };
}

export function parseAzureEntraB234Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.entra_sign_in_id && !obj.azure_entra_ext_event && !obj.entra_risk_detection) return null;
    return {
      timestamp: obj.timestamp || obj.createdDateTime || new Date().toISOString(),
      source: "Azure Entra ID",
      level: mapSeverity(obj.severity || obj.riskLevel || "info"),
      category: "security",
      message: obj.message || obj.riskDetail || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.ipAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.userDisplayName || obj.username),
      hostname: obj.hostname || obj.deviceDetail?.displayName || obj.host,
      rawLine: line,
      parserUsed: "parseAzureEntraB234Json",
    };
  } catch { return null; }
}

export function parseOktaWorkflowsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OktaWorkflows") && !line.includes("okta_workflows") && !line.includes("workflows.okta.com")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Okta Workflows",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOktaWorkflowsSyslog",
  };
}

export function parseOktaWorkflowsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.okta_workflow_id && !obj.workflow_instance_id && !obj.okta_flows_event) return null;
    return {
      timestamp: obj.timestamp || obj.created || new Date().toISOString(),
      source: "Okta Workflows",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.displayMessage || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client?.ipAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.actor?.login || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOktaWorkflowsJson",
    };
  } catch { return null; }
}

export function parseJumpCloudB234Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("JumpCloudExt") && !line.includes("jumpcloud_ext") && !line.includes("jumpcloud.com/ext")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "JumpCloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseJumpCloudB234Syslog",
  };
}

export function parseJumpCloudB234Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.jumpcloud_event_id && !obj.jc_directory_event && !obj.jumpcloud_ext_id) return null;
    return {
      timestamp: obj.timestamp || obj.initiated_by?.time || new Date().toISOString(),
      source: "JumpCloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.event_type || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.initiated_by?.email || obj.username),
      hostname: obj.hostname || obj.system?.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseJumpCloudB234Json",
    };
  } catch { return null; }
}

// ── Batch 235: Industrial Control Systems — Siemens SINEC NMS, GE Digital APM, Honeywell OneWireless, Emerson Plantweb, Yokogawa CENTUM ──

export function parseSiemensSinecSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("SINEC") && !line.includes("sinec") && !line.includes("siemens_nms")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Siemens SINEC NMS",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSiemensSinecSyslog",
  };
}

export function parseSiemensSinecJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sinec_event_id && !obj.sinec_nms_alert && !obj.siemens_nms_event) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "Siemens SINEC NMS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.alarm_text || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.device_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.device_name || obj.host,
      rawLine: line,
      parserUsed: "parseSiemensSinecJson",
    };
  } catch { return null; }
}

export function parseGeDigitalApmSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("GEDigitalAPM") && !line.includes("ge_digital_apm") && !line.includes("meridium")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GE Digital APM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGeDigitalApmSyslog",
  };
}

export function parseGeDigitalApmJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ge_apm_event_id && !obj.meridium_alert && !obj.ge_digital_apm_event) return null;
    return {
      timestamp: obj.timestamp || obj.created_date || new Date().toISOString(),
      source: "GE Digital APM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.alert_description || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.created_by),
      hostname: obj.hostname || obj.asset_id || obj.host,
      rawLine: line,
      parserUsed: "parseGeDigitalApmJson",
    };
  } catch { return null; }
}

export function parseHoneywellOneWirelessSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OneWireless") && !line.includes("onewireless") && !line.includes("honeywell_ow")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Honeywell OneWireless",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseHoneywellOneWirelessSyslog",
  };
}

export function parseHoneywellOneWirelessJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.onewireless_event_id && !obj.honeywell_ow_alert && !obj.ow_node_id) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "Honeywell OneWireless",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.alarm_description || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.node_name || obj.host,
      rawLine: line,
      parserUsed: "parseHoneywellOneWirelessJson",
    };
  } catch { return null; }
}

export function parseEmersonPlantwebSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Plantweb") && !line.includes("plantweb") && !line.includes("emerson_plantweb")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Emerson Plantweb",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseEmersonPlantwebSyslog",
  };
}

export function parseEmersonPlantwebJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.plantweb_event_id && !obj.emerson_plantweb_alert && !obj.pw_asset_id) return null;
    return {
      timestamp: obj.timestamp || obj.event_datetime || new Date().toISOString(),
      source: "Emerson Plantweb",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.alert_message || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.asset_name || obj.host,
      rawLine: line,
      parserUsed: "parseEmersonPlantwebJson",
    };
  } catch { return null; }
}

export function parseYokogawaCentumSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CENTUM") && !line.includes("centum") && !line.includes("yokogawa_centum")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Yokogawa CENTUM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseYokogawaCentumSyslog",
  };
}

export function parseYokogawaCentumJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.centum_event_id && !obj.yokogawa_centum_alert && !obj.centum_station_id) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "Yokogawa CENTUM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.alarm_message || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.station_name || obj.host,
      rawLine: line,
      parserUsed: "parseYokogawaCentumJson",
    };
  } catch { return null; }
}

// ── Batch 236: Extended Threat Hunting — Cyborg Security (ext), EclecticIQ (ext), ThreatConnect (ext), MISP (ext), OpenCTI (ext) ──

export function parseCyborgSecurityB236Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cyborg-security|CYBORG_SECURITY|HuntPack/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cyborg Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCyborgSecurityB236Syslog",
  };
}

export function parseCyborgSecurityB236Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cyborg_security && !obj.huntpack && obj.product !== "cyborg-security") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cyborg Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCyborgSecurityB236Json",
    };
  } catch { return null; }
}

export function parseEclecticIqB236Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/eclecticiq|ECLECTICIQ|EIQ-Platform/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "EclecticIQ",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseEclecticIqB236Syslog",
  };
}

export function parseEclecticIqB236Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.eclecticiq && obj.product !== "eclecticiq" && !obj.eiq_platform) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "EclecticIQ",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseEclecticIqB236Json",
    };
  } catch { return null; }
}

export function parseThreatConnectB236Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/threatconnect|THREATCONNECT|TC-Platform/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ThreatConnect",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseThreatConnectB236Syslog",
  };
}

export function parseThreatConnectB236Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.threatconnect && obj.product !== "threatconnect" && !obj.tc_platform) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ThreatConnect",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseThreatConnectB236Json",
    };
  } catch { return null; }
}

export function parseMispB236Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/MISP-ext|misp_extended|MISP_FEED/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MISP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMispB236Syslog",
  };
}

export function parseMispB236Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.misp_event && !obj.misp_extended && obj.product !== "misp-ext") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "MISP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMispB236Json",
    };
  } catch { return null; }
}

export function parseOpenCtiB236Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/opencti-ext|OPENCTI_EXT|opencti_platform/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OpenCTI",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOpenCtiB236Syslog",
  };
}

export function parseOpenCtiB236Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.opencti_extended && obj.product !== "opencti-ext" && !obj.opencti_platform) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OpenCTI",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOpenCtiB236Json",
    };
  } catch { return null; }
}

// ── Batch 237: SASE Extended — Zscaler (ext), Netskope SSE (ext), Palo Alto Prisma SASE (ext), Cato Networks (ext), Versa Networks (ext) ──

export function parseZscalerB237Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/zscaler-ext|ZSCALER_EXT|ZIA-Extended/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Zscaler",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseZscalerB237Syslog",
  };
}

export function parseZscalerB237Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.zscaler_extended && obj.product !== "zscaler-ext" && !obj.zia_extended) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Zscaler",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseZscalerB237Json",
    };
  } catch { return null; }
}

export function parseNetskopeB237Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/netskope-sse-ext|NETSKOPE_SSE_EXT|netskope_extended/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Netskope SSE",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNetskopeB237Syslog",
  };
}

export function parseNetskopeB237Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.netskope_extended && obj.product !== "netskope-sse-ext" && !obj.netskope_sse_extended) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Netskope SSE",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNetskopeB237Json",
    };
  } catch { return null; }
}

export function parsePrismaSaseB237Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/prisma-sase-ext|PRISMA_SASE_EXT|prisma_access_extended/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Palo Alto Prisma SASE",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePrismaSaseB237Syslog",
  };
}

export function parsePrismaSaseB237Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.prisma_sase_extended && obj.product !== "prisma-sase-ext" && !obj.prisma_access_extended) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Palo Alto Prisma SASE",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePrismaSaseB237Json",
    };
  } catch { return null; }
}

export function parseCatoNetworksB237Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cato-networks-ext|CATO_NETWORKS_EXT|cato_extended/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cato Networks",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCatoNetworksB237Syslog",
  };
}

export function parseCatoNetworksB237Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cato_extended && obj.product !== "cato-networks-ext" && !obj.cato_networks_extended) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cato Networks",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCatoNetworksB237Json",
    };
  } catch { return null; }
}

export function parseVersaNetworksB237Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/versa-networks-ext|VERSA_NETWORKS_EXT|versa_extended/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Versa Networks",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVersaNetworksB237Syslog",
  };
}

export function parseVersaNetworksB237Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.versa_extended && obj.product !== "versa-networks-ext" && !obj.versa_networks_extended) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Versa Networks",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVersaNetworksB237Json",
    };
  } catch { return null; }
}

// ── Batch 238: Vulnerability Prioritization — Vulcan Cyber, NopSec, Kenna Security (Cisco), RiskSense, Brinqa ──

export function parseVulcanCyberB238Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/vulcan-cyber|VULCAN_CYBER|vulcan_platform/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Vulcan Cyber",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVulcanCyberB238Syslog",
  };
}

export function parseVulcanCyberB238Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.vulcan_cyber && obj.product !== "vulcan-cyber" && !obj.vulcan_platform) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Vulcan Cyber",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVulcanCyberB238Json",
    };
  } catch { return null; }
}

export function parseNopSecB238Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/nopsec|NOPSEC|nopsec_unified_vrm/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "NopSec",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNopSecB238Syslog",
  };
}

export function parseNopSecB238Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nopsec && obj.product !== "nopsec" && !obj.nopsec_unified_vrm) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "NopSec",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNopSecB238Json",
    };
  } catch { return null; }
}

export function parseKennaSecurityB238Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/kenna-security|KENNA_SECURITY|cisco-vulnerability-management/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Kenna Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseKennaSecurityB238Syslog",
  };
}

export function parseKennaSecurityB238Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.kenna_security && obj.product !== "kenna-security" && !obj.cisco_vulnerability_management) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Kenna Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseKennaSecurityB238Json",
    };
  } catch { return null; }
}

export function parseRiskSenseB238Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/risksense|RISKSENSE|ivanti-neurons-rba/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "RiskSense",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRiskSenseB238Syslog",
  };
}

export function parseRiskSenseB238Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.risksense && obj.product !== "risksense" && !obj.ivanti_neurons_rba) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "RiskSense",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRiskSenseB238Json",
    };
  } catch { return null; }
}

export function parseBrinqaB238Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/brinqa|BRINQA|brinqa_platform/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Brinqa",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBrinqaB238Syslog",
  };
}

export function parseBrinqaB238Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.brinqa && obj.product !== "brinqa" && !obj.brinqa_platform) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Brinqa",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBrinqaB238Json",
    };
  } catch { return null; }
}

// ── Batch 239: Extended IDS/IPS — Snort (ext), Suricata (ext), Cisco IDS (ext), TippingPoint (ext), Palo Alto NGFW IPS (ext) ──

export function parseSnortB239Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/snort-ext|SNORT_EXT|snort3_extended/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Snort",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSnortB239Syslog",
  };
}

export function parseSnortB239Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.snort_extended && obj.product !== "snort-ext" && !obj.snort3_extended) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Snort",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSnortB239Json",
    };
  } catch { return null; }
}

export function parseSuricataB239Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/suricata-ext|SURICATA_EXT|suricata_extended/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Suricata",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSuricataB239Syslog",
  };
}

export function parseSuricataB239Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.suricata_extended && obj.product !== "suricata-ext" && !obj.suricata_eve_extended) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Suricata",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSuricataB239Json",
    };
  } catch { return null; }
}

export function parseCiscoIdsB239Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cisco-ids-ext|CISCO_IDS_EXT|cisco_ips_extended/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cisco IDS",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCiscoIdsB239Syslog",
  };
}

export function parseCiscoIdsB239Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cisco_ids_extended && obj.product !== "cisco-ids-ext" && !obj.cisco_ips_extended) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cisco IDS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      // _msgOrSummary flattens the record but drops inline_result — the IPS
      // verdict (Blocked / Would Block / Allowed). Without it an intrusion event
      // that was PREVENTED is indistinguishable from one that got through.
      message: `${_msgOrSummary(obj)}${obj.inline_result ? ` inline_result=${obj.inline_result}` : ""}`,
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      action: obj.inline_result ? String(obj.inline_result).toLowerCase().replace(/\s+/g, "_") : undefined,
      // A Log4Shell attempt Blocked on 10.0.4.21:443 could not name the port it
      // was aimed at, so the intrusion event could not be joined to the web
      // server's own logs for the same request. The sensor is the reporting
      // device. Stump Industries, LLC
      port: safePort(obj.dst_port ?? obj.destination_port),
      protocol: safeProto(obj.protocol ?? obj.proto),
      iocs: _hashIocs(obj),
      rawLine: line,
      parserUsed: "parseCiscoIdsB239Json",
    };
  } catch { return null; }
}

export function parseTippingPointB239Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/tippingpoint-ext|TIPPINGPOINT_EXT|tippingpoint_extended/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "TippingPoint",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTippingPointB239Syslog",
  };
}

export function parseTippingPointB239Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tippingpoint_extended && obj.product !== "tippingpoint-ext" && !obj.trend_micro_tippingpoint_extended) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "TippingPoint",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTippingPointB239Json",
    };
  } catch { return null; }
}

export function parsePaloAltoNgfwIpsB239Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/paloalto-ngfw-ips-ext|PALOALTO_NGFW_IPS_EXT|panw_threat_extended/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Palo Alto NGFW IPS",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePaloAltoNgfwIpsB239Syslog",
  };
}

export function parsePaloAltoNgfwIpsB239Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.paloalto_ngfw_ips_extended && obj.product !== "paloalto-ngfw-ips-ext" && !obj.panw_threat_extended) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Palo Alto NGFW IPS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePaloAltoNgfwIpsB239Json",
    };
  } catch { return null; }
}

// ── Batch 240: Attack Surface Management — CyCognito, RiskIQ (Microsoft), Censys ASM, Mandiant Attack Surface, BitDiscovery ──

export function parseCyCognitoB240Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cycognito|CYCOGNITO|cycognito_platform/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CyCognito",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCyCognitoB240Syslog",
  };
}

export function parseCyCognitoB240Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cycognito && obj.product !== "cycognito" && !obj.cycognito_platform) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CyCognito",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCyCognitoB240Json",
    };
  } catch { return null; }
}

export function parseRiskIqB240Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/riskiq|RISKIQ|microsoft-defender-easm/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "RiskIQ (Microsoft)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRiskIqB240Syslog",
  };
}

export function parseRiskIqB240Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.riskiq && obj.product !== "riskiq" && !obj.microsoft_defender_easm) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "RiskIQ (Microsoft)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRiskIqB240Json",
    };
  } catch { return null; }
}

export function parseCensysAsmB240Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/censys-asm|CENSYS_ASM|censys_attack_surface/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Censys ASM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCensysAsmB240Syslog",
  };
}

export function parseCensysAsmB240Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.censys_asm && obj.product !== "censys-asm" && !obj.censys_attack_surface) return null;
    // Censys ASM risk events describe the asset in `entity` and the risk in
    // `data`; neither the exposed address (entity.ipAddress) nor the exposed
    // port (data.port) was read, so a RISK_OPENED for "RDP reachable from the
    // internet" landed with no host and no port — the two fields an exposure
    // rule keys on. severity likewise lives under data, not at the root.
    // Stump Industries, LLC
    const asmEntity = obj.entity ?? {};
    const asmData = obj.data ?? {};
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Censys ASM",
      level: mapSeverity(asmData.riskSeverity || obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(asmEntity.ipAddress || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      port: safePort(asmData.port ?? obj.port),
      // Censys reports the protocol uppercase ("RDP"); NormalizedLog.protocol is
      // lowercase across every parser so rules can compare it without casing.
      protocol: typeof asmData.protocol === "string" ? asmData.protocol.toLowerCase() : undefined,
      action: typeof obj.type === "string" ? obj.type : undefined,
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || (typeof asmEntity.name === "string" ? asmEntity.name : undefined),
      rawLine: line,
      parserUsed: "parseCensysAsmB240Json",
    };
  } catch { return null; }
}

export function parseMandiantAttackSurfaceB240Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/mandiant-attack-surface|MANDIANT_ATTACK_SURFACE|mandiant_asm/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Mandiant Attack Surface",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMandiantAttackSurfaceB240Syslog",
  };
}

export function parseMandiantAttackSurfaceB240Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mandiant_attack_surface && obj.product !== "mandiant-attack-surface" && !obj.mandiant_asm) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Mandiant Attack Surface",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMandiantAttackSurfaceB240Json",
    };
  } catch { return null; }
}

export function parseBitDiscoveryB240Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/bitdiscovery|BITDISCOVERY|bit_discovery/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BitDiscovery",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBitDiscoveryB240Syslog",
  };
}

export function parseBitDiscoveryB240Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bitdiscovery && obj.product !== "bitdiscovery" && !obj.bit_discovery) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BitDiscovery",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBitDiscoveryB240Json",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 241 — Cloud-Native EDR
// ══════════════════════════════════════════════════════════════════════════════

export function parseCrowdStrikeFalconCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/CrowdStrike|falcon_cloud|FALCON_CLOUD|crowdstrike_cloud/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CrowdStrike Falcon Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCrowdStrikeFalconCloudSyslog",
  };
}

export function parseCrowdStrikeFalconCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.falcon_cloud && obj.product !== "crowdstrike-falcon-cloud" && !obj.crowdstrike_cloud) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CrowdStrike Falcon Cloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCrowdStrikeFalconCloudJson",
    };
  } catch { return null; }
}

export function parseSentinelOneSingularityCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/SentinelOne|singularity_cloud|SINGULARITY_CLOUD|sentinelone_cloud/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SentinelOne Singularity Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSentinelOneSingularityCloudSyslog",
  };
}

export function parseSentinelOneSingularityCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.singularity_cloud && obj.product !== "sentinelone-singularity-cloud" && !obj.sentinelone_cloud) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SentinelOne Singularity Cloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSentinelOneSingularityCloudJson",
    };
  } catch { return null; }
}

export function parseMicrosoftDefenderXdrCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/MicrosoftDefenderXDR|defender_xdr_cloud|DEFENDER_XDR_CLOUD|mdxdr_cloud/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Microsoft Defender XDR Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMicrosoftDefenderXdrCloudSyslog",
  };
}

export function parseMicrosoftDefenderXdrCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.defender_xdr_cloud && obj.product !== "microsoft-defender-xdr-cloud" && !obj.mdxdr_cloud) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Microsoft Defender XDR Cloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMicrosoftDefenderXdrCloudJson",
    };
  } catch { return null; }
}

export function parsePaloAltoCortexXdrCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/CortexXDR|cortex_xdr_cloud|CORTEX_XDR_CLOUD|paloalto_cortex_cloud/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Palo Alto Cortex XDR Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePaloAltoCortexXdrCloudSyslog",
  };
}

export function parsePaloAltoCortexXdrCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cortex_xdr_cloud && obj.product !== "palo-alto-cortex-xdr-cloud" && !obj.paloalto_cortex_cloud) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Palo Alto Cortex XDR Cloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePaloAltoCortexXdrCloudJson",
    };
  } catch { return null; }
}

export function parseTrendMicroCloudOneWorkloadSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/TrendMicroCloudOne|cloud_one_workload|CLOUD_ONE_WORKLOAD|trendmicro_cloudone/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Trend Micro Cloud One Workload Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTrendMicroCloudOneWorkloadSyslog",
  };
}

export function parseTrendMicroCloudOneWorkloadJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cloud_one_workload && obj.product !== "trend-micro-cloud-one-workload" && !obj.trendmicro_cloudone) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Trend Micro Cloud One Workload Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTrendMicroCloudOneWorkloadJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 242 — Extended SIEM Aggregation
// ══════════════════════════════════════════════════════════════════════════════

export function parseDevoPlatformExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/DevoPlatformExt|devo_platform_ext|DEVO_PLATFORM_EXT|devo_ext/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Devo Platform Extended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDevoPlatformExtSyslog",
  };
}

export function parseDevoPlatformExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.devo_platform_ext && obj.product !== "devo-platform-extended" && !obj.devo_ext) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Devo Platform Extended",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDevoPlatformExtJson",
    };
  } catch { return null; }
}

export function parseSumoLogicCloudSiemExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/SumoLogicCloudSiemExt|sumo_cloud_siem_ext|SUMO_CLOUD_SIEM_EXT|sumologic_siem_ext/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sumo Logic Cloud SIEM Extended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSumoLogicCloudSiemExtSyslog",
  };
}

export function parseSumoLogicCloudSiemExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sumo_cloud_siem_ext && obj.product !== "sumologic-cloud-siem-extended" && !obj.sumologic_siem_ext) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Sumo Logic Cloud SIEM Extended",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSumoLogicCloudSiemExtJson",
    };
  } catch { return null; }
}

export function parseSecuronixSnyprExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/SecuronixSnyprExt|securonix_snypr_ext|SECURONIX_SNYPR_EXT|snypr_ext/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Securonix SNYPR Extended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSecuronixSnyprExtSyslog",
  };
}

export function parseSecuronixSnyprExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.securonix_snypr_ext && obj.product !== "securonix-snypr-extended" && !obj.snypr_ext) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Securonix SNYPR Extended",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSecuronixSnyprExtJson",
    };
  } catch { return null; }
}

export function parseHuntersXdrSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/HuntersXDR|hunters_xdr|HUNTERS_XDR|hunters_ai/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Hunters XDR",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseHuntersXdrSyslog",
  };
}

export function parseHuntersXdrJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.hunters_xdr && obj.product !== "hunters-xdr" && !obj.hunters_ai) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Hunters XDR",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHuntersXdrJson",
    };
  } catch { return null; }
}

export function parsePantherLabsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/PantherLabs|panther_labs|PANTHER_LABS|panther_siem/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Panther Labs",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePantherLabsSyslog",
  };
}

export function parsePantherLabsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.panther_labs && obj.product !== "panther-labs" && !obj.panther_siem) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Panther Labs",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePantherLabsJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 243 — SaaS Security Posture
// ══════════════════════════════════════════════════════════════════════════════

export function parseAppOmniSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/AppOmni|app_omni|APP_OMNI|appomni_sspm/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AppOmni",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAppOmniSyslog",
  };
}

export function parseAppOmniJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.app_omni && obj.product !== "appomni" && !obj.appomni_sspm) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AppOmni",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAppOmniJson",
    };
  } catch { return null; }
}

export function parseAdaptiveShieldSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/AdaptiveShield|adaptive_shield|ADAPTIVE_SHIELD|adaptiveshield_sspm/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Adaptive Shield",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAdaptiveShieldSyslog",
  };
}

export function parseAdaptiveShieldJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.adaptive_shield && obj.product !== "adaptive-shield" && !obj.adaptiveshield_sspm) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Adaptive Shield",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAdaptiveShieldJson",
    };
  } catch { return null; }
}

export function parseObsidianSecurityExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ObsidianSecurityExt|obsidian_security_ext|OBSIDIAN_SECURITY_EXT|obsidian_ext/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Obsidian Security Extended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseObsidianSecurityExtSyslog",
  };
}

export function parseObsidianSecurityExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.obsidian_security_ext && obj.product !== "obsidian-security-extended" && !obj.obsidian_ext) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Obsidian Security Extended",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseObsidianSecurityExtJson",
    };
  } catch { return null; }
}

export function parseValenceSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ValenceSecurity|valence_security|VALENCE_SECURITY|valence_sspm/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Valence Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseValenceSecuritySyslog",
  };
}

export function parseValenceSecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.valence_security && obj.product !== "valence-security" && !obj.valence_sspm) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Valence Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseValenceSecurityJson",
    };
  } catch { return null; }
}

export function parseGripSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/GripSecurity|grip_security|GRIP_SECURITY|grip_sspm/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Grip Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGripSecuritySyslog",
  };
}

export function parseGripSecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.grip_security && obj.product !== "grip-security" && !obj.grip_sspm) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Grip Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGripSecurityJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 244 — Extended Cloud Forensics
// ══════════════════════════════════════════════════════════════════════════════

export function parseCadoSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/CadoSecurity|cado_security|CADO_SECURITY|cado_response/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cado Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCadoSecuritySyslog",
  };
}

export function parseCadoSecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cado_security && obj.product !== "cado-security" && !obj.cado_response) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cado Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCadoSecurityJson",
    };
  } catch { return null; }
}

export function parseMagnetAxiomCyberSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/MagnetAxiomCyber|magnet_axiom_cyber|MAGNET_AXIOM_CYBER|axiom_cyber/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Magnet AXIOM Cyber",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMagnetAxiomCyberSyslog",
  };
}

export function parseMagnetAxiomCyberJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.magnet_axiom_cyber && obj.product !== "magnet-axiom-cyber" && !obj.axiom_cyber) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Magnet AXIOM Cyber",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMagnetAxiomCyberJson",
    };
  } catch { return null; }
}

export function parseEnCaseEDiscoverySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/EnCaseEDiscovery|encase_ediscovery|ENCASE_EDISCOVERY|encase_discovery/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "EnCase eDiscovery",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseEnCaseEDiscoverySyslog",
  };
}

export function parseEnCaseEDiscoveryJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.encase_ediscovery && obj.product !== "encase-ediscovery" && !obj.encase_discovery) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "EnCase eDiscovery",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseEnCaseEDiscoveryJson",
    };
  } catch { return null; }
}

export function parseAwsGuardDutyForensicsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/AwsGuardDutyForensics|guardduty_forensics|GUARDDUTY_FORENSICS|aws_guardduty_forensics/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS GuardDuty Forensics",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAwsGuardDutyForensicsSyslog",
  };
}

export function parseAwsGuardDutyForensicsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.guardduty_forensics && obj.product !== "aws-guardduty-forensics" && !obj.aws_guardduty_forensics) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWS GuardDuty Forensics",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsGuardDutyForensicsJson",
    };
  } catch { return null; }
}

export function parseSumoLogicCloudSiemForensicsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/SumoLogicCloudSiemForensics|sumo_cloud_siem_forensics|SUMO_CLOUD_SIEM_FORENSICS|sumologic_siem_forensics/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sumo Logic Cloud SIEM Forensics",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSumoLogicCloudSiemForensicsSyslog",
  };
}

export function parseSumoLogicCloudSiemForensicsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sumo_cloud_siem_forensics && obj.product !== "sumologic-cloud-siem-forensics" && !obj.sumologic_siem_forensics) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Sumo Logic Cloud SIEM Forensics",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSumoLogicCloudSiemForensicsJson",
    };
  } catch { return null; }
}
