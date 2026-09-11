// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack19-batch-211-privileged-access-workstation-paw).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { NormalizedLog, azureText, _extActor, _extRiskLevel, _extSyslogBody, _extVerdict, _isJsonDoc, _msgOrSummary, _parseJsonMemo, extractHostname, extractTimestamp, mapSeverity, safeIp, safePort, safeProto, safeUser, worstLevel } from "./common";


// ── Batch 211: Privileged Access Workstation / PAW — BeyondTrust EPM (extended), CyberArk EPM (extended), Ivanti Application Control, Thycotic Secret Server (extended), Centrify Privilege Service (extended) ──

export function parseBeyondTrustEPMB211Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("BeyondTrust") && !line.includes("beyondtrust") && !line.includes("epm_agent")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BeyondTrust EPM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBeyondTrustEPMB211Syslog",
  };
}

export function parseBeyondTrustEPMB211Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!obj.epm_agent_id && !obj.beyondtrust_epm
        && !(obj.policy_name && (obj.application || obj.elevation_type || obj.epm_event))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BeyondTrust EPM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBeyondTrustEPMB211Json",
    };
  } catch { return null; }
}

export function parseCyberArkEPMB211Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CyberArk") && !line.includes("cyberark") && !line.includes("epm_policy_id")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CyberArk EPM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCyberArkEPMB211Syslog",
  };
}

export function parseCyberArkEPMB211Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!obj.epm_policy_id && !obj.cyberark_epm
        && !(obj.policyName && (obj.agentId || obj.epmEvent || obj.applicationName))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CyberArk EPM",
      level: mapSeverity(String(obj.severity ?? obj.level ?? "info")),
      category: "security",
      // The generic summariser dumped the record's keys. EPM exists to say
      // which BINARY was blocked on which WORKSTATION under which POLICY;
      // none of those reached a sentence.
      message: obj.policyName || obj.fileName
        ? [`CyberArk EPM ${obj.threatProtectionAction ?? obj.action ?? obj.eventType ?? "event"}`,
           obj.fileName ? `file=${obj.fileName}` : "",
           obj.policyName ? `policy="${obj.policyName}"` : "",
           obj.publisher ? `publisher=${obj.publisher}` : "",
           obj.filePath ? `path=${obj.filePath}` : ""].filter(Boolean).join(" ")
        : _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      // EPM spells the verdict `action`/`threatProtectionAction`, the actor
      // `userName` and the endpoint `computerName`. None were read, so a BLOCK
      // of mimikatz.exe carried no verdict, no user and no host — nothing a
      // rule could fire on and nothing an analyst could act on.
      action: typeof (obj.threatProtectionAction ?? obj.action) === "string"
        ? String(obj.threatProtectionAction ?? obj.action) : undefined,
      user: safeUser(obj.user || obj.username || obj.userName),
      hostname: obj.hostname || obj.host || obj.computerName,
      rawLine: line,
      parserUsed: "parseCyberArkEPMB211Json",
    };
  } catch { return null; }
}

export function parseIvantiAppControlSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Ivanti") && !line.includes("ivanti") && !line.includes("app_control_rule")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Ivanti Application Control",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIvantiAppControlSyslog",
  };
}

export function parseIvantiAppControlJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.app_control_rule && !obj.ivanti_ac && !obj.rule_action) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Ivanti Application Control",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIvantiAppControlJson",
    };
  } catch { return null; }
}

export function parseThycoticSecretServerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Thycotic") && !line.includes("thycotic") && !line.includes("secret_server")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Thycotic Secret Server",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseThycoticSecretServerSyslog",
  };
}

export function parseThycoticSecretServerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.secret_server && !obj.thycotic && !obj.secret_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Thycotic Secret Server",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseThycoticSecretServerJson",
    };
  } catch { return null; }
}

export function parseCentrifyPrivilegeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Centrify") && !line.includes("centrify") && !line.includes("privilege_service")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Centrify Privilege Service",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCentrifyPrivilegeSyslog",
  };
}

export function parseCentrifyPrivilegeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!obj.privilege_service && !obj.centrify
        && !(obj.session_id && (obj.privilege || obj.centrify_event || obj.system_name))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Centrify Privilege Service",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      // Centrify names the machine `system_name` — the host a privilege was
      // elevated ON, which is the whole point of the record — and only the
      // generic spellings were read, so the elevation had no host column.
      hostname: obj.hostname || obj.host || obj.system_name,
      rawLine: line,
      parserUsed: "parseCentrifyPrivilegeJson",
    };
  } catch { return null; }
}

// ── Batch 212: Digital Risk Protection — Digital Shadows SearchLight, Recorded Future Digital Risk, ZeroFox, IntSights (Rapid7), Terbium Labs ──

export function parseDigitalShadowsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("DigitalShadows") && !line.includes("digital_shadows") && !line.includes("searchlight")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Digital Shadows SearchLight",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDigitalShadowsSyslog",
  };
}

export function parseDigitalShadowsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!obj.digital_shadows && !obj.searchlight_risk_type
        && !(obj.alert_id && (obj.risk_type || obj.incident_type || obj.searchlight))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Digital Shadows SearchLight",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDigitalShadowsJson",
    };
  } catch { return null; }
}

export function parseRecordedFutureDigitalSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("RecordedFuture") && !line.includes("recorded_future") && !line.includes("rf_digital_risk")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Recorded Future Digital Risk",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "threat-intel",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRecordedFutureDigitalSyslog",
  };
}

export function parseRecordedFutureDigitalJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `risk_score` is a universal telemetry field, not a Recorded Future marker —
    // it claimed a CyberArk PTA record ({vendor:"CyberArk", product:"CyberArkPTA",
    // risk_score:95}) and filed a privileged-access alert as threat intel. Same
    // class as the seventeen gates tightened in the previous round.
    if (!obj.rf_digital_risk && !obj.recorded_future_drp
        && !(obj.risk_score !== undefined && (obj.rf_id || obj.entity || obj.recorded_future || obj.drp_alert))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Recorded Future Digital Risk",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "threat-intel",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRecordedFutureDigitalJson",
    };
  } catch { return null; }
}

export function parseZeroFoxB212Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ZeroFox") && !line.includes("zerofox") && !line.includes("zf_alert_id")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ZeroFox",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseZeroFoxB212Syslog",
  };
}

export function parseZeroFoxB212Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.zf_alert_id && !obj.zerofox_network && !obj.protected_entity) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ZeroFox",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseZeroFoxB212Json",
    };
  } catch { return null; }
}

export function parseIntSightsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("IntSights") && !line.includes("intsights") && !line.includes("rapid7_drp")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IntSights (Rapid7)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "threat-intel",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIntSightsSyslog",
  };
}

export function parseIntSightsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `threat_type` is generic threat-JSON vocabulary, not an IntSights marker:
    // measured over the corpus it appears in records belonging to seven other
    // vendors (cisco-talos, akamai-etp-json, tessian-json, blackpoint-cyber-json,
    // cofense-json among them), and this parser claimed every one of them while
    // winning none of its own. pack16 already learned the same lesson locally —
    // "threatType/classification alone are generic threat-JSON vocabulary" — so
    // keep it only alongside something that actually names the product.
    const intsightsNamed = obj.intsights_alert_id || obj.rapid7_drp
      || /intsights|rapid7/i.test(String(obj.vendor ?? obj.source ?? obj.product ?? ""));
    if (!intsightsNamed) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IntSights (Rapid7)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "threat-intel",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIntSightsJson",
    };
  } catch { return null; }
}

export function parseTerbiumLabsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Terbium") && !line.includes("terbium") && !line.includes("matchlight")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Terbium Labs",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "threat-intel",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTerbiumLabsSyslog",
  };
}

export function parseTerbiumLabsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.matchlight_id && !obj.terbium && !obj.data_exposure_type) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Terbium Labs",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "threat-intel",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTerbiumLabsJson",
    };
  } catch { return null; }
}

// ── Batch 213: Asset Management / CMDB — ServiceNow CMDB (logs), Axonius, Armis (extended), Claroty (extended), Forescout eyeControl (extended) ──

export function parseServiceNowCMDBSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ServiceNow") && !line.includes("servicenow") && !line.includes("cmdb_ci")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ServiceNow CMDB",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "asset-management",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseServiceNowCMDBSyslog",
  };
}

export function parseServiceNowCMDBJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cmdb_ci && !obj.servicenow_cmdb && !obj.sys_class_name) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ServiceNow CMDB",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "asset-management",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseServiceNowCMDBJson",
    };
  } catch { return null; }
}

export function parseAxoniusB213Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Axonius") && !line.includes("axonius") && !line.includes("axonius_asset_id")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Axonius",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "asset-management",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAxoniusB213Syslog",
  };
}

export function parseAxoniusB213Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.axonius_asset_id && !obj.adapter_list && !obj.axonius_enforcement) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Axonius",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "asset-management",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAxoniusB213Json",
    };
  } catch { return null; }
}

export function parseArmisB213Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Armis") && !line.includes("armis") && !line.includes("armis_device_id")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Armis",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "asset-management",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseArmisB213Syslog",
  };
}

export function parseArmisB213Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.armis_device_id && !obj.device_category && !obj.armis_alert_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Armis",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "asset-management",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseArmisB213Json",
    };
  } catch { return null; }
}

export function parseClarotyB213Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Claroty") && !line.includes("claroty") && !line.includes("claroty_asset_id")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Claroty",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "asset-management",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseClarotyB213Syslog",
  };
}

export function parseClarotyB213Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.claroty_asset_id && !obj.ot_protocol && !obj.claroty_zone) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Claroty",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "asset-management",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseClarotyB213Json",
    };
  } catch { return null; }
}

export function parseForescoutEyeControlB213Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Forescout") && !line.includes("forescout") && !line.includes("eyecontrol")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Forescout eyeControl",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "asset-management",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseForescoutEyeControlB213Syslog",
  };
}

// A device-posture verdict that is not informational. Every alternative is
// anchored on both sides, so "unblocked" does not match the "block" alarm and
// plain "compliant" does not match the "non-compliant" one.
const _POSTURE_ADVERSE = /\b(?:non[\s._-]?compliant|noncompliant|out[\s._-]?of[\s._-]?compliance|quarantined?|isolat(?:e|ed|ion)|block(?:ed)?|den(?:y|ied)|wiped?|fail(?:ed|ure)?)\b/i;

// A vendor-named key counts as evidence when it is present with a value that is
// not an explicit null or false: `{"eyecontrol_policy": false}` is a forwarder
// saying the record is NOT that product, so it must not claim it as one.
const _keyPresent = (v: unknown): boolean => v !== undefined && v !== null && v !== false;

export function parseForescoutEyeControlB213Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `compliance_status` used to be a third accepted key ON ITS OWN, and it is
    // not a Forescout name. It is the generic posture verdict of the whole
    // MDM / NAC / compliance-scanning market, and the dispatch chain in
    // server/logParsers.ts calls this gate ahead of parseWorkspaceONEB215Json,
    // parseMicrosoftIntuneB215Json, parseJamfProB215Json, parseTaniumB215Json
    // and parseQualysPolicyComplianceJson — so accepting it bare made every
    // such record Forescout's property by POSITION rather than by evidence.
    // Measured through parseLogLine, records that were landing here:
    //   · {qualys_control_id, policy_id, compliance_status:"failed", device_id}
    //     — a Qualys control failure, filed as a Forescout asset event;
    //   · {ms_intune_device_id, compliance_policy_name, compliance_status}
    //     — an Intune non-compliance, same;
    //   · {jamfpro_device_id, policy_id, compliance_status} — Jamf Pro, same;
    //   · {tanium_module:"Comply", benchmark:"CIS", compliance_status} — same;
    //   · {device_id, device_model, event_type:"compliance_check",
    //     compliance_status:"non_compliant", enrollment_status:"enrolled"}
    //     — a Workspace ONE non-compliance event, same;
    //   · {device_id:"WS1-77", ws1_device_uuid, compliance_status} — Workspace
    //     ONE by name, same.
    // Each of those now reaches the vendor that names itself in it.
    //
    // `eyecontrol_policy` and `forescout_action` carry the product name in the
    // key, so they stay, and a `vendor`/`source`/`product` string naming
    // Forescout is added: a real eyeControl record that says so is still
    // claimed, and one that names nothing at all is not pulled in on a field it
    // shares with its rivals.
    //
    // WHAT THIS DOES NOT FIX, stated because it is the next thing to look at
    // and because it is reached from here. A posture record that names NO
    // product — {device_id, compliance_status:"noncompliant"} — is not
    // attributable, and it does not fall to the generic JSON parser: it is
    // claimed further down by parseQualysPolicyComplianceJson (pack20), whose
    // gate accepts a bare `compliance_status` and a bare `policy_id` exactly
    // the way this one used to. So Cisco ISE and Aruba ClearPass posture
    // records, and Kandji and Scalefusion compliance records, move from a wrong
    // Forescout label to a wrong Qualys one. That gate is in another pack and
    // was not touched here; closing it is what makes an unattributable record
    // land on `json`, which keeps every field, instead of on a vendor.
    const forescoutEvidence = _keyPresent(obj.eyecontrol_policy) || _keyPresent(obj.forescout_action)
      || [obj.vendor, obj.source, obj.product].some((v) => typeof v === "string" && /forescout|eye[\s._-]?control|counteract/i.test(v));
    if (!forescoutEvidence) return null;
    // A quarantine or a non-compliant verdict arriving without an explicit
    // `severity` is still not informational. Take the worse of the two signals
    // so an explicit severity is never masked by the posture fallback, and the
    // posture is never masked by the absence of a severity field. Each field is
    // tested on its own — joining them into one string would let a verdict be
    // assembled across the boundary out of two halves that say nothing.
    const posture: "warn" | "info" =
      [obj.compliance_status, obj.forescout_action].some((v) =>
        typeof v === "string" && _POSTURE_ADVERSE.test(v)) ? "warn" : "info";
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Forescout eyeControl",
      level: worstLevel(mapSeverity(obj.severity || obj.level || "info"), posture),
      category: "asset-management",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseForescoutEyeControlB213Json",
    };
  } catch { return null; }
}

// ── Batch 214: Security Chaos Engineering — Gremlin, Chaos Monkey, Netflix Chaos Engineering, LitmusChaos, Steadybit ──

export function parseGremlinSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Gremlin") && !line.includes("gremlin") && !line.includes("attack_id=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Gremlin",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "chaos-engineering",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGremlinSyslog",
  };
}

export function parseGremlinJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `attack_type` is WAF/IDS/AV vocabulary, not a chaos-engineering field:
    // F5 BIG-IP ASM, Imperva, Wallarm and Bitdefender all emit it, and each was
    // claimed here. The damage is worse than a wrong vendor name — the record
    // is filed under `category: "chaos-engineering"`, so a blocked SQL
    // injection leaves the security domain entirely and can never match a WAF
    // rule. Gremlin calls a chaos experiment an "attack" too; require its own
    // identifier, or the shared word alongside Gremlin's experiment vocabulary.
    if (!obj.attack_id && !obj.gremlin
        && !(obj.attack_type && (obj.command_type || obj.impact_type || obj.target_type
                                 || obj.client_id || obj.gremlin_id || obj.experiment))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Gremlin",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "chaos-engineering",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGremlinJson",
    };
  } catch { return null; }
}

export function parseChaosMonkeySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ChaosMonkey") && !line.includes("chaos-monkey") && !line.includes("simianarmy")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Chaos Monkey",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "chaos-engineering",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseChaosMonkeySyslog",
  };
}

export function parseChaosMonkeyJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.chaos_monkey && !obj.simian_army && !obj.terminated_instance_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Chaos Monkey",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "chaos-engineering",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseChaosMonkeyJson",
    };
  } catch { return null; }
}

export function parseNetflixChaosSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("NetflixChaos") && !line.includes("netflix_chaos") && !line.includes("chaos_experiment")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Netflix Chaos Engineering",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "chaos-engineering",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNetflixChaosSyslog",
  };
}

export function parseNetflixChaosJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.chaos_experiment && !obj.netflix_chaos && !obj.fault_type) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Netflix Chaos Engineering",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "chaos-engineering",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNetflixChaosJson",
    };
  } catch { return null; }
}

export function parseLitmusChaosSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("LitmusChaos") && !line.includes("litmuschaos") && !line.includes("chaosresult=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "LitmusChaos",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "chaos-engineering",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseLitmusChaosSyslog",
  };
}

export function parseLitmusChaosJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `experiment_name` is MLflow's core field. As with the Gremlin gate, the
    // cost is not just a wrong vendor: the record is filed as chaos-engineering,
    // so an ML training run and a fault injection become indistinguishable.
    if (!obj.chaosresult && !obj.litmuschaos
        && !(obj.experiment_name && (obj.chaos_engine || obj.chaosengine || obj.chaos_type
                                     || obj.engine_name || obj.probe_success_percentage
                                     || obj.verdict))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "LitmusChaos",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "chaos-engineering",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseLitmusChaosJson",
    };
  } catch { return null; }
}

export function parseSteadybitSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Steadybit") && !line.includes("steadybit") && !line.includes("experiment_key=")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Steadybit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "chaos-engineering",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSteadybitSyslog",
  };
}

export function parseSteadybitJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.experiment_key && !obj.steadybit && !obj.attack_status) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Steadybit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "chaos-engineering",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSteadybitJson",
    };
  } catch { return null; }
}

// ── Batch 215: Extended Endpoint — Tanium (extended), BigFix (HCL), Workspace ONE (VMware), Microsoft Intune (extended), Jamf Pro (extended) ──

export function parseTaniumB215Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Tanium") && !line.includes("tanium") && !line.includes("tanium_client_id")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tanium",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "endpoint",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTaniumB215Syslog",
  };
}

export function parseTaniumB215Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tanium_client_id && !obj.tanium_module && !obj.tanium_question_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Tanium",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "endpoint",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTaniumB215Json",
    };
  } catch { return null; }
}

export function parseBigFixB215Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("BigFix") && !line.includes("bigfix") && !line.includes("hcl_bigfix") && !line.includes("bes_client")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BigFix (HCL)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "endpoint",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBigFixB215Syslog",
  };
}

export function parseBigFixB215Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bes_client_id && !obj.bigfix_site && !obj.hcl_bigfix) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BigFix (HCL)",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "endpoint",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBigFixB215Json",
    };
  } catch { return null; }
}

export function parseWorkspaceONEB215Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("WorkspaceONE") && !line.includes("workspace_one") && !line.includes("vmware_ws1")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Workspace ONE (VMware)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "endpoint",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseWorkspaceONEB215Syslog",
  };
}

export function parseWorkspaceONEB215Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ws1_device_uuid && !obj.vmware_ws1 && !obj.enrollment_status) return null;
    // This is the LAST-RESORT Workspace ONE claim. parseWorkspaceONEJson
    // (pack11) is called far earlier and takes the records that NAME the
    // product and carry `device_id` with a compliance/enrollment status; what
    // arrives here is the remainder, including a real UEM record whose only
    // MDM-shaped key is `enrollment_status` and whose device id is the opaque
    // UDID the product actually emits. Such a record used to be taken a few
    // lines earlier by parseForescoutEyeControlB213Json on a bare
    // `compliance_status`; that gate now requires a Forescout name, so the
    // record reaches its own vendor here.
    //
    // Be honest about the third arm of the gate above. `ws1_device_uuid` and
    // `vmware_ws1` name the product; `enrollment_status` does not — it is UEM
    // vocabulary, and SOTI MobiControl and Hexnode records carrying
    // {device_id, enrollment_status, compliance_status} are claimed here and
    // labelled VMware. That over-claim predates this round and is not closed by
    // it, for a reason worth writing down rather than hiding: the only other
    // destination reachable once Forescout stops taking a bare
    // `compliance_status` is parseQualysPolicyComplianceJson, which claims it
    // just as bare and files it under category "security". This parser at least
    // puts a device-posture event in "endpoint" with its fields intact. When
    // that pack20 gate is tightened too, this arm should go with it and the
    // remainder should reach the generic JSON parser.
    //
    // What this must not also do is file the record as informational.
    // `severity` and `level` are frequently absent from a UEM compliance event,
    // so a non-compliant device sat at info, below every alerting threshold.
    // Take the worse of the explicit level and the posture verdict, testing
    // each field on its own rather than joined.
    const posture: "warn" | "info" =
      [obj.compliance_status, obj.enrollment_status, obj.action].some((v) =>
        typeof v === "string" && _POSTURE_ADVERSE.test(v)) ? "warn" : "info";
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Workspace ONE (VMware)",
      level: worstLevel(mapSeverity(obj.severity || obj.level || "info"), posture),
      category: "endpoint",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseWorkspaceONEB215Json",
    };
  } catch { return null; }
}

export function parseMicrosoftIntuneB215Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Intune") && !line.includes("intune") && !line.includes("ms_intune_device_id")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Microsoft Intune",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "endpoint",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMicrosoftIntuneB215Syslog",
  };
}

export function parseMicrosoftIntuneB215Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ms_intune_device_id && !obj.compliance_policy_name && !obj.intune_tenant_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Microsoft Intune",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "endpoint",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMicrosoftIntuneB215Json",
    };
  } catch { return null; }
}

export function parseJamfProB215Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Jamf") && !line.includes("jamf") && !line.includes("jamfpro_device_id")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Jamf Pro",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "endpoint",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseJamfProB215Syslog",
  };
}

export function parseJamfProB215Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `policy_id` again — the same universal word that had StackRox claiming
    // managed Macs now had Jamf Pro claiming a Vormetric/CipherTrust GuardPoint
    // denial, putting an encryption appliance into the MDM device inventory.
    if (!obj.jamfpro_device_id && !obj.jamf_management_id && !obj.jamf
        && !(obj.policy_id && (obj.computer_id || obj.jss_event || obj.serial_number
                               || obj.device_name || obj.management_id))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Jamf Pro",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "endpoint",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseJamfProB215Json",
    };
  } catch { return null; }
}

// ── Batch 216: Extended Cloud Workload — Wiz, Orca Security, Lacework, Prisma Cloud, Sysdig Cloud ──

export function parseWizB216Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("wiz") && !line.includes("Wiz")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Wiz",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseWizB216Syslog",
  };
}

export function parseWizB216Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.wiz_issue_id && !obj.wiz_alert_id && !obj.wiz_finding_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Wiz",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseWizB216Json",
    };
  } catch { return null; }
}

export function parseOrcaB216Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("orca") && !line.includes("Orca")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Orca Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOrcaB216Syslog",
  };
}

export function parseOrcaB216Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.orca_alert_id && !obj.orca_score && !obj.orca_finding_type) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Orca Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOrcaB216Json",
    };
  } catch { return null; }
}

export function parseLaceworkB216Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("lacework") && !line.includes("Lacework")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Lacework",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseLaceworkB216Syslog",
  };
}

export function parseLaceworkB216Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.lacework_event_id && !obj.lacework_alert_id && !obj.lacework_policy_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Lacework",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseLaceworkB216Json",
    };
  } catch { return null; }
}

export function parsePrismaCloudB216Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("prismacloud") && !line.includes("PrismaCloud") && !line.includes("prisma_cloud")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Prisma Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePrismaCloudB216Syslog",
  };
}

export function parsePrismaCloudB216Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.prisma_alert_id && !obj.prismacloud_policy_id && !obj.prisma_finding_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Prisma Cloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePrismaCloudB216Json",
    };
  } catch { return null; }
}

export function parseSysdigB216Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("sysdig") && !line.includes("Sysdig")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sysdig Cloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSysdigB216Syslog",
  };
}

export function parseSysdigB216Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sysdig_event_id && !obj.sysdig_alert_id && !obj.sysdig_policy_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Sysdig Cloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSysdigB216Json",
    };
  } catch { return null; }
}

// ── Batch 217: Threat Intelligence Extended — VirusTotal Enterprise, Shodan Monitor, Censys, BinaryEdge, GreyNoise Intelligence ──

export function parseVirusTotalEnterpriseSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("virustotal") && !line.includes("VirusTotal")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "VirusTotal Enterprise",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVirusTotalEnterpriseSyslog",
  };
}

export function parseVirusTotalEnterpriseJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.vt_hunt_id && !obj.vt_indicator && !obj.virustotal_match_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "VirusTotal Enterprise",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVirusTotalEnterpriseJson",
    };
  } catch { return null; }
}

export function parseShodanMonitorSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("shodan") && !line.includes("Shodan")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Shodan Monitor",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseShodanMonitorSyslog",
  };
}

export function parseShodanMonitorJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.shodan_monitor_id && !obj.shodan_alert_id && !obj.shodan_query) return null;
    // Shodan names the exposed address `ip_str` (its banner/alert schema),
    // never `src_ip` — so the generic read below found nothing and every
    // Shodan Monitor alert arrived with no IP and no port, blinding any
    // threshold or groupBy rule keyed on the exposed host. The scanned
    // address is the indicator, so it goes in sourceIp, matching the
    // convention parseAbuseIPDB already uses for intel sources.
    // Stump Industries, LLC
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Shodan Monitor",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.ip_str || obj.ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      port: safePort(obj.port),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseShodanMonitorJson",
    };
  } catch { return null; }
}

export function parseCensysSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("censys") && !line.includes("Censys")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Censys",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCensysSyslog",
  };
}

export function parseCensysJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.censys_ip && !obj.censys_host_id && !obj.censys_certificate_id) return null;
    // The gate reads censys_ip and then the body ignored it, reaching for a
    // src_ip that a Censys exposure record never carries. The very field
    // that admits the line was the one being dropped.
    // Stump Industries, LLC
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Censys",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.censys_ip || obj.ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      port: safePort(obj.port),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCensysJson",
    };
  } catch { return null; }
}

export function parseBinaryEdgeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("binaryedge") && !line.includes("BinaryEdge")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BinaryEdge",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBinaryEdgeSyslog",
  };
}

export function parseBinaryEdgeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.binaryedge_scan_id && !obj.binaryedge_event_id && !obj.binaryedge_target) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BinaryEdge",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBinaryEdgeJson",
    };
  } catch { return null; }
}

export function parseGreyNoiseIntelligenceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("greynoise") && !line.includes("GreyNoise")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GreyNoise Intelligence",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGreyNoiseIntelligenceSyslog",
  };
}

export function parseGreyNoiseIntelligenceJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.greynoise_riot && !obj.greynoise_noise && !obj.greynoise_ip_context) return null;
    // GreyNoise keys every context/RIOT record on a bare `ip`; src_ip is not
    // part of its schema, so the scanned address was dropped on every record.
    // `actor` deliberately does NOT go to `user` — it names a threat actor
    // ("Mirai"), and feeding that to user-keyed rules would fabricate an
    // account that does not exist. It is exposed as a field instead.
    // Stump Industries, LLC
    const gnFields: Record<string, string | number> = {};
    if (typeof obj.classification === "string") gnFields.classification = obj.classification;
    if (typeof obj.actor === "string") gnFields.threat_actor = obj.actor;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GreyNoise Intelligence",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      fields: Object.keys(gnFields).length ? gnFields : undefined,
      rawLine: line,
      parserUsed: "parseGreyNoiseIntelligenceJson",
    };
  } catch { return null; }
}

// ── Batch 218: Extended WAF / Bot — Cloudflare WAF, AWS WAF, Akamai Kona, Fastly WAF, Signal Sciences ──

export function parseCloudflareWafB218Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("cloudflare") && !line.includes("Cloudflare")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cloudflare WAF",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCloudflareWafB218Syslog",
  };
}

export function parseCloudflareWafB218Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cf_waf_rule_id && !obj.cf_ray_id && !obj.cloudflare_waf_action) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cloudflare WAF",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCloudflareWafB218Json",
    };
  } catch { return null; }
}

export function parseAwsWafB218Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("aws_waf") && !line.includes("AWS WAF") && !line.includes("awswaf")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS WAF",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAwsWafB218Syslog",
  };
}

export function parseAwsWafB218Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.webaclId && !obj.aws_waf_rule_id && !obj.terminatingRuleId) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWS WAF",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsWafB218Json",
    };
  } catch { return null; }
}

export function parseAkamaiKonaB218Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("akamai") && !line.includes("Akamai") && !line.includes("kona")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Akamai Kona",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAkamaiKonaB218Syslog",
  };
}

export function parseAkamaiKonaB218Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.akamai_rule_id && !obj.kona_waf_event && !obj.akamai_config_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Akamai Kona",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAkamaiKonaB218Json",
    };
  } catch { return null; }
}

export function parseFastlyWafB218Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("fastly") && !line.includes("Fastly")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Fastly WAF",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseFastlyWafB218Syslog",
  };
}

export function parseFastlyWafB218Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.fastly_waf_rule_id && !obj.fastly_service_id && !obj.fastly_waf_action) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Fastly WAF",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      // Fastly names the client address `client_ip`; the gate already keys on
      // fastly_waf_action ("block" | "log" | "allow") and the body then dropped
      // it, so neither the attacker nor whether the request was actually
      // blocked survived the parse.
      // Stump Industries, LLC
      sourceIp: safeIp(obj.client_ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      action: typeof obj.fastly_waf_action === "string" ? obj.fastly_waf_action : undefined,
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFastlyWafB218Json",
    };
  } catch { return null; }
}

export function parseSignalSciencesB218Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("sigsci") && !line.includes("signal_sciences") && !line.includes("SignalSciences")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Signal Sciences",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSignalSciencesB218Syslog",
  };
}

export function parseSignalSciencesB218Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sigsci_request_id && !obj.signal_sciences_site && !obj.sigsci_tags) return null;
    // `sigsci_tags` is in this parser's own guard on the line above — the parser
    // recognises the field, then drops it. Those tags ARE the detection: a
    // request tagged ["SQLI","BACKDOOR"] and answered 406 by the agent is the
    // whole reason a Signal Sciences feed exists, and neither word reached the
    // message, any field, or the level. `_msgOrSummary` walks scalars, so the
    // array was skipped in silence and a blocked SQL-injection attempt from a
    // sqlmap client filed at `info`, alongside routine traffic.
    const sigsciTags: string[] = Array.isArray(obj.sigsci_tags)
      ? obj.sigsci_tags.filter((t: any) => typeof t === "string").slice(0, 20)
      : typeof obj.sigsci_tags === "string" ? [obj.sigsci_tags] : [];
    // 406 is how the SigSci agent reports that IT blocked the request — a
    // reported enforcement action, not an inference from the tags.
    const sigsciBlocked = obj.agentResponseCode === 406 || obj.responseCode === 406;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Signal Sciences",
      level: obj.severity || obj.level
        ? mapSeverity(obj.severity || obj.level)
        : (sigsciTags.length || sigsciBlocked) ? "warn" : "info",
      category: "security",
      message: [_msgOrSummary(obj),
                sigsciTags.length ? `sigsci_tags=${sigsciTags.join(",")}` : ""]
        .filter(Boolean).join(" ").slice(0, 600),
      // Signal Sciences names the client address `remoteIP` — src_ip is not in
      // its request schema, so every WAF request arrived with no attacker IP:
      // the one field a WAF feed exists to give you. `agentResponseCode` is how
      // SigSci signals enforcement (406 = the agent blocked it), which is the
      // allow/block distinction, and the site is the natural host dimension.
      // Stump Industries, LLC
      sourceIp: safeIp(obj.remoteIP || obj.remote_ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      action: sigsciBlocked ? "blocked"
        : obj.agentResponseCode !== undefined ? "allowed" : undefined,
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || (typeof obj.signal_sciences_site === "string" ? obj.signal_sciences_site : undefined),
      fields: sigsciTags.length ? {
        findingType: sigsciTags.join(",").slice(0, 200),
        ...(sigsciBlocked ? { outcome: "blocked" } : {}),
      } : undefined,
      rawLine: line,
      parserUsed: "parseSignalSciencesB218Json",
    };
  } catch { return null; }
}

// ── Batch 219: Security Metrics / KPI — Splunk ITSI, ServiceNow SecOps, Devo, Swimlane, Rapid7 InsightOps ──

export function parseSplunkItsiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("itsi") && !line.includes("ITSI") && !line.includes("splunk_itsi")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Splunk ITSI",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSplunkItsiSyslog",
  };
}

export function parseSplunkItsiJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.itsi_event_id && !obj.itsi_service_id && !obj.itsi_kpi_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Splunk ITSI",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSplunkItsiJson",
    };
  } catch { return null; }
}

export function parseServiceNowSecOpsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("servicenow") && !line.includes("ServiceNow") && !line.includes("snow_secops")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ServiceNow SecOps",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseServiceNowSecOpsSyslog",
  };
}

export function parseServiceNowSecOpsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.snow_sn_id && !obj.servicenow_incident_id && !obj.snow_secops_event_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ServiceNow SecOps",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseServiceNowSecOpsJson",
    };
  } catch { return null; }
}

export function parseDevoB219Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("devo") && !line.includes("Devo")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Devo",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDevoB219Syslog",
  };
}

export function parseDevoB219Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.devo_relay_id && !obj.devo_table && !obj.devo_alert_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Devo",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDevoB219Json",
    };
  } catch { return null; }
}

export function parseSwimlaneB219Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("swimlane") && !line.includes("Swimlane")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Swimlane",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSwimlaneB219Syslog",
  };
}

export function parseSwimlaneB219Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.swimlane_record_id && !obj.swimlane_app_id && !obj.swimlane_workflow_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Swimlane",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSwimlaneB219Json",
    };
  } catch { return null; }
}

export function parseRapid7InsightOpsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("insightops") && !line.includes("InsightOps") && !line.includes("rapid7.*ops")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Rapid7 InsightOps",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRapid7InsightOpsSyslog",
  };
}

export function parseRapid7InsightOpsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.insightops_log_id && !obj.rapid7_log_set && !obj.insightops_token) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Rapid7 InsightOps",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRapid7InsightOpsJson",
    };
  } catch { return null; }
}

// ── Batch 220: Extended Authentication — Duo Security, RSA SecurID, HYPR, Secret Double Octopus, Beyond Identity ──

export function parseDuoSecurityB220Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("duo") && !line.includes("Duo")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Duo Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "authentication",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDuoSecurityB220Syslog",
  };
}

export function parseDuoSecurityB220Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.duo_txid && !obj.duo_factor && !obj.duo_integration_key) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Duo Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "authentication",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDuoSecurityB220Json",
    };
  } catch { return null; }
}

export function parseRsaSecurIdSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("securid") && !line.includes("SecurID") && !line.includes("rsa_securid")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "RSA SecurID",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "authentication",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRsaSecurIdSyslog",
  };
}

export function parseRsaSecurIdJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.rsa_securid_token && !obj.securid_session_id && !obj.rsa_auth_method) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "RSA SecurID",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "authentication",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRsaSecurIdJson",
    };
  } catch { return null; }
}

export function parseHyprSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("hypr") && !line.includes("HYPR")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "HYPR",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "authentication",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseHyprSyslog",
  };
}

export function parseHyprJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.hypr_session_id && !obj.hypr_rp_app_id && !obj.hypr_auth_event) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "HYPR",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "authentication",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHyprJson",
    };
  } catch { return null; }
}

export function parseSecretDoubleOctopusSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("octopus") && !line.includes("Octopus") && !line.includes("double_octopus")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Secret Double Octopus",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "authentication",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSecretDoubleOctopusSyslog",
  };
}

export function parseSecretDoubleOctopusJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.octopus_session_id && !obj.octopus_device_id && !obj.double_octopus_event) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Secret Double Octopus",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "authentication",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSecretDoubleOctopusJson",
    };
  } catch { return null; }
}

export function parseBeyondIdentitySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("beyond_identity") && !line.includes("BeyondIdentity") && !line.includes("beyondidentity")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Beyond Identity",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "authentication",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBeyondIdentitySyslog",
  };
}

export function parseBeyondIdentityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bi_tenant_id && !obj.beyond_identity_event_id && !obj.bi_authenticator_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Beyond Identity",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "authentication",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBeyondIdentityJson",
    };
  } catch { return null; }
}

// ── Batch 221: API Gateway Security — Kong Gateway, Apigee (extended), AWS API Gateway (extended), Azure API Management, MuleSoft Anypoint ──

export function parseKongB221Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("kong")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Kong Gateway",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseKongB221Syslog",
  };
}

export function parseKongB221Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.kong_request_id && !obj.service_name) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Kong Gateway",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.client_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.consumer),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseKongB221Json",
    };
  } catch { return null; }
}

export function parseApigeeB221Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("apigee") && !line.includes("Apigee")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Apigee",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseApigeeB221Syslog",
  };
}

export function parseApigeeB221Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.apigee_proxy && !obj.proxy_name) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Apigee",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.client_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.developer_email),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseApigeeB221Json",
    };
  } catch { return null; }
}

export function parseAwsApiGatewayExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("aws-apigateway") && !line.includes("AWS_API_GW")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS API Gateway",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAwsApiGatewayExtSyslog",
  };
}

export function parseAwsApiGatewayExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!obj.apiId && !obj.resourcePath
        && !(obj.requestId && (obj.stage || obj.httpMethod || obj.domainName))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWS API Gateway",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.sourceIp || obj.src_ip || obj.identity?.sourceIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.principalId || obj.identity?.userArn),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsApiGatewayExtJson",
    };
  } catch { return null; }
}

export function parseAzureApimSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("azure-apim") && !line.includes("AzureAPIM") && !line.includes("apim")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure API Management",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureApimSyslog",
  };
}

export function parseAzureApimJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // azureText: `operationName` is `{value, localizedValue}` in the Activity
    // Log's REST/CLI export, and `.includes` on that object throws — taking
    // down the whole parser chain for a record this parser does not even want.
    if (!obj.apiName && !obj.subscriptionId && !azureText(obj.operationName).includes("APIM")) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Azure API Management",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.callerIpAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.clientId),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureApimJson",
    };
  } catch { return null; }
}

export function parseMuleSoftB221Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("mulesoft") && !line.includes("MuleSoft") && !line.includes("anypoint")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MuleSoft Anypoint",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMuleSoftB221Syslog",
  };
}

export function parseMuleSoftB221Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.anypoint_org_id && !obj.mule_app_name) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "MuleSoft Anypoint",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.client_id),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMuleSoftB221Json",
    };
  } catch { return null; }
}

// ── Batch 222: Database Activity Monitoring Extended — IBM Guardium (extended), McAfee Database Security, Imperva Sonar, Trustwave DbProtect, DataSunrise ──

export function parseIbmGuardiumExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("guardium") && !line.includes("Guardium")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IBM Guardium",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIbmGuardiumExtSyslog",
  };
}

export function parseIbmGuardiumExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `db_user` and `db_name` are database-activity-monitoring vocabulary shared
    // by every product in the category — a SolarWinds DAM record, which names
    // itself in `swdam_instance`/`swdam_event`, was claimed as IBM Guardium.
    if (!obj.guardium_datasource && !obj.guardium
        && !((obj.db_user || obj.db_name) && (obj.gdm_policy || obj.sqlstring
                                              || obj.guardium_policy || obj.collector
                                              || obj.s_tap || obj.datasource_type))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IBM Guardium",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.server_ip),
      user: safeUser(obj.user || obj.username || obj.db_user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIbmGuardiumExtJson",
    };
  } catch { return null; }
}

export function parseMcAfeeDatabaseSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("mcafee-db") && !line.includes("McAfeeDB") && !line.includes("database_security")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "McAfee Database Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMcAfeeDatabaseSyslog",
  };
}

export function parseMcAfeeDatabaseJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mcafee_db_event && !obj.db_sensor_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "McAfee Database Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.db_server_ip),
      user: safeUser(obj.user || obj.username || obj.db_user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMcAfeeDatabaseJson",
    };
  } catch { return null; }
}

export function parseImpervaSonarSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("imperva-sonar") && !line.includes("ImpervaSonar") && !line.includes("sonar_db")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Imperva Sonar",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseImpervaSonarSyslog",
  };
}

export function parseImpervaSonarJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sonar_policy && !obj.sonar_db_name) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Imperva Sonar",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.db_server_ip),
      user: safeUser(obj.user || obj.username || obj.db_user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseImpervaSonarJson",
    };
  } catch { return null; }
}

export function parseTrustwaveDbProtectSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("dbprotect") && !line.includes("DbProtect") && !line.includes("trustwave-db")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Trustwave DbProtect",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTrustwaveDbProtectSyslog",
  };
}

export function parseTrustwaveDbProtectJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.dbprotect_rule && !obj.db_instance) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Trustwave DbProtect",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.db_server),
      user: safeUser(obj.user || obj.username || obj.db_user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTrustwaveDbProtectJson",
    };
  } catch { return null; }
}

export function parseDataSunriseB222Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("datasunrise") && !line.includes("DataSunrise")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "DataSunrise",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDataSunriseB222Syslog",
  };
}

export function parseDataSunriseB222Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.datasunrise_rule && !obj.ds_db_type) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "DataSunrise",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.db_server),
      user: safeUser(obj.user || obj.username || obj.db_user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDataSunriseB222Json",
    };
  } catch { return null; }
}

// ── Batch 223: Extended Firewall — Palo Alto Networks (extended analytics), Fortinet FortiGate (extended), Check Point (extended), Cisco Firepower (extended), Juniper SRX (extended) ──

export function parsePaloAltoAnalyticsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("paloalto-analytics") && !line.includes("PA-ANALYTICS") && !line.includes("panw-analytics")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Palo Alto Networks",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePaloAltoAnalyticsSyslog",
  };
}

export function parsePaloAltoAnalyticsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `threat_category` is emitted by every threat product on the market, so on
    // its own it claimed a Wandera mobile-threat record — a blocked phishing URL
    // on an iPhone — and filed it as Palo Alto Networks. Require Palo Alto's own
    // key alongside it.
    if (!obj.panw_event_id && !obj.analytics_event
        && !(obj.threat_category && (obj.panw || obj.pan_os || obj.serial
             || /^palo/i.test(String(obj.vendor ?? ""))))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Palo Alto Networks",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.src_user),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePaloAltoAnalyticsJson",
    };
  } catch { return null; }
}

export function parseFortiGateExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("fortigate-ext") && !line.includes("FGT-EXT") && !line.includes("fortinet-analytics")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Fortinet FortiGate",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseFortiGateExtSyslog",
  };
}

export function parseFortiGateExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.fortigate_serial && !obj.fgt_analytics_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Fortinet FortiGate",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.srcip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dstip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.srcuser),
      hostname: obj.hostname || obj.host || obj.devname,
      rawLine: line,
      parserUsed: "parseFortiGateExtJson",
    };
  } catch { return null; }
}

export function parseCheckPointExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("checkpoint-ext") && !line.includes("CP-EXT") && !line.includes("checkpoint-analytics")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Check Point",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCheckPointExtSyslog",
  };
}

export function parseCheckPointExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cp_analytics_uuid && !obj.smartevent_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Check Point",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.src),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.dst),
      // `action` ("Prevent" | "Detect" | "Accept" | "Drop") is the Threat
      // Prevention verdict and was set as no field, so an Anti-Bot record could
      // not answer whether the Emotet callback was actually stopped. Check Point
      // names the DESTINATION port `service` and the source port `s_port` —
      // neither is a name any generic reader would try, so both were dropped
      // from every SmartEvent record. Stump Industries, LLC
      action: typeof obj.action === "string" ? obj.action : undefined,
      port: safePort(obj.service ?? obj.dst_port ?? obj.dport),
      protocol: safeProto(obj.proto),
      application: typeof obj.product === "string" ? obj.product : undefined,
      user: safeUser(obj.user || obj.username || obj.src_user_name),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCheckPointExtJson",
    };
  } catch { return null; }
}

export function parseCiscoFirepowerExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("firepower-ext") && !line.includes("FTD-EXT") && !line.includes("cisco-fmc-analytics")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cisco Firepower",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCiscoFirepowerExtSyslog",
  };
}

export function parseCiscoFirepowerExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.fmc_event_id && !obj.firepower_policy) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cisco Firepower",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.SrcIP),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.DstIP),
      user: safeUser(obj.user || obj.username || obj.User),
      hostname: obj.hostname || obj.host || obj.DeviceName,
      rawLine: line,
      parserUsed: "parseCiscoFirepowerExtJson",
    };
  } catch { return null; }
}

export function parseJuniperSrxExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("juniper-srx-ext") && !line.includes("JSRX-EXT") && !line.includes("srx-analytics")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Juniper SRX",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseJuniperSrxExtSyslog",
  };
}

export function parseJuniperSrxExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.srx_session_id && !obj.juniper_policy_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Juniper SRX",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj["source-address"]),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj["destination-address"]),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseJuniperSrxExtJson",
    };
  } catch { return null; }
}

// ── Batch 224: Security Orchestration Extended — Cortex XSOAR (extended), Splunk SOAR (extended), Microsoft Sentinel SOAR, IBM SOAR (Resilient) (extended), ServiceNow ITSM Security ──

export function parseCortexXsoarExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("xsoar-ext") && !line.includes("XSOAR_EXT") && !line.includes("cortex-xsoar-analytics")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cortex XSOAR",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCortexXsoarExtSyslog",
  };
}

export function parseCortexXsoarExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.xsoar_incident_id && !obj.playbook_name) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cortex XSOAR",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.owner),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCortexXsoarExtJson",
    };
  } catch { return null; }
}

export function parseSplunkSoarExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("splunk-soar-ext") && !line.includes("PHANTOM-EXT") && !line.includes("soar-analytics")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Splunk SOAR",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSplunkSoarExtSyslog",
  };
}

export function parseSplunkSoarExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.phantom_container_id && !obj.soar_playbook_run_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Splunk SOAR",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.owner),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSplunkSoarExtJson",
    };
  } catch { return null; }
}

export function parseMicrosoftSentinelSoarSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("sentinel-soar") && !line.includes("SentinelSOAR") && !line.includes("ms-sentinel-playbook")) return null;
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
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMicrosoftSentinelSoarSyslog",
  };
}

export function parseMicrosoftSentinelSoarJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sentinel_playbook_run_id && !obj.logic_app_name) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Microsoft Sentinel SOAR",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.triggeredBy),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMicrosoftSentinelSoarJson",
    };
  } catch { return null; }
}

export function parseIbmSoarExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ibm-soar-ext") && !line.includes("resilient-ext") && !line.includes("IBM-SOAR-EXT")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IBM SOAR",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIbmSoarExtSyslog",
  };
}

export function parseIbmSoarExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.resilient_incident_id && !obj.ibm_soar_org_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IBM SOAR",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.owner),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIbmSoarExtJson",
    };
  } catch { return null; }
}

export function parseServiceNowItsmSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("servicenow-itsm") && !line.includes("ServiceNow-Security") && !line.includes("snow-security")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ServiceNow ITSM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseServiceNowItsmSecuritySyslog",
  };
}

export function parseServiceNowItsmSecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.snow_incident_id && !obj.servicenow_table) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ServiceNow ITSM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.caller_id),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseServiceNowItsmSecurityJson",
    };
  } catch { return null; }
}

// ── Batch 225: Extended Log Collection — Elastic Beats (extended), Fluentd (extended), Logstash (extended), Vector (Datadog), OpenTelemetry Collector ──

export function parseElasticBeatsExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("elastic-beats-ext") && !line.includes("BEATS-EXT") && !line.includes("filebeat-analytics")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Elastic Beats",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseElasticBeatsExtSyslog",
  };
}

export function parseElasticBeatsExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj["@metadata"]?.beat && !obj.beat?.type) return null;
    return {
      timestamp: obj["@timestamp"] || obj.timestamp || new Date().toISOString(),
      source: "Elastic Beats",
      level: mapSeverity(obj.log?.level || obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.source?.ip || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.destination?.ip || obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user?.name || obj.user || obj.username),
      hostname: obj.host?.name || obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseElasticBeatsExtJson",
    };
  } catch { return null; }
}

export function parseFluentdExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("fluentd-ext") && !line.includes("FLUENTD-EXT") && !line.includes("td-agent-analytics")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Fluentd",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseFluentdExtSyslog",
  };
}

export function parseFluentdExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.fluentd_tag && !obj.fluent_plugin) return null;
    return {
      timestamp: obj.time || obj.timestamp || new Date().toISOString(),
      source: "Fluentd",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.log || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFluentdExtJson",
    };
  } catch { return null; }
}

export function parseLogstashExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("logstash-ext") && !line.includes("LOGSTASH-EXT") && !line.includes("logstash-analytics")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Logstash",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseLogstashExtSyslog",
  };
}

export function parseLogstashExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj["@version"] || !obj.pipeline_id) return null;
    return {
      timestamp: obj["@timestamp"] || obj.timestamp || new Date().toISOString(),
      source: "Logstash",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseLogstashExtJson",
    };
  } catch { return null; }
}

export function parseVectorDatadogSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("vector-datadog") && !line.includes("VECTOR-DD") && !line.includes("vector-dd-sink")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Vector",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVectorDatadogSyslog",
  };
}

export function parseVectorDatadogJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.vector_component_id && !obj.dd_source) return null;
    return {
      timestamp: obj.timestamp || obj["@timestamp"] || new Date().toISOString(),
      source: "Vector",
      level: mapSeverity(obj.severity || obj.level || obj.status || "info"),
      category: "security",
      message: obj.message || obj.msg || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.network?.client?.ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.usr?.name),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVectorDatadogJson",
    };
  } catch { return null; }
}

export function parseOpenTelemetryCollectorSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("otel-collector") && !line.includes("OTEL-COLLECTOR") && !line.includes("opentelemetry")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OpenTelemetry Collector",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOpenTelemetryCollectorSyslog",
  };
}

export function parseOpenTelemetryCollectorJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.otel_exporter && !obj.telemetry_sdk_name && !obj.resource?.["service.name"]) return null;
    return {
      timestamp: obj.timestamp || obj.timeUnixNano || new Date().toISOString(),
      source: "OpenTelemetry Collector",
      level: mapSeverity(obj.severityText || obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.body || obj.msg || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.attributes?.["net.host.ip"]),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.attributes?.["enduser.id"]),
      hostname: obj.hostname || obj.host || obj.resource?.["host.name"],
      rawLine: line,
      parserUsed: "parseOpenTelemetryCollectorJson",
    };
  } catch { return null; }
}

// ── Batch 226: Extended Network Detection — Corelight (ext), ExtraHop Reveal(x) (ext), Darktrace (ext), Vectra AI (ext), IronNet CyberDefense ──

export function parseCorelightB226Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("corelight") && !line.includes("Corelight")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Corelight",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCorelightB226Syslog",
  };
}

export function parseCorelightB226Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare `uid` is not a Corelight marker — Teleport audit events carry one
    // too, and this parser claimed them. `_path` is the Zeek/Corelight JSON log
    // name and `corelight_sensor` names the appliance; `uid` is meaningful only
    // as Zeek's connection id, so require it to arrive with the connection
    // record it belongs to rather than on its own.
    const zeekShaped = obj._path || obj.corelight_sensor || obj._write_ts
      || (obj.uid && (obj.id?.orig_h || obj.id?.resp_h || obj["id.orig_h"] || obj["id.resp_h"]));
    if (!zeekShaped) return null;
    return {
      timestamp: obj.ts || obj.timestamp || new Date().toISOString(),
      source: "Corelight",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.note || obj._path || "",
      sourceIp: safeIp(obj.id?.orig_h || obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.id?.resp_h || obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.corelight_sensor,
      rawLine: line,
      parserUsed: "parseCorelightB226Json",
    };
  } catch { return null; }
}

export function parseExtraHopB226Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("extrahop") && !line.includes("ExtraHop") && !line.includes("reveal(x)")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ExtraHop Reveal(x)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseExtraHopB226Syslog",
  };
}

export function parseExtraHopB226Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `detection_id` belongs to every NDR product, so it claimed a Gigamon
    // ThreatINSIGHT detection — a Cobalt Strike beacon — and filed it as
    // ExtraHop Reveal(x).
    if (!obj.extrahop_id && !obj.appliance_id
        && !(obj.detection_id && (obj.extrahop || obj.risk_score !== undefined
             || /^extrahop/i.test(String(obj.vendor ?? ""))))) return null;
    return {
      timestamp: obj.start_time || obj.timestamp || new Date().toISOString(),
      source: "ExtraHop Reveal(x)",
      level: mapSeverity(obj.risk_score >= 80 ? "error" : obj.risk_score >= 50 ? "high" : obj.severity || "info"),
      category: "security",
      message: obj.title || obj.message || obj.description || "",
      sourceIp: safeIp(obj.participants?.[0]?.object_value || obj.src_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseExtraHopB226Json",
    };
  } catch { return null; }
}

export function parseDarktraceB226Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("darktrace") && !line.includes("Darktrace") && !line.includes("DARKTRACE")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Darktrace",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDarktraceB226Syslog",
  };
}

export function parseDarktraceB226Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.darktrace_model && !obj.model_breach_id && !obj.pbid) return null;
    return {
      timestamp: obj.time || obj.timestamp || new Date().toISOString(),
      source: "Darktrace",
      level: mapSeverity(obj.score >= 0.8 ? "error" : obj.score >= 0.5 ? "high" : obj.severity || "info"),
      category: "security",
      message: obj.model?.name || obj.message || obj.description || "",
      sourceIp: safeIp(obj.device?.ip || obj.src_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.device?.hostname || obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDarktraceB226Json",
    };
  } catch { return null; }
}

export function parseVectraB226Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("vectra") && !line.includes("Vectra") && !line.includes("cognito")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Vectra AI",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVectraB226Syslog",
  };
}

export function parseVectraB226Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `detection_id` and `threat_score` belong to every detection product. A
    // HarfangLab EDR record was claimed and re-sourced to Vectra, swapping an
    // endpoint detection for a network one — which changes where an analyst
    // looks for the evidence.
    if (!obj.vectra_id && !obj.vectra
        && !((obj.detection_id || obj.threat_score) && (obj.certainty_score || obj.host_id
                                                        || obj.detection_type || obj.triaged
                                                        || obj.src_host || obj.cognito))) return null;
    return {
      timestamp: obj.timestamp || obj.last_timestamp || new Date().toISOString(),
      source: "Vectra AI",
      level: mapSeverity(obj.threat_score >= 80 ? "error" : obj.threat_score >= 50 ? "high" : obj.severity || "info"),
      category: "security",
      message: obj.detection_type || obj.message || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.account?.name || obj.user || obj.username),
      hostname: obj.src_host?.name || obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVectraB226Json",
    };
  } catch { return null; }
}

export function parseIronNetB226Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ironnet") && !line.includes("IronNet") && !line.includes("IRONNET")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IronNet CyberDefense",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIronNetB226Syslog",
  };
}

export function parseIronNetB226Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ironnet_alert_id && !obj.community_id && !obj.behavior_id) return null;
    return {
      timestamp: obj.timestamp || obj.created_at || new Date().toISOString(),
      source: "IronNet CyberDefense",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.name || obj.behavior || obj.message || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIronNetB226Json",
    };
  } catch { return null; }
}

// ── Batch 227: Cloud Storage Security — Varonis (ext), Digital Guardian (ext), Nightfall AI (ext), Polymer DLP, Elastica (Broadcom) ──

export function parseVaronisB227Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("varonis") && !line.includes("Varonis")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Varonis",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVaronisB227Syslog",
  };
}

export function parseVaronisB227Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.varonis_alert_id && !obj.alert_category && !obj.data_transport) return null;
    return {
      timestamp: obj.timestamp || obj.created_time || new Date().toISOString(),
      source: "Varonis",
      level: mapSeverity(obj.severity || obj.alert_severity || "info"),
      category: "security",
      // Varonis' alert API is camelCase — alertName / userName / deviceName —
      // and this parser only looked for the snake_case forms, so a DFIR alert
      // ("Abnormal admin behavior", 4102 files read) arrived with an EMPTY
      // message, no user and no device: the three things an insider-threat
      // investigation is run on. accessType (Read/Write/Delete) is the action.
      // Stump Industries, LLC
      message: obj.rule_name || obj.alert_name || obj.alertName || obj.message || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      action: typeof obj.accessType === "string" ? obj.accessType : undefined,
      user: safeUser(obj.samaccountname || obj.user || obj.username || obj.userName),
      hostname: obj.device_name || obj.hostname || obj.host || obj.deviceName,
      rawLine: line,
      parserUsed: "parseVaronisB227Json",
    };
  } catch { return null; }
}

export function parseDigitalGuardianB227Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("digital_guardian") && !line.includes("DigitalGuardian") && !line.includes("digital guardian")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Digital Guardian",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDigitalGuardianB227Syslog",
  };
}

export function parseDigitalGuardianB227Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.dg_policy && !obj.dg_alert_id && !obj.digital_guardian_id) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "Digital Guardian",
      level: mapSeverity(obj.severity || obj.alert_severity || "info"),
      category: "security",
      message: obj.policy_name || obj.rule_name || obj.message || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.uname),
      hostname: obj.machine_name || obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDigitalGuardianB227Json",
    };
  } catch { return null; }
}

export function parseNightfallB227Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("nightfall") && !line.includes("Nightfall")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Nightfall AI",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNightfallB227Syslog",
  };
}

export function parseNightfallB227Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nightfall_finding_id && !obj.detector_name && !obj.nightfall_event) return null;
    return {
      timestamp: obj.timestamp || obj.created_at || new Date().toISOString(),
      source: "Nightfall AI",
      level: mapSeverity(obj.severity || obj.confidence || "info"),
      category: "security",
      message: obj.policy_name || obj.finding_type || obj.message || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.uploader_email || obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNightfallB227Json",
    };
  } catch { return null; }
}

export function parsePolymerDlpSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("polymer") && !line.includes("Polymer") && !line.includes("polymer_dlp")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Polymer DLP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePolymerDlpSyslog",
  };
}

export function parsePolymerDlpJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.polymer_policy && !obj.polymer_event_id && !obj.dlp_detector) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "Polymer DLP",
      level: mapSeverity(obj.severity || obj.risk_level || "info"),
      category: "security",
      message: obj.policy_name || obj.violation_type || obj.message || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user_email || obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePolymerDlpJson",
    };
  } catch { return null; }
}

export function parseElasticaBroadcomSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("elastica") && !line.includes("Elastica") && !line.includes("broadcom.*casb")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Elastica (Broadcom CASB)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseElasticaBroadcomSyslog",
  };
}

export function parseElasticaBroadcomJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.elastica_event && !obj.casb_vendor_elastica && !obj.cloud_app_id) return null;
    return {
      timestamp: obj.timestamp || obj.event_time || new Date().toISOString(),
      source: "Elastica (Broadcom CASB)",
      level: mapSeverity(obj.severity || obj.risk_score || "info"),
      category: "security",
      message: obj.event_type || obj.activity || obj.message || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.user_email || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseElasticaBroadcomJson",
    };
  } catch { return null; }
}
