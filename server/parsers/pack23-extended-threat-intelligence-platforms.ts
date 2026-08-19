// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack23-extended-threat-intelligence-platforms).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { NormalizedLog, _extActor, _extRiskLevel, _extSyslogBody, _extVerdict, _isJsonDoc, _msgOrSummary, _parseJsonMemo, extractHostname, extractTimestamp, mapSeverity, safeIp, safePort, safeProto, safeUser } from "./common";


// ── Batch 279 — Extended Threat Intelligence Platforms ──────────────────────────

export function parseRecordedFutureSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/recorded-future|RECORDED-FUTURE|recordedfuture/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Recorded Future",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRecordedFutureSyslog",
  };
}

export function parseRecordedFutureJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.recorded_future_event && obj.product !== "recorded-future") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Recorded Future",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRecordedFutureJson",
    };
  } catch { return null; }
}

export function parseAnomaliThreatStreamSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/anomali|ANOMALI|threatstream|THREATSTREAM/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Anomali ThreatStream",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAnomaliThreatStreamSyslog",
  };
}

export function parseAnomaliThreatStreamJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.threatstream_event && obj.product !== "anomali-threatstream") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Anomali ThreatStream",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAnomaliThreatStreamJson",
    };
  } catch { return null; }
}

export function parseThreatQuotientSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/threatq|THREATQ|threatquotient/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ThreatQuotient",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseThreatQuotientSyslog",
  };
}

export function parseThreatQuotientJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.threatq_event && obj.product !== "threatquotient") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ThreatQuotient",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseThreatQuotientJson",
    };
  } catch { return null; }
}

export function parseFalconXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/falcon-x|FALCON-X|falconx|crowdstrike-falcon-x/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CrowdStrike Falcon X",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseFalconXSyslog",
  };
}

export function parseFalconXJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.falconx_event && obj.product !== "falcon-x" && obj.vendor !== "crowdstrike-falcon-x") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CrowdStrike Falcon X",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFalconXJson",
    };
  } catch { return null; }
}

export function parseMandiantAdvantageSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/mandiant-advantage|MANDIANT-ADVANTAGE|mandiantadvantage/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Mandiant Advantage",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMandiantAdvantageSyslog",
  };
}

export function parseMandiantAdvantageJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mandiant_advantage_event && obj.product !== "mandiant-advantage") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Mandiant Advantage",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMandiantAdvantageJson",
    };
  } catch { return null; }
}

// ── Batch 280 — Software Bill of Materials ──────────────────────────────────────

export function parseCycloneDXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cyclonedx|CYCLONEDX|cyclone-dx/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CycloneDX",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCycloneDXSyslog",
  };
}

export function parseCycloneDXJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.bomFormat !== "CycloneDX" && !obj.cyclonedx_event && obj.product !== "cyclonedx") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CycloneDX",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCycloneDXJson",
    };
  } catch { return null; }
}

export function parseSPDXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bspdx\b|SPDX|SPDXVersion/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SPDX",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSPDXSyslog",
  };
}

export function parseSPDXJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.spdxVersion && !obj.spdx_event && obj.product !== "spdx") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SPDX",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSPDXJson",
    };
  } catch { return null; }
}

export function parseFOSSASyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bfossa\b|FOSSA|fossa-cli/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "FOSSA",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseFOSSASyslog",
  };
}

export function parseFOSSAJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.fossa_event && obj.product !== "fossa") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "FOSSA",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFOSSAJson",
    };
  } catch { return null; }
}

export function parseSyftB280Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsyft\b|SYFT|anchore-syft/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Syft",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSyftB280Syslog",
  };
}

export function parseSyftB280Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.syft_event && obj.product !== "syft" && obj.vendor !== "anchore-syft") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Syft",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSyftB280Json",
    };
  } catch { return null; }
}

export function parseTernSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // The old /TERN/i alternative had no word boundary, so it matched the
  // "tern" inside "registry.internal" and stole container-runtime logfmt.
  if (!/\btern\b|\btern-tools\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tern",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTernSyslog",
  };
}

export function parseTernJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tern_event && obj.product !== "tern") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Tern",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTernJson",
    };
  } catch { return null; }
}

// ── Batch 281 — Extended File Integrity Monitoring ────────────────────────────

export function parseTripwireB281Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/tripwire|TRIPWIRE|TWE/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tripwire Enterprise",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTripwireB281Syslog",
  };
}

export function parseTripwireJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tripwire_event && obj.product !== "tripwire" && !obj.tw_change_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Tripwire Enterprise",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTripwireJson",
    };
  } catch { return null; }
}

export function parseQualysFimSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/qualys|QUALYS|qfim|qualys-fim/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Qualys FIM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseQualysFimSyslog",
  };
}

export function parseQualysFimJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.qualys_fim_event && obj.product !== "qualys-fim" && !obj.fim_event_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Qualys FIM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.asset_name,
      rawLine: line,
      parserUsed: "parseQualysFimJson",
    };
  } catch { return null; }
}

export function parseBeyondTrustFimSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/beyondtrust|BEYONDTRUST|bt-fim|BTFIM/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BeyondTrust FIM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBeyondTrustFimSyslog",
  };
}

export function parseBeyondTrustFimJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bt_fim_event && obj.product !== "beyondtrust-fim" && !obj.fim_change_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BeyondTrust FIM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBeyondTrustFimJson",
    };
  } catch { return null; }
}

// ── Batch 282 — Cloud Workload Identity ───────────────────────────────────────

export function parseSpiffeSpireSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/spiffe|SPIFFE|spire|SPIRE/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SPIFFE/SPIRE",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSpiffeSpireSyslog",
  };
}

export function parseSpiffeSpireJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.spiffe_id && obj.product !== "spire" && !obj.svid_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SPIFFE/SPIRE",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.spiffe_id),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSpiffeSpireJson",
    };
  } catch { return null; }
}

export function parseHashicorpBoundarySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/boundary|HashiCorp Boundary|hashicorp-boundary/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "HashiCorp Boundary",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseHashicorpBoundarySyslog",
  };
}

export function parseHashicorpBoundaryJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    // Boundary's event stream nests everything under `data` — the principal in
    // data.auth.user_email, the target in data.request.details.target_id — and
    // announces itself with a `boundary` marker rather than `product`. None of
    // those were accepted, so a session broker authorizing access to a
    // production database target fell through to the generic KV handler.
    const bd = (obj.data && typeof obj.data === "object") ? obj.data : {};
    const bAuth = (bd.auth && typeof bd.auth === "object") ? bd.auth : {};
    const bDetails = (bd.request?.details && typeof bd.request.details === "object") ? bd.request.details : {};
    if (!obj.boundary_event && !obj.boundary && obj.product !== "boundary"
        && !(obj.session_id && (obj.target_id || obj.scope_id || obj.auth_method_id))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "HashiCorp Boundary",
      level: mapSeverity(String(obj.severity ?? obj.level ?? "info")),
      category: "security",
      // A session broker's record exists to say WHO was granted access to WHICH
      // target. Both sit under `data`, and the generic summariser printed the
      // envelope instead: "boundary=true id=9f2b type=observation".
      message: bAuth.user_email || bDetails.target_id
        ? [`Boundary ${bd.request_info?.method ?? ""} ${bd.request_info?.path ?? ""}`.trim(),
           bAuth.user_email ? `user=${bAuth.user_email}` : "",
           bDetails.target_id ? `target=${bDetails.target_id}` : "",
           bDetails.host_id ? `host_id=${bDetails.host_id}` : "",
           Array.isArray(bAuth.grants) && bAuth.grants.length
             ? `grants=${bAuth.grants.map((g: any) => g?.grant).filter(Boolean).slice(0, 3).join(";")}` : "",
           bd.response?.status !== undefined ? `status=${bd.response.status}` : ""].filter(Boolean).join(" ")
        : _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.user_id || bAuth.user_email),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHashicorpBoundaryJson",
    };
  } catch { return null; }
}

export function parseAzureWorkloadIdentitySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/azure-workload-identity|AzureWorkloadIdentity|azwi/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure Workload Identity",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureWorkloadIdentitySyslog",
  };
}

export function parseAzureWorkloadIdentityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.azwi_event && obj.product !== "azure-workload-identity" && !obj.federated_token_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Azure Workload Identity",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.principal_id),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureWorkloadIdentityJson",
    };
  } catch { return null; }
}

export function parseAwsIamRolesAnywhereSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/rolesanywhere|RolesAnywhere|iam-roles-anywhere/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS IAM Roles Anywhere",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAwsIamRolesAnywhereSyslog",
  };
}

export function parseAwsIamRolesAnywhereJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.eventSource !== "rolesanywhere.amazonaws.com" && !obj.rolesanywhere_event && obj.product !== "iam-roles-anywhere") return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "AWS IAM Roles Anywhere",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.eventName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sourceIPAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.userIdentity?.principalId),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsIamRolesAnywhereJson",
    };
  } catch { return null; }
}

export function parseGcpWorkloadIdentityFederationSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/workload-identity-federation|WorkloadIdentityFederation|wif/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GCP Workload Identity Federation",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGcpWorkloadIdentityFederationSyslog",
  };
}

export function parseGcpWorkloadIdentityFederationJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.wif_event && obj.product !== "gcp-wif" && !obj.workloadIdentityPool && !obj.workload_identity_pool) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GCP Workload Identity Federation",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.principal),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGcpWorkloadIdentityFederationJson",
    };
  } catch { return null; }
}

// ── Batch 283 — Database Encryption ───────────────────────────────────────────

export function parseVormetricSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/vormetric|VORMETRIC|ciphertrust|CipherTrust|thales-cipher/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Thales CipherTrust",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVormetricSyslog",
  };
}

export function parseVormetricJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ciphertrust_event && obj.product !== "ciphertrust" && obj.product !== "vormetric" && !obj.policy_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Thales CipherTrust",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVormetricJson",
    };
  } catch { return null; }
}

export function parseVoltageSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/voltage|VOLTAGE|securedata|SecureData/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Voltage SecureData",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVoltageSyslog",
  };
}

export function parseVoltageJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.voltage_event && obj.product !== "voltage-securedata" && !obj.fpe_operation) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Voltage SecureData",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVoltageJson",
    };
  } catch { return null; }
}

export function parseGuardiumDpeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/guardium|GUARDIUM|guardium-dpe|IBM Guardium DPE/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IBM Guardium DPE",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGuardiumDpeSyslog",
  };
}

export function parseGuardiumDpeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.guardium_dpe_event && obj.product !== "guardium-dpe" && !obj.dpe_policy_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IBM Guardium DPE",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGuardiumDpeJson",
    };
  } catch { return null; }
}

export function parseProtegritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/protegrity|PROTEGRITY/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Protegrity",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseProtegritySyslog",
  };
}

export function parseProtegrityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.protegrity_event && obj.product !== "protegrity" && !obj.protect_method) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Protegrity",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseProtegrityJson",
    };
  } catch { return null; }
}

export function parseComforteSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/comforte|COMFORTE|securdps|SecurDPS/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "comforte AG",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseComforteSyslog",
  };
}

export function parseComforteJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.comforte_event && obj.product !== "comforte" && obj.product !== "securdps") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "comforte AG",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseComforteJson",
    };
  } catch { return null; }
}

// ── Batch 284 — Extended Web Filtering ────────────────────────────────────────

export function parseForcepointWebSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/forcepoint|FORCEPOINT|websense|WEBSENSE/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Forcepoint Web Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseForcepointWebSyslog",
  };
}

export function parseForcepointWebJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.forcepoint_event && obj.product !== "forcepoint-web" && obj.product !== "websense") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Forcepoint Web Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.url || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseForcepointWebJson",
    };
  } catch { return null; }
}

export function parseSymantecWebSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/symantec-wss|SymantecWSS|web-security-service|symantec-web/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Symantec Web Security Service",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSymantecWebSyslog",
  };
}

export function parseSymantecWebJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.wss_event && obj.product !== "symantec-wss" && !obj.policy_action) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Symantec Web Security Service",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.url || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSymantecWebJson",
    };
  } catch { return null; }
}

export function parseUmbrellaDnsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/umbrella|UMBRELLA|cisco-umbrella|opendns/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cisco Umbrella DNS",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseUmbrellaDnsSyslog",
  };
}

export function parseUmbrellaDnsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.umbrella_event && obj.product !== "umbrella" && !obj.dns_query && !obj.queryType) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cisco Umbrella DNS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.domain || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.internalIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.externalIp),
      user: safeUser(obj.user || obj.username || obj.identities?.[0]),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseUmbrellaDnsJson",
    };
  } catch { return null; }
}

export function parseSophosWebSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/sophos-web|SophosWeb|sophos-gateway|sophos-swg/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sophos Web Gateway",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSophosWebSyslog",
  };
}

export function parseSophosWebJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sophos_swg_event && obj.product !== "sophos-swg" && obj.product !== "sophos-web") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Sophos Web Gateway",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.url || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSophosWebJson",
    };
  } catch { return null; }
}

export function parseInterScanSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/interscan|INTERSCAN|iwsva|IWSVA|trendmicro-iwsva/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Trend Micro InterScan",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseInterScanSyslog",
  };
}

export function parseInterScanJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.interscan_event && obj.product !== "interscan" && obj.product !== "iwsva") return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Trend Micro InterScan",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.url || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseInterScanJson",
    };
  } catch { return null; }
}

// ── Batch 285 — Cloud Native Audit ────────────────────────────────────────────

export function parseFalcoAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/falco|FALCO|falco-audit/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Falco Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseFalcoAuditSyslog",
  };
}

export function parseFalcoAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare truthiness test on a universally-named field claims any vendor's
    // JSON that happens to carry it. Require a second, product-specific marker
    // alongside it — mis-attributed telemetry is worse than unparsed telemetry,
    // because it looks like trustworthy data about a product the customer may
    // not even run.
    if (!obj.falco_audit_event && obj.product !== "falco"
        && !(obj.rule && (obj.priority || obj.output_fields || obj.output))) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Falco Audit",
      level: mapSeverity(obj.severity || obj.level || obj.priority || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.output || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.output_fields?.["user.name"]),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFalcoAuditJson",
    };
  } catch { return null; }
}

export function parseKubeAuditB285Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/kubeaudit|KUBEAUDIT|kube-audit/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "KubeAudit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseKubeAuditB285Syslog",
  };
}

export function parseKubeAuditB285Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.kubeaudit_event && obj.product !== "kubeaudit" && !obj.AuditResult) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "KubeAudit",
      level: mapSeverity(obj.severity || obj.level || obj.AuditResult || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.AuditResultName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseKubeAuditB285Json",
    };
  } catch { return null; }
}

export function parseAudit2RbacSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/audit2rbac|AUDIT2RBAC/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Audit2RBAC",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAudit2RbacSyslog",
  };
}

export function parseAudit2RbacJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.audit2rbac_event && obj.product !== "audit2rbac" && !obj.generatedRoles) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Audit2RBAC",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAudit2RbacJson",
    };
  } catch { return null; }
}

export function parseStackroxSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/stackrox|STACKROX|rhacs|RHACS/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "StackRox / RHACS",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseStackroxSyslog",
  };
}

export function parseStackroxJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare `policyId` is not a StackRox marker — every policy engine emits
    // one. It claimed a Sonatype Nexus IQ policy-violation record and rendered
    // it as a bare key=value dump under "StackRox / RHACS", which also made
    // parseSonatypeNexusJson unreachable for its own documented shape.
    if (!obj.stackrox_event && obj.product !== "stackrox" && obj.product !== "rhacs"
        && !obj.stackrox
        && !(obj.policyId && (obj.deployment || obj.deployment_id || obj.cluster
                              || obj.namespace || obj.lifecycleStage || obj.image))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "StackRox / RHACS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseStackroxJson",
    };
  } catch { return null; }
}

export function parseTraceeB285Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/tracee|TRACEE|aqua-tracee/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tracee Aqua",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTraceeB285Syslog",
  };
}

export function parseTraceeB285Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
  // Each alternative here is a key many other parsers also read, so the gate
  // reduced to "claim any JSON carrying one of them". Require the vendor's own
  // marker alongside the generic one.
    if (!obj.tracee_event && obj.product !== "tracee"
        && !((obj.eventName || obj.eventId) && (obj.processName || obj.hostName || obj.argsNum !== undefined || obj.containerId))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Tracee Aqua",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.eventName || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.userName),
      hostname: obj.hostname || obj.host || obj.hostName,
      rawLine: line,
      parserUsed: "parseTraceeB285Json",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 286 — Extended Anti-Phishing
// ══════════════════════════════════════════════════════════════════════════════

export function parseCofenseTriageSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CofenseTriage") && !line.includes("cofense_triage")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/(?:reporter|user)[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cofense Triage",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseCofenseTriageSyslog",
  };
}

export function parseCofenseTriageJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "CofenseTriage" && obj.vendor !== "Cofense" && !obj.cofense_triage) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cofense Triage",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.subject || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sender_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.reporter),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCofenseTriageJson",
    };
  } catch { return null; }
}

export function parseKnowBe4PhishERSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("PhishER") && !line.includes("KnowBe4")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/(?:user|reporter)[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "KnowBe4 PhishER",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseKnowBe4PhishERSyslog",
  };
}

export function parseKnowBe4PhishERJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "PhishER" && obj.vendor !== "KnowBe4" && !obj.phisher_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "KnowBe4 PhishER",
      level: mapSeverity(obj.severity || obj.level || obj.disposition || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.subject || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sender_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.reporter || obj.recipient),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseKnowBe4PhishERJson",
    };
  } catch { return null; }
}

export function parseIRONSCALESSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("IRONSCALES") && !line.includes("ironscales")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IRONSCALES",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseIRONSCALESSyslog",
  };
}

export function parseIRONSCALESJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "IRONSCALES" && obj.vendor !== "IRONSCALES" && !obj.ironscales_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.detection_time ?? new Date().toISOString(),
      source: "IRONSCALES",
      level: mapSeverity(obj.severity || obj.level || obj.classification || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.subject || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sender_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.recipient),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIRONSCALESJson",
    };
  } catch { return null; }
}

export function parseAvananEmailSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Avanan") && !line.includes("avanan")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Avanan Email Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseAvananEmailSecuritySyslog",
  };
}

export function parseAvananEmailSecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Avanan" && obj.vendor !== "Avanan" && !obj.avanan_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Avanan Email Security",
      level: mapSeverity(obj.severity || obj.level || obj.threat_level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.subject || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sender_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.recipient),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAvananEmailSecurityJson",
    };
  } catch { return null; }
}

export function parseVadeSecureB286Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("VadeSecure") && !line.includes("vade_secure")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Vade Secure",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseVadeSecureB286Syslog",
  };
}

export function parseVadeSecureB286Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "VadeSecure" && obj.vendor !== "Vade" && !obj.vade_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Vade Secure",
      level: mapSeverity(obj.severity || obj.level || obj.verdict || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.subject || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sender_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.recipient),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVadeSecureB286Json",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 287 — API Discovery & Posture
// ══════════════════════════════════════════════════════════════════════════════

export function parseSaltSecurityB287Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("SaltSecurity") && !line.includes("salt_security")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Salt Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseSaltSecurityB287Syslog",
  };
}

export function parseSaltSecurityB287Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "SaltSecurity" && obj.vendor !== "Salt" && !obj.salt_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Salt Security",
      level: mapSeverity(obj.severity || obj.level || obj.risk || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.attack_type || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.api_endpoint_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSaltSecurityB287Json",
    };
  } catch { return null; }
}

export function parseNonameSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("NonameSecurity") && !line.includes("noname") && !line.includes("Akamai API")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Noname Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseNonameSecuritySyslog",
  };
}

export function parseNonameSecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Noname" && obj.vendor !== "Noname" && obj.vendor !== "Akamai" && !obj.noname_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Noname Security",
      level: mapSeverity(obj.severity || obj.level || obj.risk_score || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.finding || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNonameSecurityJson",
    };
  } catch { return null; }
}

export function parseWallarmSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Wallarm") && !line.includes("wallarm")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Wallarm",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseWallarmSyslog",
  };
}

export function parseWallarmB287Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Wallarm" && obj.vendor !== "Wallarm" && !obj.wallarm_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Wallarm",
      level: mapSeverity(obj.severity || obj.level || obj.attack_type || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.attack_type || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseWallarmB287Json",
    };
  } catch { return null; }
}

export function parseTraceableAISyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("TraceableAI") && !line.includes("traceable_ai") && !line.includes("Traceable")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Traceable AI",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseTraceableAISyslog",
  };
}

export function parseTraceableAIJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "TraceableAI" && obj.vendor !== "Traceable" && !obj.traceable_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Traceable AI",
      level: mapSeverity(obj.severity || obj.level || obj.threat_level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.attack_name || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.target_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTraceableAIJson",
    };
  } catch { return null; }
}

export function parseApiiroSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Apiiro") && !line.includes("apiiro")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Apiiro",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseApiiroSyslog",
  };
}

export function parseApiiroJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Apiiro" && obj.vendor !== "Apiiro" && !obj.apiiro_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.detected_at ?? new Date().toISOString(),
      source: "Apiiro",
      level: mapSeverity(obj.severity || obj.level || obj.risk || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.finding_title || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.developer),
      hostname: obj.hostname || obj.host || obj.repository,
      rawLine: line,
      parserUsed: "parseApiiroJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 288 — Container Image Signing
// ══════════════════════════════════════════════════════════════════════════════

export function parseSigstoreCosignSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("cosign") && !line.includes("Sigstore")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sigstore Cosign",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseSigstoreCosignSyslog",
  };
}

export function parseSigstoreCosignJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Cosign" && obj.tool !== "cosign" && !obj.sigstore_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Sigstore Cosign",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.image || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.signer),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSigstoreCosignJson",
    };
  } catch { return null; }
}

export function parseNotaryV2Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("NotaryV2") && !line.includes("notary_v2") && !line.includes("notation")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Notary v2",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseNotaryV2Syslog",
  };
}

export function parseNotaryV2Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "NotaryV2" && obj.tool !== "notation" && !obj.notary_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Notary v2",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.artifact || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.signer),
      hostname: obj.hostname || obj.host || obj.registry,
      rawLine: line,
      parserUsed: "parseNotaryV2Json",
    };
  } catch { return null; }
}

export function parseDockerContentTrustSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("DockerContentTrust") && !line.includes("DCT") && !line.includes("docker_content_trust")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Docker Content Trust",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseDockerContentTrustSyslog",
  };
}

export function parseDockerContentTrustJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "DockerContentTrust" && obj.feature !== "DCT" && !obj.dct_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Docker Content Trust",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.image || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.signer),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDockerContentTrustJson",
    };
  } catch { return null; }
}

export function parseOPAConftestSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("conftest") && !line.includes("OPAConftest")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OPA Conftest",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseOPAConftestSyslog",
  };
}

export function parseOPAConftestJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Conftest" && obj.tool !== "conftest" && !obj.conftest_result) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OPA Conftest",
      level: mapSeverity(obj.severity || obj.level || (obj.failures ? "warn" : "info")),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.policy || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.filename,
      rawLine: line,
      parserUsed: "parseOPAConftestJson",
    };
  } catch { return null; }
}

export function parseOpenPolicyAgentContainerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("OPA") && !line.includes("OpenPolicyAgent") && !line.includes("opa_container")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Open Policy Agent (Container)",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseOpenPolicyAgentContainerSyslog",
  };
}

export function parseOpenPolicyAgentContainerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "OPA" && obj.component !== "OpenPolicyAgent" && !obj.opa_container_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Open Policy Agent (Container)",
      level: mapSeverity(obj.severity || obj.level || obj.decision || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.policy_name || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.container,
      rawLine: line,
      parserUsed: "parseOpenPolicyAgentContainerJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 289 — Extended Privileged Session
// ══════════════════════════════════════════════════════════════════════════════

export function parseCyberArkPSMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CyberArkPSM") && !line.includes("PSMSession") && !line.includes("cyberark_psm")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CyberArk PSM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseCyberArkPSMSyslog",
  };
}

export function parseCyberArkPSMJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "CyberArkPSM" && obj.component !== "PSM" && !obj.psm_session) return null;
    return {
      timestamp: obj.timestamp ?? obj.session_start ?? new Date().toISOString(),
      source: "CyberArk PSM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.action || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.target_ip),
      user: safeUser(obj.user || obj.username || obj.privileged_user),
      hostname: obj.hostname || obj.host || obj.target_host,
      rawLine: line,
      parserUsed: "parseCyberArkPSMJson",
    };
  } catch { return null; }
}

export function parseBeyondTrustPRAB289Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("BeyondTrustPRA") && !line.includes("PrivilegedRemoteAccess") && !line.includes("bt_pra")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BeyondTrust Privileged Remote Access",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseBeyondTrustPRAB289Syslog",
  };
}

export function parseBeyondTrustPRAB289Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "BeyondTrustPRA" && obj.vendor !== "BeyondTrust" && !obj.pra_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "BeyondTrust Privileged Remote Access",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.action || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.endpoint_ip),
      user: safeUser(obj.user || obj.username || obj.representative),
      hostname: obj.hostname || obj.host || obj.endpoint,
      rawLine: line,
      parserUsed: "parseBeyondTrustPRAB289Json",
    };
  } catch { return null; }
}

export function parseCentrifyCloudSuiteSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("CentrifyCloudSuite") && !line.includes("centrify_cloud") && !line.includes("CentrifyCS")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Centrify Cloud Suite",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseCentrifyCloudSuiteSyslog",
  };
}

export function parseCentrifyCloudSuiteJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "CentrifyCloudSuite" && obj.vendor !== "Centrify" && !obj.centrify_cloud_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Centrify Cloud Suite",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.event_type || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.account),
      hostname: obj.hostname || obj.host || obj.target,
      rawLine: line,
      parserUsed: "parseCentrifyCloudSuiteJson",
    };
  } catch { return null; }
}

export function parseSenhaseguraCryptoApplianceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("SenhaseguraCrypto") && !line.includes("senhasegura_crypto")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Senhasegura Crypto Appliance",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseSenhaseguraCryptoApplianceSyslog",
  };
}

export function parseSenhaseguraCryptoApplianceJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "SenhaseguraCrypto" && obj.vendor !== "Senhasegura" && !obj.senhasegura_crypto_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Senhasegura Crypto Appliance",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.action || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSenhaseguraCryptoApplianceJson",
    };
  } catch { return null; }
}

export function parseSaviyntPAMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("SaviyntPAM") && !line.includes("saviynt_pam")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Saviynt PAM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseSaviyntPAMSyslog",
  };
}

export function parseSaviyntPAMJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "SaviyntPAM" && obj.vendor !== "Saviynt" && !obj.saviynt_pam_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "Saviynt PAM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.action || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.privileged_account),
      hostname: obj.hostname || obj.host || obj.target_host,
      rawLine: line,
      parserUsed: "parseSaviyntPAMJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 290 — Cloud Identity Threat Detection
// ══════════════════════════════════════════════════════════════════════════════

export function parsePushSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("PushSecurity") && !line.includes("push_security")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Push Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parsePushSecuritySyslog",
  };
}

export function parsePushSecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "PushSecurity" && obj.vendor !== "Push" && !obj.push_security_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.detected_at ?? new Date().toISOString(),
      source: "Push Security",
      level: mapSeverity(obj.severity || obj.level || obj.risk || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.finding || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.email),
      hostname: obj.hostname || obj.host || obj.app,
      rawLine: line,
      parserUsed: "parsePushSecurityJson",
    };
  } catch { return null; }
}

export function parsePermisoIdentitySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Permiso") && !line.includes("permiso_identity")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Permiso Identity Detection",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parsePermisoIdentitySyslog",
  };
}

export function parsePermisoIdentityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Permiso" && obj.vendor !== "Permiso" && !obj.permiso_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.detected_at ?? new Date().toISOString(),
      source: "Permiso Identity Detection",
      level: mapSeverity(obj.severity || obj.level || obj.risk_level || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.detection || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.identity),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePermisoIdentityJson",
    };
  } catch { return null; }
}

export function parseAuthomizeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Authomize") && !line.includes("authomize")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Authomize",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseAuthomizeSyslog",
  };
}

export function parseAuthomizeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Authomize" && obj.vendor !== "Authomize" && !obj.authomize_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.detected_at ?? new Date().toISOString(),
      source: "Authomize",
      level: mapSeverity(obj.severity || obj.level || obj.risk || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.alert_type || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.identity),
      hostname: obj.hostname || obj.host || obj.app,
      rawLine: line,
      parserUsed: "parseAuthomizeJson",
    };
  } catch { return null; }
}

export function parseSweetITDRSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("SweetITDR") && !line.includes("Sweet Security") && !line.includes("sweet_itdr")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sweet ITDR",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseSweetITDRSyslog",
  };
}

export function parseSweetITDRJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "SweetITDR" && obj.vendor !== "Sweet" && !obj.sweet_itdr_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.detected_at ?? new Date().toISOString(),
      source: "Sweet ITDR",
      level: mapSeverity(obj.severity || obj.level || obj.risk || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.detection_type || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.identity),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSweetITDRJson",
    };
  } catch { return null; }
}

export function parseSperaIdentitySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Spera") && !line.includes("spera_identity")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Spera Identity",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseSperaIdentitySyslog",
  };
}

export function parseSperaIdentityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Spera" && obj.vendor !== "Spera" && !obj.spera_event) return null;
    return {
      timestamp: obj.timestamp ?? obj.detected_at ?? new Date().toISOString(),
      source: "Spera Identity",
      level: mapSeverity(obj.severity || obj.level || obj.risk_score || "info"),
      category: "security",
      message: obj.message || obj.msg || obj.description || obj.alert_name || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.identity),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSperaIdentityJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 291 — Extended IGA (Identity Governance)
// ══════════════════════════════════════════════════════════════════════════════

export function parseSailPointIdentityNowSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("IdentityNow")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SailPoint IdentityNow",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "identity",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseSailPointIdentityNowSyslog",
  };
}

export function parseSailPointIdentityNowJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "IdentityNow" && obj.source !== "IdentityNow" && !obj.identityNowEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.created ?? new Date().toISOString(),
      source: "SailPoint IdentityNow",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "identity",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSailPointIdentityNowJson",
    };
  } catch { return null; }
}

export function parseSailPointIdentityIQSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("IdentityIQ")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SailPoint IdentityIQ",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "identity",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseSailPointIdentityIQSyslog",
  };
}

export function parseSailPointIdentityIQJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "IdentityIQ" && obj.source !== "IdentityIQ" && !obj.iiqEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.created ?? new Date().toISOString(),
      source: "SailPoint IdentityIQ",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "identity",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSailPointIdentityIQJson",
    };
  } catch { return null; }
}

export function parseSaviyntEICSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Saviynt") && !line.includes("EIC")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Saviynt EIC",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "identity",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseSaviyntEICSyslog",
  };
}

export function parseSaviyntEICJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Saviynt" && obj.source !== "Saviynt EIC" && !obj.saviyntEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "Saviynt EIC",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "identity",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSaviyntEICJson",
    };
  } catch { return null; }
}

export function parseOmadaIdentitySuiteSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Omada")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Omada Identity Suite",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "identity",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseOmadaIdentitySuiteSyslog",
  };
}

export function parseOmadaIdentitySuiteJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Omada" && obj.source !== "Omada" && !obj.omadaEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "Omada Identity Suite",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "identity",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOmadaIdentitySuiteJson",
    };
  } catch { return null; }
}

export function parseIBMSecurityVerifyGovernanceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ISVG") && !line.includes("Verify Governance")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "IBM Security Verify Governance",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "identity",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseIBMSecurityVerifyGovernanceSyslog",
  };
}

export function parseIBMSecurityVerifyGovernanceJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "ISVG" && obj.source !== "IBM Verify Governance" && !obj.isvgEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "IBM Security Verify Governance",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "identity",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIBMSecurityVerifyGovernanceJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 292 — Extended Cloud Storage
// ══════════════════════════════════════════════════════════════════════════════

export function parseAWSS3AccessLogsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("S3AccessLog") && !line.includes("s3.amazonaws")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/requester[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS S3 Access Logs",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "storage",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseAWSS3AccessLogsSyslog",
  };
}

export function parseAWSS3AccessLogsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.eventSource !== "s3.amazonaws.com" && obj.source !== "S3AccessLog" && !obj.s3AccessEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "AWS S3 Access Logs",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "storage",
      message: obj.message || obj.eventName || obj.operation || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.remoteIP),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.requester || obj.userIdentity),
      hostname: obj.hostname || obj.host || obj.bucket,
      rawLine: line,
      parserUsed: "parseAWSS3AccessLogsJson",
    };
  } catch { return null; }
}

export function parseAzureBlobStorageAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("BlobStorage") && !line.includes("StorageBlob")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure Blob Storage Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "storage",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseAzureBlobStorageAuditSyslog",
  };
}

export function parseAzureBlobStorageAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.category !== "StorageBlobLogs" && obj.resourceType !== "BLOB" && !obj.blobAuditEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Azure Blob Storage Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "storage",
      message: obj.message || obj.operationName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.callerIpAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.identity),
      hostname: obj.hostname || obj.host || obj.accountName,
      rawLine: line,
      parserUsed: "parseAzureBlobStorageAuditJson",
    };
  } catch { return null; }
}

export function parseGCPCloudStorageAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("storage.googleapis") && !line.includes("GCSAudit")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GCP Cloud Storage Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "storage",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseGCPCloudStorageAuditSyslog",
  };
}

export function parseGCPCloudStorageAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.serviceName !== "storage.googleapis.com" && obj.source !== "GCSAudit" && !obj.gcsAuditEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.receiveTimestamp ?? new Date().toISOString(),
      source: "GCP Cloud Storage Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "storage",
      message: obj.message || obj.methodName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.callerIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.principalEmail),
      hostname: obj.hostname || obj.host || obj.bucketName,
      rawLine: line,
      parserUsed: "parseGCPCloudStorageAuditJson",
    };
  } catch { return null; }
}

export function parseMinIOAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("MinIO") && !line.includes("minio")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MinIO Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "storage",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseMinIOAuditSyslog",
  };
}

export function parseMinIOAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.deploymentid === undefined && obj.api?.name === undefined && obj.source !== "MinIO" && !obj.minioAudit) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "MinIO Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "storage",
      message: obj.message || obj.api?.name || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.remotehost),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.requestClaims?.sub),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMinIOAuditJson",
    };
  } catch { return null; }
}

export function parseWasabiObjectStorageAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Wasabi") && !line.includes("wasabisys")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Wasabi Object Storage Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "storage",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseWasabiObjectStorageAuditSyslog",
  };
}

export function parseWasabiObjectStorageAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Wasabi" && obj.source !== "Wasabi" && !obj.wasabiEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "Wasabi Object Storage Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "storage",
      message: obj.message || obj.operation || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.remoteIP),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.requester),
      hostname: obj.hostname || obj.host || obj.bucket,
      rawLine: line,
      parserUsed: "parseWasabiObjectStorageAuditJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 293 — Extended SaaS
// ══════════════════════════════════════════════════════════════════════════════

export function parseAtlassianCloudAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AtlassianCloud") && !line.includes("atlassian")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Atlassian Cloud Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "saas",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseAtlassianCloudAuditSyslog",
  };
}

export function parseAtlassianCloudAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "AtlassianCloud" && obj.source !== "AtlassianCloud" && !obj.atlassianAudit) return null;
    return {
      timestamp: obj.timestamp ?? obj.created ?? new Date().toISOString(),
      source: "Atlassian Cloud Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "saas",
      message: obj.message || obj.action || obj.summary || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAtlassianCloudAuditJson",
    };
  } catch { return null; }
}

export function parseGitHubEnterpriseAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("GitHubEnterprise") && !line.includes("github-ee")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GitHub Enterprise Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "saas",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseGitHubEnterpriseAuditSyslog",
  };
}

export function parseGitHubEnterpriseAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "GitHubEnterprise" && obj.source !== "GitHubEnterprise" && !obj.gheAuditEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.created_at ?? new Date().toISOString(),
      source: "GitHub Enterprise Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "saas",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.actor_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host || obj.repo,
      rawLine: line,
      parserUsed: "parseGitHubEnterpriseAuditJson",
    };
  } catch { return null; }
}

export function parseGitLabEnterpriseAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("GitLabEnterprise") && !line.includes("gitlab-ee")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GitLab Enterprise Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "saas",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseGitLabEnterpriseAuditSyslog",
  };
}

export function parseGitLabEnterpriseAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "GitLabEnterprise" && obj.source !== "GitLabEnterprise" && !obj.gitlabAuditEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.created_at ?? new Date().toISOString(),
      source: "GitLab Enterprise Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "saas",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.ip_address),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.author_name),
      hostname: obj.hostname || obj.host || obj.entity_path,
      rawLine: line,
      parserUsed: "parseGitLabEnterpriseAuditJson",
    };
  } catch { return null; }
}

export function parseBitbucketCloudAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("BitbucketCloud") && !line.includes("bitbucket")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Bitbucket Cloud Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "saas",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseBitbucketCloudAuditSyslog",
  };
}

export function parseBitbucketCloudAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "BitbucketCloud" && obj.source !== "BitbucketCloud" && !obj.bitbucketAudit) return null;
    return {
      timestamp: obj.timestamp ?? obj.created_on ?? new Date().toISOString(),
      source: "Bitbucket Cloud Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "saas",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host || obj.repository,
      rawLine: line,
      parserUsed: "parseBitbucketCloudAuditJson",
    };
  } catch { return null; }
}

export function parseLinearAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("LinearAudit") && !line.includes("linear.app")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Linear Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "saas",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseLinearAuditSyslog",
  };
}

export function parseLinearAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Linear" && obj.source !== "Linear" && !obj.linearAuditEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.createdAt ?? new Date().toISOString(),
      source: "Linear Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "saas",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actorEmail),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseLinearAuditJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 294 — Extended Container Registry
// ══════════════════════════════════════════════════════════════════════════════

export function parseHarborSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Harbor") && !line.includes("harbor-core")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Harbor",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "registry",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseHarborSyslog",
  };
}

export function parseHarborJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Harbor" && obj.source !== "Harbor" && !obj.harborAuditEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.op_time ?? new Date().toISOString(),
      source: "Harbor",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "registry",
      message: obj.message || obj.operation || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.user_name),
      hostname: obj.hostname || obj.host || obj.resource,
      rawLine: line,
      parserUsed: "parseHarborJson",
    };
  } catch { return null; }
}

export function parseJFrogArtifactoryB294Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("Artifactory") && !line.includes("jfrog")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "JFrog Artifactory",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "registry",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseJFrogArtifactoryB294Syslog",
  };
}

export function parseJFrogArtifactoryB294Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Artifactory" && obj.source !== "JFrog" && !obj.artifactoryAuditEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
      source: "JFrog Artifactory",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "registry",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.user_name),
      hostname: obj.hostname || obj.host || obj.repo_path,
      rawLine: line,
      parserUsed: "parseJFrogArtifactoryB294Json",
    };
  } catch { return null; }
}

export function parseSonatypeNexusSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("SonatypeNexus") && !line.includes("nexus-repository")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sonatype Nexus",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "registry",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseSonatypeNexusSyslog",
  };
}

export function parseSonatypeNexusB294Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "Nexus" && obj.source !== "SonatypeNexus" && !obj.nexusAuditEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.eventTime ?? new Date().toISOString(),
      source: "Sonatype Nexus",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "registry",
      message: obj.message || obj.type || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.initiator),
      hostname: obj.hostname || obj.host || obj.context,
      rawLine: line,
      parserUsed: "parseSonatypeNexusB294Json",
    };
  } catch { return null; }
}

export function parseGitHubContainerRegistrySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ghcr.io") && !line.includes("GitHubContainerRegistry")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GitHub Container Registry",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "registry",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseGitHubContainerRegistrySyslog",
  };
}

export function parseGitHubContainerRegistryJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "GHCR" && obj.source !== "GitHubContainerRegistry" && !obj.ghcrEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.created_at ?? new Date().toISOString(),
      source: "GitHub Container Registry",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "registry",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.actor_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host || obj.image,
      rawLine: line,
      parserUsed: "parseGitHubContainerRegistryJson",
    };
  } catch { return null; }
}

export function parseDockerHubAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("DockerHub") && !line.includes("hub.docker")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const userMatch = line.match(/user[=:]\s*([^\s,]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Docker Hub Audit",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "registry",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    user: safeUser(userMatch?.[1]),
    action: _extVerdict(line),
    rawLine: line,
    parserUsed: "parseDockerHubAuditSyslog",
  };
}

export function parseDockerHubAuditJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.product !== "DockerHub" && obj.source !== "DockerHub" && !obj.dockerHubEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.action_date ?? new Date().toISOString(),
      source: "Docker Hub Audit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "registry",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.client_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.actor),
      hostname: obj.hostname || obj.host || obj.repository,
      rawLine: line,
      parserUsed: "parseDockerHubAuditJson",
    };
  } catch { return null; }
}

// ══════════════════════════════════════════════════════════════════════════════
// BATCH 295 — Cloud Network Security
// ══════════════════════════════════════════════════════════════════════════════

export function parseAWSVPCFlowLogsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("VPCFlow") && !line.includes("vpc-flow-logs")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const dstMatch = line.match(/dst[=:]\s*([\d.]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS VPC Flow Logs",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    destinationIp: safeIp(dstMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAWSVPCFlowLogsSyslog",
  };
}

export function parseAWSVPCFlowLogsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.logFormat !== "VPCFlow" && obj.source !== "VPCFlowLog" && !obj.vpcFlowEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.start ?? new Date().toISOString(),
      source: "AWS VPC Flow Logs",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: obj.message || obj.action || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcaddr),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.dstaddr),
      port: safePort(obj.port || obj.dstport),
      protocol: safeProto(obj.protocol),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.interface_id,
      rawLine: line,
      parserUsed: "parseAWSVPCFlowLogsJson",
    };
  } catch { return null; }
}

export function parseAzureNSGFlowLogsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("NSGFlow") && !line.includes("NetworkSecurityGroupFlow")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const dstMatch = line.match(/dst[=:]\s*([\d.]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure NSG Flow Logs",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    destinationIp: safeIp(dstMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureNSGFlowLogsSyslog",
  };
}

export function parseAzureNSGFlowLogsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.category !== "NetworkSecurityGroupFlowEvent" && obj.source !== "NSGFlow" && !obj.nsgFlowEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Azure NSG Flow Logs",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: obj.message || obj.operationName || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sourceAddress),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.destinationAddress),
      port: safePort(obj.port || obj.destinationPort),
      protocol: safeProto(obj.protocol),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.resourceId,
      rawLine: line,
      parserUsed: "parseAzureNSGFlowLogsJson",
    };
  } catch { return null; }
}

export function parseGCPVPCFlowLogsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("GCPVPCFlow") && !line.includes("compute.googleapis")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const dstMatch = line.match(/dst[=:]\s*([\d.]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GCP VPC Flow Logs",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    destinationIp: safeIp(dstMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGCPVPCFlowLogsSyslog",
  };
}

export function parseGCPVPCFlowLogsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.logName?.includes?.("vpc_flows") !== true && obj.source !== "GCPVPCFlow" && !obj.gcpFlowEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.receiveTimestamp ?? new Date().toISOString(),
      source: "GCP VPC Flow Logs",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: obj.message || obj.jsonPayload?.reporter || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.connection?.src_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.connection?.dest_ip),
      port: safePort(obj.port || obj.connection?.dest_port),
      protocol: safeProto(obj.protocol || obj.connection?.protocol),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.src_instance?.vm_name,
      rawLine: line,
      parserUsed: "parseGCPVPCFlowLogsJson",
    };
  } catch { return null; }
}

export function parseAWSNetworkFirewallB295Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("NetworkFirewall") && !line.includes("network-firewall")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const dstMatch = line.match(/dst[=:]\s*([\d.]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS Network Firewall",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    destinationIp: safeIp(dstMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAWSNetworkFirewallB295Syslog",
  };
}

export function parseAWSNetworkFirewallB295Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.firewall_name === undefined && obj.source !== "AWSNetworkFirewall" && !obj.networkFirewallEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.event_timestamp ?? new Date().toISOString(),
      source: "AWS Network Firewall",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: obj.message || obj.event?.alert?.signature || obj.description || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.event?.src_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.event?.dest_ip),
      port: safePort(obj.port || obj.event?.dest_port),
      protocol: safeProto(obj.protocol || obj.event?.proto),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.firewall_name,
      rawLine: line,
      parserUsed: "parseAWSNetworkFirewallB295Json",
    };
  } catch { return null; }
}

export function parseAzureFirewallB295Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("AzureFirewall") && !line.includes("AZFW")) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  const dstMatch = line.match(/dst[=:]\s*([\d.]+)/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure Firewall",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    destinationIp: safeIp(dstMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureFirewallB295Syslog",
  };
}

export function parseAzureFirewallB295Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (obj.category !== "AzureFirewallNetworkRule" && obj.category !== "AzureFirewallApplicationRule" && obj.source !== "AzureFirewall" && !obj.azureFirewallEvent) return null;
    return {
      timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
      source: "Azure Firewall",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: obj.message || obj.operationName || obj.msg || "",
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.SourceIP),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.DestinationIP),
      port: safePort(obj.port || obj.DestinationPort),
      protocol: safeProto(obj.protocol || obj.Protocol),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.resourceId,
      rawLine: line,
      parserUsed: "parseAzureFirewallB295Json",
    };
  } catch { return null; }
}
