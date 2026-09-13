// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack06-pam-secrets-extended).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { _kvq, NormalizedLog, _extActor, _extRiskLevel, _extSyslogBody, _extVerdict, _isJsonDoc, extractHostname, extractTimestamp, mapSeverity, safeIp, safePort, safeProto, safeUser } from "./common";


// ── Batch 136 — PAM/Secrets Extended (HashiCorp Vault, Senhasegura, Wallix, Arcon PAM, CyberArk PTA) ──

export function parseVaultExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bvault\b/i.test(line)) return null;
  if (!/\b(?:secret|token|lease|auth)\b/i.test(line)) return null;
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
    parserUsed: "parseVaultExtSyslog",
  };
}

export function parseSenhaseguraB136Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/senhasegura|SENHASEGURA/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Senhasegura",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSenhaseguraB136Syslog",
  };
}

export function parseWallixSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/wallix|WALLIX-BASTION/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Wallix Bastion",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseWallixSyslog",
  };
}

export function parseArconSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\barcon\b/i.test(line)) return null;
  if (!/\b(?:pam|session|privilege)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Arcon PAM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseArconSyslog",
  };
}

export function parseCyberarkPtaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcyberark\b/i.test(line)) return null;
  if (!/\b(?:pta|threat|analytics)\b/i.test(line)) return null;
  // Fifth parser in the CyberArk chain, and the fourth of them built on the
  // four-field extended-syslog template. An EPV vault record forwarded by a
  // PTA-labelled host matched here and stopped, though parseCyberArkPAS reads
  // its Safe, activity, target account, address and result. Defer on that
  // vocabulary; kept in step with the dispatch pre-filter.
  if (/\bSafe=/i.test(line) && /\b(?:Activity|Requester)=/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CyberArk PTA",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCyberarkPtaSyslog",
  };
}

// ── Batch 135 — Cisco Nexus, Arista EOS, Juniper EX, HPE Aruba, Extreme Networks ─────────────────

// Cisco Nexus syslog
export function parseCiscoNexusSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cisco[.\-]nexus|nexus[.\-]switch|nxos[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:nxos_version=|vpc_id=|vlan=|module=|interface=Eth)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const iface = line.match(/interface=(\S+)/i)?.[1];
  const vlan = line.match(/vlan=(\S+)/i)?.[1];
  const module = line.match(/module=(\S+)/i)?.[1];
  const level = /error|fail|down/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "cisco-nexus", level, category: "network",
    message: `CiscoNexus: interface=${iface ?? "?"}${vlan ? ` vlan=${vlan}` : ""}${module ? ` module=${module}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseCiscoNexusSyslog",
  };
}

// Arista EOS syslog
export function parseAristaEOSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:arista[.\-]eos|arista[.\-]switch|eos[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:eos_version=|mlag_id=|bgp_peer=|vxlan_vni=|interface=Ethernet)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const iface = line.match(/interface=(\S+)/i)?.[1];
  const bgpPeer = line.match(/bgp_peer=(\S+)/i)?.[1];
  const vni = line.match(/vxlan_vni=(\S+)/i)?.[1];
  const level = /error|fail|down/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "arista-eos", level, category: "network",
    message: `AristaEOS: interface=${iface ?? "?"}${bgpPeer ? ` bgp_peer=${bgpPeer}` : ""}${vni ? ` vni=${vni}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseAristaEOSSyslog",
  };
}

// Juniper EX Series syslog
export function parseJuniperEXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:juniper[.\-]ex|juniper[.\-]switch|ex[.\-]series)\b/i.test(line)) return null;
  if (!/\b(?:junos_version=|rstp_root=|vlan_id=|ae_interface=|interface=ge-)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const iface = line.match(/interface=(\S+)/i)?.[1];
  const vlanId = line.match(/vlan_id=(\S+)/i)?.[1];
  const level = /error|fail|down/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "juniper-ex", level, category: "network",
    message: `JuniperEX: interface=${iface ?? "?"}${vlanId ? ` vlan=${vlanId}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseJuniperEXSyslog",
  };
}

// HPE Aruba syslog
export function parseHPEArubaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:hpe[.\-]aruba|aruba[.\-]nac|aruba[.\-]clearpass|aruba[.\-]ap)\b/i.test(line)) return null;
  if (!/\b(?:aruba_version=|client_mac=|ssid=|auth_method=|radius_server=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const clientMac = line.match(/client_mac=(\S+)/i)?.[1];
  const ssid = line.match(/ssid=(\S+)/i)?.[1];
  const authMethod = line.match(/auth_method=(\S+)/i)?.[1];
  const level = /error|fail|deny/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "hpe-aruba", level, category: "network",
    message: `HPEAruba: client_mac=${clientMac ?? "?"}${ssid ? ` ssid=${ssid}` : ""}${authMethod ? ` auth=${authMethod}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseHPEArubaSyslog",
  };
}

// Extreme Networks syslog
export function parseExtremeNetworksSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:extreme[.\-]networks|extremexos|exos[.\-]agent|extreme[.\-]switch)\b/i.test(line)) return null;
  if (!/\b(?:exos_version=|stacking_slot=|vlan_name=|elsm_state=|port=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const port = line.match(/port=(\S+)/i)?.[1];
  const vlanName = line.match(/vlan_name=(\S+)/i)?.[1];
  const level = /error|fail|down/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "extreme-networks", level, category: "network",
    message: `ExtremeNetworks: port=${port ?? "?"}${vlanName ? ` vlan=${vlanName}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseExtremeNetworksSyslog",
  };
}

// ── Batch 134 — Devo, Exabeam, LogSentinel, AT&T USM, FortiSIEM ──────────────────────────────────

// Devo Security Data Platform syslog
export function parseDevoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:devo[.\-]platform|devo[.\-]relay|devo[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:devo_version=|table_name=|domain=|relay_id=|ingest_rate=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const table = line.match(/table_name=(\S+)/i)?.[1];
  const domain = line.match(/domain=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "devo", level, category: "siem",
    message: `Devo: table=${table ?? "?"}${domain ? ` domain=${domain}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseDevoSyslog",
  };
}

// Exabeam syslog
export function parseExabeamSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:exabeam[.\-]siem|exabeam[.\-]server|exabeam[.\-]collector)\b/i.test(line)) return null;
  if (!/\b(?:exabeam_version=|session_id=|risk_score=|sequence_id=|anomaly_type=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sessionId = line.match(/session_id=(\S+)/i)?.[1];
  const riskScore = line.match(/risk_score=(\S+)/i)?.[1];
  const anomalyType = line.match(/anomaly_type=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn|risk/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "exabeam", level, category: "siem",
    message: `Exabeam: session=${sessionId ?? "?"}${riskScore ? ` risk=${riskScore}` : ""}${anomalyType ? ` anomaly=${anomalyType}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseExabeamSyslog",
  };
}

// LogSentinel SIEM syslog
export function parseLogSentinelSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:logsentinel[.\-]siem|logsentinel[.\-]server|logsentinel[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:logsentinel_version=|actor_id=|action=|application_id=|signature=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const actorId = line.match(/actor_id=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const appId = line.match(/application_id=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "logsentinel", level, category: "siem",
    message: `LogSentinel: actor=${actorId ?? "?"}${action ? ` action=${action}` : ""}${appId ? ` app=${appId}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseLogSentinelSyslog",
  };
}

// AT&T USM Anywhere (AlienVault) syslog
export function parseATTUSMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:att[.\-]usm|alienvault[.\-]usm|usm[.\-]anywhere|otx[.\-]sensor)\b/i.test(line)) return null;
  if (!/\b(?:usm_version=|alarm_id=|event_name=|otx_pulse=|sensor_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const alarmId = line.match(/alarm_id=(\S+)/i)?.[1];
  const eventName = line.match(/event_name=(\S+)/i)?.[1];
  const otxPulse = line.match(/otx_pulse=(\S+)/i)?.[1];
  const level = /error|fail|alarm/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "att-usm", level, category: "siem",
    message: `ATTUSM: alarm=${alarmId ?? "?"}${eventName ? ` event=${eventName}` : ""}${otxPulse ? ` pulse=${otxPulse}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseATTUSMSyslog",
  };
}

// FortiSIEM (Fortinet) syslog
export function parseFortiSIEMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:fortisiem[.\-]server|fortisiem[.\-]collector|fortisiem[.\-]worker)\b/i.test(line)) return null;
  if (!/\b(?:fortisiem_version=|incident_id=|rule_name=|device_group=|phCustId=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const incidentId = line.match(/incident_id=(\S+)/i)?.[1];
  const ruleName = _kvq(line, "rule_name");
  const level = /error|fail|incident/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "fortisiem", level, category: "siem",
    message: `FortiSIEM: incident=${incidentId ?? "?"}${ruleName ? ` rule=${ruleName}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseFortiSIEMSyslog",
  };
}

// ── Batch 133 — Rapid7 InsightVM, Tenable.sc, Qualys VMDR, OpenVAS, Axonius ─────────────────────

// Rapid7 InsightVM syslog
export function parseRapid7InsightVMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:rapid7[.\-]insightvm|insightvm[.\-]agent|rapid7[.\-]nexpose)\b/i.test(line)) return null;
  if (!/\b(?:insightvm_version=|scan_id=|vuln_id=|asset_id=|cvss_score=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const vulnId = line.match(/vuln_id=(\S+)/i)?.[1];
  const cvss = line.match(/cvss_score=(\S+)/i)?.[1];
  const assetId = line.match(/asset_id=(\S+)/i)?.[1];
  const level = /critical|error|fail/i.test(line) ? "error" : /warn|high/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "rapid7-insightvm", level, category: "vulnerability-management",
    message: `Rapid7InsightVM: vuln=${vulnId ?? "?"}${cvss ? ` cvss=${cvss}` : ""}${assetId ? ` asset=${assetId}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseRapid7InsightVMSyslog",
  };
}

// Tenable.sc (SecurityCenter) syslog
export function parseTenableSCSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:tenable[.\-]sc|securitycenter[.\-]agent|tsc[.\-]scanner)\b/i.test(line)) return null;
  if (!/\b(?:tsc_version=|plugin_id=|scan_policy=|repository_id=|severity=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const pluginId = line.match(/plugin_id=(\S+)/i)?.[1];
  const severity = line.match(/severity=(\S+)/i)?.[1];
  const repoId = line.match(/repository_id=(\S+)/i)?.[1];
  const level = /critical|error|fail/i.test(line) ? "error" : /warn|high/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "tenable-sc", level, category: "vulnerability-management",
    message: `TenableSC: plugin=${pluginId ?? "?"}${severity ? ` severity=${severity}` : ""}${repoId ? ` repo=${repoId}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseTenableSCSyslog",
  };
}

// Qualys VMDR syslog
export function parseQualysVMDRSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:qualys[.\-]vmdr|qualys[.\-]agent|qualys[.\-]scanner)\b/i.test(line)) return null;
  if (!/\b(?:qualys_version=|qid=|detection_status=|subscription_id=|cloud_agent=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const qid = line.match(/qid=(\S+)/i)?.[1];
  const detectionStatus = line.match(/detection_status=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "qualys-vmdr", level, category: "vulnerability-management",
    message: `QualysVMDR: qid=${qid ?? "?"}${detectionStatus ? ` status=${detectionStatus}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseQualysVMDRSyslog",
  };
}

// OpenVAS/Greenbone syslog
export function parseOpenVASSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:openvas[.\-]scanner|greenbone[.\-]gvm|gvmd[.\-]server|ospd[.\-]openvas)\b/i.test(line)) return null;
  if (!/\b(?:openvas_version=|nvt_oid=|task_id=|report_id=|threat=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const nvtOid = line.match(/nvt_oid=(\S+)/i)?.[1];
  const threat = line.match(/threat=(\S+)/i)?.[1];
  const taskId = line.match(/task_id=(\S+)/i)?.[1];
  const level = /error|fail|high|critical/i.test(line) ? "error" : /warn|medium/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "openvas", level, category: "vulnerability-management",
    message: `OpenVAS: nvt=${nvtOid ?? "?"}${threat ? ` threat=${threat}` : ""}${taskId ? ` task=${taskId}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseOpenVASSyslog",
  };
}

// Axonius syslog
export function parseAxoniusSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:axonius[.\-]platform|axonius[.\-]adapter|axonius[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:axonius_version=|device_id=|adapter_name=|enforcement_id=|query_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const deviceId = line.match(/device_id=(\S+)/i)?.[1];
  const adapterName = line.match(/adapter_name=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "axonius", level, category: "asset-management",
    message: `Axonius: device=${deviceId ?? "?"}${adapterName ? ` adapter=${adapterName}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseAxoniusSyslog",
  };
}

// ── Batch 132 — Microsoft Intune, Jamf Pro, VMware Workspace ONE, BlackBerry UEM, Ivanti MobileIron

// Microsoft Intune syslog
export function parseMicrosoftIntuneSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:microsoft[.\-]intune|intune[.\-]agent|intune[.\-]mdm)\b/i.test(line)) return null;
  if (!/\b(?:intune_version=|device_id=|compliance_state=|enrollment_type=|policy_name=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const deviceId = line.match(/device_id=(\S+)/i)?.[1];
  const complianceState = line.match(/compliance_state=(\S+)/i)?.[1];
  const policyName = _kvq(line, "policy_name");
  const level = /error|fail|noncompliant/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "microsoft-intune", level, category: "mdm",
    message: `MicrosoftIntune: device=${deviceId ?? "?"}${complianceState ? ` compliance=${complianceState}` : ""}${policyName ? ` policy=${policyName}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseMicrosoftIntuneSyslog",
  };
}

// Jamf Pro syslog
export function parseJamfProSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:jamf[.\-]pro|jamf[.\-]server|jamfpro[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:jamf_version=|computer_id=|policy_id=|checkin_frequency=|mdm_command=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const computerId = line.match(/computer_id=(\S+)/i)?.[1];
  const policyId = line.match(/policy_id=(\S+)/i)?.[1];
  const mdmCommand = line.match(/mdm_command=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "jamf-pro", level, category: "mdm",
    message: `JamfPro: computer=${computerId ?? "?"}${policyId ? ` policy=${policyId}` : ""}${mdmCommand ? ` cmd=${mdmCommand}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseJamfProSyslog",
  };
}

// VMware Workspace ONE (AirWatch) syslog
export function parseVMwareWorkspaceONESyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:vmware[.\-]workspace[.\-]one|airwatch[.\-]agent|workspace[.\-]one[.\-]uem)\b/i.test(line)) return null;
  if (!/\b(?:airwatch_version=|device_uuid=|enrollment_status=|profile_id=|aw_command=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const deviceUuid = line.match(/device_uuid=(\S+)/i)?.[1];
  const enrollmentStatus = line.match(/enrollment_status=(\S+)/i)?.[1];
  const profileId = line.match(/profile_id=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "vmware-workspace-one", level, category: "mdm",
    message: `VMwareWorkspaceONE: device=${deviceUuid ?? "?"}${enrollmentStatus ? ` status=${enrollmentStatus}` : ""}${profileId ? ` profile=${profileId}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseVMwareWorkspaceONESyslog",
  };
}

// BlackBerry UEM syslog
export function parseBlackBerryUEMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:blackberry[.\-]uem|bb[.\-]uem[.\-]server|blackberry[.\-]mdm)\b/i.test(line)) return null;
  if (!/\b(?:uem_version=|device_pin=|activation_type=|container_id=|uem_policy=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const devicePin = line.match(/device_pin=(\S+)/i)?.[1];
  const activationType = line.match(/activation_type=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "blackberry-uem", level, category: "mdm",
    message: `BlackBerryUEM: device_pin=${devicePin ?? "?"}${activationType ? ` activation=${activationType}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseBlackBerryUEMSyslog",
  };
}

// Ivanti MobileIron syslog
export function parseIvantiMobileIronSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:ivanti[.\-]mobileiron|mobileiron[.\-]core|mobileiron[.\-]sentry)\b/i.test(line)) return null;
  if (!/\b(?:mobileiron_version=|device_uuid=|registration_state=|space_id=|mi_command=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const deviceUuid = line.match(/device_uuid=(\S+)/i)?.[1];
  const registrationState = line.match(/registration_state=(\S+)/i)?.[1];
  const spaceId = line.match(/space_id=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "ivanti-mobileiron", level, category: "mdm",
    message: `IvantiMobileIron: device=${deviceUuid ?? "?"}${registrationState ? ` state=${registrationState}` : ""}${spaceId ? ` space=${spaceId}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseIvantiMobileIronSyslog",
  };
}

// ── Batch 131 — Jira SM, Zendesk, Salesforce SC, SAP SolMan, ManageEngine SD ───────────────────

// Jira Service Management syslog
export function parseJiraServiceManagementSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:jira[.\-]service[.\-]management|jira[.\-]sm[.\-]server|jsm[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:jsm_version=|ticket_id=|queue_id=|sla_breach=|request_type=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const ticketId = line.match(/ticket_id=(\S+)/i)?.[1];
  const requestType = line.match(/request_type=(\S+)/i)?.[1];
  const slaBreach = line.match(/sla_breach=(\S+)/i)?.[1];
  const level = /error|fail|breach/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "jira-service-management", level, category: "itsm",
    message: `JiraServiceManagement: ticket=${ticketId ?? "?"}${requestType ? ` type=${requestType}` : ""}${slaBreach ? ` sla_breach=${slaBreach}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseJiraServiceManagementSyslog",
  };
}

// Zendesk syslog
export function parseZendeskSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:zendesk[.\-]server|zendesk[.\-]agent|zendesk[.\-]support)\b/i.test(line)) return null;
  if (!/\b(?:zendesk_version=|ticket_id=|channel=|assignee_id=|satisfaction_rating=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const ticketId = line.match(/ticket_id=(\S+)/i)?.[1];
  const channel = line.match(/channel=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "zendesk", level, category: "itsm",
    message: `Zendesk: ticket=${ticketId ?? "?"}${channel ? ` channel=${channel}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseZendeskSyslog",
  };
}

// Salesforce Service Cloud syslog
export function parseSalesforceServiceCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:salesforce[.\-]service[.\-]cloud|sfdc[.\-]service|salesforce[.\-]crm[.\-]service)\b/i.test(line)) return null;
  if (!/\b(?:sfsc_version=|case_id=|org_id=|record_type=|entitlement_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const caseId = line.match(/case_id=(\S+)/i)?.[1];
  const orgId = line.match(/org_id=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "salesforce-service-cloud", level, category: "itsm",
    message: `SalesforceServiceCloud: case=${caseId ?? "?"}${orgId ? ` org=${orgId}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseSalesforceServiceCloudSyslog",
  };
}

// SAP Solution Manager syslog
export function parseSAPSolutionManagerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:sap[.\-]solution[.\-]manager|sapsolman[.\-]agent|solman[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:solman_version=|system_id=|client_id=|transport_id=|incident_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const systemId = line.match(/system_id=(\S+)/i)?.[1];
  const transportId = line.match(/transport_id=(\S+)/i)?.[1];
  const incidentId = line.match(/incident_id=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "sap-solution-manager", level, category: "itsm",
    message: `SAPSolutionManager: system=${systemId ?? "?"}${transportId ? ` transport=${transportId}` : ""}${incidentId ? ` incident=${incidentId}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseSAPSolutionManagerSyslog",
  };
}

// ManageEngine ServiceDesk Plus syslog
export function parseManageEngineServiceDeskSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:manageengine[.\-]servicedesk|servicedesk[.\-]plus[.\-]server|sdp[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:sdp_version=|request_id=|technician_id=|category_id=|site_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const requestId = line.match(/request_id=(\S+)/i)?.[1];
  const technicianId = line.match(/technician_id=(\S+)/i)?.[1];
  const categoryId = line.match(/category_id=(\S+)/i)?.[1];
  const level = /error|fail/i.test(line) ? "error" : /warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "manageengine-servicedesk", level, category: "itsm",
    message: `ManageEngineServiceDesk: request=${requestId ?? "?"}${technicianId ? ` tech=${technicianId}` : ""}${categoryId ? ` category=${categoryId}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseManageEngineServiceDeskSyslog",
  };
}

// ── Batch 130 — Stamus, Gatewatcher, Awake, Lastline, StellarCyber ───────────────────────────────

// Stamus Networks NDR syslog
export function parseStamusNetworksSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:stamus[.\-]networks|stamus[.\-]ndr|stamus[.\-]probe)\b/i.test(line)) return null;
  if (!/\b(?:stamus_version=|threat_signature=|kill_chain=|proto=|alert\.signature=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sig = line.match(/(?:threat_signature|alert\.signature)=(\S+)/i)?.[1];
  const proto = line.match(/proto=(\S+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "stamus-networks", level, category: "network",
    message: `StamusNDR: sig=${sig ?? "?"} proto=${proto ?? "?"} src=${srcIp ?? "?"} dst=${dstIp ?? "?"}`,
    hostname: host, sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "parseStamusNetworksSyslog",
  };
}

// Gatewatcher NDR syslog
export function parseGatewatcherSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:gatewatcher[.\-]ndr|gcap[.\-]probe|gatewatcher[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:gatewatcher_version=|malcore_score=|retrohunt=|engine=malcore|engine=codebreaker)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const engine = line.match(/engine=(\S+)/i)?.[1];
  const score = line.match(/malcore_score=(\S+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const filename = line.match(/filename=(\S+)/i)?.[1];
  const level = /high|critical/i.test(line) ? "error" : /medium|warn/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts, source: "gatewatcher", level, category: "network",
    message: `Gatewatcher: engine=${engine ?? "?"} score=${score ?? "?"} src=${srcIp ?? "?"}${filename ? ` file=${filename}` : ""}`,
    hostname: host, sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "parseGatewatcherSyslog",
  };
}

// Awake Security (Arista) NDR syslog
export function parseAwakeSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:awake[.\-]security|awake[.\-]ndr|arista[.\-]awake)\b/i.test(line)) return null;
  if (!/\b(?:awake_version=|device_id=|threat_score=|activity_id=|model_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const deviceId = line.match(/device_id=(\S+)/i)?.[1];
  const threatScore = line.match(/threat_score=(\S+)/i)?.[1];
  const activityId = line.match(/activity_id=(\S+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const level = parseFloat(threatScore ?? "0") >= 7 ? "error" : parseFloat(threatScore ?? "0") >= 4 ? "warn" : "info";
  return {
    timestamp: ts, source: "awake-security", level, category: "network",
    message: `AwakeNDR: device=${deviceId ?? "?"} threat_score=${threatScore ?? "?"} activity=${activityId ?? "?"}`,
    hostname: host, sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "parseAwakeSecuritySyslog",
  };
}

// Lastline (VMware) NDR syslog
export function parseLastlineSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:lastline[.\-]ndr|lastline[.\-]analyst|vmware[.\-]lastline)\b/i.test(line)) return null;
  if (!/\b(?:lastline_version=|analysis_score=|task_uuid=|threat_class=|malware_name=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const score = line.match(/analysis_score=(\S+)/i)?.[1];
  const threatClass = line.match(/threat_class=(\S+)/i)?.[1];
  const malwareName = line.match(/malware_name=(\S+)/i)?.[1];
  const taskUuid = line.match(/task_uuid=(\S+)/i)?.[1];
  const level = parseInt(score ?? "0") >= 70 ? "error" : parseInt(score ?? "0") >= 40 ? "warn" : "info";
  return {
    timestamp: ts, source: "lastline", level, category: "network",
    message: `Lastline: score=${score ?? "?"} class=${threatClass ?? "?"} malware=${malwareName ?? "?"} task=${taskUuid ?? "?"}`,
    hostname: host, rawLine: line, parserUsed: "parseLastlineSyslog",
  };
}

// Stellar Cyber Open XDR syslog
export function parseStellarCyberSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:stellar[.\-]cyber|stellarcyber[.\-]xdr|stellar[.\-]xdr)\b/i.test(line)) return null;
  if (!/\b(?:stellar_version=|xdr_event_type=|fidelity=|story_id=|kill_chain_stage=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const eventType = line.match(/xdr_event_type=(\S+)/i)?.[1];
  const fidelity = line.match(/fidelity=(\S+)/i)?.[1];
  const storyId = line.match(/story_id=(\S+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const level = /high|critical/i.test(fidelity ?? "") ? "error" : /medium/i.test(fidelity ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "stellar-cyber", level, category: "network",
    message: `StellarCyber: event=${eventType ?? "?"} fidelity=${fidelity ?? "?"} story=${storyId ?? "?"}`,
    hostname: host, sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "parseStellarCyberSyslog",
  };
}

// ── Batch 129 — Abnormal, Area1, Agari, IRONSCALES, Vade ─────────────────────────────────────────

// Abnormal Security AI email syslog
export function parseAbnormalSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:abnormal[.\-]security|abnormal[.\-]email|abnormalsecurity)\b/i.test(line)) return null;
  if (!/\b(?:abnormal_version=|threat_id=|attack_type=|remediation_status=|sender_ip=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const attackType = line.match(/attack_type=(\S+)/i)?.[1];
  const threatId = line.match(/threat_id=(\S+)/i)?.[1];
  const sender = line.match(/sender_ip=([\d.]+)/i)?.[1];
  const recipient = line.match(/recipient=(\S+)/i)?.[1];
  const level = /malware|ransomware|account_takeover/i.test(attackType ?? "") ? "error" : "warn";
  return {
    timestamp: ts, source: "abnormal-security", level, category: "email",
    message: `AbnormalSecurity: attack=${attackType ?? "?"} threat=${threatId ?? "?"} recipient=${recipient ?? "?"}`,
    hostname: host, sourceIp: safeIp(sender), rawLine: line, parserUsed: "parseAbnormalSecuritySyslog",
  };
}

// Area 1 (Cloudflare Email Security) phishing detection syslog
export function parseArea1EmailSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:area1[.\-]security|area1[.\-]email|cloudflare[.\-]email)\b/i.test(line)) return null;
  if (!/\b(?:area1_version=|disposition=|phish_score=|campaign_id=|final_disposition=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const disposition = line.match(/(?:final_)?disposition=(\S+)/i)?.[1];
  const phishScore = line.match(/phish_score=(\S+)/i)?.[1];
  const campaignId = line.match(/campaign_id=(\S+)/i)?.[1];
  const sender = line.match(/sender=([\w@.\-]+)/i)?.[1];
  const level = /malicious|phish/i.test(disposition ?? "") ? "error" : /suspicious/i.test(disposition ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "area1-email", level, category: "email",
    message: `Area1Email: disposition=${disposition ?? "?"} score=${phishScore ?? "?"} campaign=${campaignId ?? "?"}`,
    hostname: host, rawLine: line, parserUsed: "parseArea1EmailSyslog",
  };
}

// Agari email fraud protection syslog
export function parseAgariEmailSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:agari[.\-]email|agari[.\-]dfp|agari[.\-]dmarc)\b/i.test(line)) return null;
  if (!/\b(?:agari_version=|policy_action=|auth_results=|dmarc_result=|policy_evaluated=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const policyAction = _kvq(line, "policy_action");
  const dmarcResult = line.match(/dmarc_result=(\S+)/i)?.[1];
  const sender = line.match(/sender=([\w@.\-]+)/i)?.[1];
  const fromDomain = line.match(/from_domain=(\S+)/i)?.[1];
  const level = /reject|quarantine/i.test(policyAction ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "agari-email", level, category: "email",
    message: `AgariEmail: action=${policyAction ?? "?"} dmarc=${dmarcResult ?? "?"} domain=${fromDomain ?? "?"}`,
    hostname: host, rawLine: line, parserUsed: "parseAgariEmailSyslog",
  };
}

// IRONSCALES email security syslog
export function parseIronscalesSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:ironscales[.\-]email|ironscales[.\-]server|ironscales)\b/i.test(line)) return null;
  if (!/\b(?:ironscales_version=|incident_id=|simulation_id=|threat_verdict=|mailbox=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const incidentId = line.match(/incident_id=(\S+)/i)?.[1];
  const verdict = line.match(/threat_verdict=(\S+)/i)?.[1];
  const mailbox = line.match(/mailbox=(\S+)/i)?.[1];
  const attackType = line.match(/attack_type=(\S+)/i)?.[1];
  const level = /malicious|attack/i.test(verdict ?? "") ? "error" : /suspicious/i.test(verdict ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "ironscales", level, category: "email",
    message: `IRONSCALES: verdict=${verdict ?? "?"} incident=${incidentId ?? "?"} mailbox=${mailbox ?? "?"}${attackType ? ` type=${attackType}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseIronscalesSyslog",
  };
}

// Vade Secure email AI security syslog
export function parseVadeSecureSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:vade[.\-]secure|vadesecure[.\-]email|vade[.\-]email)\b/i.test(line)) return null;
  if (!/\b(?:vade_version=|filter_verdict=|threat_category=|message_id=|spam_score=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const verdict = line.match(/filter_verdict=(\S+)/i)?.[1];
  const category = line.match(/threat_category=(\S+)/i)?.[1];
  const spamScore = line.match(/spam_score=(\S+)/i)?.[1];
  const sender = line.match(/sender=([\w@.\-]+)/i)?.[1];
  // `action=QUARANTINED` says what Vade DID with the message. It was on the
  // line and read by nothing: the record reported a PHISHING verdict with no
  // disposition, so nothing downstream could tell a quarantined phish from one
  // that was delivered. `sender` was extracted and then discarded too.
  const disposition = line.match(/\baction=(\S+)/i)?.[1];
  const level = /malware|phishing/i.test(category ?? "") ? "error" : /spam|spear/i.test(category ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "vade-secure", level, category: "email",
    message: `VadeSecure: verdict=${verdict ?? "?"} category=${category ?? "?"} score=${spamScore ?? "?"}`
      + (disposition ? ` action=${disposition}` : "")
      + (sender ? ` sender=${sender}` : ""),
    action: disposition,
    hostname: host, rawLine: line, parserUsed: "parseVadeSecureSyslog",
  };
}

// ── Batch 128 — Netskope, ZscalerZIA, McAfeeMVISION, SymantecCloudSOC, MSDefenderCA ────────────

// Netskope CASB/SSE syslog
export function parseNetskopeSSESyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:netskope[.\-]cloud|netskope[.\-]casb|netskope[.\-]sse)\b/i.test(line)) return null;
  if (!/\b(?:netskope_version=|app_session_id=|traffic_type=|dlp_profile=|cloud_app=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const app = line.match(/cloud_app=(\S+)/i)?.[1];
  const trafficType = line.match(/traffic_type=(\S+)/i)?.[1];
  const dlpProfile = line.match(/dlp_profile=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const level = /block|alert/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "netskope", level, category: "cloud",
    message: `Netskope: app=${app ?? "?"} traffic=${trafficType ?? "?"} action=${action ?? "?"}${dlpProfile ? ` dlp=${dlpProfile}` : ""}`,
    hostname: host, user, rawLine: line, parserUsed: "parseNetskopeSSESyslog",
  };
}

// Zscaler ZIA internet access syslog
export function parseZscalerZIASyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Zscaler's actual NSS web feed carries NO product token and uses the flat NSS
  // field names — `urlcategory=`, `urlsupercategory=`, `threatname=`, `appname=`
  // — not the snake_case spellings this parser was written for. So the guards
  // below rejected the real thing, and two labelled corpus records reached the
  // GENERIC key-value parser instead: `source` came out as "kv", the category as
  // "firewall" rather than web security, and `threatname` — the malware family
  // on a blocked record — landed in no field at all.
  //
  // `urlsupercategory` is Zscaler's own field and belongs to no other vendor in
  // this tree; the three-key alternative is there for feeds configured without
  // it. This claims the NSS shape and nothing else.
  const ziaNss = /\burlsupercategory\s*=/i.test(line)
    || (/\burlcategory\s*=/i.test(line) && /\bappname\s*=/i.test(line) && /\bclientip\s*=/i.test(line));
  if (!ziaNss && !/\b(?:zscaler[.\-]zia|zia[.\-]service|zscaler[.\-]internet)\b/i.test(line)) return null;
  if (!ziaNss && !/\b(?:zia_version=|url_category=|cloud_name=|threat_name=|policy_name=|tunneltype=)\b/i.test(line)) return null;
  const kv = (k: string) => line.match(new RegExp(`\\b${k}\\s*=\\s*"([^"]*)"`, "i"))?.[1]
    ?? line.match(new RegExp(`\\b${k}\\s*=\\s*([^\\s,"]+)`, "i"))?.[1];
  const urlCat = kv("url_category") ?? kv("urlcategory");
  // "None" is Zscaler's literal for "no threat", not the name of one.
  const rawThreat = kv("threat_name") ?? kv("threatname");
  const threatName = rawThreat && !/^(none|n\/a|-)$/i.test(rawThreat) ? rawThreat : undefined;
  const action = kv("action");
  const user = kv("user");
  const srcIp = kv("src_ip") ?? kv("clientip");
  const dstIp = kv("serverip") ?? kv("dst_ip");
  const url = kv("url");
  const reason = kv("reason");
  const isBlock = /block|deny|drop|quarantin/i.test(action ?? "");
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const level = isBlock || threatName ? "warn" : "info";
  return {
    timestamp: ts, source: "zscaler-zia", level,
    category: ziaNss ? "web-security" : "network",
    message: ["ZscalerZIA:",
              urlCat ? `category=${urlCat}` : "",
              action ? `action=${action}` : "",
              url ? `url=${url.slice(0, 200)}` : "",
              user ? `user=${user}` : "",
              threatName ? `threat=${threatName}` : "",
              reason && reason !== action ? `reason=${reason}` : "",
             ].filter(Boolean).join(" ").slice(0, 500),
    hostname: host, user: safeUser(user),
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp),
    action: isBlock ? "block" : action ? "allow" : undefined,
    fields: {
      ...(threatName ? { threatName: threatName.slice(0, 128) } : {}),
      ...(urlCat ? { findingType: urlCat.slice(0, 96) } : {}),
      ...(url ? { requestUrl: url.slice(0, 400) } : {}),
      ...(isBlock ? { outcome: "blocked" } : {}),
    },
    rawLine: line, parserUsed: "parseZscalerZIASyslog",
  };
}

// McAfee MVISION Cloud CASB syslog
export function parseMcAfeeMVISIONCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:mcafee[.\-]mvision|mvision[.\-]cloud|mvision[.\-]casb)\b/i.test(line)) return null;
  if (!/\b(?:mvision_version=|policy_id=|dlp_incident_id=|cloud_service=|anomaly_type=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const service = line.match(/cloud_service=(\S+)/i)?.[1];
  const policyId = line.match(/policy_id=(\S+)/i)?.[1];
  const anomalyType = line.match(/anomaly_type=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium|warn/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "mcafee-mvision-cloud", level, category: "cloud",
    message: `MVISIONCloud: service=${service ?? "?"} policy=${policyId ?? "?"}${anomalyType ? ` anomaly=${anomalyType}` : ""}`,
    hostname: host, user, rawLine: line, parserUsed: "parseMcAfeeMVISIONCloudSyslog",
  };
}

// Symantec CloudSOC CASB syslog
export function parseSymantecCloudSOCSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:symantec[.\-]cloudsoc|cloudsoc[.\-]casb|symantec[.\-]casb)\b/i.test(line)) return null;
  if (!/\b(?:cloudsoc_version=|gatelet=|application_id=|threat_id=|audit_event=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const appId = line.match(/application_id=(\S+)/i)?.[1];
  const auditEvent = line.match(/audit_event=(\S+)/i)?.[1];
  const threatId = line.match(/threat_id=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const level = threatId ? "error" : /block|deny/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "symantec-cloudsoc", level, category: "cloud",
    message: `SymantecCloudSOC: app=${appId ?? "?"} event=${auditEvent ?? "?"} action=${action ?? "?"}`,
    hostname: host, user, rawLine: line, parserUsed: "parseSymantecCloudSOCSyslog",
  };
}

// Microsoft Defender for Cloud Apps CASB syslog
export function parseMSDefenderCloudAppsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:defender[.\-]cloud[.\-]apps|mdca[.\-]casb|mcas[.\-]casb)\b/i.test(line)) return null;
  if (!/\b(?:mcas_version=|alert_id=|app_id=|investigation_priority=|policy_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const alertId = line.match(/alert_id=(\S+)/i)?.[1];
  const appId = line.match(/app_id=(\S+)/i)?.[1];
  const policyId = line.match(/policy_id=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "ms-defender-cloud-apps", level, category: "cloud",
    message: `DefenderCloudApps: alert=${alertId ?? "?"} app=${appId ?? "?"} policy=${policyId ?? "?"}`,
    hostname: host, user, rawLine: line, parserUsed: "parseMSDefenderCloudAppsSyslog",
  };
}

// ── Batch 127 — ServiceNowGRC, MetricStream, Archer, LogicGate, OneTrust ─────────────────────────

// ServiceNow GRC risk & compliance syslog
export function parseServiceNowGRCSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:servicenow[.\-]grc|snow[.\-]grc|servicenow[.\-]risk)\b/i.test(line)) return null;
  if (!/\b(?:snow_grc_version=|risk_id=|control_id=|assessment_id=|policy_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const riskId = line.match(/risk_id=(\S+)/i)?.[1];
  const controlId = line.match(/control_id=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const riskLevel = line.match(/risk_level=(\S+)/i)?.[1];
  const level = /high|critical/i.test(riskLevel ?? "") ? "error" : /medium/i.test(riskLevel ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "servicenow-grc", level, category: "compliance",
    message: `ServiceNowGRC: risk=${riskId ?? "?"} control=${controlId ?? "?"} action=${action ?? "?"}`,
    hostname: host, user, rawLine: line, parserUsed: "parseServiceNowGRCSyslog",
  };
}

// MetricStream GRC platform syslog
/** Grade a record that carries BOTH a stated severity and a numeric risk
 *  score. The stated severity wins — a vendor that says "high" has already
 *  made the judgement, and re-deriving it from a score can only disagree.
 *
 *  `scaleMax` matters: Armis scores risk 0-10, and a shared 70/40 threshold
 *  written for a 0-100 scale meant EVERY Armis alert graded `info`, including
 *  a medical device contacting an unknown external host at risk 9.1. The scale
 *  is passed per product rather than guessed. Stump Industries, LLC */
export function _riskLevel(severity: unknown, score: unknown, scaleMax: number): "error" | "warn" | "info" {
  if (typeof severity === "string" && severity) {
    if (/critical|high/i.test(severity)) return "error";
    if (/medium|moderate/i.test(severity)) return "warn";
    if (/low|info/i.test(severity)) return "info";
  }
  const n = Number(score);
  if (!Number.isFinite(n)) return "info";
  return n >= scaleMax * 0.7 ? "error" : n >= scaleMax * 0.4 ? "warn" : "info";
}

export function parseMetricStreamSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:metricstream[.\-]grc|metricstream[.\-]server|metricstream)\b/i.test(line)) return null;
  if (!/\b(?:metricstream_version=|object_id=|workflow_id=|risk_score=|audit_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const objectId = line.match(/object_id=(\S+)/i)?.[1];
  const workflowId = line.match(/workflow_id=(\S+)/i)?.[1];
  const riskScore = line.match(/risk_score=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  // Scale left at 0-100: MetricStream's range is not documented here, so it
  // is not changed on a guess. The stated severity is honoured when present.
  const sevRaw = line.match(/\bseverity[=:]\s*"?([A-Za-z]+)/i)?.[1];
  const level = _riskLevel(sevRaw, riskScore, 100);
  return {
    timestamp: ts, source: "metricstream", level, category: "compliance",
    message: `MetricStream: object=${objectId ?? "?"} workflow=${workflowId ?? "?"} score=${riskScore ?? "?"} action=${action ?? "?"}`,
    hostname: host, user, rawLine: line, parserUsed: "parseMetricStreamSyslog",
  };
}

// Archer (RSA) GRC platform syslog
export function parseArcherGRCSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:rsa[.\-]archer|archer[.\-]grc|archer[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:archer_version=|record_id=|application_id=|workflow_stage=|content_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const recordId = line.match(/record_id=(\S+)/i)?.[1];
  const appId = line.match(/application_id=(\S+)/i)?.[1];
  const workflowStage = line.match(/workflow_stage=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const level = /error|fail/i.test(action ?? "") ? "error" : /escalat|critical/i.test(workflowStage ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "archer-grc", level, category: "compliance",
    message: `ArcherGRC: record=${recordId ?? "?"} app=${appId ?? "?"} stage=${workflowStage ?? "?"}`,
    hostname: host, user, rawLine: line, parserUsed: "parseArcherGRCSyslog",
  };
}

// LogicGate risk cloud platform syslog
export function parseLogicGateSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:logicgate[.\-]risk|logicgate[.\-]server|logicgate)\b/i.test(line)) return null;
  if (!/\b(?:logicgate_version=|process_id=|step_id=|record_id=|workflow_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const processId = line.match(/process_id=(\S+)/i)?.[1];
  const stepId = line.match(/step_id=(\S+)/i)?.[1];
  const recordId = line.match(/record_id=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const level = /error|fail/i.test(action ?? "") ? "error" : "info";
  return {
    timestamp: ts, source: "logicgate", level, category: "compliance",
    message: `LogicGate: process=${processId ?? "?"} step=${stepId ?? "?"} record=${recordId ?? "?"}`,
    hostname: host, user, rawLine: line, parserUsed: "parseLogicGateSyslog",
  };
}

// OneTrust privacy & compliance platform syslog
export function parseOneTrustSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:onetrust[.\-]privacy|onetrust[.\-]server|onetrust)\b/i.test(line)) return null;
  if (!/\b(?:onetrust_version=|assessment_id=|dsr_id=|consent_id=|incident_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const assessmentId = line.match(/assessment_id=(\S+)/i)?.[1];
  const dsrId = line.match(/dsr_id=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const regulation = line.match(/regulation=(\S+)/i)?.[1];
  const level = /breach|incident/i.test(action ?? "") ? "error" : /warning|escalat/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "onetrust", level, category: "compliance",
    message: `OneTrust: assessment=${assessmentId ?? "?"} dsr=${dsrId ?? "?"} action=${action ?? "?"}${regulation ? ` reg=${regulation}` : ""}`,
    hostname: host, user, rawLine: line, parserUsed: "parseOneTrustSyslog",
  };
}

// ── Batch 126 — Dragos, Nozomi, Claroty, Armis, Medigate ─────────────────────────────────────────

// Dragos Platform industrial cybersecurity syslog
export function parseDragosPlatformSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:dragos[.\-]platform|dragos[.\-]server|dragos[.\-]ot)\b/i.test(line)) return null;
  if (!/\b(?:dragos_version=|indicator_id=|threat_group=|asset_id=|detection_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const indicatorId = line.match(/indicator_id=(\S+)/i)?.[1];
  const threatGroup = line.match(/threat_group=(\S+)/i)?.[1];
  const assetId = line.match(/asset_id=(\S+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "dragos", level, category: "ot-security",
    message: `Dragos: indicator=${indicatorId ?? "?"} group=${threatGroup ?? "?"} asset=${assetId ?? "?"}`,
    hostname: host, rawLine: line, parserUsed: "parseDragosPlatformSyslog",
  };
}

// Nozomi Networks OT/ICS syslog
export function parseNozomiNetworksSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:nozomi[.\-]networks|nozomi[.\-]guardian|nozomi[.\-]arc)\b/i.test(line)) return null;
  if (!/\b(?:nozomi_version=|node_id=|protocol=(?:modbus|dnp3|s7|profinet)|alert_id=|ics_event=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const alertId = line.match(/alert_id=(\S+)/i)?.[1];
  const protocol = line.match(/protocol=(\S+)/i)?.[1];
  const nodeId = line.match(/node_id=(\S+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "nozomi-networks", level, category: "ot-security",
    message: `NozomiNetworks: alert=${alertId ?? "?"} protocol=${protocol ?? "?"} node=${nodeId ?? "?"}`,
    hostname: host, sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "parseNozomiNetworksSyslog",
  };
}

// Claroty industrial security platform syslog
export function parseClarotyPlatformSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:claroty[.\-]platform|claroty[.\-]cti|claroty[.\-]edge)\b/i.test(line)) return null;
  if (!/\b(?:claroty_version=|alert_id=|asset_type=(?:plc|hmi|scada|rtu)|network_id=|policy_id=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const alertId = line.match(/alert_id=(\S+)/i)?.[1];
  const assetType = line.match(/asset_type=(\S+)/i)?.[1];
  const networkId = line.match(/network_id=(\S+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "claroty", level, category: "ot-security",
    message: `Claroty: alert=${alertId ?? "?"} asset_type=${assetType ?? "?"} network=${networkId ?? "?"}`,
    hostname: host, sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "parseClarotyPlatformSyslog",
  };
}

// Armis asset intelligence & IoT syslog
export function parseArmisPlatformSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:armis[.\-]platform|armis[.\-]centrix|armis[.\-]agentless)\b/i.test(line)) return null;
  if (!/\b(?:armis_version=|device_id=|alert_id=|risk_score=|activity_uuid=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const deviceId = line.match(/device_id=(\S+)/i)?.[1];
  const alertId = line.match(/alert_id=(\S+)/i)?.[1];
  const riskScore = line.match(/risk_score=(\S+)/i)?.[1];
  const deviceType = line.match(/device_type=(\S+)/i)?.[1];
  // Armis scores risk on a 0-10 scale, so a 70/40 threshold could never be
  // reached and every alert graded info. The record's own severity wins.
  const sevRaw = line.match(/\bseverity[=:]\s*"?([A-Za-z]+)/i)?.[1];
  const level = _riskLevel(sevRaw, riskScore, 10);
  return {
    timestamp: ts, source: "armis", level, category: "ot-security",
    message: `Armis: device=${deviceId ?? "?"} alert=${alertId ?? "?"} risk=${riskScore ?? "?"}${deviceType ? ` type=${deviceType}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseArmisPlatformSyslog",
  };
}

// Medigate (Claroty Health) medical IoT syslog
export function parseMedigateHealthSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:medigate[.\-]health|medigate[.\-]platform|claroty[.\-]health)\b/i.test(line)) return null;
  if (!/\b(?:medigate_version=|device_id=|alert_id=|phi_risk=|medical_device_type=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const deviceId = line.match(/device_id=(\S+)/i)?.[1];
  const alertId = line.match(/alert_id=(\S+)/i)?.[1];
  const phiRisk = line.match(/phi_risk=(\S+)/i)?.[1];
  const deviceType = line.match(/medical_device_type=(\S+)/i)?.[1];
  const level = /high|critical/i.test(phiRisk ?? "") ? "error" : /medium/i.test(phiRisk ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "medigate", level, category: "ot-security",
    message: `Medigate: device=${deviceId ?? "?"} alert=${alertId ?? "?"} phi_risk=${phiRisk ?? "?"}${deviceType ? ` type=${deviceType}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseMedigateHealthSyslog",
  };
}

// ── Batch 125 — Consul, Puppet, Chef, SysAid, HaloITSM ──────────────────────────────────────────

// HashiCorp Consul service mesh security syslog
//   consul-server: event=acl.login token=tok-abc123 accessor=acc-abc123 ip=10.1.2.3 status=success consul_version=1.18.0
export function parseConsulAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:consul[.\-]server|consul[.\-]agent|consul[.\-]audit)\b/i.test(line)) return null;
  if (!/\b(?:consul_version=|event=acl\.login|event=acl\.policy|event=acl\.token|token=tok-|accessor=acc-)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const event = line.match(/event=(\S+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const status = line.match(/status=(\w+)/i)?.[1];
  const token = line.match(/token=(\S+)/i)?.[1];
  const level = status === "error" || event?.includes("delete") ? "warn" : "info";
  return {
    timestamp: ts, source: "consul", level, category: "cloud",
    message: `Consul: event=${event ?? "?"}${token ? ` token=${token}` : ""}${ip ? ` ip=${ip}` : ""} status=${status ?? "?"}`,
    sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseConsulAuditSyslog",
  };
}

// Puppet agent audit syslog
//   puppet-agent: node=webserver-01 catalog_version=1234 resources_changed=3 resources_failed=1 environment=production puppet_version=7.30.0
export function parsePuppetAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:puppet[.\-]agent|puppet[.\-]server|puppet[.\-]master)\b/i.test(line)) return null;
  if (!/\b(?:puppet_version=|catalog_version=|resources_changed=|resources_failed=|environment=production|environment=staging)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const node = line.match(/node=(\S+)/i)?.[1];
  const failed = line.match(/resources_failed=(\d+)/i)?.[1];
  const changed = line.match(/resources_changed=(\d+)/i)?.[1];
  const env = line.match(/environment=(\S+)/i)?.[1];
  const level = Number(failed) > 0 ? "warn" : "info";
  return {
    timestamp: ts, source: "puppet", level, category: "config-management",
    message: `Puppet: node=${node ?? host} env=${env ?? "?"} changed=${changed ?? 0} failed=${failed ?? 0}`,
    hostname: node ?? host, rawLine: line, parserUsed: "parsePuppetAuditSyslog",
  };
}

// Chef Infra client audit syslog
//   chef-client: node=dbserver-01 run_status=failed resources_updated=5 cookbook=security-hardening chef_version=18.4.12 environment=production
export function parseChefAuditSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:chef[.\-]client|chef[.\-]server|chef[.\-]infra[.\-]client)\b/i.test(line)) return null;
  if (!/\b(?:chef_version=|run_status=|resources_updated=|cookbook=|node=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const node = line.match(/node=(\S+)/i)?.[1];
  const runStatus = line.match(/run_status=(\w+)/i)?.[1];
  const updated = line.match(/resources_updated=(\d+)/i)?.[1];
  const cookbook = line.match(/cookbook=(\S+)/i)?.[1];
  const level = runStatus === "failed" ? "error" : "info";
  return {
    timestamp: ts, source: "chef", level, category: "config-management",
    message: `Chef: node=${node ?? host} run_status=${runStatus ?? "?"}${updated ? ` resources_updated=${updated}` : ""}${cookbook ? ` cookbook=${cookbook}` : ""}`,
    hostname: node ?? host, rawLine: line, parserUsed: "parseChefAuditSyslog",
  };
}

// SysAid ITSM syslog
//   sysaid-server: user=alice action=incident_create ticket=INC-20241 category=Security priority=High ip=10.1.2.3 sysaid_version=23.2.0
export function parseSysAidSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:sysaid[.\-]server|sysaid[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:sysaid_version=|action=incident_create|action=change_approve|action=user_login|ticket=INC-|ticket=CHG-)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const ticket = line.match(/ticket=(\S+)/i)?.[1];
  const priority = line.match(/priority=(\w+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = priority === "Critical" || priority === "High" ? "warn" : "info";
  return {
    timestamp: ts, source: "sysaid", level, category: "itsm",
    message: `SysAid: user=${user ?? "?"} action=${action ?? "?"}${ticket ? ` ticket=${ticket}` : ""}${priority ? ` priority=${priority}` : ""}${ip ? ` ip=${ip}` : ""}`,
    user, sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseSysAidSyslog",
  };
}

// HaloITSM syslog
//   haloitsm-server: user=bob@corp.com action=ticket_escalated ticket=TKT-4521 team=SecurityOps priority=P1 halo_version=2.155.0
export function parseHaloITSMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:haloitsm[.\-]server|haloitsm[.\-]agent|halo[.\-]itsm)\b/i.test(line)) return null;
  if (!/\b(?:halo_version=|action=ticket_escalated|action=ticket_created|action=user_login|ticket=TKT-)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const ticket = line.match(/ticket=(\S+)/i)?.[1];
  const priority = line.match(/priority=(\S+)/i)?.[1];
  const level = priority === "P1" || priority === "P2" ? "warn" : "info";
  return {
    timestamp: ts, source: "haloitsm", level, category: "itsm",
    message: `HaloITSM: user=${user ?? "?"} action=${action ?? "?"}${ticket ? ` ticket=${ticket}` : ""}${priority ? ` priority=${priority}` : ""}`,
    user, hostname: host, rawLine: line, parserUsed: "parseHaloITSMSyslog",
  };
}

// ── Batch 124 — Freshdesk, Intercom, Freshservice extended, Ivanti ITSM, Matrix42 ──────────────

// Freshdesk customer support syslog
//   freshdesk-agent: user=alice@corp.com action=ticket_export tickets=1200 ip=203.0.113.42 freshdesk_version=2024.1
export function parseFreshdeskSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:freshdesk[.\-]agent|freshdesk[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:freshdesk_version=|action=ticket_export|action=agent_login|action=ticket_deleted|tickets=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const tickets = line.match(/tickets=(\d+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = action === "ticket_export" && Number(tickets) > 500 ? "warn" : "info";
  return {
    timestamp: ts, source: "freshdesk", level, category: "itsm",
    message: `Freshdesk: user=${user ?? "?"} action=${action ?? "?"}${tickets ? ` tickets=${tickets}` : ""}${ip ? ` ip=${ip}` : ""}`,
    user, sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseFreshdeskSyslog",
  };
}

// Intercom customer engagement syslog
//   intercom-audit: user=bob@corp.com action=user_data_export workspace=Corp records=2500 ip=10.1.2.3 intercom_version=2024.1
export function parseIntercomSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:intercom[.\-]audit|intercom[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:intercom_version=|action=user_data_export|action=admin_login|action=conversation_export|workspace=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const workspace = line.match(/workspace=(\S+)/i)?.[1];
  const records = line.match(/records=(\d+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = action?.includes("export") || Number(records) > 1000 ? "warn" : "info";
  return {
    timestamp: ts, source: "intercom", level, category: "application",
    message: `Intercom: user=${user ?? "?"} workspace=${workspace ?? "?"} action=${action ?? "?"}${records ? ` records=${records}` : ""}${ip ? ` ip=${ip}` : ""}`,
    user, sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseIntercomSyslog",
  };
}

// Ivanti ITSM (formerly Cherwell) syslog
//   ivanti-itsm: user=alice action=change_approve change_id=CHG-20451 risk=High ip=10.1.2.3 ivanti_itsm_version=2024.2
export function parseIvantiITSMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:ivanti[.\-]itsm|ivanti[.\-]service[.\-]manager|ivanti[.\-]cherwell)\b/i.test(line)) return null;
  if (!/\b(?:ivanti_itsm_version=|action=change_approve|action=incident_create|change_id=CHG-|risk=High|risk=Critical)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const changeId = line.match(/change_id=(\S+)/i)?.[1];
  const risk = line.match(/risk=(\w+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = risk === "High" || risk === "Critical" ? "warn" : "info";
  return {
    timestamp: ts, source: "ivanti-itsm", level, category: "itsm",
    message: `Ivanti ITSM: user=${user ?? "?"} action=${action ?? "?"}${changeId ? ` change=${changeId}` : ""}${risk ? ` risk=${risk}` : ""}${ip ? ` ip=${ip}` : ""}`,
    user, sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseIvantiITSMSyslog",
  };
}

// Matrix42 workspace management syslog
//   matrix42-server: user=admin action=software_install package=TeamViewer version=15.x device=laptop-07 matrix42_version=10.4.0
export function parseMatrix42Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:matrix42[.\-]server|matrix42[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:matrix42_version=|action=software_install|action=device_quarantine|action=policy_change|package=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const pkg = line.match(/package=(\S+)/i)?.[1];
  const device = line.match(/device=(\S+)/i)?.[1];
  const level = action === "device_quarantine" || action === "software_install" ? "warn" : "info";
  return {
    timestamp: ts, source: "matrix42", level, category: "endpoint",
    message: `Matrix42: user=${user ?? "?"} action=${action ?? "?"}${pkg ? ` package=${pkg}` : ""}${device ? ` device=${device}` : ""}`,
    user, hostname: device ?? host, rawLine: line, parserUsed: "parseMatrix42Syslog",
  };
}

// ── Batch 123 — Asterisk PBX, FreeSWITCH, Kamailio, Twilio, Vonage ─────────────────────────────

// Asterisk PBX security syslog
//   asterisk-pbx: event=FAILED_CALL src=203.0.113.42 exten=1000 channel=SIP/anonymous proto=SIP reason=UNAUTHORIZED asterisk_version=20.6.0
export function parseAsteriskSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:asterisk[.\-]pbx|asterisk[.\-]server|asterisk[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:asterisk_version=|event=FAILED_CALL|event=INVALID_PASSWORD|event=REJECTED|proto=SIP|exten=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const event = line.match(/event=(\S+)/i)?.[1];
  const src = line.match(/src=([\d.]+)/i)?.[1];
  const exten = line.match(/exten=(\S+)/i)?.[1];
  const proto = line.match(/proto=(\S+)/i)?.[1];
  const reason = line.match(/reason=(\S+)/i)?.[1];
  const level = event === "FAILED_CALL" || event === "INVALID_PASSWORD" ? "warn" : "info";
  return {
    timestamp: ts, source: "asterisk-pbx", level, category: "voip",
    message: `Asterisk: event=${event ?? "?"} proto=${proto ?? "SIP"}${src ? ` src=${src}` : ""}${exten ? ` exten=${exten}` : ""}${reason ? ` reason=${reason}` : ""}`,
    sourceIp: safeIp(src), hostname: host, rawLine: line, parserUsed: "parseAsteriskSyslog",
  };
}

// FreeSWITCH syslog
//   freeswitch-server: event=SECURITY_EVENT src=203.0.113.42 type=INVALID_PASSWORD user=bob realm=pbx.corp.com freeswitch_version=1.10.11
export function parseFreeSWITCHSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:freeswitch[.\-]server|freeswitch[.\-]agent|freeswitch[.\-]mod)\b/i.test(line)) return null;
  if (!/\b(?:freeswitch_version=|event=SECURITY_EVENT|event=CHANNEL_CREATE|event=CHANNEL_HANGUP|type=INVALID_PASSWORD|realm=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const event = line.match(/event=(\S+)/i)?.[1];
  const src = line.match(/src=([\d.]+)/i)?.[1];
  const type = line.match(/type=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const realm = line.match(/realm=(\S+)/i)?.[1];
  const level = event === "SECURITY_EVENT" || type === "INVALID_PASSWORD" ? "warn" : "info";
  return {
    timestamp: ts, source: "freeswitch", level, category: "voip",
    message: `FreeSWITCH: event=${event ?? "?"} type=${type ?? "?"}${src ? ` src=${src}` : ""}${user ? ` user=${user}` : ""}${realm ? ` realm=${realm}` : ""}`,
    user, sourceIp: safeIp(src), hostname: host, rawLine: line, parserUsed: "parseFreeSWITCHSyslog",
  };
}

// Kamailio SIP proxy syslog
//   kamailio-proxy: method=REGISTER src=203.0.113.42 from=sip:bob@corp.com to=sip:bob@corp.com status=401 reason=Unauthorized kamailio_version=5.7.0
export function parseKamailioSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:kamailio[.\-]proxy|kamailio[.\-]server|kamailio[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:kamailio_version=|method=REGISTER|method=INVITE|method=BYE|status=401|status=403|from=sip:|to=sip:)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const method = line.match(/method=(\w+)/i)?.[1];
  const src = line.match(/src=([\d.]+)/i)?.[1];
  const from = line.match(/from=sip:(\S+)/i)?.[1];
  const status = line.match(/status=(\d+)/i)?.[1];
  const reason = line.match(/reason=(\S+)/i)?.[1];
  const level = Number(status) === 401 || Number(status) === 403 ? "warn" : "info";
  return {
    timestamp: ts, source: "kamailio", level, category: "voip",
    message: `Kamailio: method=${method ?? "?"} status=${status ?? "?"}${src ? ` src=${src}` : ""}${from ? ` from=${from}` : ""}${reason ? ` reason=${reason}` : ""}`,
    sourceIp: safeIp(src), hostname: host, rawLine: line, parserUsed: "parseKamailioSyslog",
  };
}

// Twilio API syslog
//   twilio-api: account=ACabc123 resource=calls method=POST status=400 error_code=21215 ip=10.1.2.3 twilio_version=2024-01
export function parseTwilioSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:twilio[.\-]api|twilio[.\-]agent|twilio[.\-]webhook)\b/i.test(line)) return null;
  if (!/\b(?:twilio_version=|account=AC|resource=calls|resource=messages|error_code=|status=4)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const account = line.match(/account=(AC\S+)/i)?.[1];
  const resource = _kvq(line, "resource");
  const status = line.match(/status=(\d+)/i)?.[1];
  const errorCode = line.match(/error_code=(\d+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = Number(status) >= 400 ? "warn" : "info";
  return {
    timestamp: ts, source: "twilio", level, category: "cloud",
    message: `Twilio: account=${account ?? "?"} resource=${resource ?? "?"} status=${status ?? "?"}${errorCode ? ` error_code=${errorCode}` : ""}${ip ? ` ip=${ip}` : ""}`,
    sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseTwilioSyslog",
  };
}

// Vonage (Nexmo) Communications API syslog
//   vonage-api: account=abc123key resource=sms from=15551234567 to=15559876543 status=failed error=InvalidNumber vonage_version=v2
export function parseVonageSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:vonage[.\-]api|nexmo[.\-]api|vonage[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:vonage_version=|resource=sms|resource=voice|status=failed|from=1555|error=InvalidNumber)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const account = line.match(/account=(\S+)/i)?.[1];
  const resource = _kvq(line, "resource");
  const status = line.match(/status=(\w+)/i)?.[1];
  const from = line.match(/from=(\S+)/i)?.[1];
  const error = line.match(/error=(\S+)/i)?.[1];
  const level = status === "failed" ? "warn" : "info";
  return {
    timestamp: ts, source: "vonage", level, category: "cloud",
    message: `Vonage: account=${account ?? "?"} resource=${resource ?? "?"} status=${status ?? "?"}${from ? ` from=${from}` : ""}${error ? ` error=${error}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseVonageSyslog",
  };
}

// ── Batch 122 — Mattermost, Notion, Trello, Asana, HubSpot ──────────────────────────────────────

// Mattermost audit syslog
//   mattermost-server: user=alice team=security-ops channel=alerts action=post_message ip=10.1.2.3 mattermost_version=9.4.0
export function parseMattermostSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:mattermost[.\-]server|mattermost[.\-]audit|mm[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:mattermost_version=|team=|action=post_message|action=login|action=logout|action=channel_deleted|channel=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const team = line.match(/team=(\S+)/i)?.[1];
  const channel = line.match(/channel=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = action === "channel_deleted" || action === "team_member_removed" ? "warn" : "info";
  return {
    timestamp: ts, source: "mattermost", level, category: "application",
    message: `Mattermost: user=${user ?? "?"} action=${action ?? "?"}${team ? ` team=${team}` : ""}${channel ? ` channel=${channel}` : ""}${ip ? ` ip=${ip}` : ""}`,
    user, sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseMattermostSyslog",
  };
}

// Notion audit syslog
//   notion-audit: user=bob@corp.com workspace=Corp action=page_exported page=Sensitive_Report ip=203.0.113.42 notion_version=2024.1
export function parseNotionSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:notion[.\-]audit|notion[.\-]agent|notion[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:notion_version=|workspace=|action=page_exported|action=page_deleted|action=member_removed|action=page_shared)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const workspace = line.match(/workspace=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const page = line.match(/page=(\S+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = action === "page_exported" || action === "page_deleted" || action === "member_removed" ? "warn" : "info";
  return {
    timestamp: ts, source: "notion", level, category: "application",
    message: `Notion: user=${user ?? "?"} workspace=${workspace ?? "?"} action=${action ?? "?"}${page ? ` page=${page}` : ""}${ip ? ` ip=${ip}` : ""}`,
    user, sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseNotionSyslog",
  };
}

// Trello audit syslog
//   trello-audit: user=alice@corp.com board=Security-Roadmap action=addMemberToBoard ip=10.1.2.3 trello_version=2024.1
export function parseTrelloSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:trello[.\-]audit|trello[.\-]agent|atlassian[.\-]trello)\b/i.test(line)) return null;
  if (!/\b(?:trello_version=|board=|action=addMemberToBoard|action=deleteCard|action=removeMemberFromBoard|action=makeAdminOfBoard)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const board = line.match(/board=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = action === "makeAdminOfBoard" || action === "removeMemberFromBoard" ? "warn" : "info";
  return {
    timestamp: ts, source: "trello", level, category: "application",
    message: `Trello: user=${user ?? "?"} board=${board ?? "?"} action=${action ?? "?"}${ip ? ` ip=${ip}` : ""}`,
    user, sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseTrelloSyslog",
  };
}

// Asana audit syslog
//   asana-audit: user=bob@corp.com workspace=Corp event=task_deleted task=Incident-Response-Checklist ip=10.1.2.3 asana_version=2024.1
export function parseAsanaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:asana[.\-]audit|asana[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:asana_version=|workspace=|event=task_deleted|event=project_deleted|event=member_removed|event=workspace_export)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const workspace = line.match(/workspace=(\S+)/i)?.[1];
  const event = line.match(/event=(\S+)/i)?.[1];
  const task = line.match(/task=(\S+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = event === "task_deleted" || event === "workspace_export" || event === "member_removed" ? "warn" : "info";
  return {
    timestamp: ts, source: "asana", level, category: "application",
    message: `Asana: user=${user ?? "?"} workspace=${workspace ?? "?"} event=${event ?? "?"}${task ? ` task=${task}` : ""}${ip ? ` ip=${ip}` : ""}`,
    user, sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseAsanaSyslog",
  };
}

// HubSpot CRM audit syslog
//   hubspot-audit: user=alice@corp.com portal=corp-crm action=contact_export records=5000 ip=10.1.2.3 hubspot_version=2024.1
export function parseHubspotSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:hubspot[.\-]audit|hubspot[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:hubspot_version=|portal=|action=contact_export|action=deal_deleted|action=user_removed|records=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const portal = line.match(/portal=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const records = line.match(/records=(\d+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = action === "contact_export" || Number(records) > 1000 ? "warn" : "info";
  return {
    timestamp: ts, source: "hubspot", level, category: "application",
    message: `HubSpot: user=${user ?? "?"} portal=${portal ?? "?"} action=${action ?? "?"}${records ? ` records=${records}` : ""}${ip ? ` ip=${ip}` : ""}`,
    user, sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseHubspotSyslog",
  };
}

// ── Batch 121 — Azure Container Registry, Azure Monitor, GCP Pub/Sub, GCP Dataflow, GCP Spanner ──

// Azure Container Registry syslog
//   azure-container-registry: registry=corpacr01 repo=exsiem/server tag=v1.2.3 action=push user=ci-svc@corp.onmicrosoft.com acr_version=2024-01 status=success
export function parseAzureContainerRegistrySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:azure[.\-]container[.\-]registry|azure[.\-]acr|acr[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:acr_version=|registry=|repo=|action=push|action=pull|action=delete|status=success|status=failed)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const registry = line.match(/registry=(\S+)/i)?.[1];
  const repo = line.match(/repo=(\S+)/i)?.[1];
  const tag = line.match(/tag=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const status = line.match(/status=(\w+)/i)?.[1];
  const level = action === "delete" || status === "failed" ? "warn" : "info";
  return {
    timestamp: ts, source: "azure-container-registry", level, category: "cloud",
    message: `Azure ACR: registry=${registry ?? "?"} repo=${repo ?? "?"}${tag ? `:${tag}` : ""} action=${action ?? "?"} status=${status ?? "?"}${user ? ` user=${user}` : ""}`,
    user, hostname: host, rawLine: line, parserUsed: "parseAzureContainerRegistrySyslog",
  };
}

// Azure Monitor alert syslog
//   azure-monitor: alert=High_CPU resource=vm-prod-01 condition="CPU > 90%" fired_at=2024-03-15T10:23:44Z severity=2 monitor_version=2024-01
export function parseAzureMonitorSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:azure[.\-]monitor|azure[.\-]alertmanager|azmon[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:monitor_version=|alert=|resource=|condition=|severity=|fired_at=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const alert = line.match(/alert=(\S+)/i)?.[1];
  const resource = _kvq(line, "resource");
  const condition = line.match(/condition="([^"]+)"/i)?.[1] ?? line.match(/condition=(\S+)/i)?.[1];
  const severity = line.match(/severity=(\d+)/i)?.[1];
  const level = Number(severity) <= 2 ? "error" : Number(severity) <= 3 ? "warn" : "info";
  return {
    timestamp: ts, source: "azure-monitor", level, category: "monitoring",
    message: `Azure Monitor: alert=${alert ?? "?"} resource=${resource ?? "?"}${condition ? ` condition="${condition}"` : ""} severity=${severity ?? "?"}`,
    hostname: host, rawLine: line, parserUsed: "parseAzureMonitorSyslog",
  };
}

// GCP Pub/Sub syslog
//   gcp-pubsub: project=corp-prod-01 topic=security-events subscription=siem-sub message_id=msg-abc123 status=ack pubsub_version=v1
export function parseGCPPubSubSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:gcp[.\-]pubsub|gcp[.\-]pub[.\-]sub|googlecloud[.\-]pubsub)\b/i.test(line)) return null;
  if (!/\b(?:pubsub_version=|topic=|subscription=|message_id=msg-|status=ack|status=nack)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const project = line.match(/project=(\S+)/i)?.[1];
  const topic = line.match(/topic=(\S+)/i)?.[1];
  const sub = line.match(/subscription=(\S+)/i)?.[1];
  const msgId = _kvq(line, "message_id");
  const status = line.match(/status=(\w+)/i)?.[1];
  const level = status === "nack" ? "warn" : "info";
  return {
    timestamp: ts, source: "gcp-pubsub", level, category: "cloud",
    message: `GCP Pub/Sub: project=${project ?? "?"} topic=${topic ?? "?"} sub=${sub ?? "?"}${msgId ? ` msg=${msgId}` : ""} status=${status ?? "?"}`,
    hostname: host, rawLine: line, parserUsed: "parseGCPPubSubSyslog",
  };
}

// GCP Dataflow syslog
//   gcp-dataflow: project=corp-prod-01 job=df-etl-security-events state=JOB_STATE_FAILED error="Out of quota" dataflow_version=2.55.0 region=us-central1
export function parseGCPDataflowSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:gcp[.\-]dataflow|googlecloud[.\-]dataflow|dataflow[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:dataflow_version=|job=|state=JOB_STATE_FAILED|state=JOB_STATE_DONE|state=JOB_STATE_RUNNING)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const project = line.match(/project=(\S+)/i)?.[1];
  const job = line.match(/job=(\S+)/i)?.[1];
  const state = line.match(/state=(JOB_STATE_\w+)/i)?.[1];
  const error = line.match(/error="([^"]+)"/i)?.[1] ?? line.match(/error=(\S+)/i)?.[1];
  const level = state === "JOB_STATE_FAILED" ? "error" : "info";
  return {
    timestamp: ts, source: "gcp-dataflow", level, category: "cloud",
    message: `GCP Dataflow: project=${project ?? "?"} job=${job ?? "?"} state=${state ?? "?"}${error ? ` error=${error}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseGCPDataflowSyslog",
  };
}

// GCP Spanner audit syslog
//   gcp-spanner: project=corp-prod-01 instance=corp-spanner-01 db=appdb user=svc@corp.iam.gserviceaccount.com method=spanner.databases.read spanner_version=v1
export function parseGCPSpannerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:gcp[.\-]spanner|googlecloud[.\-]spanner|spanner[.\-]audit)\b/i.test(line)) return null;
  if (!/\b(?:spanner_version=|instance=|method=spanner|db=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const project = line.match(/project=(\S+)/i)?.[1];
  const instance = line.match(/instance=(\S+)/i)?.[1];
  const db = line.match(/db=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const method = line.match(/method=(\S+)/i)?.[1];
  const level = method?.includes("delete") || method?.includes("drop") ? "warn" : "info";
  return {
    timestamp: ts, source: "gcp-spanner", level, category: "database",
    message: `GCP Spanner: project=${project ?? "?"} instance=${instance ?? "?"} db=${db ?? "?"} user=${user ?? "?"} method=${method ?? "?"}`,
    user, hostname: host, rawLine: line, parserUsed: "parseGCPSpannerSyslog",
  };
}

// ── Batch 120 — AWS Glue, AWS ElastiCache, AWS SNS, AWS SQS, AWS Kinesis ─────────────────────────

// AWS Glue ETL job syslog
//   aws-glue: job=etl-customer-sync run=jr_abc123 state=FAILED error="Exceeded memory limit" glue_version=4.0 duration_s=1245
export function parseAWSGlueSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]glue|glue[.\-]job[.\-]log|aws[.\-]glue[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:glue_version=|job=|run=jr_|state=FAILED|state=SUCCEEDED|state=RUNNING|error=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const job = line.match(/job=(\S+)/i)?.[1];
  const run = line.match(/run=(jr_\S+)/i)?.[1];
  const state = line.match(/state=(\w+)/i)?.[1];
  const error = line.match(/error="([^"]+)"/i)?.[1] ?? line.match(/error=(\S+)/i)?.[1];
  const duration = line.match(/duration_s=(\d+)/i)?.[1];
  const level = state === "FAILED" ? "error" : state === "RUNNING" ? "info" : "info";
  return {
    timestamp: ts, source: "aws-glue", level, category: "cloud",
    message: `AWS Glue: job=${job ?? "?"}${run ? ` run=${run}` : ""} state=${state ?? "?"}${duration ? ` duration=${duration}s` : ""}${error ? ` error=${error}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseAWSGlueSyslog",
  };
}

// AWS ElastiCache syslog
//   aws-elasticache: cluster=cache-prod-01 node=cache-prod-01-0001-001 event=FailoverComplete engine=redis version=7.0.7 elasticache_version=2024.1
export function parseAWSElastiCacheSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]elasticache|elasticache[.\-]agent|aws[.\-]elasticache[.\-]log)\b/i.test(line)) return null;
  if (!/\b(?:elasticache_version=|cluster=|event=FailoverComplete|event=NodeReplacement|event=SlowLog|engine=redis|engine=memcached)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const cluster = line.match(/cluster=(\S+)/i)?.[1];
  const node = line.match(/node=(\S+)/i)?.[1];
  const event = line.match(/event=(\S+)/i)?.[1];
  const engine = line.match(/engine=(\S+)/i)?.[1];
  const level = event === "FailoverComplete" || event === "NodeReplacement" ? "warn" : "info";
  return {
    timestamp: ts, source: "aws-elasticache", level, category: "cloud",
    message: `AWS ElastiCache: cluster=${cluster ?? "?"} engine=${engine ?? "?"} event=${event ?? "?"}${node ? ` node=${node}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseAWSElastiCacheSyslog",
  };
}

// AWS SNS notification syslog
//   aws-sns: topic=SecurityAlerts message_id=msg-abc123 status=Delivered endpoint=https://webhook.corp.com protocol=https sns_version=2024.1
export function parseAWSSNSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]sns|sns[.\-]agent|aws[.\-]sns[.\-]log)\b/i.test(line)) return null;
  if (!/\b(?:sns_version=|topic=|message_id=msg-|status=Delivered|status=Failed|protocol=https|protocol=sqs)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const topic = line.match(/topic=(\S+)/i)?.[1];
  const msgId = _kvq(line, "message_id");
  const status = line.match(/status=(\w+)/i)?.[1];
  const proto = line.match(/protocol=(\S+)/i)?.[1];
  const level = status === "Failed" ? "error" : "info";
  return {
    timestamp: ts, source: "aws-sns", level, category: "cloud",
    message: `AWS SNS: topic=${topic ?? "?"} status=${status ?? "?"}${msgId ? ` msg=${msgId}` : ""}${proto ? ` protocol=${proto}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseAWSSNSSyslog",
  };
}

// AWS SQS syslog
//   aws-sqs: queue=security-events-dlq sender=arn:aws:iam::123456789012:role/SecurityRole messages=47 oldest_age_s=86400 sqs_version=2024.1
export function parseAWSSQSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]sqs|sqs[.\-]agent|aws[.\-]sqs[.\-]log)\b/i.test(line)) return null;
  if (!/\b(?:sqs_version=|queue=|sender=arn:|messages=|oldest_age_s=|ApproximateNumberOfMessagesNotVisible=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const queue = line.match(/queue=(\S+)/i)?.[1];
  const messages = line.match(/messages=(\d+)/i)?.[1];
  const oldestAge = line.match(/oldest_age_s=(\d+)/i)?.[1];
  const level = Number(oldestAge) > 3600 ? "warn" : "info";
  return {
    timestamp: ts, source: "aws-sqs", level, category: "cloud",
    message: `AWS SQS: queue=${queue ?? "?"}${messages ? ` messages=${messages}` : ""}${oldestAge ? ` oldest=${oldestAge}s` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseAWSSQSSyslog",
  };
}

// AWS Kinesis Data Streams syslog
//   aws-kinesis: stream=security-events shard=shardId-000000000001 iterator_age_ms=45000 status=ThrottlingException kinesis_version=2024.1
export function parseAWSKinesisSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]kinesis|kinesis[.\-]agent|aws[.\-]kinesis[.\-]log)\b/i.test(line)) return null;
  if (!/\b(?:kinesis_version=|stream=|shard=shardId|iterator_age_ms=|status=ThrottlingException|status=ProvisionedThroughputExceeded)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const stream = line.match(/stream=(\S+)/i)?.[1];
  const shard = line.match(/shard=(\S+)/i)?.[1];
  const iterAge = line.match(/iterator_age_ms=(\d+)/i)?.[1];
  const status = line.match(/status=(\S+)/i)?.[1];
  const level = status?.includes("Exception") || status?.includes("Exceeded") ? "error" : "info";
  return {
    timestamp: ts, source: "aws-kinesis", level, category: "cloud",
    message: `AWS Kinesis: stream=${stream ?? "?"}${shard ? ` shard=${shard}` : ""}${iterAge ? ` iter_age=${iterAge}ms` : ""} status=${status ?? "OK"}`,
    hostname: host, rawLine: line, parserUsed: "parseAWSKinesisSyslog",
  };
}

// ── Batch 119 — AWS Lambda, AWS RDS, AWS EKS, AWS Cognito, AWS Redshift ──────────────────────────

// AWS Lambda function log syslog
//   aws-lambda: function=SecurityAuditFn version=$LATEST request=req-abc123 duration_ms=245 error=null lambda_version=2024.1 status=200
export function parseAWSLambdaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]lambda|lambda[.\-]agent|aws[.\-]lambda[.\-]log)\b/i.test(line)) return null;
  if (!/\b(?:lambda_version=|function=|request=req-|duration_ms=|status=200|error=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const fn = line.match(/function=(\S+)/i)?.[1];
  const req = line.match(/request=(\S+)/i)?.[1];
  const duration = line.match(/duration_ms=(\d+)/i)?.[1];
  const status = line.match(/status=(\d+)/i)?.[1];
  const error = line.match(/error=(\S+)/i)?.[1];
  const level = error && error !== "null" ? "error" : Number(status) >= 500 ? "error" : "info";
  return {
    timestamp: ts, source: "aws-lambda", level, category: "cloud",
    message: `AWS Lambda: function=${fn ?? "?"}${req ? ` request=${req}` : ""}${duration ? ` duration=${duration}ms` : ""} status=${status ?? "?"}${error && error !== "null" ? ` error=${error}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseAWSLambdaSyslog",
  };
}

// AWS RDS audit syslog
//   aws-rds-audit: instance=mysql-prod-01 db=appdb user=admin@10.1.2.3 query_type=SELECT object=users rds_version=8.0.36 status=success
export function parseAWSRDSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]rds[.\-]audit|aws[.\-]rds[.\-]log|rds[.\-]audit[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:rds_version=|instance=|query_type=|object=|db=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const instance = line.match(/instance=(\S+)/i)?.[1];
  const db = line.match(/db=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const queryType = line.match(/query_type=(\w+)/i)?.[1];
  const obj = line.match(/object=(\S+)/i)?.[1];
  const level = queryType === "DROP" || queryType === "DELETE" || queryType === "TRUNCATE" ? "warn" : "info";
  return {
    timestamp: ts, source: "aws-rds", level, category: "database",
    message: `AWS RDS: instance=${instance ?? "?"} db=${db ?? "?"} user=${user ?? "?"} op=${queryType ?? "?"}${obj ? ` object=${obj}` : ""}`,
    user, hostname: host, rawLine: line, parserUsed: "parseAWSRDSSyslog",
  };
}

// AWS EKS audit syslog
//   aws-eks: cluster=prod-cluster-01 user=system:admin verb=delete resource=pods namespace=production eks_version=1.29
export function parseAWSEKSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]eks|aws[.\-]eks[.\-]audit|eks[.\-]audit[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:eks_version=|cluster=|verb=delete|verb=create|resource=pods|resource=secrets|namespace=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const cluster = line.match(/cluster=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const verb = line.match(/verb=(\w+)/i)?.[1];
  const resource = _kvq(line, "resource");
  const ns = line.match(/namespace=(\S+)/i)?.[1];
  const level = resource === "secrets" || verb === "delete" ? "warn" : "info";
  return {
    timestamp: ts, source: "aws-eks", level, category: "container-security",
    message: `AWS EKS: cluster=${cluster ?? "?"} user=${user ?? "?"} verb=${verb ?? "?"} resource=${resource ?? "?"}${ns ? ` ns=${ns}` : ""}`,
    user, hostname: host, rawLine: line, parserUsed: "parseAWSEKSSyslog",
  };
}

// AWS Cognito authentication syslog
//   aws-cognito: user=bob@corp.com pool=corp-users-prod event=SignIn ip=203.0.113.42 device=iPhone status=Success cognito_version=2024.1
export function parseAWSCognitoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]cognito|cognito[.\-]agent|cognito[.\-]audit)\b/i.test(line)) return null;
  if (!/\b(?:cognito_version=|pool=|event=SignIn|event=ForgotPassword|event=SignUp|status=Success|status=Failure)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const pool = line.match(/pool=(\S+)/i)?.[1];
  const event = line.match(/event=(\S+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const status = line.match(/status=(\w+)/i)?.[1];
  const level = status === "Failure" ? "warn" : event === "PasswordChanged" ? "warn" : "info";
  return {
    timestamp: ts, source: "aws-cognito", level, category: "authentication",
    message: `AWS Cognito: user=${user ?? "?"} pool=${pool ?? "?"} event=${event ?? "?"} status=${status ?? "?"}${ip ? ` ip=${ip}` : ""}`,
    user, sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseAWSCognitoSyslog",
  };
}

// AWS Redshift audit syslog
//   aws-redshift: cluster=corp-dw-01 db=analytics user=analyst01 query_type=SELECT bytes_scanned=8589934592 duration_ms=12450 redshift_version=1.0.75
export function parseAWSRedshiftSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]redshift|redshift[.\-]audit|aws[.\-]redshift[.\-]log)\b/i.test(line)) return null;
  if (!/\b(?:redshift_version=|cluster=|bytes_scanned=|query_type=|duration_ms=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const cluster = line.match(/cluster=(\S+)/i)?.[1];
  const db = line.match(/db=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const queryType = line.match(/query_type=(\w+)/i)?.[1];
  const bytesScanned = line.match(/bytes_scanned=(\d+)/i)?.[1];
  const duration = line.match(/duration_ms=(\d+)/i)?.[1];
  const level = queryType === "DROP" || queryType === "DELETE" || Number(bytesScanned) > 10737418240 ? "warn" : "info";
  return {
    timestamp: ts, source: "aws-redshift", level, category: "database",
    message: `AWS Redshift: cluster=${cluster ?? "?"} db=${db ?? "?"} user=${user ?? "?"} op=${queryType ?? "?"}${bytesScanned ? ` bytes=${bytesScanned}` : ""}${duration ? ` duration=${duration}ms` : ""}`,
    user, hostname: host, rawLine: line, parserUsed: "parseAWSRedshiftSyslog",
  };
}

// ── Batch 118 — Microsoft Teams, Azure Storage, Azure Event Hub, GCP IAM, GCP Cloud SQL ──────────

// Microsoft Teams audit syslog
//   microsoft-teams: user=alice@corp.com operation=MessageCreated channel=security-alerts team=SecOps ip=10.1.2.3 teams_version=2024.1
export function parseMicrosoftTeamsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:microsoft[.\-]teams|teams[.\-]audit|msteams[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:teams_version=|operation=MessageCreated|operation=MemberAdded|operation=FileAccessed|operation=MeetingStarted|channel=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const user = line.match(/user=(\S+)/i)?.[1];
  const operation = line.match(/operation=(\S+)/i)?.[1];
  const channel = line.match(/channel=(\S+)/i)?.[1];
  const team = line.match(/team=(\S+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = operation === "MemberRemoved" || operation === "ChannelDeleted" ? "warn" : "info";
  return {
    timestamp: ts, source: "microsoft-teams", level, category: "application",
    message: `Microsoft Teams: user=${user ?? "?"} op=${operation ?? "?"}${channel ? ` channel=${channel}` : ""}${team ? ` team=${team}` : ""}${ip ? ` ip=${ip}` : ""}`,
    user: safeUser(user), sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseMicrosoftTeamsSyslog",
  };
}

// Azure Storage audit syslog
//   azure-storage-audit: account=corpsa01 container=backups operation=GetBlob status=200 ip=203.0.113.5 storage_version=2024-01 bytes=5242880
export function parseAzureStorageSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:azure[.\-]storage[.\-]audit|azure[.\-]blob[.\-]audit|azure[.\-]storage[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:storage_version=|account=|container=|operation=GetBlob|operation=PutBlob|operation=DeleteBlob|operation=ListBlobs)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const account = line.match(/account=(\S+)/i)?.[1];
  const container = line.match(/container=(\S+)/i)?.[1];
  const operation = line.match(/operation=(\S+)/i)?.[1];
  const status = line.match(/status=(\d+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const bytes = line.match(/bytes=(\d+)/i)?.[1];
  const level = operation === "DeleteBlob" || Number(status) >= 400 ? "warn" : "info";
  return {
    timestamp: ts, source: "azure-storage", level, category: "cloud",
    message: `Azure Storage: account=${account ?? "?"} container=${container ?? "?"} op=${operation ?? "?"} status=${status ?? "?"}${bytes ? ` bytes=${bytes}` : ""}${ip ? ` ip=${ip}` : ""}`,
    sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseAzureStorageSyslog",
  };
}

// Azure Event Hub syslog
//   azure-eventhub: namespace=corp-eh01 hub=security-events operation=SendMessage status=Accepted partition=0 ip=10.1.2.3 eventhub_version=2024-01
export function parseAzureEventHubSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:azure[.\-]eventhub|azure[.\-]event[.\-]hub|eventhub[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:eventhub_version=|namespace=|hub=|operation=SendMessage|operation=ReceiveMessage|operation=ManageEventHub)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const ns = line.match(/namespace=(\S+)/i)?.[1];
  const hub = line.match(/hub=(\S+)/i)?.[1];
  const operation = line.match(/operation=(\S+)/i)?.[1];
  const status = line.match(/status=(\w+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const level = status === "Failed" || operation === "ManageEventHub" ? "warn" : "info";
  return {
    timestamp: ts, source: "azure-eventhub", level, category: "cloud",
    message: `Azure Event Hub: ns=${ns ?? "?"} hub=${hub ?? "?"} op=${operation ?? "?"} status=${status ?? "?"}${ip ? ` ip=${ip}` : ""}`,
    sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseAzureEventHubSyslog",
  };
}

// GCP IAM Admin Activity syslog
//   gcp-iam-audit: project=corp-prod-01 principal=svc-account@corp.iam.gserviceaccount.com method=SetIamPolicy resource=projects/corp-prod-01 status=OK gcp_version=v1
export function parseGCPIAMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:gcp[.\-]iam[.\-]audit|gcp[.\-]admin[.\-]activity|googlecloud[.\-]iam)\b/i.test(line)) return null;
  if (!/\b(?:gcp_version=|method=SetIamPolicy|method=CreateServiceAccount|method=DeleteServiceAccount|principal=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const project = line.match(/project=(\S+)/i)?.[1];
  const principal = line.match(/principal=(\S+)/i)?.[1];
  const method = line.match(/method=(\S+)/i)?.[1];
  const resource = _kvq(line, "resource");
  const status = line.match(/status=(\w+)/i)?.[1];
  const level = method === "SetIamPolicy" || method === "DeleteServiceAccount" ? "warn" : "info";
  return {
    timestamp: ts, source: "gcp-iam", level, category: "cloud",
    message: `GCP IAM: project=${project ?? "?"} principal=${principal ?? "?"} method=${method ?? "?"} resource=${resource ?? "?"} status=${status ?? "?"}`,
    user: safeUser(principal), hostname: host, rawLine: line, parserUsed: "parseGCPIAMSyslog",
  };
}

// GCP Cloud SQL audit syslog
//   gcp-cloudsql-audit: project=corp-prod-01 instance=mysql-prod-01 user=db-admin@corp.com method=cloudsql.instances.export ip=10.1.2.3 status=OK cloudsql_version=v1
export function parseGCPCloudSQLSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:gcp[.\-]cloudsql[.\-]audit|gcp[.\-]cloud[.\-]sql|googlecloud[.\-]cloudsql)\b/i.test(line)) return null;
  if (!/\b(?:cloudsql_version=|instance=|method=cloudsql|method=database|method=Users)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const project = line.match(/project=(\S+)/i)?.[1];
  const instance = line.match(/instance=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const method = line.match(/method=(\S+)/i)?.[1];
  const ip = line.match(/ip=([\d.]+)/i)?.[1];
  const status = line.match(/status=(\w+)/i)?.[1];
  const level = method?.includes("export") || method?.includes("delete") ? "warn" : "info";
  return {
    timestamp: ts, source: "gcp-cloudsql", level, category: "database",
    message: `GCP Cloud SQL: project=${project ?? "?"} instance=${instance ?? "?"} user=${user ?? "?"} method=${method ?? "?"} status=${status ?? "?"}${ip ? ` ip=${ip}` : ""}`,
    user, sourceIp: safeIp(ip), hostname: host, rawLine: line, parserUsed: "parseGCPCloudSQLSyslog",
  };
}

// ── Batch 117 — Prisma Access, KubeArmor, Security Onion, Elastic Packetbeat, Rancher ────────────

// Palo Alto Prisma Access (SASE) syslog
//   prisma-access-gateway: src=10.0.5.12 dst=203.0.113.99 proto=TCP dport=443 action=allow tenant=corp-tenant app=ssl prisma_version=2024.1
export function parsePrismaAccessSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:prisma[.\-]access[.\-]gateway|prisma[.\-]access[.\-]service|gpcs[.\-]gw)\b/i.test(line)) return null;
  if (!/\b(?:prisma_version=|tenant=|url_cat=|app=ssl|app=web-browsing|action=allow|action=deny)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const src = line.match(/src=([\d.]+)/i)?.[1];
  const dst = line.match(/dst=([\d.]+)/i)?.[1];
  const dport = line.match(/dport=(\d+)/i)?.[1];
  const action = line.match(/action=(\w+)/i)?.[1];
  const app = line.match(/app=(\S+)/i)?.[1];
  const urlCat = _kvq(line, "url_cat");
  const tenant = line.match(/tenant=(\S+)/i)?.[1];
  const level = action === "deny" || action === "block" ? "warn" : "info";
  return {
    timestamp: ts, source: "prisma-access", level, category: "firewall",
    message: `Prisma Access: ${action ?? "?"} ${app ?? ""}${src ? ` src=${src}` : ""}${dst ? ` dst=${dst}` : ""}${dport ? `:${dport}` : ""}${urlCat ? ` url_cat=${urlCat}` : ""}${tenant ? ` tenant=${tenant}` : ""}`,
    sourceIp: safeIp(src), destinationIp: safeIp(dst), port: safePort(dport ? Number(dport) : undefined),
    hostname: host, rawLine: line, parserUsed: "parsePrismaAccessSyslog",
  };
}

// KubeArmor Kubernetes runtime security syslog
//   kubearmor-relay-server: namespace=production pod=api-server-xyz process=/bin/bash file=/etc/passwd action=Block severity=5 kubearmor_version=1.3.0
export function parseKubeArmorSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:kubearmor[.\-]relay[.\-]server|kubearmor[.\-]agent|kubearmor[.\-]daemon)\b/i.test(line)) return null;
  if (!/\b(?:kubearmor_version=|action=Block|action=Allow|action=Audit|severity=|namespace=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const ns = line.match(/namespace=(\S+)/i)?.[1];
  const pod = line.match(/pod=(\S+)/i)?.[1];
  const process = _kvq(line, "process");
  const file = _kvq(line, "file");
  const action = line.match(/action=(\w+)/i)?.[1];
  const severity = line.match(/severity=(\d+)/i)?.[1];
  const level = action === "Block" || Number(severity) >= 5 ? "error" : action === "Audit" ? "warn" : "info";
  return {
    timestamp: ts, source: "kubearmor", level, category: "container-security",
    message: `KubeArmor: ns=${ns ?? "?"} pod=${pod ?? "?"}${process ? ` process=${process}` : ""}${file ? ` file=${file}` : ""} action=${action ?? "?"}${severity ? ` sev=${severity}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseKubeArmorSyslog",
  };
}

// Security Onion NSM syslog alert
//   securityonion-server: alert=ET_MALWARE_CNC sensor=so-sensor-01 src=10.1.2.3 dst=203.0.113.45 proto=TCP dport=4444 severity=high so_version=2.4.60
export function parseSecurityOnionSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:securityonion[.\-]server|securityonion[.\-]agent|so[.\-]sensor|so[.\-]manager)\b/i.test(line)) return null;
  if (!/\b(?:so_version=|alert=ET_|alert=GPL_|sensor=so-sensor|severity=high|severity=critical)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const alert = line.match(/alert=(\S+)/i)?.[1];
  const sensor = line.match(/sensor=(\S+)/i)?.[1];
  const src = line.match(/src=([\d.]+)/i)?.[1];
  const dst = line.match(/dst=([\d.]+)/i)?.[1];
  const dport = line.match(/dport=(\d+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const level = severity === "high" || severity === "critical" ? "error" : severity === "medium" ? "warn" : "info";
  return {
    timestamp: ts, source: "security-onion", level, category: "ids",
    message: `Security Onion: alert=${alert ?? "?"}${sensor ? ` sensor=${sensor}` : ""}${src ? ` src=${src}` : ""}${dst ? ` dst=${dst}` : ""}${dport ? `:${dport}` : ""}${severity ? ` severity=${severity}` : ""}`,
    sourceIp: safeIp(src), destinationIp: safeIp(dst), port: safePort(dport ? Number(dport) : undefined),
    hostname: sensor ?? host, rawLine: line, parserUsed: "parseSecurityOnionSyslog",
  };
}

// Elastic Packetbeat network flow syslog
//   packetbeat-agent: type=flow src=10.1.2.3 dst=203.0.113.45 sport=55123 dport=443 proto=tcp status=Error beat_version=8.12.0
export function parsePacketbeatSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:packetbeat[.\-]agent|packetbeat[.\-]server|elastic[.\-]packetbeat)\b/i.test(line)) return null;
  if (!/\b(?:beat_version=|type=flow|type=http|type=dns|status=Error|status=OK)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const type = line.match(/type=(\w+)/i)?.[1];
  const src = line.match(/src=([\d.]+)/i)?.[1];
  const dst = line.match(/dst=([\d.]+)/i)?.[1];
  const dport = line.match(/dport=(\d+)/i)?.[1];
  const proto = line.match(/proto=(\w+)/i)?.[1];
  const status = line.match(/status=(\w+)/i)?.[1];
  const level = status === "Error" ? "error" : "info";
  return {
    timestamp: ts, source: "packetbeat", level, category: "network",
    message: `Packetbeat: type=${type ?? "?"}${src ? ` src=${src}` : ""}${dst ? ` dst=${dst}` : ""}${dport ? `:${dport}` : ""} ${proto ?? ""} status=${status ?? "?"}`,
    sourceIp: safeIp(src), destinationIp: safeIp(dst), port: safePort(dport ? Number(dport) : undefined),
    protocol: safeProto(proto), hostname: host, rawLine: line, parserUsed: "parsePacketbeatSyslog",
  };
}

// Rancher cluster management syslog
//   rancher-server: cluster=prod-eks-01 namespace=kube-system event=NodeNotReady reason=KubeletNotReady rancher_version=2.8.0
export function parseRancherSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:rancher[.\-]server|rancher[.\-]agent|cattle[.\-]cluster[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:rancher_version=|cluster=|event=NodeNotReady|event=CrashLoop|reason=|namespace=kube-system)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const cluster = line.match(/cluster=(\S+)/i)?.[1];
  const ns = line.match(/namespace=(\S+)/i)?.[1];
  const event = line.match(/event=(\S+)/i)?.[1];
  const reason = line.match(/reason=(\S+)/i)?.[1];
  const level = event === "NodeNotReady" || event === "CrashLoop" ? "error" : "warn";
  return {
    timestamp: ts, source: "rancher", level, category: "container-security",
    message: `Rancher: cluster=${cluster ?? "?"}${ns ? ` ns=${ns}` : ""} event=${event ?? "?"}${reason ? ` reason=${reason}` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseRancherSyslog",
  };
}

// ── Batch 116 — VMware NSX, HarfangLab EDR, Centreon, Cylance OPTICS, Cisco Secure Endpoint ─────

// VMware NSX network security syslog
//   vmware-nsx-manager: rule=Block_East_West src=10.1.2.3 dst=10.1.4.5 proto=TCP sport=55231 dport=445 action=DROP nsx_version=4.1.0
export function parseVMwareNSXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:vmware[.\-]nsx[.\-]manager|vmware[.\-]nsx[.\-]edge|nsx[.\-]manager|nsx[.\-]edge)\b/i.test(line)) return null;
  if (!/\b(?:nsx_version=|rule=|action=DROP|action=ALLOW|action=REJECT|dfw[._]rule=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const src = line.match(/src=([\d.]+)/i)?.[1];
  const dst = line.match(/dst=([\d.]+)/i)?.[1];
  const dport = line.match(/dport=(\d+)/i)?.[1];
  const proto = line.match(/proto=(\w+)/i)?.[1];
  const rule = line.match(/(?:rule|dfw[._]rule)=(\S+)/i)?.[1];
  const action = line.match(/action=(\w+)/i)?.[1];
  const level = action === "DROP" || action === "REJECT" ? "warn" : "info";
  return {
    timestamp: ts, source: "vmware-nsx", level, category: "firewall",
    message: `VMware NSX: ${action ?? "?"} ${proto ?? ""}${src ? ` src=${src}` : ""}${dst ? ` dst=${dst}` : ""}${dport ? `:${dport}` : ""}${rule ? ` rule=${rule}` : ""}`,
    sourceIp: safeIp(src), destinationIp: safeIp(dst), port: safePort(dport ? Number(dport) : undefined),
    protocol: safeProto(proto), hostname: host, rawLine: line, parserUsed: "parseVMwareNSXSyslog",
  };
}

// HarfangLab EDR syslog alert
//   harfanglab-agent: hostname=workstation-42 alert_id=HFL-2024-00812 type=MaliciousProcess process=powershell.exe hash=4de8...ba1c severity=high harfanglab_version=2.5.0
export function parseHarfangLabSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:harfanglab[.\-]agent|harfanglab[.\-]server|harfanglab[.\-]edr)\b/i.test(line)) return null;
  if (!/\b(?:harfanglab_version=|alert_id=HFL-|type=MaliciousProcess|type=Ransomware|type=Exploit|severity=high|severity=critical)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const hostname = line.match(/hostname=(\S+)/i)?.[1];
  const alertId = line.match(/alert_id=(HFL-\S+)/i)?.[1];
  const type = line.match(/type=(\S+)/i)?.[1];
  const process = _kvq(line, "process");
  const hash = line.match(/hash=([0-9a-f]{8,})/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const level = severity === "critical" ? "error" : severity === "high" ? "warn" : "info";
  return {
    timestamp: ts, source: "harfanglab-edr", level, category: "edr",
    message: `HarfangLab: host=${hostname ?? host}${alertId ? ` alert=${alertId}` : ""} type=${type ?? "?"}${process ? ` process=${process}` : ""}${hash ? ` hash=${hash.substring(0, 8)}...` : ""}`,
    hostname: hostname ?? host, rawLine: line, parserUsed: "parseHarfangLabSyslog",
  };
}

// Centreon network monitoring syslog
//   centreon-engine: host=server-db-01 service=CPU check_result=CRITICAL output="CPU Usage: 99.1%" centreon_version=24.04.0
export function parsecentreonSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:centreon[.\-]engine|centreon[.\-]server|centreon[.\-]broker|centreon[.\-]poller)\b/i.test(line)) return null;
  if (!/\b(?:centreon_version=|check_result=CRITICAL|check_result=WARNING|check_result=OK|host=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const monHost = line.match(/host=(\S+)/i)?.[1];
  const service = line.match(/service=(\S+)/i)?.[1];
  const result = line.match(/check_result=(\w+)/i)?.[1];
  const output = line.match(/output="([^"]+)"/i)?.[1] ?? line.match(/output=(\S+)/i)?.[1];
  const level = result === "CRITICAL" ? "error" : result === "WARNING" ? "warn" : "info";
  return {
    timestamp: ts, source: "centreon", level, category: "monitoring",
    message: `Centreon: host=${monHost ?? "?"}${service ? ` service=${service}` : ""} state=${result ?? "?"}${output ? ` output=${output}` : ""}`,
    hostname: monHost ?? host, rawLine: line, parserUsed: "parsecentreonSyslog",
  };
}

// Cylance OPTICS (threat detection engine) syslog
//   cylance-optics: hostname=endpoint-07 threat=DETECTED artifact=calc.exe threat_class=Malware optics_version=3.3.0 score=100
export function parseCylanceOPTICSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cylance[.\-]optics|cylance[.\-]agent|cylanceOPTICS)\b/i.test(line)) return null;
  if (!/\b(?:optics_version=|threat=DETECTED|threat=BLOCKED|threat_class=|score=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const hostname = line.match(/hostname=(\S+)/i)?.[1];
  const threat = line.match(/threat=(\w+)/i)?.[1];
  const artifact = line.match(/artifact=(\S+)/i)?.[1];
  const threatClass = line.match(/threat_class=(\S+)/i)?.[1];
  const score = line.match(/score=(\d+)/i)?.[1];
  const level = threat === "DETECTED" || threat === "BLOCKED" ? "error" : "warn";
  return {
    timestamp: ts, source: "cylance-optics", level, category: "edr",
    message: `Cylance OPTICS: host=${hostname ?? host} threat=${threat ?? "?"}${artifact ? ` artifact=${artifact}` : ""}${threatClass ? ` class=${threatClass}` : ""}${score ? ` score=${score}` : ""}`,
    hostname: hostname ?? host, rawLine: line, parserUsed: "parseCylanceOPTICSSyslog",
  };
}

// Cisco Secure Endpoint (formerly AMP for Endpoints) syslog
//   cisco-secure-endpoint: hostname=laptop-07 event=Threat_Detected file=invoice.exe sha256=abc...def disposition=Malicious connector_version=8.2.0
export function parseCiscoSecureEndpointSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cisco[.\-]secure[.\-]endpoint|cisco[.\-]amp[.\-]endpoint|amp[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:connector_version=|event=Threat_Detected|event=Quarantine|event=Cloud_IOC|disposition=Malicious|disposition=Unknown)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const hostname = line.match(/hostname=(\S+)/i)?.[1];
  const event = line.match(/event=(\S+)/i)?.[1];
  const file = _kvq(line, "file");
  const sha256 = line.match(/sha256=([0-9a-f]{8,})/i)?.[1];
  const disposition = line.match(/disposition=(\w+)/i)?.[1];
  const level = disposition === "Malicious" ? "error" : disposition === "Unknown" ? "warn" : "info";
  return {
    timestamp: ts, source: "cisco-secure-endpoint", level, category: "edr",
    // A TRUNCATED HASH IS NOT A HASH. It matches no IOC list, no threat-intel
    // lookup and no rule — "Known Malware Hash Executed" requires
    // [a-f0-9]{32,64} — and it is worse than an absent one because it looks
    // present. The full digest goes in the searchable text.
    message: `Cisco Secure Endpoint: host=${hostname ?? host} event=${event ?? "?"}${file ? ` file=${file}` : ""}${disposition ? ` disposition=${disposition}` : ""}${sha256 ? ` sha256=${sha256}` : ""}`,
    hostname: hostname ?? host, rawLine: line, parserUsed: "parseCiscoSecureEndpointSyslog",
  };
}

// ── Batch 115 — WhatsUp Gold, SevOne, Cisco Crosswork, Cisco ThousandEyes, Riverbed ─────────────

// WhatsUp Gold network monitoring syslog
//   whatsupgold-server: device=switch-core-01 monitor=Ping state=Down threshold_ms=200 wug_version=23.1.0
export function parseWhatsUpGoldSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:whatsupgold[.\-]server|whatsupgold[.\-]agent|wug[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:wug_version=|monitor=Ping|monitor=HTTP|state=Down|state=Up|state=Warning|threshold_ms=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const device = line.match(/device=(\S+)/i)?.[1];
  const monitor = line.match(/monitor=(\S+)/i)?.[1];
  const state = line.match(/state=(\w+)/i)?.[1];
  const level = state === "Down" ? "error" : state === "Warning" ? "warn" : "info";
  return {
    timestamp: ts, source: "whatsupgold", level, category: "monitoring",
    message: `WhatsUp Gold: device=${device ?? "?"}${monitor ? ` monitor=${monitor}` : ""} state=${state ?? "?"}`,
    hostname: device ?? host, rawLine: line, parserUsed: "parseWhatsUpGoldSyslog",
  };
}

// SevOne NMS performance syslog
//   sevone-nms: device=core-router-01 object=CPU_Utilization indicator=avgUtil value=97.3 severity=Critical sevone_version=5.7.8
export function parseSevOneSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:sevone[.\-]nms|sevone[.\-]server|sevone[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:sevone_version=|indicator=|object=CPU|object=Memory|severity=Critical|severity=Major|value=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const device = line.match(/device=(\S+)/i)?.[1];
  const obj = line.match(/object=(\S+)/i)?.[1];
  const indicator = line.match(/indicator=(\S+)/i)?.[1];
  const value = line.match(/value=([\d.]+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const level = severity === "Critical" ? "error" : severity === "Major" || severity === "Warning" ? "warn" : "info";
  return {
    timestamp: ts, source: "sevone-nms", level, category: "monitoring",
    message: `SevOne: device=${device ?? "?"}${obj ? ` object=${obj}` : ""}${indicator ? ` indicator=${indicator}` : ""}${value ? ` value=${value}` : ""}${severity ? ` severity=${severity}` : ""}`,
    hostname: device ?? host, rawLine: line, parserUsed: "parseSevOneSyslog",
  };
}

// Cisco Crosswork Network Automation syslog
//   cisco-crosswork: device=PE-router-01 workflow=Provision-LSP status=FAILED error="BGP policy conflict" crosswork_version=7.0.0
export function parseCiscoCrossworkSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cisco[.\-]crosswork|crosswork[.\-]server|crosswork[.\-]nso)\b/i.test(line)) return null;
  if (!/\b(?:crosswork_version=|workflow=|status=FAILED|status=SUCCESS|device=PE-|error=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const device = line.match(/device=(\S+)/i)?.[1];
  const workflow = line.match(/workflow=(\S+)/i)?.[1];
  const status = line.match(/status=(\w+)/i)?.[1];
  const error = line.match(/error="([^"]+)"/i)?.[1] ?? line.match(/error=(\S+)/i)?.[1];
  const level = status === "FAILED" ? "error" : status === "WARNING" ? "warn" : "info";
  return {
    timestamp: ts, source: "cisco-crosswork", level, category: "network-automation",
    message: `Cisco Crosswork: device=${device ?? "?"}${workflow ? ` workflow=${workflow}` : ""} status=${status ?? "?"}${error ? ` error=${error}` : ""}`,
    hostname: device ?? host, rawLine: line, parserUsed: "parseCiscoCrossworkSyslog",
  };
}

// Cisco ThousandEyes syslog alert
//   thousandeyes-collector: test=Corp_VPN_Health agent=te-agent-nyc01 type=End-to-End_Network loss=18 latency=340 thousandeyes_version=2024.03
export function parseCiscoThousandEyesSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:thousandeyes[.\-]collector|thousandeyes[.\-]agent|te[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:thousandeyes_version=|type=End-to-End|type=HTTP|loss=|latency=|agent=te-agent)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const test = line.match(/test=(\S+)/i)?.[1];
  const agent = line.match(/agent=(\S+)/i)?.[1];
  const type = line.match(/type=(\S+)/i)?.[1];
  const loss = line.match(/loss=(\d+)/i)?.[1];
  const latency = line.match(/latency=(\d+)/i)?.[1];
  const level = Number(loss) > 10 ? "error" : Number(loss) > 5 ? "warn" : "info";
  return {
    timestamp: ts, source: "cisco-thousandeyes", level, category: "monitoring",
    message: `ThousandEyes: test=${test ?? "?"}${agent ? ` agent=${agent}` : ""}${type ? ` type=${type}` : ""}${loss ? ` loss=${loss}%` : ""}${latency ? ` latency=${latency}ms` : ""}`,
    hostname: host, rawLine: line, parserUsed: "parseCiscoThousandEyesSyslog",
  };
}

// Riverbed SteelCentral / AppResponse syslog
//   riverbed-appresponse: app=Salesforce client=10.1.2.3 server=203.0.113.45 response_time=4500 throughput=12.5 riverbed_version=11.11.0
export function parseRiverbedSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:riverbed[.\-]appresponse|riverbed[.\-]steelcentral|riverbed[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:riverbed_version=|response_time=|throughput=|app=Salesforce|app=SAP|app=Office365)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const app = line.match(/app=(\S+)/i)?.[1];
  const client = line.match(/client=([\d.]+)/i)?.[1];
  const server = line.match(/server=([\d.]+)/i)?.[1];
  const responseTime = line.match(/response_time=(\d+)/i)?.[1];
  const level = Number(responseTime) > 5000 ? "error" : Number(responseTime) > 2000 ? "warn" : "info";
  return {
    timestamp: ts, source: "riverbed-appresponse", level, category: "monitoring",
    message: `Riverbed AppResponse: app=${app ?? "?"}${client ? ` client=${client}` : ""}${server ? ` server=${server}` : ""}${responseTime ? ` response=${responseTime}ms` : ""}`,
    sourceIp: safeIp(client), destinationIp: safeIp(server), hostname: host, rawLine: line, parserUsed: "parseRiverbedSyslog",
  };
}

// ── Batch 114 — Icinga, LogicMonitor, ManageEngine OpManager, NetCrunch, Observium ──────────────

// Icinga 2 monitoring syslog
//   icinga2: host.name=webserver01 service.name=HTTP check_result=CRITICAL output="HTTP CRITICAL - unable to connect" icinga_version=2.14.0
export function parseIcingaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:icinga2|icinga[.\-]server|icinga[.\-]master|icinga[.\-]satellite)\b/i.test(line)) return null;
  if (!/\b(?:host\.name=|icinga_version=|check_result=|service\.name=|check_result=CRITICAL|check_result=WARNING|check_result=OK)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const hostName = line.match(/host\.name=(\S+)/i)?.[1];
  const service = line.match(/service\.name=(\S+)/i)?.[1];
  const result = line.match(/check_result=(\w+)/i)?.[1];
  const output = line.match(/output="([^"]+)"/i)?.[1] ?? line.match(/output=(\S+)/i)?.[1];
  const level = result === "CRITICAL" ? "error" : result === "WARNING" ? "warn" : "info";
  return {
    timestamp: ts, source: "icinga2", level, category: "monitoring",
    message: `Icinga2: host=${hostName ?? "?"}${service ? ` service=${service}` : ""} state=${result ?? "?"}${output ? ` output=${output}` : ""}`,
    hostname: hostName ?? host, rawLine: line, parserUsed: "parseIcingaSyslog",
  };
}

// LogicMonitor syslog alert
//   logicmonitor-collector: datasource=HTTP device=webserver01.corp.com instance=Port_443 datapoint=ResponseTime alert_type=Warning threshold=5000 logicmonitor_version=5.8.0
export function parseLogicMonitorSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:logicmonitor[.\-]collector|logicmonitor[.\-]agent|logicmonitor[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:logicmonitor_version=|datasource=|datapoint=|alert_type=|device=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const device = line.match(/device=(\S+)/i)?.[1];
  const datasource = line.match(/datasource=(\S+)/i)?.[1];
  const datapoint = line.match(/datapoint=(\S+)/i)?.[1];
  const alertType = line.match(/alert_type=(\w+)/i)?.[1];
  const level = alertType === "Critical" ? "error" : alertType === "Warning" ? "warn" : "info";
  return {
    timestamp: ts, source: "logicmonitor", level, category: "monitoring",
    message: `LogicMonitor: device=${device ?? "?"}${datasource ? ` ds=${datasource}` : ""}${datapoint ? ` dp=${datapoint}` : ""}${alertType ? ` alert=${alertType}` : ""}`,
    hostname: device ?? host, rawLine: line, parserUsed: "parseLogicMonitorSyslog",
  };
}

// ManageEngine OpManager syslog
//   opmanager-server: device=router-edge-01 ifIndex=2 alarm=LinkDown severity=Critical category=Availability opmanager_version=12.7.0
export function parseOpManagerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:opmanager[.\-]server|opmanager[.\-]agent|manage[.\-]engine[.\-]opm)\b/i.test(line)) return null;
  if (!/\b(?:opmanager_version=|alarm=|ifIndex=|category=Availability|category=Performance|severity=Critical)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const device = line.match(/device=(\S+)/i)?.[1];
  const alarm = line.match(/alarm=(\S+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const category = line.match(/category=(\S+)/i)?.[1];
  const level = severity === "Critical" ? "error" : severity === "Warning" ? "warn" : "info";
  return {
    timestamp: ts, source: "opmanager", level, category: "monitoring",
    message: `OpManager: device=${device ?? "?"}${alarm ? ` alarm=${alarm}` : ""}${severity ? ` severity=${severity}` : ""}${category ? ` category=${category}` : ""}`,
    hostname: device ?? host, rawLine: line, parserUsed: "parseOpManagerSyslog",
  };
}

// NetCrunch syslog alert
//   netcrunch-server: node=switch-core-01 condition="CPU Usage > 90%" state=Alarm severity=Major netcrunch_version=11.4.0
export function parseNetCrunchSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:netcrunch[.\-]server|netcrunch[.\-]agent|netcrunch[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:netcrunch_version=|node=|condition=|state=Alarm|state=Warning|state=OK|severity=Major|severity=Critical)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const node = line.match(/node=(\S+)/i)?.[1];
  const condition = line.match(/condition="([^"]+)"/i)?.[1] ?? line.match(/condition=(\S+)/i)?.[1];
  const state = line.match(/state=(\w+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const level = severity === "Critical" || severity === "Major" ? "error" : state === "Warning" ? "warn" : "info";
  return {
    timestamp: ts, source: "netcrunch", level, category: "monitoring",
    message: `NetCrunch: node=${node ?? "?"}${condition ? ` condition="${condition}"` : ""}${state ? ` state=${state}` : ""}${severity ? ` severity=${severity}` : ""}`,
    hostname: node ?? host, rawLine: line, parserUsed: "parseNetCrunchSyslog",
  };
}

// Observium network monitoring syslog
//   observium-poller: device=router01 entity_type=port entity_descr=GigabitEthernet0/0 alert_rule=High_Traffic state=FAIL observium_version=24.3.0
export function parseObserviumSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:observium[.\-]poller|observium[.\-]server|observium[.\-]alerter)\b/i.test(line)) return null;
  if (!/\b(?:observium_version=|entity_type=|alert_rule=|state=FAIL|state=WARN|state=OK|entity_descr=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const device = line.match(/device=(\S+)/i)?.[1];
  const entityType = line.match(/entity_type=(\S+)/i)?.[1];
  const entityDescr = line.match(/entity_descr=(\S+)/i)?.[1];
  const alertRule = _kvq(line, "alert_rule");
  const state = line.match(/state=(\w+)/i)?.[1];
  const level = state === "FAIL" ? "error" : state === "WARN" ? "warn" : "info";
  return {
    timestamp: ts, source: "observium", level, category: "monitoring",
    message: `Observium: device=${device ?? "?"}${entityType ? ` type=${entityType}` : ""}${entityDescr ? ` entity=${entityDescr}` : ""}${alertRule ? ` rule=${alertRule}` : ""} state=${state ?? "?"}`,
    hostname: device ?? host, rawLine: line, parserUsed: "parseObserviumSyslog",
  };
}

// ── Batch 113 — SwimLane SOAR, Shuffle SOAR, D3 SOAR, AlertLogic MDR, LogPoint SIEM ─────────────

// SwimLane SOAR case/playbook syslog
//   swimlane-server: case=SWL-2024-001 app=Phishing playbook=IR-Triage action=assign user=soc@corp.com swimlane_version=10.8.0
export function parseSwimLaneSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:swimlane[.\-]server|swimlane[.\-]agent|swimlane[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:case=SWL-|swimlane_version=|playbook=|app=Phishing|app=Malware|action=assign|action=close|action=escalate)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const caseId = line.match(/case=(SWL-\S+)/i)?.[1];
  const app = line.match(/app=(\S+)/i)?.[1];
  const playbook = line.match(/playbook=(\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const level = severity ? (["critical","high"].includes(severity.toLowerCase()) ? "error" : severity.toLowerCase() === "medium" ? "warn" : "info") : "info";
  return {
    timestamp: ts, source: "swimlane-soar", level, category: "soar",
    message: `SwimLane SOAR: case=${caseId ?? "?"}${app ? ` app=${app}` : ""}${playbook ? ` playbook=${playbook}` : ""}${action ? ` action=${action}` : ""}${user ? ` user=${user}` : ""}`,
    user, hostname: host, rawLine: line, parserUsed: "parseSwimLaneSyslog",
  };
}

// Shuffle SOAR workflow syslog
//   shuffle-server: workflow=wf-ir-001 exec=exec-abc123 action=HTTP step=2 status=success result=200 shuffle_version=1.4.0
export function parseShuffleSOARSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:shuffle[.\-]server|shuffle[.\-]worker|shuffle[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:workflow=wf-|shuffle_version=|exec=exec-|action=HTTP|action=SubFlow|status=success|status=failure)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const workflow = line.match(/workflow=(wf-\S+)/i)?.[1];
  const exec = line.match(/exec=(exec-\S+)/i)?.[1];
  const action = line.match(/action=(\S+)/i)?.[1];
  const status = line.match(/status=(\w+)/i)?.[1];
  const step = line.match(/step=(\d+)/i)?.[1];
  const level = status === "failure" ? "error" : status === "success" ? "info" : "warn";
  return {
    timestamp: ts, source: "shuffle-soar", level, category: "soar",
    message: `Shuffle SOAR: workflow=${workflow ?? "?"}${exec ? ` exec=${exec}` : ""}${action ? ` action=${action}` : ""}${step ? ` step=${step}` : ""} status=${status ?? "?"}`,
    hostname: host, rawLine: line, parserUsed: "parseShuffleSOARSyslog",
  };
}

// D3 SOAR SecureOps syslog
//   d3soar-server: incident=INC-2024-007 playbook=PB-Ransomware stage=Contain action=isolate asset=ws01.corp.com d3_version=9.3.1
export function parseD3SOARSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:d3soar[.\-]server|d3soar[.\-]agent|d3[.\-]secureops)\b/i.test(line)) return null;
  if (!/\b(?:incident=INC-|d3_version=|playbook=PB-|stage=Contain|stage=Detect|action=isolate|action=block|action=escalate)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const incident = line.match(/incident=(INC-\S+)/i)?.[1];
  const playbook = line.match(/playbook=(PB-\S+)/i)?.[1];
  const stage = line.match(/stage=(\w+)/i)?.[1];
  const action = line.match(/action=(\w+)/i)?.[1];
  const asset = line.match(/asset=(\S+)/i)?.[1];
  const analyst = line.match(/analyst=(\S+)/i)?.[1];
  return {
    timestamp: ts, source: "d3-soar", level: "info", category: "soar",
    message: `D3 SOAR: incident=${incident ?? "?"}${playbook ? ` playbook=${playbook}` : ""}${stage ? ` stage=${stage}` : ""}${action ? ` action=${action}` : ""}${asset ? ` asset=${asset}` : ""}`,
    user: safeUser(analyst), hostname: host, rawLine: line, parserUsed: "parseD3SOARSyslog",
  };
}

// Alert Logic MDR syslog
//   alertlogic-collector: incident=ALI-20240315-001 class=Network:Intrusion severity=high src_ip=203.0.113.45 dst_ip=10.1.2.3 alertlogic_version=4.2.0
export function parseAlertLogicSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:alertlogic[.\-]collector|alertlogic[.\-]agent|alertlogic[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:incident=ALI-|alertlogic_version=|class=Network:|class=Log:|class=WAF:|severity=high|severity=critical)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const incident = line.match(/incident=(ALI-\S+)/i)?.[1];
  const cls = line.match(/class=(\S+)/i)?.[1];
  const severity = line.match(/severity=(\w+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/)?.[1];
  const level = severity ? (["critical","high"].includes(severity.toLowerCase()) ? "error" : severity.toLowerCase() === "medium" ? "warn" : "info") : "warn";
  return {
    timestamp: ts, source: "alertlogic-mdr", level, category: "threat-detection",
    message: `AlertLogic MDR: incident=${incident ?? "?"}${cls ? ` class=${cls}` : ""}${severity ? ` severity=${severity}` : ""}${srcIp ? ` src=${srcIp}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), hostname: host, rawLine: line, parserUsed: "parseAlertLogicSyslog",
  };
}

// LogPoint SIEM syslog
//   logpoint-server: event_id=LPT-2024-00112 repo=security-repo user=admin@corp.com src_ip=10.1.2.3 norm_id=14000 logpoint_version=7.4.0
export function parseLogPointSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:logpoint[.\-]server|logpoint[.\-]agent|logpoint[.\-]collector)\b/i.test(line)) return null;
  if (!/\b(?:event_id=LPT-|logpoint_version=|norm_id=|repo=|logpoint_alert=|priority=high)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const eventId = line.match(/event_id=(LPT-\S+)/i)?.[1];
  const repo = line.match(/repo=(\S+)/i)?.[1];
  const user = line.match(/user=(\S+)/i)?.[1];
  const normId = line.match(/norm_id=(\d+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/)?.[1];
  const priority = line.match(/priority=(\w+)/i)?.[1];
  const level = priority === "high" || priority === "critical" ? "error" : priority === "medium" ? "warn" : "info";
  return {
    timestamp: ts, source: "logpoint-siem", level, category: "siem",
    message: `LogPoint SIEM: event=${eventId ?? "?"}${repo ? ` repo=${repo}` : ""}${normId ? ` norm_id=${normId}` : ""}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}`,
    user, sourceIp: safeIp(srcIp), hostname: host, rawLine: line, parserUsed: "parseLogPointSyslog",
  };
}

// ── Batch 112 — Featurespace ARIC, NICE Actimize, Jumio, Sumsub, DataDome ────────────────────────

// Featurespace ARIC fraud detection syslog
//   featurespace-server: entity=FSP-customer-001 src_ip=10.1.2.3 event=payment risk_score=0.92 action=block featurespace_version=8.2.0
export function parseFeaturespaceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:featurespace[.\-]server|featurespace[.\-]proxy|aric[.\-]server|featurespace[.\-]engine)\b/i.test(line)) return null;
  if (!/\b(?:entity=FSP-|featurespace_alert=|risk_score=|featurespace_version=|event=payment|event=login|action=block)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const entity = line.match(/entity=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const event = line.match(/event=([\w_]+)/i)?.[1];
  const riskScore = line.match(/risk_score=([\d.]+)/i)?.[1];
  const action = line.match(/action=([\w]+)/i)?.[1];
  const lvl = action === "block" || (riskScore && parseFloat(riskScore) > 0.8) ? "warn" : "info";
  return {
    timestamp: ts, source: "featurespace", level: lvl, category: "fraud-detection",
    message: `Featurespace: entity=${entity ?? "?"}${event ? ` event=${event}` : ""}${srcIp ? ` src=${srcIp}` : ""}${riskScore ? ` risk=${riskScore}` : ""}${action ? ` action=${action}` : ""}`,
    sourceIp: safeIp(srcIp), action, rawLine: line, parserUsed: "featurespace-syslog",
  };
}

// NICE Actimize financial crime syslog
//   actimize-server: account=ACT-acct-001 user=customer src_ip=10.2.3.4 alert_type=AML_suspicious amount=50000 actimize_version=9.3.0
export function parseActimizeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:actimize[.\-]server|actimize[.\-]proxy|nice[.\-]actimize|actimize[.\-]engine)\b/i.test(line)) return null;
  if (!/\b(?:account=ACT-|actimize_alert=|alert_type=AML|alert_type=SAR|actimize_version=|amount=|case_id=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const account = line.match(/account=([\w.\-/]+)/i)?.[1];
  const user = line.match(/user=([\w.\-@]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const alertType = line.match(/alert_type=([\w_]+)/i)?.[1];
  const amount = line.match(/amount=(\d+)/i)?.[1];
  const caseId = line.match(/case_id=([\w.\-]+)/i)?.[1];
  const lvl = alertType ? "warn" : "info";
  return {
    timestamp: ts, source: "actimize", level: lvl, category: "financial-crime",
    message: `Actimize: account=${account ?? "?"}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${alertType ? ` alert=${alertType}` : ""}${amount ? ` amount=${amount}` : ""}${caseId ? ` case=${caseId}` : ""}`,
    sourceIp: safeIp(srcIp), user, rawLine: line, parserUsed: "actimize-syslog",
  };
}

// Jumio identity verification syslog
//   jumio-server: transaction=JUM-tx-001 user=JUM-user@corp.com src_ip=10.3.4.5 doc_type=passport result=APPROVED jumio_version=4.2.0
export function parseJumioSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:jumio[.\-]server|jumio[.\-]proxy|jumio[.\-]netverify|jumio[.\-]api)\b/i.test(line)) return null;
  if (!/\b(?:transaction=JUM-|jumio_alert=|doc_type=|jumio_version=|result=APPROVED|result=REJECTED|result=WARNING)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const transaction = line.match(/transaction=([\w.\-/]+)/i)?.[1];
  const user = line.match(/user=([\w.\-@]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const docType = line.match(/doc_type=([\w]+)/i)?.[1];
  const result = line.match(/result=([\w]+)/i)?.[1];
  const lvl = result === "REJECTED" ? "warn" : "info";
  return {
    timestamp: ts, source: "jumio", level: lvl, category: "identity-verification",
    message: `Jumio: tx=${transaction ?? "?"}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${docType ? ` doc=${docType}` : ""}${result ? ` result=${result}` : ""}`,
    sourceIp: safeIp(srcIp), user, action: result, rawLine: line, parserUsed: "jumio-syslog",
  };
}

// Sumsub KYC/AML verification syslog
//   sumsub-server: applicant=SMB-applicant-001 src_ip=10.4.5.6 check_type=KYC result=GREEN level=basic sumsub_version=1.8.0
export function parseSumsubSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:sumsub[.\-]server|sumsub[.\-]proxy|sumsub[.\-]api|sumsub[.\-]webhook)\b/i.test(line)) return null;
  if (!/\b(?:applicant=SMB-|sumsub_alert=|check_type=KYC|check_type=AML|sumsub_version=|result=GREEN|result=RED|result=YELLOW)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const applicant = line.match(/applicant=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const checkType = line.match(/check_type=([\w]+)/i)?.[1];
  const result = line.match(/result=([\w]+)/i)?.[1];
  const lvl = result === "RED" ? "warn" : "info";
  return {
    timestamp: ts, source: "sumsub", level: lvl, category: "kyc-aml",
    message: `Sumsub: applicant=${applicant ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${checkType ? ` check=${checkType}` : ""}${result ? ` result=${result}` : ""}`,
    sourceIp: safeIp(srcIp), action: result, rawLine: line, parserUsed: "sumsub-syslog",
  };
}

// DataDome bot protection syslog
//   datadome-server: endpoint=DDM-/api/login src_ip=10.5.6.7 bot_score=0.95 action=block bot_type=credential_stuffing datadome_version=3.8.0
export function parseDataDomeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:datadome[.\-]server|datadome[.\-]proxy|datadome[.\-]agent|datadome[.\-]module)\b/i.test(line)) return null;
  if (!/\b(?:endpoint=DDM-|datadome_alert=|bot_score=|datadome_version=|action=block|bot_type=|action=challenge)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const endpoint = line.match(/endpoint=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const botScore = line.match(/bot_score=([\d.]+)/i)?.[1];
  const action = line.match(/action=([\w]+)/i)?.[1];
  const botType = line.match(/bot_type=([\w_]+)/i)?.[1];
  const lvl = action === "block" ? "warn" : "info";
  return {
    timestamp: ts, source: "datadome", level: lvl, category: "bot-protection",
    message: `DataDome: endpoint=${endpoint ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${botScore ? ` score=${botScore}` : ""}${botType ? ` type=${botType}` : ""}${action ? ` action=${action}` : ""}`,
    sourceIp: safeIp(srcIp), action, rawLine: line, parserUsed: "datadome-syslog",
  };
}

// ── Batch 111 — Medigate, Ordr, CyberX, Indegy, Zingbox/Palo Alto IoT Security ──────────────────

// Medigate healthcare IoT security syslog
//   medigate-server: device=MDG-infusion-pump-001 src_ip=10.1.2.3 dst_ip=10.4.5.6 risk_score=85 alert=unauthorized_access medigate_version=3.4.0
export function parseMedigateSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:medigate[.\-]server|medigate[.\-]sensor|medigate[.\-]proxy|medigate[.\-]cloud)\b/i.test(line)) return null;
  if (!/\b(?:device=MDG-|medigate_alert=|risk_score=|medigate_version=|protocol=HL7|protocol=DICOM|device_type=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const device = line.match(/device=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const riskScore = line.match(/risk_score=(\d+)/i)?.[1];
  const alert = line.match(/alert=([\w_]+)/i)?.[1];
  const lvl = alert ? "warn" : "info";
  return {
    timestamp: ts, source: "medigate", level: lvl, category: "iot-security",
    message: `Medigate: device=${device ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${riskScore ? ` risk=${riskScore}` : ""}${alert ? ` alert=${alert}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), rawLine: line, parserUsed: "medigate-syslog",
  };
}

// Ordr IoT security syslog
//   ordr-server: device=ORD-camera-lobby src_ip=10.2.3.4 dst_ip=10.5.6.7 classification=IoT-Camera risk=HIGH ordr_version=7.2.0
export function parseOrdrSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:ordr[.\-]server|ordr[.\-]sensor|ordr[.\-]proxy|ordr[.\-]fabric)\b/i.test(line)) return null;
  if (!/\b(?:device=ORD-|ordr_alert=|classification=|ordr_version=|risk=HIGH|risk=CRITICAL|flow_score=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const device = line.match(/device=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const classification = line.match(/classification=([\w.\-]+)/i)?.[1];
  const risk = line.match(/risk=([\w]+)/i)?.[1];
  const lvl = risk === "CRITICAL" || risk === "HIGH" ? "warn" : "info";
  return {
    timestamp: ts, source: "ordr", level: lvl, category: "iot-security",
    message: `Ordr: device=${device ?? "?"}${classification ? ` class=${classification}` : ""}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${risk ? ` risk=${risk}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), rawLine: line, parserUsed: "ordr-syslog",
  };
}

// CyberX industrial security (now Microsoft Defender for IoT) syslog
//   cyberx-server: asset=CXS-plc-line1 src_ip=10.3.4.5 dst_ip=10.6.7.8 protocol=Modbus alert=PLC_programming_download cyberx_version=22.1.3
export function parseCyberXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cyberx[.\-]server|cyberx[.\-]sensor|cyberx[.\-]proxy|defender[.\-]iot)\b/i.test(line)) return null;
  if (!/\b(?:asset=CXS-|cyberx_alert=|protocol=Modbus|protocol=DNP3|protocol=S7|cyberx_version=|alert=PLC|firmware_change=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const asset = line.match(/asset=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const protocol = line.match(/protocol=([\w]+)/i)?.[1];
  const alert = line.match(/(?:cyberx_alert|alert)=([\w_]+)/i)?.[1];
  const lvl = alert ? "warn" : "info";
  return {
    timestamp: ts, source: "cyberx", level: lvl, category: "ics-security",
    message: `CyberX: asset=${asset ?? "?"}${protocol ? ` proto=${protocol}` : ""}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${alert ? ` alert=${alert}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), protocol, rawLine: line, parserUsed: "cyberx-syslog",
  };
}

// Indegy / Tenable OT Security syslog
//   indegy-server: device=IDG-hmi-control src_ip=10.4.5.6 dst_ip=10.7.8.9 protocol=EtherNet/IP event=config_change severity=HIGH indegy_version=3.8.0
export function parseIndegySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:indegy[.\-]server|indegy[.\-]sensor|tenable[.\-]ot|indegy[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:device=IDG-|indegy_alert=|protocol=EtherNet\/IP|protocol=Profinet|indegy_version=|event=config_change|severity=HIGH)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const device = line.match(/device=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const protocol = line.match(/protocol=([\w\/.]+)/i)?.[1];
  const event = line.match(/event=([\w_]+)/i)?.[1];
  const severity = line.match(/severity=([\w]+)/i)?.[1];
  const lvl = severity === "HIGH" || severity === "CRITICAL" ? "warn" : "info";
  return {
    timestamp: ts, source: "indegy", level: lvl, category: "ics-security",
    message: `Indegy: device=${device ?? "?"}${protocol ? ` proto=${protocol}` : ""}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${event ? ` event=${event}` : ""}${severity ? ` severity=${severity}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), protocol, rawLine: line, parserUsed: "indegy-syslog",
  };
}

// Zingbox / Palo Alto IoT Security syslog
//   zingbox-server: device=ZBX-smart-tv-conf src_ip=10.5.6.7 dst_ip=10.8.9.0 category=smart-device threat=lateral_movement zingbox_version=21.1.0
export function parseZingboxSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:zingbox[.\-]server|zingbox[.\-]sensor|palo[.\-]alto[.\-]iot|iot[.\-]security[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:device=ZBX-|zingbox_alert=|category=smart|category=medical|zingbox_version=|threat=|anomaly_score=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const device = line.match(/device=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const category = line.match(/category=([\w.\-]+)/i)?.[1];
  const threat = line.match(/threat=([\w_]+)/i)?.[1];
  const lvl = threat ? "warn" : "info";
  return {
    timestamp: ts, source: "zingbox", level: lvl, category: "iot-security",
    message: `Zingbox: device=${device ?? "?"}${category ? ` cat=${category}` : ""}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${threat ? ` threat=${threat}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), rawLine: line, parserUsed: "zingbox-syslog",
  };
}

// ── Batch 110 — FreeRADIUS, PacketFence NAC, Cisco WLC, Microsoft NPS, Ruckus SmartZone ──────────

// FreeRADIUS syslog
//   freeradius-server: user=FRD-jsmith@corp.com src_ip=10.1.2.3 nas_ip=10.0.0.1 auth_result=Access-Accept realm=corp.com freeradius_version=3.2.3
export function parseFreeRADIUSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:freeradius[.\-]server|freeradius[.\-]proxy|radiusd|freeradius[.\-]auth)\b/i.test(line)) return null;
  if (!/\b(?:user=FRD-|freeradius_alert=|nas_ip=|freeradius_version=|auth_result=Access-Accept|auth_result=Access-Reject|realm=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=([\w.\-@/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const nasIp = line.match(/nas_ip=([\d.]+)/i)?.[1];
  const authResult = line.match(/auth_result=([\w\-]+)/i)?.[1];
  const realm = line.match(/realm=([\w.\-]+)/i)?.[1];
  const lvl = authResult === "Access-Reject" ? "warn" : "info";
  return {
    timestamp: ts, source: "freeradius", level: lvl, category: "network-access-control",
    message: `FreeRADIUS: user=${user ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${nasIp ? ` nas=${nasIp}` : ""}${authResult ? ` result=${authResult}` : ""}${realm ? ` realm=${realm}` : ""}`,
    sourceIp: safeIp(srcIp), user, action: authResult, rawLine: line, parserUsed: "freeradius-syslog",
  };
}

// PacketFence NAC syslog
//   packetfence-server: mac=PFN-aa:bb:cc:dd:ee:ff user=guest src_ip=10.2.3.4 vlan=quarantine status=registered packetfence_version=13.1.0
export function parsePacketFenceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:packetfence[.\-]server|packetfence[.\-]proxy|packetfence[.\-]api|pf[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:mac=PFN-|packetfence_alert=|vlan=|packetfence_version=|status=registered|status=unregistered|role=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const mac = line.match(/mac=([\w.\-:]+)/i)?.[1];
  const user = line.match(/user=([\w.\-@]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const vlan = line.match(/vlan=([\w]+)/i)?.[1];
  const status = line.match(/status=([\w]+)/i)?.[1];
  const lvl = vlan === "quarantine" || status === "unregistered" ? "warn" : "info";
  return {
    timestamp: ts, source: "packetfence", level: lvl, category: "network-access-control",
    message: `PacketFence: mac=${mac ?? "?"}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${vlan ? ` vlan=${vlan}` : ""}${status ? ` status=${status}` : ""}`,
    sourceIp: safeIp(srcIp), user, rawLine: line, parserUsed: "packetfence-syslog",
  };
}

// Cisco WLC (Wireless LAN Controller) syslog
//   cisco-wlc: ap=CWL-ap-floor2 client_mac=aa:bb:cc:dd:ee:01 src_ip=10.3.4.5 ssid=CorpWiFi auth=802.1x result=associated wlc_version=8.10.185
export function parseCiscoWLCSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cisco[.\-]wlc|wlc[.\-]server|cisco[.\-]wireless|aireos[.\-]controller)\b/i.test(line)) return null;
  if (!/\b(?:ap=CWL-|wlc_alert=|ssid=|wlc_version=|auth=802\.1x|result=associated|client_mac=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const ap = line.match(/ap=([\w.\-]+)/i)?.[1];
  const clientMac = line.match(/client_mac=([\w:]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const ssid = line.match(/ssid=([\w.\-]+)/i)?.[1];
  const result = line.match(/result=([\w]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "cisco-wlc", level: lvl, category: "wireless",
    message: `CiscoWLC: ap=${ap ?? "?"}${clientMac ? ` client=${clientMac}` : ""}${srcIp ? ` src=${srcIp}` : ""}${ssid ? ` ssid=${ssid}` : ""}${result ? ` result=${result}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "cisco-wlc-syslog",
  };
}

// Microsoft NPS (Network Policy Server) syslog
//   microsoft-nps: user=NPS-jdoe@corp.com src_ip=10.4.5.6 nas_ip=10.0.0.2 policy=VPN-Users result=Access-Accept nps_version=6.3.9600
export function parseMicrosoftNPSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:microsoft[.\-]nps|nps[.\-]server|windows[.\-]nps|ias[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:user=NPS-|nps_alert=|policy=|nps_version=|result=Access-Accept|result=Access-Reject|nas_ip=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=([\w.\-@/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const nasIp = line.match(/nas_ip=([\d.]+)/i)?.[1];
  const policy = _kvq(line, "policy");
  const result = line.match(/result=([\w\-]+)/i)?.[1];
  const lvl = result === "Access-Reject" ? "warn" : "info";
  return {
    timestamp: ts, source: "microsoft-nps", level: lvl, category: "network-access-control",
    message: `MicrosoftNPS: user=${user ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${nasIp ? ` nas=${nasIp}` : ""}${policy ? ` policy=${policy}` : ""}${result ? ` result=${result}` : ""}`,
    sourceIp: safeIp(srcIp), user, action: result, rawLine: line, parserUsed: "microsoft-nps-syslog",
  };
}

// Ruckus SmartZone syslog
//   ruckus-smartzone: ap=RSZ-ap-lobby client=aa:bb:cc:dd:ee:02 src_ip=10.5.6.7 ssid=GuestWiFi event=client_associated smartzone_version=6.1.2
export function parseRuckusSmartZoneSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:ruckus[.\-]smartzone|smartzone[.\-]server|sz[.\-]controller|ruckus[.\-]controller)\b/i.test(line)) return null;
  if (!/\b(?:ap=RSZ-|smartzone_alert=|ssid=|smartzone_version=|event=client_associated|event=client_disconnected|client=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const ap = line.match(/ap=([\w.\-]+)/i)?.[1];
  const client = line.match(/client=([\w:]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const ssid = line.match(/ssid=([\w.\-]+)/i)?.[1];
  const event = line.match(/event=([\w_]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "ruckus-smartzone", level: lvl, category: "wireless",
    message: `RuckusSmartZone: ap=${ap ?? "?"}${client ? ` client=${client}` : ""}${srcIp ? ` src=${srcIp}` : ""}${ssid ? ` ssid=${ssid}` : ""}${event ? ` event=${event}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "ruckus-smartzone-syslog",
  };
}

// ── Batch 109 — Notary v2/TUF, Docker Scout, Clair, Zarf, OpenSSF Scorecard ─────────────────────

// Notary v2 / TUF syslog
//   notary-server: artifact=NTV-registry.io/myapp:v1.2.3 signer=ci-key src_ip=10.1.2.3 action=sign result=verified notary_version=1.1.0
export function parseNotarySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:notary[.\-]server|notary[.\-]signer|tuf[.\-]server|tuf[.\-]client)\b/i.test(line)) return null;
  if (!/\b(?:artifact=NTV-|notary_alert=|signer=|notary_version=|action=sign|action=verify|result=verified)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const artifact = line.match(/artifact=([\w.\-:/]+)/i)?.[1];
  const signer = line.match(/signer=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const action = line.match(/action=([\w]+)/i)?.[1];
  const result = line.match(/result=([\w]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error || result === "failed" ? "error" : "info";
  return {
    timestamp: ts, source: "notary", level: lvl, category: "supply-chain-security",
    message: `Notary: artifact=${artifact ?? "?"}${signer ? ` signer=${signer}` : ""}${srcIp ? ` src=${srcIp}` : ""}${action ? ` action=${action}` : ""}${result ? ` result=${result}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), action, rawLine: line, parserUsed: "notary-syslog",
  };
}

// Docker Scout syslog
//   docker-scout: image=DST-registry.io/app:latest cve_count=3 critical_count=1 src_ip=10.2.3.4 policy=allowed scout_version=1.2.0
export function parseDockerScoutSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:docker[.\-]scout|scout[.\-]server|scout[.\-]cli|scout[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:image=DST-|scout_alert=|cve_count=|scout_version=|critical_count=|policy=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const image = line.match(/image=([\w.\-:/]+)/i)?.[1];
  const cveCount = line.match(/cve_count=(\d+)/i)?.[1];
  const critCount = line.match(/critical_count=(\d+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const policy = _kvq(line, "policy");
  const lvl = (critCount && parseInt(critCount, 10) > 0) ? "error" : (cveCount && parseInt(cveCount, 10) > 0) ? "warn" : "info";
  return {
    timestamp: ts, source: "docker-scout", level: lvl, category: "container-security",
    message: `DockerScout: image=${image ?? "?"}${cveCount ? ` cves=${cveCount}` : ""}${critCount ? ` critical=${critCount}` : ""}${policy ? ` policy=${policy}` : ""}${srcIp ? ` src=${srcIp}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "docker-scout-syslog",
  };
}

// Clair vulnerability scanner syslog
//   clair-server: image=CLR-quay.io/app:v2.0 layer=sha256:abc123 vulnerabilities=8 high_count=2 src_ip=10.3.4.5 clair_version=4.7.0
export function parseClairSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:clair[.\-]server|clair[.\-]indexer|clair[.\-]matcher|clair[.\-]notifier)\b/i.test(line)) return null;
  if (!/\b(?:image=CLR-|clair_alert=|layer=sha256:|clair_version=|vulnerabilities=|high_count=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const image = line.match(/image=([\w.\-:/]+)/i)?.[1];
  const vulnCount = line.match(/vulnerabilities=(\d+)/i)?.[1];
  const highCount = line.match(/high_count=(\d+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : (highCount && parseInt(highCount, 10) > 0) ? "warn" : "info";
  return {
    timestamp: ts, source: "clair", level: lvl, category: "container-security",
    message: `Clair: image=${image ?? "?"}${vulnCount ? ` vulnerabilities=${vulnCount}` : ""}${highCount ? ` high=${highCount}` : ""}${srcIp ? ` src=${srcIp}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "clair-syslog",
  };
}

// Zarf (DoD supply chain) syslog
//   zarf-agent: package=ZRF-my-app-package component=nginx src_ip=10.4.5.6 action=deploy result=success zarf_version=0.32.0
export function parseZarfSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:zarf[.\-]agent|zarf[.\-]server|zarf[.\-]cli|zarf[.\-]registry)\b/i.test(line)) return null;
  if (!/\b(?:package=ZRF-|zarf_alert=|component=|zarf_version=|action=deploy|action=publish|result=success)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const pkg = line.match(/package=([\w.\-/]+)/i)?.[1];
  const component = line.match(/component=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const action = line.match(/action=([\w]+)/i)?.[1];
  const result = line.match(/result=([\w]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error || result === "failed" ? "error" : "info";
  return {
    timestamp: ts, source: "zarf", level: lvl, category: "supply-chain-security",
    message: `Zarf: package=${pkg ?? "?"}${component ? ` component=${component}` : ""}${srcIp ? ` src=${srcIp}` : ""}${action ? ` action=${action}` : ""}${result ? ` result=${result}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), action, rawLine: line, parserUsed: "zarf-syslog",
  };
}

// OpenSSF Scorecard syslog
//   scorecard-server: repo=OSS-github.com/org/myrepo score=7.5 src_ip=10.5.6.7 checks_passed=14 checks_failed=3 scorecard_version=5.0.0
export function parseOpenSSFScorecardSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:scorecard[.\-]server|scorecard[.\-]agent|scorecard[.\-]cli|openssf[.\-]scorecard)\b/i.test(line)) return null;
  if (!/\b(?:repo=OSS-|scorecard_alert=|score=|scorecard_version=|checks_passed=|checks_failed=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const repo = line.match(/repo=([\w.\-/:]+)/i)?.[1];
  const score = line.match(/score=([\d.]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const checksFailed = line.match(/checks_failed=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : (checksFailed && parseInt(checksFailed, 10) > 5) ? "warn" : "info";
  return {
    timestamp: ts, source: "openssf-scorecard", level: lvl, category: "supply-chain-security",
    message: `OpenSSFScorecard: repo=${repo ?? "?"}${score ? ` score=${score}` : ""}${checksFailed ? ` failed=${checksFailed}` : ""}${srcIp ? ` src=${srcIp}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "openssf-scorecard-syslog",
  };
}

// ── Batch 108 — Senhasegura PAM, ARCON PAM, IBM Security Verify, RSA Authentication, Duo Security ─

// Senhasegura PAM syslog
//   senhasegura-pam: credential=SHG-root@webserver01 user=admin src_ip=10.1.2.3 action=checkout duration_ms=300 senhasegura_version=3.32.0
export function parseSenhaseguraSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:senhasegura[.\-]pam|senhasegura[.\-]server|senhasegura[.\-]proxy|senhasegura[.\-]auditor)\b/i.test(line)) return null;
  if (!/\b(?:credential=SHG-|senhasegura_alert=|action=checkout|action=checkin|senhasegura_version=|session_id=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const credential = line.match(/credential=([\w.\-@/]+)/i)?.[1];
  const user = line.match(/user=([\w.\-@]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const action = line.match(/action=([\w]+)/i)?.[1];
  const sessionId = line.match(/session_id=([\w.\-]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "senhasegura", level: lvl, category: "pam",
    message: `Senhasegura: credential=${credential ?? "?"}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${action ? ` action=${action}` : ""}${sessionId ? ` session=${sessionId}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), user, action, rawLine: line, parserUsed: "senhasegura-syslog",
  };
}

// ARCON PAM syslog
//   arcon-pam: account=ARC-admin@dbserver02 user=operator src_ip=10.2.3.4 action=login privilege=elevated arcon_version=5.2.0
export function parseArconPAMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:arcon[.\-]pam|arcon[.\-]server|arcon[.\-]proxy|arcon[.\-]gateway)\b/i.test(line)) return null;
  if (!/\b(?:account=ARC-|arcon_alert=|action=login|action=logout|arcon_version=|privilege=|session_id=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const account = line.match(/account=([\w.\-@/]+)/i)?.[1];
  const user = line.match(/user=([\w.\-@]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const action = line.match(/action=([\w]+)/i)?.[1];
  const privilege = line.match(/privilege=([\w]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "arcon-pam", level: lvl, category: "pam",
    message: `ArconPAM: account=${account ?? "?"}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${action ? ` action=${action}` : ""}${privilege ? ` privilege=${privilege}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), user, action, rawLine: line, parserUsed: "arcon-pam-syslog",
  };
}

// IBM Security Verify syslog
//   ibm-verify-proxy: user=ISV-user001@corp.com tenant=verify-tenant src_ip=10.3.4.5 event=login_success mfa_type=totp verify_version=10.0.5
export function parseIBMVerifySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:ibm[.\-]verify[.\-]proxy|ibm[.\-]security[.\-]verify|verify[.\-]access|isam[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:user=ISV-|ibm_verify_alert=|tenant=|verify_version=|event=login|mfa_type=|app_id=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=([\w.\-@/]+)/i)?.[1];
  const tenant = line.match(/tenant=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const event = line.match(/event=([\w_]+)/i)?.[1];
  const mfaType = line.match(/mfa_type=([\w]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error || event?.includes("fail") ? "warn" : "info";
  return {
    timestamp: ts, source: "ibm-security-verify", level: lvl, category: "identity",
    message: `IBMVerify: user=${user ?? "?"}${tenant ? ` tenant=${tenant}` : ""}${srcIp ? ` src=${srcIp}` : ""}${event ? ` event=${event}` : ""}${mfaType ? ` mfa=${mfaType}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), user, rawLine: line, parserUsed: "ibm-verify-syslog",
  };
}

// RSA Authentication Manager syslog
//   rsa-auth-manager: user=RSA-jsmith@corp.com src_ip=10.4.5.6 agent=rsa-agent-01 auth_result=ACCESS_GRANTED token_type=SecurID rsa_version=8.7.0
export function parseRSAAuthManagerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:rsa[.\-]auth[.\-]manager|rsa[.\-]authentication|rsa[.\-]server|rsa[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:user=RSA-|rsa_alert=|auth_result=|rsa_version=|token_type=SecurID|agent=|realm=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=([\w.\-@/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const authResult = line.match(/auth_result=([\w]+)/i)?.[1];
  const tokenType = line.match(/token_type=([\w]+)/i)?.[1];
  const agent = line.match(/agent=([\w.\-]+)/i)?.[1];
  const lvl = authResult?.includes("DENIED") || authResult?.includes("FAILED") ? "warn" : "info";
  return {
    timestamp: ts, source: "rsa-auth-manager", level: lvl, category: "mfa",
    message: `RSAAuthManager: user=${user ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${authResult ? ` result=${authResult}` : ""}${tokenType ? ` token=${tokenType}` : ""}${agent ? ` agent=${agent}` : ""}`,
    sourceIp: safeIp(srcIp), user, action: authResult, rawLine: line, parserUsed: "rsa-auth-manager-syslog",
  };
}

// Duo Security syslog
//   duo-auth-proxy: user=DUO-jdoe@corp.com src_ip=10.5.6.7 factor=push result=ALLOW integration=vpn-ssl duo_version=6.3.0
export function parseDuoSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:duo[.\-]auth[.\-]proxy|duo[.\-]security|duo[.\-]mfa|duo[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:user=DUO-|duo_alert=|factor=push|factor=phone|factor=passcode|duo_version=|integration=|result=ALLOW|result=DENY)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=([\w.\-@/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const factor = line.match(/factor=([\w]+)/i)?.[1];
  const result = line.match(/result=([\w]+)/i)?.[1];
  const integration = line.match(/integration=([\w.\-]+)/i)?.[1];
  const lvl = result === "DENY" || result === "FRAUD" ? "warn" : "info";
  return {
    timestamp: ts, source: "duo-security", level: lvl, category: "mfa",
    message: `DuoSecurity: user=${user ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${factor ? ` factor=${factor}` : ""}${result ? ` result=${result}` : ""}${integration ? ` integration=${integration}` : ""}`,
    sourceIp: safeIp(srcIp), user, action: result, rawLine: line, parserUsed: "duo-security-syslog",
  };
}

// ── Batch 107 — Gravwell, OpenObserve, SigNoz, HyperDX, Better Stack ────────────────────────────

// Gravwell log management syslog
//   gravwell-indexer: well=GRV-default query_id=qry-001 user=analyst src_ip=10.1.2.3 entries_indexed=50000 gravwell_version=5.3.0
export function parseGravwellSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:gravwell[.\-]indexer|gravwell[.\-]frontend|gravwell[.\-]webserver|gravwell[.\-]ingest)\b/i.test(line)) return null;
  if (!/\b(?:well=GRV-|gravwell_alert=|query_id=|gravwell_version=|entries_indexed=|ingest_rate=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const well = line.match(/well=([\w.\-]+)/i)?.[1];
  const queryId = line.match(/query_id=([\w.\-]+)/i)?.[1];
  const user = line.match(/user=([\w.\-@]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const entries = line.match(/entries_indexed=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "gravwell", level: lvl, category: "log-management",
    message: `Gravwell: well=${well ?? "?"}${queryId ? ` query=${queryId}` : ""}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${entries ? ` entries=${entries}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), user, rawLine: line, parserUsed: "gravwell-syslog",
  };
}

// OpenObserve syslog
//   openobserve-server: org=OOB-myorg stream=logs_default src_ip=10.2.3.4 records_ingested=15000 query_id=q-abc openobserve_version=0.10.5
export function parseOpenObserveSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:openobserve[.\-]server|openobserve[.\-]node|openobserve[.\-]ingester|openobserve[.\-]querier)\b/i.test(line)) return null;
  if (!/\b(?:org=OOB-|openobserve_alert=|stream=|openobserve_version=|records_ingested=|query_id=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const org = line.match(/org=([\w.\-]+)/i)?.[1];
  const stream = line.match(/stream=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const records = line.match(/records_ingested=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "openobserve", level: lvl, category: "log-management",
    message: `OpenObserve: org=${org ?? "?"}${stream ? ` stream=${stream}` : ""}${srcIp ? ` src=${srcIp}` : ""}${records ? ` records=${records}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "openobserve-syslog",
  };
}

// SigNoz observability syslog
//   signoz-server: service=SNZ-frontend trace_id=tr-001 src_ip=10.3.4.5 spans_received=200 signoz_version=0.40.0 status=ok
export function parseSigNozSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:signoz[.\-]server|signoz[.\-]collector|signoz[.\-]query|signoz[.\-]frontend)\b/i.test(line)) return null;
  if (!/\b(?:service=SNZ-|signoz_alert=|trace_id=|signoz_version=|spans_received=|error_rate=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const service = line.match(/service=([\w.\-]+)/i)?.[1];
  const traceId = line.match(/trace_id=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const spans = line.match(/spans_received=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "signoz", level: lvl, category: "observability",
    message: `SigNoz: service=${service ?? "?"}${traceId ? ` trace=${traceId}` : ""}${srcIp ? ` src=${srcIp}` : ""}${spans ? ` spans=${spans}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "signoz-syslog",
  };
}

// HyperDX observability syslog
//   hyperdx-server: team=HDX-engineering session_id=sess-abc src_ip=10.4.5.6 events_ingested=8000 hyperdx_version=1.5.0 status=active
export function parseHyperDXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:hyperdx[.\-]server|hyperdx[.\-]collector|hyperdx[.\-]aggregator|hyperdx[.\-]ingest)\b/i.test(line)) return null;
  if (!/\b(?:team=HDX-|hyperdx_alert=|session_id=|hyperdx_version=|events_ingested=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const team = line.match(/team=([\w.\-]+)/i)?.[1];
  const sessionId = line.match(/session_id=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const events = line.match(/events_ingested=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "hyperdx", level: lvl, category: "observability",
    message: `HyperDX: team=${team ?? "?"}${sessionId ? ` session=${sessionId}` : ""}${srcIp ? ` src=${srcIp}` : ""}${events ? ` events=${events}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "hyperdx-syslog",
  };
}

// Better Stack (Logtail) syslog
//   betterstack-ingest: source=BTK-production token=btk-tok-001 src_ip=10.5.6.7 lines_ingested=12000 betterstack_version=2.1.0
export function parseBetterStackSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:betterstack[.\-]ingest|betterstack[.\-]server|logtail[.\-]ingest|logtail[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:source=BTK-|betterstack_alert=|token=|betterstack_version=|lines_ingested=|uptime_check=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const source = line.match(/source=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const lines = line.match(/lines_ingested=(\d+)/i)?.[1];
  const alert = line.match(/betterstack_alert=([\w_]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error || alert ? "error" : "info";
  return {
    timestamp: ts, source: "betterstack", level: lvl, category: "log-management",
    message: `BetterStack: source=${source ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${lines ? ` lines=${lines}` : ""}${alert ? ` alert=${alert}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "betterstack-syslog",
  };
}

// ── Batch 106 — Gloo Gateway, Ambassador, Kuma, Consul Connect, NGINX Plus API ───────────────────

// Gloo Gateway syslog
//   gloo-proxy: upstream=GLO-payment-svc src_ip=10.1.2.3 dst_ip=10.4.5.6 port=9080 method=POST status=200 latency_ms=30 gloo_version=1.17.0
export function parseGlooGatewaySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:gloo[.\-]proxy|gloo[.\-]gateway|gloo[.\-]edge|gloo[.\-]mesh)\b/i.test(line)) return null;
  if (!/\b(?:upstream=GLO-|gloo_alert=|virtual_host=|gloo_version=|route=|cluster=gloo)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const upstream = line.match(/upstream=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const port = line.match(/port=(\d+)/i)?.[1];
  const method = line.match(/method=([\w]+)/i)?.[1];
  const status = line.match(/status=(\d+)/i)?.[1];
  const latency = line.match(/latency_ms=(\d+)/i)?.[1];
  const lvl = status && parseInt(status, 10) >= 500 ? "error" : "info";
  return {
    timestamp: ts, source: "gloo-gateway", level: lvl, category: "api-gateway",
    message: `GlooGateway: upstream=${upstream ?? "?"}${method ? ` ${method}` : ""}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${status ? ` status=${status}` : ""}${latency ? ` lat=${latency}ms` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), port: safePort(port ? parseInt(port, 10) : undefined), action: method,
    rawLine: line, parserUsed: "gloo-gateway-syslog",
  };
}

// Ambassador / Emissary-Ingress syslog
//   ambassador-edge: mapping=AMB-api-v2 src_ip=10.2.3.4 dst_ip=10.5.6.7 method=GET path=/api/v2/orders status=200 latency_ms=18 ambassador_version=3.9.0
export function parseAmbassadorSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:ambassador[.\-]edge|ambassador[.\-]proxy|emissary[.\-]ingress|emissary[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:mapping=AMB-|ambassador_alert=|service=|ambassador_version=|path=|host=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const mapping = line.match(/mapping=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const method = line.match(/method=([\w]+)/i)?.[1];
  const path = line.match(/path=([\w.\-/]+)/i)?.[1];
  const status = line.match(/status=(\d+)/i)?.[1];
  const latency = line.match(/latency_ms=(\d+)/i)?.[1];
  const lvl = status && parseInt(status, 10) >= 500 ? "error" : "info";
  return {
    timestamp: ts, source: "ambassador", level: lvl, category: "api-gateway",
    message: `Ambassador: mapping=${mapping ?? "?"}${method ? ` ${method}` : ""}${path ? ` ${path}` : ""}${srcIp ? ` src=${srcIp}` : ""}${status ? ` status=${status}` : ""}${latency ? ` lat=${latency}ms` : ""}`,
    sourceIp: safeIp(srcIp), action: method, rawLine: line, parserUsed: "ambassador-syslog",
  };
}

// Kuma service mesh syslog
//   kuma-dp: policy=KUM-allow-frontend src_ip=10.3.4.5 dst_ip=10.6.7.8 port=5000 proto=TCP action=ALLOW kuma_version=2.6.0
export function parseKumaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:kuma[.\-]dp|kuma[.\-]cp|kuma[.\-]control[.\-]plane|kuma[.\-]ingress)\b/i.test(line)) return null;
  if (!/\b(?:policy=KUM-|kuma_alert=|mesh=|kuma_version=|action=ALLOW|action=DENY|dataplane=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const policy = _kvq(line, "policy");
  const mesh = line.match(/mesh=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const port = line.match(/port=(\d+)/i)?.[1];
  const action = line.match(/action=([\w]+)/i)?.[1];
  const lvl = action === "DENY" ? "warn" : "info";
  return {
    timestamp: ts, source: "kuma", level: lvl, category: "service-mesh",
    message: `Kuma: policy=${policy ?? "?"}${mesh ? ` mesh=${mesh}` : ""}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${port ? ` port=${port}` : ""}${action ? ` action=${action}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), port: safePort(port ? parseInt(port, 10) : undefined), action,
    rawLine: line, parserUsed: "kuma-syslog",
  };
}

// Consul Connect / Consul Service Mesh syslog
//   consul-connect: service=CSL-payment-v2 src_ip=10.4.5.6 dst_ip=10.7.8.9 port=8080 intention=allow consul_version=1.18.0
export function parseConsulConnectSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:consul[.\-]connect|consul[.\-]agent|consul[.\-]proxy|consul[.\-]sidecar)\b/i.test(line)) return null;
  if (!/\b(?:service=CSL-|consul_alert=|intention=|consul_version=|datacenter=|namespace=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const service = line.match(/service=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const port = line.match(/port=(\d+)/i)?.[1];
  const intention = line.match(/intention=([\w]+)/i)?.[1];
  const datacenter = line.match(/datacenter=([\w.\-]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = intention === "deny" || error ? "warn" : "info";
  return {
    timestamp: ts, source: "consul-connect", level: lvl, category: "service-mesh",
    message: `ConsulConnect: service=${service ?? "?"}${datacenter ? ` dc=${datacenter}` : ""}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${intention ? ` intention=${intention}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), port: safePort(port ? parseInt(port, 10) : undefined), action: intention,
    rawLine: line, parserUsed: "consul-connect-syslog",
  };
}

// NGINX Plus API Gateway syslog
//   nginx-plus-api: upstream=NPL-orders-pool src_ip=10.5.6.7 method=POST path=/v1/orders status=201 bytes=1024 latency_ms=22 nginx_plus_version=R31
export function parseNGINXPlusAPISyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:nginx[.\-]plus[.\-]api|nginx[.\-]plus[.\-]proxy|nginx[.\-]plus[.\-]gateway)\b/i.test(line)) return null;
  if (!/\b(?:upstream=NPL-|nginx_plus_alert=|zone=|nginx_plus_version=|active_connections=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const upstream = line.match(/upstream=([\w.\-/]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const method = line.match(/method=([\w]+)/i)?.[1];
  const path = line.match(/path=([\w.\-/]+)/i)?.[1];
  const status = line.match(/status=(\d+)/i)?.[1];
  const latency = line.match(/latency_ms=(\d+)/i)?.[1];
  const lvl = status && parseInt(status, 10) >= 500 ? "error" : "info";
  return {
    timestamp: ts, source: "nginx-plus-api", level: lvl, category: "api-gateway",
    message: `NGINXPlusAPI: upstream=${upstream ?? "?"}${method ? ` ${method}` : ""}${path ? ` ${path}` : ""}${srcIp ? ` src=${srcIp}` : ""}${status ? ` status=${status}` : ""}${latency ? ` lat=${latency}ms` : ""}`,
    sourceIp: safeIp(srcIp), action: method, rawLine: line, parserUsed: "nginx-plus-api-syslog",
  };
}

// ── Batch 105 — Cilium, Hubble, Pixie, Falco syslog, Sysdig Enterprise syslog ───────────────────

// Cilium CNI syslog
//   cilium-agent: policy=CIL-allow-web src_ip=10.1.2.3 dst_ip=10.4.5.6 port=443 proto=TCP action=ALLOW cilium_version=1.15.3
export function parseCiliumSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cilium[.\-]agent|cilium[.\-]operator|cilium[.\-]node|cilium[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:policy=CIL-|cilium_alert=|endpoint_id=|cilium_version=|action=ALLOW|action=DENY|verdict=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const policy = _kvq(line, "policy");
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const port = line.match(/port=(\d+)/i)?.[1];
  const proto = line.match(/proto=([\w]+)/i)?.[1];
  const action = line.match(/action=([\w]+)/i)?.[1] ?? line.match(/verdict=([\w]+)/i)?.[1];
  const lvl = action === "DENY" ? "warn" : "info";
  return {
    timestamp: ts, source: "cilium", level: lvl, category: "network-security",
    message: `Cilium: policy=${policy ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${port ? ` port=${port}` : ""}${proto ? ` proto=${proto}` : ""}${action ? ` action=${action}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), port: safePort(port ? parseInt(port, 10) : undefined), protocol: safeProto(proto), action,
    rawLine: line, parserUsed: "cilium-syslog",
  };
}

// Hubble (Cilium observability) syslog
//   hubble-relay: flow_id=HBL-abc123 src_ip=10.2.3.4 dst_ip=10.5.6.7 port=8080 proto=TCP verdict=FORWARDED hubble_version=1.15.3
export function parseHubbleSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:hubble[.\-]relay|hubble[.\-]ui|hubble[.\-]server|hubble[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:flow_id=HBL-|hubble_alert=|verdict=FORWARDED|verdict=DROPPED|hubble_version=|l7_type=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const flowId = line.match(/flow_id=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const port = line.match(/port=(\d+)/i)?.[1];
  const proto = line.match(/proto=([\w]+)/i)?.[1];
  const verdict = line.match(/verdict=([\w]+)/i)?.[1];
  const lvl = verdict === "DROPPED" ? "warn" : "info";
  return {
    timestamp: ts, source: "hubble", level: lvl, category: "network-observability",
    message: `Hubble: flow=${flowId ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${port ? ` port=${port}` : ""}${proto ? ` proto=${proto}` : ""}${verdict ? ` verdict=${verdict}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), port: safePort(port ? parseInt(port, 10) : undefined), protocol: safeProto(proto), action: verdict,
    rawLine: line, parserUsed: "hubble-syslog",
  };
}

// Pixie eBPF observability syslog
//   pixie-vizier: script=PXL-http-data src_ip=10.3.4.5 dst_ip=10.6.7.8 latency_ms=25 status=200 pixie_version=0.11.4
export function parsePixieSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:pixie[.\-]vizier|pixie[.\-]agent|pixie[.\-]cloud|pem[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:script=PXL-|pixie_alert=|cluster_id=|pixie_version=|latency_ms=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const script = line.match(/script=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const dstIp = line.match(/dst_ip=([\d.]+)/i)?.[1];
  const latency = line.match(/latency_ms=(\d+)/i)?.[1];
  const status = line.match(/status=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "pixie", level: lvl, category: "network-observability",
    message: `Pixie: script=${script ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${latency ? ` lat=${latency}ms` : ""}${status ? ` status=${status}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), rawLine: line, parserUsed: "pixie-syslog",
  };
}

// Falco syslog text format
//   falco-runtime: rule=FAL-WriteEtc priority=WARNING proc_name=bash user=root container_id=abc123 src_ip=10.4.5.6 falco_version=0.37.0
export function parseFalcoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:falco[.\-]runtime|falco[.\-]agent|falco[.\-]engine|falco[.\-]daemonset)\b/i.test(line)) return null;
  if (!/\b(?:rule=FAL-|falco_alert=|proc_name=|falco_version=|priority=WARNING|priority=CRITICAL|container_id=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const rule = _kvq(line, "rule");
  const priority = line.match(/priority=([\w]+)/i)?.[1];
  const procName = line.match(/proc_name=([\w.\-]+)/i)?.[1];
  const user = line.match(/user=([\w.\-@]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const containerId = line.match(/container_id=([\w]+)/i)?.[1];
  const lvl = priority === "CRITICAL" || priority === "ERROR" ? "error" : priority === "WARNING" ? "warn" : "info";
  return {
    timestamp: ts, source: "falco", level: lvl, category: "runtime-security",
    message: `Falco: rule=${rule ?? "?"}${priority ? ` priority=${priority}` : ""}${procName ? ` proc=${procName}` : ""}${user ? ` user=${user}` : ""}${containerId ? ` container=${containerId}` : ""}${srcIp ? ` src=${srcIp}` : ""}`,
    sourceIp: safeIp(srcIp), user, rawLine: line, parserUsed: "falco-syslog",
  };
}

// Sysdig Enterprise syslog
//   sysdig-agent: policy=SDG-container-escape container=sysdig-agent-pod proc=nsenter user=root src_ip=10.5.6.7 sysdig_version=13.2.1
export function parseSysdigEnterpriseSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:sysdig[.\-]agent|sysdig[.\-]backend|sysdig[.\-]collector|sysdig[.\-]monitor)\b/i.test(line)) return null;
  if (!/\b(?:policy=SDG-|sysdig_alert=|container=|sysdig_version=|syscall=|proc=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const policy = _kvq(line, "policy");
  const proc = line.match(/proc=([\w.\-]+)/i)?.[1];
  const user = line.match(/user=([\w.\-@]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const container = line.match(/container=([\w.\-/]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "warn";
  return {
    timestamp: ts, source: "sysdig", level: lvl, category: "runtime-security",
    message: `Sysdig: policy=${policy ?? "?"}${proc ? ` proc=${proc}` : ""}${user ? ` user=${user}` : ""}${container ? ` container=${container}` : ""}${srcIp ? ` src=${srcIp}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), user, rawLine: line, parserUsed: "sysdig-enterprise-syslog",
  };
}

// ── Batch 104 — Temporal, Conductor, Zeebe, Camunda BPM, Apache Camel ───────────────────────────

// Temporal workflow engine syslog
//   temporal-frontend: namespace=TMP-myapp workflow_id=wf-001 run_id=run-123 activity=ProcessOrder src_ip=10.1.2.3 latency_ms=45 temporal_version=1.23.0
export function parseTemporalSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:temporal[.\-]frontend|temporal[.\-]history|temporal[.\-]matching|temporal[.\-]worker)\b/i.test(line)) return null;
  if (!/\b(?:namespace=TMP-|temporal_alert=|workflow_id=|temporal_version=|activity=|run_id=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const ns = line.match(/namespace=([\w.\-]+)/i)?.[1];
  const wfId = line.match(/workflow_id=([\w.\-]+)/i)?.[1];
  const activity = line.match(/activity=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const latency = line.match(/latency_ms=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "temporal", level: lvl, category: "workflow-engine",
    message: `Temporal: namespace=${ns ?? "?"}${wfId ? ` wf=${wfId}` : ""}${activity ? ` activity=${activity}` : ""}${srcIp ? ` src=${srcIp}` : ""}${latency ? ` lat=${latency}ms` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "temporal-syslog",
  };
}

// Netflix Conductor syslog
//   conductor-server: workflow=CDR-orderFlow taskId=task-456 src_ip=10.2.3.4 status=COMPLETED conductor_version=3.15.0
export function parseConductorSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:conductor[.\-]server|conductor[.\-]worker|conductor[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:workflow=CDR-|conductor_alert=|taskId=|conductor_version=|status=COMPLETED|status=FAILED)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const wf = line.match(/workflow=([\w.\-]+)/i)?.[1];
  const taskId = line.match(/taskId=([\w.\-]+)/i)?.[1];
  const status = line.match(/status=([\w]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = status === "FAILED" || error ? "error" : "info";
  return {
    timestamp: ts, source: "conductor", level: lvl, category: "workflow-engine",
    message: `Conductor: workflow=${wf ?? "?"}${taskId ? ` task=${taskId}` : ""}${status ? ` status=${status}` : ""}${srcIp ? ` src=${srcIp}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "conductor-syslog",
  };
}

// Zeebe / Camunda Platform 8 syslog
//   zeebe-broker: process=ZBE-order-process instance_key=2251799814 job_type=payment src_ip=10.3.4.5 partition=1 zeebe_version=8.4.0
export function parseZeebeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:zeebe[.\-]broker|zeebe[.\-]gateway|zeebe[.\-]node|camunda[.\-]zeebe)\b/i.test(line)) return null;
  if (!/\b(?:process=ZBE-|zeebe_alert=|instance_key=|zeebe_version=|job_type=|partition=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const process = _kvq(line, "process");
  const jobType = line.match(/job_type=([\w.\-]+)/i)?.[1];
  const instanceKey = line.match(/instance_key=(\d+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "zeebe", level: lvl, category: "workflow-engine",
    message: `Zeebe: process=${process ?? "?"}${jobType ? ` job=${jobType}` : ""}${instanceKey ? ` instance=${instanceKey}` : ""}${srcIp ? ` src=${srcIp}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "zeebe-syslog",
  };
}

// Camunda BPM (v7) syslog
//   camunda-engine: process=CBP-invoiceProcess task=approveInvoice assignee=user1 src_ip=10.4.5.6 duration_ms=2000 camunda_version=7.21.0
export function parseCamundaBPMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:camunda[.\-]engine|camunda[.\-]server|camunda[.\-]bpm|camunda[.\-]platform)\b/i.test(line)) return null;
  if (!/\b(?:process=CBP-|camunda_alert=|task=|camunda_version=|assignee=|duration_ms=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const process = _kvq(line, "process");
  const task = line.match(/task=([\w.\-]+)/i)?.[1];
  const assignee = line.match(/assignee=([\w.\-@]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const duration = line.match(/duration_ms=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "camunda-bpm", level: lvl, category: "workflow-engine",
    message: `CamundaBPM: process=${process ?? "?"}${task ? ` task=${task}` : ""}${assignee ? ` assignee=${assignee}` : ""}${srcIp ? ` src=${srcIp}` : ""}${duration ? ` dur=${duration}ms` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), user: safeUser(assignee), rawLine: line, parserUsed: "camunda-bpm-syslog",
  };
}

// Apache Camel syslog
//   camel-route: route=CAM-orderRoute exchange_id=exc-789 src_ip=10.5.6.7 elapsed_ms=120 camel_version=4.4.0 status=Completed
export function parseApacheCamelSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:camel[.\-]route|camel[.\-]context|camel[.\-]server|apache[.\-]camel)\b/i.test(line)) return null;
  if (!/\b(?:route=CAM-|camel_alert=|exchange_id=|camel_version=|elapsed_ms=|status=Completed|status=Failed)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const route = line.match(/route=([\w.\-]+)/i)?.[1];
  const exchangeId = line.match(/exchange_id=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const elapsed = line.match(/elapsed_ms=(\d+)/i)?.[1];
  const status = line.match(/status=([\w]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = status === "Failed" || error ? "error" : "info";
  return {
    timestamp: ts, source: "apache-camel", level: lvl, category: "integration",
    message: `ApacheCamel: route=${route ?? "?"}${exchangeId ? ` exchange=${exchangeId}` : ""}${srcIp ? ` src=${srcIp}` : ""}${elapsed ? ` elapsed=${elapsed}ms` : ""}${status ? ` status=${status}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "apache-camel-syslog",
  };
}

// ── Batch 103 — Redpanda, Apache Pulsar, NATS Server, Kafka Connect, Debezium ────────────────────

// Redpanda syslog
//   redpanda-broker: topic=RPD-orders partition=3 producer_id=rpd-prod-1 src_ip=10.2.3.4 offset=18500 latency_ms=12 redpanda_version=23.3.1
export function parseRedpandaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:redpanda[.\-]broker|redpanda[.\-]node|redpanda[.\-]cluster|redpanda[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:topic=RPD-|redpanda_alert=|partition=|redpanda_version=|producer_id=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const topic = line.match(/topic=([\w.\-/]+)/i)?.[1];
  const partition = line.match(/partition=(\d+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const offset = line.match(/offset=(\d+)/i)?.[1];
  const latency = line.match(/latency_ms=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "redpanda", level: lvl, category: "message-broker",
    message: `Redpanda: topic=${topic ?? "?"}${partition !== undefined ? ` partition=${partition}` : ""}${srcIp ? ` src=${srcIp}` : ""}${offset ? ` offset=${offset}` : ""}${latency ? ` lat=${latency}ms` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "redpanda-syslog",
  };
}

// Apache Pulsar syslog
//   pulsar-broker: topic=persistent://acme/namespace/orders subscription=sub-1 src_ip=10.3.4.5 msg_throughput=1500 pulsar_version=3.2.0
export function parseApachePulsarSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:pulsar[.\-]broker|pulsar[.\-]proxy|pulsar[.\-]bookkeeper|pulsar[.\-]zookeeper)\b/i.test(line)) return null;
  // The `PPL-` tenant was INVENTED by this parser's own sample line, not emitted
  // by Pulsar — tenancy is arbitrary, so the canonical
  // persistent://<tenant>/<namespace>/<topic> form was only recognised for
  // estates that happened to name a tenant that way. The provenance gate above
  // (pulsar-broker / proxy / bookkeeper / zookeeper) establishes the product;
  // the topic shape only has to be a topic.
  if (!/\b(?:topic=(?:non-)?persistent:\/\/[^/\s]+\/[^/\s]+\/\S+|pulsar_alert=|subscription=|pulsar_version=|msg_throughput=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const topic = line.match(/topic=([\w.:\/\-]+)/i)?.[1];
  const subscription = line.match(/subscription=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const throughput = line.match(/msg_throughput=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "apache-pulsar", level: lvl, category: "message-broker",
    message: `Pulsar: topic=${topic ?? "?"}${subscription ? ` sub=${subscription}` : ""}${srcIp ? ` src=${srcIp}` : ""}${throughput ? ` throughput=${throughput}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "apache-pulsar-syslog",
  };
}

// NATS Server syslog
//   nats-server: subject=NTS-orders.created client_id=nts-client-1 src_ip=10.4.5.6 msgs_sent=2500 nats_version=2.10.4
export function parseNATSServerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:nats[.\-]server|nats[.\-]cluster|nats[.\-]gateway|nats[.\-]leaf)\b/i.test(line)) return null;
  if (!/\b(?:subject=NTS-|nats_alert=|client_id=|nats_version=|msgs_sent=|jetstream_enabled=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const subject = line.match(/subject=([\w.\-*>]+)/i)?.[1];
  const clientId = line.match(/client_id=([\w.\-]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const msgsSent = line.match(/msgs_sent=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "nats-server", level: lvl, category: "message-broker",
    message: `NATS: subject=${subject ?? "?"}${clientId ? ` client=${clientId}` : ""}${srcIp ? ` src=${srcIp}` : ""}${msgsSent ? ` msgs_sent=${msgsSent}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "nats-server-syslog",
  };
}

// Kafka Connect syslog
//   kafka-connect: connector=KFC-jdbc-sink task=0 src_ip=10.5.6.7 records_sent=5000 connect_version=3.6.0 status=RUNNING
export function parseKafkaConnectSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:kafka[.\-]connect|connect[.\-]worker|connect[.\-]distributed|connect[.\-]standalone)\b/i.test(line)) return null;
  if (!/\b(?:connector=KFC-|connect_alert=|task=|connect_version=|records_sent=|status=RUNNING|status=FAILED)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const connector = line.match(/connector=([\w.\-]+)/i)?.[1];
  const task = line.match(/task=(\d+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const records = line.match(/records_sent=(\d+)/i)?.[1];
  const status = line.match(/status=([\w]+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = status === "FAILED" || error ? "error" : "info";
  return {
    timestamp: ts, source: "kafka-connect", level: lvl, category: "data-integration",
    message: `KafkaConnect: connector=${connector ?? "?"}${task !== undefined ? ` task=${task}` : ""}${srcIp ? ` src=${srcIp}` : ""}${records ? ` records=${records}` : ""}${status ? ` status=${status}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "kafka-connect-syslog",
  };
}

// Debezium syslog
//   debezium-engine: connector=DBZ-postgres-orders table=public.orders src_ip=10.6.7.8 events_captured=1200 debezium_version=2.5.0
export function parseDebeziumSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:debezium[.\-]engine|debezium[.\-]connector|debezium[.\-]server|dbz[.\-]engine)\b/i.test(line)) return null;
  if (!/\b(?:connector=DBZ-|debezium_alert=|table=|debezium_version=|events_captured=|snapshot_mode=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const connector = line.match(/connector=([\w.\-]+)/i)?.[1];
  const table = line.match(/table=([\w.]+)/i)?.[1];
  const srcIp = line.match(/src_ip=([\d.]+)/i)?.[1];
  const events = line.match(/events_captured=(\d+)/i)?.[1];
  const error = line.match(/error=([\w_]+)/i)?.[1];
  const lvl = error ? "error" : "info";
  return {
    timestamp: ts, source: "debezium", level: lvl, category: "data-integration",
    message: `Debezium: connector=${connector ?? "?"}${table ? ` table=${table}` : ""}${srcIp ? ` src=${srcIp}` : ""}${events ? ` events=${events}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "debezium-syslog",
  };
}
